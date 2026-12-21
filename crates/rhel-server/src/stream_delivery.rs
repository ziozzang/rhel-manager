//! Ed25519 signing key management, NVMe read-through LRU blob cache, global bandwidth shaper,
//! zero-buffer fixed-chunk HTTP streaming (Range 206 + TAR batch), and mirror repo resolver.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader as XmlReader, Writer as XmlWriter};
use rhel_core::model::InstalledPackage;
use rhel_core::rpmver::{check_evr_match, compare_evr, normalize_evr, parse_nevra};
use rhel_core::sha256::sha256_hex;
use rhel_core::storage_path::{safe_join, StorageName};
use rhel_repocache::richdep::{is_rich_dep, parse_rich_dep, usrmove_alias, CapReq, RichExpr};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub const DEFAULT_MIRROR_ROOT: &str = "/mnt/smb_storage/rhel-mirror";
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 30 * 1024 * 1024 * 1024; // 30 GiB
pub const DEFAULT_MAX_BPS: u64 = 180 * 1024 * 1024; // 180 MiB/s
pub const STREAM_CHUNK_BYTES: usize = 128 * 1024; // 128 KiB fixed streaming chunk

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobRef {
    pub sha256: String,
    pub size: u64,
    pub filename: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigFilePlan {
    pub path: String,
    pub content_b64: String,
    pub content_sha256: String,
    pub mode: u32,
    pub validator: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoMetadataPlan {
    pub repomd_xml_b64: String,
    pub primary_xml_gz_b64: String,
    pub repomd_sha256: String,
    pub primary_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBinaryUpdatePlan {
    pub version: String,
    pub arch: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub download_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionPlan {
    pub schema_version: u32,
    pub plan_id: String,
    pub job_id: String,
    pub agent_id: String,
    pub action_kind: String,
    pub issued_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub allow_erasing: bool,
    #[serde(default)]
    pub target_releasever: String,
    #[serde(default)]
    pub blobs: Vec<BlobRef>,
    #[serde(default)]
    pub repodata: Option<RepoMetadataPlan>,
    #[serde(default)]
    pub config_files: Vec<ConfigFilePlan>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub service_op: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpg_keys_pem: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_update: Option<AgentBinaryUpdatePlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedActionEnvelope {
    pub schema_version: u32,
    pub job_id: String,
    pub plan_id: String,
    pub plan_sha256: String,
    pub signature_hex: String,
    pub pubkey_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_policy: Option<crate::trust_pki::SignedTrustPolicy>,
    pub plan_json: String,
}

/// Persistent Ed25519 PKCS#8 signing keypair stored with `0600` permissions.
#[allow(dead_code)]
pub struct NodeOpsSigner {
    keypair: Ed25519KeyPair,
    pubkey_hex: String,
}

#[allow(dead_code)]
impl NodeOpsSigner {
    pub fn load_or_create(key_path: &Path) -> Result<Self, String> {
        if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create signing key dir {}: {e}", parent.display()))?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }

        let pkcs8_bytes: Zeroizing<Vec<u8>> = match fs::symlink_metadata(key_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(format!(
                        "node-ops signing key {} must be a regular non-symlink file",
                        key_path.display()
                    ));
                }
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(format!(
                        "node-ops signing key {} permissions {:o} are too permissive",
                        key_path.display(),
                        meta.permissions().mode() & 0o777
                    ));
                }
                Zeroizing::new(
                    fs::read(key_path)
                        .map_err(|e| format!("read signing key {}: {e}", key_path.display()))?,
                )
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let rng = SystemRandom::new();
                let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| "generate Ed25519 PKCS#8 keypair failed".to_string())?;
                let generated = Zeroizing::new(doc.as_ref().to_vec());
                let parent = key_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let mut tmp = NamedTempFile::new_in(parent)
                    .map_err(|e| format!("create temp signing key: {e}"))?;
                tmp.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("chmod temp signing key: {e}"))?;
                tmp.write_all(&generated)
                    .map_err(|e| format!("write temp signing key: {e}"))?;
                tmp.as_file()
                    .sync_all()
                    .map_err(|e| format!("sync temp signing key: {e}"))?;
                match tmp.persist_noclobber(key_path) {
                    Ok(_) => generated,
                    Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => Zeroizing::new(
                        fs::read(key_path)
                            .map_err(|e| format!("read existing signing key: {e}"))?,
                    ),
                    Err(err) => {
                        return Err(format!(
                            "persist signing key {}: {}",
                            key_path.display(),
                            err.error
                        ))
                    }
                }
            }
            Err(e) => return Err(format!("stat signing key {}: {e}", key_path.display())),
        };

        let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
            .map_err(|_| "invalid Ed25519 PKCS#8 signing key".to_string())?;
        let pubkey_hex = hex::encode(keypair.public_key().as_ref());
        Ok(Self {
            keypair,
            pubkey_hex,
        })
    }

    pub fn pubkey_hex(&self) -> &str {
        &self.pubkey_hex
    }

    pub fn sign_plan(&self, plan: &ActionPlan) -> Result<SignedActionEnvelope, String> {
        let plan_json =
            serde_json::to_string(plan).map_err(|e| format!("serialize ActionPlan: {e}"))?;
        let plan_sha256 = sha256_hex(plan_json.as_bytes());
        let sig = self.keypair.sign(plan_json.as_bytes());
        let signature_hex = hex::encode(sig.as_ref());
        Ok(SignedActionEnvelope {
            schema_version: 1,
            job_id: plan.job_id.clone(),
            plan_id: plan.plan_id.clone(),
            plan_sha256,
            signature_hex,
            pubkey_hex: self.pubkey_hex.clone(),
            signing_key_id: String::new(),
            trust_policy: None,
            plan_json,
        })
    }
}

/// Token bucket bandwidth shaper shared across streaming HTTP connections.
struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
}

pub struct TokenBucket {
    rate_bps: u64,
    burst_bytes: f64,
    state: Mutex<TokenBucketState>,
}

impl TokenBucket {
    pub fn new(rate_bps: u64) -> Self {
        let burst = if rate_bps == 0 {
            0.0
        } else {
            ((rate_bps / 2) as f64).max((STREAM_CHUNK_BYTES * 2) as f64)
        };
        Self {
            rate_bps,
            burst_bytes: burst,
            state: Mutex::new(TokenBucketState {
                tokens: burst,
                last_refill: Instant::now(),
            }),
        }
    }

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    pub fn acquire(&self, bytes: usize) {
        if self.rate_bps == 0 || bytes == 0 {
            return;
        }
        let mut remaining = bytes as f64;
        while remaining > 0.0 {
            let take = remaining.min(self.burst_bytes);
            let wait_for = {
                let mut guard = self.state.lock().unwrap();
                let now = Instant::now();
                let elapsed = now.duration_since(guard.last_refill).as_secs_f64();
                guard.last_refill = now;
                guard.tokens =
                    (guard.tokens + elapsed * (self.rate_bps as f64)).min(self.burst_bytes);
                if guard.tokens >= take {
                    guard.tokens -= take;
                    remaining -= take;
                    None
                } else {
                    let deficit = take - guard.tokens;
                    Some(Duration::from_secs_f64(deficit / (self.rate_bps as f64)))
                }
            };
            if let Some(dur) = wait_for {
                std::thread::sleep(dur.min(Duration::from_millis(250)));
            }
        }
    }
}

/// Writer enforcing a **per-write idle timeout** (not a total response deadline) and global
/// bandwidth shaping so large RPM/TAR streams never hit an arbitrary 30-second total timeout.
pub struct IdleStreamWriter<'a> {
    stream: &'a mut TcpStream,
    idle_timeout: Duration,
    bucket: &'a TokenBucket,
    pub bytes_written: u64,
}

impl<'a> IdleStreamWriter<'a> {
    pub fn new(stream: &'a mut TcpStream, idle_timeout: Duration, bucket: &'a TokenBucket) -> Self {
        Self {
            stream,
            idle_timeout,
            bucket,
            bytes_written: 0,
        }
    }
}

impl Write for IdleStreamWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let end = (offset + STREAM_CHUNK_BYTES).min(buf.len());
            let chunk = &buf[offset..end];
            self.bucket.acquire(chunk.len());
            self.stream.set_write_timeout(Some(self.idle_timeout))?;
            let n = self.stream.write(chunk)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "socket write zero bytes",
                ));
            }
            self.bytes_written += n as u64;
            offset += n;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.set_write_timeout(Some(self.idle_timeout))?;
        self.stream.flush()
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    path: PathBuf,
    size: u64,
    last_access_seq: u64,
}

struct LruCacheState {
    entries: HashMap<String, CacheEntry>,
    total_bytes: u64,
    access_seq: u64,
}

#[derive(Debug)]
pub struct ResolvedBlob {
    pub file: File,
    pub size: u64,
    pub cache_hit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheStats {
    pub cache_dir: String,
    pub mirror_root: String,
    pub cache_max_bytes: u64,
    pub cache_bytes: u64,
    pub cache_entries: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub evictions: u64,
    pub bytes_streamed: u64,
    pub max_bps: u64,
}

#[derive(Debug)]
pub enum BlobError {
    BadRequest(String),
    NotFound(String),
    Internal(String),
}

impl BlobError {
    pub fn into_http(self) -> (u16, String) {
        match self {
            Self::BadRequest(m) => (400, m),
            Self::NotFound(m) => (404, m),
            Self::Internal(m) => (500, m),
        }
    }
}

pub fn validate_sha256_hex(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid sha256 digest".to_string());
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub fn validate_safe_rel_filename(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 240
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(format!("invalid blob filename: {raw}"));
    }
    for part in trimmed.split('/') {
        if part.is_empty() || matches!(part, "." | "..") {
            return Err(format!("invalid blob filename component: {raw}"));
        }
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone)]
pub struct ExternalRepoSource {
    pub repo_id: String,
    pub resolved_url: String,
    pub timeout_secs: u64,
    pub verify_tls: bool,
    pub proxy_url: Option<String>,
}

#[derive(Debug, Clone)]
struct RemoteBlobOrigin {
    url: String,
    timeout_secs: u64,
    verify_tls: bool,
    proxy_url: Option<String>,
}

pub struct StreamGateway {
    mirror_root: PathBuf,
    cache_dir: PathBuf,
    cache_max_bytes: u64,
    lru: Mutex<LruCacheState>,
    bucket: TokenBucket,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    evictions: AtomicU64,
    bytes_streamed: AtomicU64,
    repo_cache: RwLock<HashMap<String, CachedRepoEntry>>,
    sha_fallback_paths: RwLock<HashMap<String, PathBuf>>,
    sha_remote_urls: RwLock<HashMap<String, RemoteBlobOrigin>>,
}

struct CachedRepoEntry {
    primary_sha256: String,
    index: MirrorRepoIndex,
}

impl StreamGateway {
    pub fn from_env(state_dir: &Path, mirror_root_override: Option<&Path>) -> Result<Self, String> {
        let mirror_root = mirror_root_override
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .or_else(|| {
                env::var_os("RHEL_MIRROR_ROOT")
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from(DEFAULT_MIRROR_ROOT));

        let cache_dir = env::var_os("RHEL_STREAM_CACHE_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("blob-cache"));

        let cache_max_bytes = match env::var("RHEL_STREAM_CACHE_MAX_BYTES") {
            Ok(s) if !s.trim().is_empty() => s.trim().parse::<u64>().map_err(|_| {
                "RHEL_STREAM_CACHE_MAX_BYTES must be an unsigned integer".to_string()
            })?,
            _ => DEFAULT_CACHE_MAX_BYTES,
        };

        let max_bps = match env::var("RHEL_STREAM_MAX_BPS") {
            Ok(s) if !s.trim().is_empty() => s
                .trim()
                .parse::<u64>()
                .map_err(|_| "RHEL_STREAM_MAX_BPS must be an unsigned integer".to_string())?,
            _ => DEFAULT_MAX_BPS,
        };

        Self::new(mirror_root, cache_dir, cache_max_bytes, max_bps)
    }

    pub fn new(
        mirror_root: PathBuf,
        cache_dir: PathBuf,
        cache_max_bytes: u64,
        max_bps: u64,
    ) -> Result<Self, String> {
        fs::create_dir_all(cache_dir.join("sha256"))
            .map_err(|e| format!("create stream cache dir {}: {e}", cache_dir.display()))?;
        fs::create_dir_all(cache_dir.join("tmp"))
            .map_err(|e| format!("create stream cache tmp dir: {e}"))?;

        let mut initial_items: Vec<(SystemTime, String, PathBuf, u64)> = Vec::new();
        let sha_root = cache_dir.join("sha256");
        if let Ok(buckets) = fs::read_dir(&sha_root) {
            for b in buckets.flatten() {
                if !b.file_type().is_ok_and(|ft| ft.is_dir()) {
                    continue;
                }
                if let Ok(files) = fs::read_dir(b.path()) {
                    for f in files.flatten() {
                        let Ok(meta) = fs::symlink_metadata(f.path()) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() || !meta.is_file() {
                            continue;
                        }
                        let fname = f.file_name().to_string_lossy().to_string();
                        if let Some(stem) = fname.strip_suffix(".rpm") {
                            if let Ok(sha) = validate_sha256_hex(stem) {
                                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                                initial_items.push((mtime, sha, f.path(), meta.len()));
                            }
                        }
                    }
                }
            }
        }
        initial_items.sort_by_key(|item| item.0);

        let mut entries = HashMap::new();
        let mut total_bytes = 0u64;
        let mut access_seq = 0u64;
        for (_, sha, path, size) in initial_items {
            access_seq += 1;
            total_bytes = total_bytes.saturating_add(size);
            entries.insert(
                sha,
                CacheEntry {
                    path,
                    size,
                    last_access_seq: access_seq,
                },
            );
        }

        let gw = Self {
            mirror_root,
            cache_dir,
            cache_max_bytes,
            lru: Mutex::new(LruCacheState {
                entries,
                total_bytes,
                access_seq,
            }),
            bucket: TokenBucket::new(max_bps),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            bytes_streamed: AtomicU64::new(0),
            repo_cache: RwLock::new(HashMap::new()),
            sha_fallback_paths: RwLock::new(HashMap::new()),
            sha_remote_urls: RwLock::new(HashMap::new()),
        };
        gw.evict_over_budget(None);
        Ok(gw)
    }

    pub fn cache_stats(&self) -> CacheStats {
        let guard = self.lru.lock().unwrap();
        CacheStats {
            cache_dir: self.cache_dir.to_string_lossy().into_owned(),
            mirror_root: self.mirror_root.to_string_lossy().into_owned(),
            cache_max_bytes: self.cache_max_bytes,
            cache_bytes: guard.total_bytes,
            cache_entries: guard.entries.len(),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            bytes_streamed: self.bytes_streamed.load(Ordering::Relaxed),
            max_bps: self.bucket.rate_bps(),
        }
    }

    pub fn mirror_root(&self) -> &Path {
        &self.mirror_root
    }

    pub fn record_streamed_bytes(&self, bytes: u64) {
        self.bytes_streamed.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn bucket(&self) -> &TokenBucket {
        &self.bucket
    }

    /// Resolves an immutable SHA-256 RPM blob from the NVMe hot-cache or reads it through
    /// from `<mirror_root>/pool/sha256/<prefix>/<sha>.rpm` with SHA-256 verification and
    /// atomic write (`tmp` + `rename`).
    pub fn resolve_blob(&self, raw_sha256: &str) -> Result<ResolvedBlob, BlobError> {
        let sha = validate_sha256_hex(raw_sha256).map_err(BlobError::BadRequest)?;
        let prefix = &sha[..2];
        let cache_bucket = self.cache_dir.join("sha256").join(prefix);
        let cache_path = cache_bucket.join(format!("{sha}.rpm"));

        // 1. Fast cache-hit check on regular non-symlink file.
        if let Ok(meta) = fs::symlink_metadata(&cache_path) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                if let Ok(file) = open_regular_file(&cache_path) {
                    let size = meta.len();
                    {
                        let mut guard = self.lru.lock().unwrap();
                        guard.access_seq += 1;
                        let seq = guard.access_seq;
                        if let Some(entry) = guard.entries.get_mut(&sha) {
                            entry.last_access_seq = seq;
                            entry.size = size;
                        } else {
                            guard.total_bytes = guard.total_bytes.saturating_add(size);
                            guard.entries.insert(
                                sha.clone(),
                                CacheEntry {
                                    path: cache_path,
                                    size,
                                    last_access_seq: seq,
                                },
                            );
                        }
                    }
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(ResolvedBlob {
                        file,
                        size,
                        cache_hit: true,
                    });
                }
            }
        }

        // 2. Cache miss: resolve safely from mirror pool, local repo fallback path,
        // or remote HTTP/HTTPS pull-through origin (always SHA-256 verified before caching).
        let pool_sha_root = self.mirror_root.join("pool").join("sha256");
        let local_path_opt: Option<PathBuf> =
            match safe_join(&pool_sha_root, [prefix, &format!("{sha}.rpm")]) {
                Ok(p)
                    if fs::symlink_metadata(&p)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) =>
                {
                    Some(p)
                }
                Ok(p) if fs::symlink_metadata(&p).is_ok() => {
                    return Err(BlobError::BadRequest(
                        "mirror pool blob must be a regular non-symlink file".to_string(),
                    ));
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(BlobError::BadRequest(format!(
                        "invalid mirror pool blob path: {e}"
                    )));
                }
                Ok(_) | Err(_) => self
                    .sha_fallback_paths
                    .read()
                    .ok()
                    .and_then(|m| m.get(&sha).cloned()),
            };

        let mut src: Box<dyn Read> = if let Some(pool_path) = local_path_opt {
            let pool_meta = fs::symlink_metadata(&pool_path).map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    BlobError::NotFound(format!("blob not found in pool: {sha}"))
                } else {
                    BlobError::Internal(format!("stat pool blob: {e}"))
                }
            })?;
            if pool_meta.file_type().is_symlink() || !pool_meta.is_file() {
                return Err(BlobError::BadRequest(
                    "mirror pool blob must be a regular non-symlink file".to_string(),
                ));
            }
            Box::new(
                open_regular_file(&pool_path)
                    .map_err(|e| BlobError::Internal(format!("open pool blob: {e}")))?,
            )
        } else {
            let remote = self
                .sha_remote_urls
                .read()
                .ok()
                .and_then(|m| m.get(&sha).cloned())
                .ok_or_else(|| BlobError::NotFound(format!("blob not found in pool: {sha}")))?;
            let client = build_repo_http_client(
                remote.timeout_secs.max(30),
                remote.verify_tls,
                remote.proxy_url.as_deref(),
            )
            .map_err(BlobError::Internal)?;
            let resp = client.get(&remote.url).send().map_err(|e| {
                BlobError::Internal(format!("pull-through fetch {}: {e}", remote.url))
            })?;
            if !resp.status().is_success() {
                return Err(BlobError::NotFound(format!(
                    "remote blob {} returned HTTP {}",
                    remote.url,
                    resp.status()
                )));
            }
            Box::new(resp.take(2 * 1024 * 1024 * 1024))
        };

        fs::create_dir_all(&cache_bucket)
            .map_err(|e| BlobError::Internal(format!("create cache bucket: {e}")))?;
        let mut tmp = NamedTempFile::new_in(self.cache_dir.join("tmp"))
            .map_err(|e| BlobError::Internal(format!("create temp cache file: {e}")))?;

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut copied = 0u64;
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| BlobError::Internal(format!("read mirror pool blob: {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            tmp.write_all(&buf[..n])
                .map_err(|e| BlobError::Internal(format!("write cache temp file: {e}")))?;
            copied += n as u64;
        }
        let actual_sha = format!("{:x}", hasher.finalize());
        if actual_sha != sha {
            return Err(BlobError::Internal(format!(
                "mirror pool blob sha256 mismatch for {sha}: got {actual_sha}"
            )));
        }
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| BlobError::Internal(format!("chmod cache blob: {e}")))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| BlobError::Internal(format!("sync cache blob: {e}")))?;

        match tmp.persist_noclobber(&cache_path) {
            Ok(_) => {}
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                // Atomic rename fallback if temp dir was on a different mount (though both are under cache_dir).
                return Err(BlobError::Internal(format!(
                    "persist cache blob {}: {}",
                    cache_path.display(),
                    err.error
                )));
            }
        }

        let cached_file = open_regular_file(&cache_path)
            .map_err(|e| BlobError::Internal(format!("reopen cached blob: {e}")))?;

        {
            let mut guard = self.lru.lock().unwrap();
            guard.access_seq += 1;
            let seq = guard.access_seq;
            if let Some(prev) = guard.entries.insert(
                sha.clone(),
                CacheEntry {
                    path: cache_path,
                    size: copied,
                    last_access_seq: seq,
                },
            ) {
                guard.total_bytes = guard.total_bytes.saturating_sub(prev.size);
            }
            guard.total_bytes = guard.total_bytes.saturating_add(copied);
        }
        self.evict_over_budget(Some(&sha));
        self.cache_misses.fetch_add(1, Ordering::Relaxed);

        Ok(ResolvedBlob {
            file: cached_file,
            size: copied,
            cache_hit: false,
        })
    }

    fn evict_over_budget(&self, protect_sha: Option<&str>) {
        let mut to_delete: Vec<PathBuf> = Vec::new();
        {
            let mut guard = self.lru.lock().unwrap();
            while guard.total_bytes > self.cache_max_bytes && !guard.entries.is_empty() {
                let oldest_key = guard
                    .entries
                    .iter()
                    .filter(|(k, _)| Some(k.as_str()) != protect_sha)
                    .min_by_key(|(_, v)| v.last_access_seq)
                    .map(|(k, _)| k.clone());
                let Some(key) = oldest_key else {
                    break;
                };
                if let Some(removed) = guard.entries.remove(&key) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.size);
                    to_delete.push(removed.path);
                }
            }
        }
        for path in to_delete {
            if fs::remove_file(&path).is_ok() {
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Loads or returns cached metadata index for `<mirror_root>/repos/<repo_id>`.
    pub fn load_repo_index(&self, repo_id: &str) -> Result<MirrorRepoIndex, String> {
        self.load_repo_index_with_sources(repo_id, &[])
    }

    /// Loads or returns cached metadata index from any supported repository source:
    /// 1) Inline URL (`http://`, `https://`) or local directory (`file://`, `/path`),
    /// 2) NAS/local mirror (`<mirror_root>/repos/<repo_id>`),
    /// 3) Registered custom local/remote repository from `external_sources`.
    pub fn load_repo_index_with_sources(
        &self,
        repo_spec: &str,
        external_sources: &[ExternalRepoSource],
    ) -> Result<MirrorRepoIndex, String> {
        let trimmed = repo_spec.trim();
        if trimmed.is_empty() {
            return Err("repository identifier must not be empty".to_string());
        }
        if is_http_url(trimmed) {
            let inline = ExternalRepoSource {
                repo_id: trimmed.to_string(),
                resolved_url: trimmed.to_string(),
                timeout_secs: 30,
                verify_tls: true,
                proxy_url: None,
            };
            return self.load_repo_index_from_remote_url(trimmed, &inline);
        }
        if trimmed.starts_with("file://") || trimmed.starts_with('/') {
            let dir = normalize_local_repo_path(trimmed)?;
            return self.load_repo_index_from_local_dir(trimmed, &dir);
        }

        StorageName::new(trimmed).map_err(|e| format!("invalid repo_id {trimmed}: {e}"))?;
        let repos_root = self.mirror_root.join("repos");
        if let Ok(repo_dir) = safe_join(&repos_root, [trimmed]) {
            if repo_dir.join("repodata/repomd.xml").is_file() {
                return self.load_repo_index_from_local_dir(trimmed, &repo_dir);
            }
        }

        if let Some(ext) = external_sources.iter().find(|s| s.repo_id == trimmed) {
            let url = ext.resolved_url.trim();
            if is_http_url(url) {
                return self.load_repo_index_from_remote_url(trimmed, ext);
            }
            let dir = normalize_local_repo_path(url)?;
            return self.load_repo_index_from_local_dir(trimmed, &dir);
        }

        Err(format!(
            "repository '{trimmed}' not found in NAS mirror or configured local/remote repos"
        ))
    }

    fn load_repo_index_from_local_dir(
        &self,
        cache_key: &str,
        repo_dir: &Path,
    ) -> Result<MirrorRepoIndex, String> {
        let repomd_path = repo_dir.join("repodata/repomd.xml");
        let repomd_bytes =
            fs::read(&repomd_path).map_err(|e| format!("read {}: {e}", repomd_path.display()))?;
        let (primary_href, expected_sha) = parse_repomd_primary_loc(&repomd_bytes)?;
        let primary_rel_parts: Vec<&str> = primary_href.split('/').collect();
        let primary_path = safe_join(repo_dir, primary_rel_parts)
            .map_err(|e| format!("unsafe primary location in {cache_key}: {e}"))?;
        let primary_sha = expected_sha.unwrap_or_else(|| {
            fs::read(&primary_path)
                .map(|b| sha256_hex(&b))
                .unwrap_or_default()
        });

        if let Ok(guard) = self.repo_cache.read() {
            if let Some(cached) = guard.get(cache_key) {
                if !primary_sha.is_empty() && cached.primary_sha256 == primary_sha {
                    return Ok(cached.index.clone());
                }
            }
        }

        let (index, fallback_map, _) =
            parse_mirror_primary_xml(cache_key, Some(repo_dir), &primary_path, &primary_sha)?;
        if let Ok(mut fb) = self.sha_fallback_paths.write() {
            for (sha, path) in fallback_map {
                fb.entry(sha).or_insert(path);
            }
        }
        if let Ok(mut guard) = self.repo_cache.write() {
            guard.insert(
                cache_key.to_string(),
                CachedRepoEntry {
                    primary_sha256: primary_sha,
                    index: index.clone(),
                },
            );
        }
        Ok(index)
    }

    fn load_repo_index_from_remote_url(
        &self,
        cache_key: &str,
        src: &ExternalRepoSource,
    ) -> Result<MirrorRepoIndex, String> {
        let base_url = src.resolved_url.trim().trim_end_matches('/');
        if !is_http_url(base_url) {
            return Err(format!("unsupported remote repo URL: {base_url}"));
        }
        let client = build_repo_http_client(
            src.timeout_secs.max(15),
            src.verify_tls,
            src.proxy_url.as_deref(),
        )?;
        let repomd_url = format!("{base_url}/repodata/repomd.xml");
        let repomd_resp = client
            .get(&repomd_url)
            .send()
            .map_err(|e| format!("fetch {repomd_url}: {e}"))?;
        if !repomd_resp.status().is_success() {
            return Err(format!(
                "fetch {repomd_url} failed with HTTP {}",
                repomd_resp.status()
            ));
        }
        let mut repomd_bytes = Vec::new();
        repomd_resp
            .take(16 * 1024 * 1024)
            .read_to_end(&mut repomd_bytes)
            .map_err(|e| format!("read {repomd_url}: {e}"))?;
        let (primary_href, expected_sha) = parse_repomd_primary_loc(&repomd_bytes)?;
        let clean_href = validate_remote_rel_href(&primary_href)?;

        if let Some(ref exp_sha) = expected_sha {
            if let Ok(guard) = self.repo_cache.read() {
                if let Some(cached) = guard.get(cache_key) {
                    if !exp_sha.is_empty() && cached.primary_sha256 == *exp_sha {
                        return Ok(cached.index.clone());
                    }
                }
            }
        }

        let primary_url = format!("{base_url}/{clean_href}");
        let meta_dir = self.cache_dir.join("remote-meta");
        fs::create_dir_all(&meta_dir).map_err(|e| format!("create remote-meta cache dir: {e}"))?;
        let ext = if clean_href.ends_with(".zst") {
            "primary.xml.zst"
        } else if clean_href.ends_with(".xz") {
            "primary.xml.xz"
        } else if clean_href.ends_with(".bz2") {
            "primary.xml.bz2"
        } else if clean_href.ends_with(".gz") {
            "primary.xml.gz"
        } else {
            "primary.xml"
        };

        let cached_primary_path = if let Some(ref exp_sha) = expected_sha {
            let p = meta_dir.join(format!("{exp_sha}.{ext}"));
            if p.is_file() {
                Some(p)
            } else {
                None
            }
        } else {
            None
        };

        let (primary_path, primary_sha) = if let Some(existing) = cached_primary_path {
            (existing, expected_sha.unwrap_or_default())
        } else {
            let resp = client
                .get(&primary_url)
                .send()
                .map_err(|e| format!("fetch {primary_url}: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!(
                    "fetch {primary_url} failed with HTTP {}",
                    resp.status()
                ));
            }
            let mut tmp = NamedTempFile::new_in(&meta_dir)
                .map_err(|e| format!("create remote-meta temp file: {e}"))?;
            let mut hasher = Sha256::new();
            let mut limited = resp.take(256 * 1024 * 1024);
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            loop {
                let n = limited
                    .read(&mut buf)
                    .map_err(|e| format!("read {primary_url}: {e}"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                tmp.write_all(&buf[..n])
                    .map_err(|e| format!("write remote-meta temp file: {e}"))?;
            }
            let actual_sha = format!("{:x}", hasher.finalize());
            if let Some(ref exp_sha) = expected_sha {
                if !actual_sha.eq_ignore_ascii_case(exp_sha) {
                    return Err(format!(
                        "remote repomd primary sha256 mismatch for {cache_key}: expected {exp_sha}, got {actual_sha}"
                    ));
                }
            }
            let dest = meta_dir.join(format!("{actual_sha}.{ext}"));
            match tmp.persist_noclobber(&dest) {
                Ok(_) => {}
                Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(format!(
                        "persist remote primary {}: {}",
                        dest.display(),
                        err.error
                    ));
                }
            }
            (dest, actual_sha)
        };

        let (index, _, remote_hrefs) =
            parse_mirror_primary_xml(cache_key, None, &primary_path, &primary_sha)?;
        if let Ok(mut rm) = self.sha_remote_urls.write() {
            for (sha, href) in remote_hrefs {
                if let Ok(rel) = validate_remote_rel_href(&href) {
                    rm.entry(sha).or_insert(RemoteBlobOrigin {
                        url: format!("{base_url}/{rel}"),
                        timeout_secs: src.timeout_secs.max(30),
                        verify_tls: src.verify_tls,
                        proxy_url: src.proxy_url.clone(),
                    });
                }
            }
        }
        if let Ok(mut guard) = self.repo_cache.write() {
            guard.insert(
                cache_key.to_string(),
                CachedRepoEntry {
                    primary_sha256: primary_sha,
                    index: index.clone(),
                },
            );
        }
        Ok(index)
    }
}

fn is_http_url(raw: &str) -> bool {
    raw.starts_with("http://") || raw.starts_with("https://")
}

fn validate_remote_rel_href(href: &str) -> Result<String, String> {
    let clean = href.trim().trim_start_matches("./");
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.contains('\\')
        || clean.contains('\0')
        || clean.contains("..")
    {
        return Err(format!("unsafe relative href in remote repodata: {href}"));
    }
    Ok(clean.to_string())
}

fn normalize_local_repo_path(raw: &str) -> Result<PathBuf, String> {
    let stripped = raw
        .trim()
        .strip_prefix("file://")
        .unwrap_or_else(|| raw.trim());
    if stripped.is_empty()
        || !stripped.starts_with('/')
        || stripped.contains('\0')
        || stripped.contains('\\')
    {
        return Err(format!("invalid local repository path: {raw}"));
    }
    let path = PathBuf::from(stripped);
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(format!("path traversal rejected in local repo path: {raw}"));
        }
    }
    if !path.is_dir() {
        return Err(format!("local repository directory not found: {raw}"));
    }
    Ok(path)
}

fn build_repo_http_client(
    timeout_secs: u64,
    verify_tls: bool,
    proxy_url: Option<&str>,
) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.clamp(5, 600)))
        .danger_accept_invalid_certs(!verify_tls);
    if let Some(proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let p = reqwest::Proxy::all(proxy).map_err(|e| format!("invalid proxy {proxy}: {e}"))?;
        builder = builder.proxy(p);
    }
    builder
        .build()
        .map_err(|e| format!("build http client: {e}"))
}

fn open_regular_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    opts.custom_flags(0o400000); // O_NOFOLLOW on Linux
    opts.open(path)
}

#[derive(Debug, Clone)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

pub enum RangeParseResult {
    None,
    Valid(ByteRange),
    Unsatisfiable,
}

pub fn parse_http_range(header: Option<&str>, total_len: u64) -> RangeParseResult {
    let Some(raw) = header.map(str::trim).filter(|s| !s.is_empty()) else {
        return RangeParseResult::None;
    };
    if total_len == 0 {
        return RangeParseResult::Unsatisfiable;
    }
    let Some(spec) = raw.strip_prefix("bytes=") else {
        return RangeParseResult::Unsatisfiable;
    };
    if spec.contains(',') {
        return RangeParseResult::Unsatisfiable;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeParseResult::Unsatisfiable;
    };
    let (start_s, end_s) = (start_s.trim(), end_s.trim());
    if start_s.is_empty() {
        let Ok(suffix) = end_s.parse::<u64>() else {
            return RangeParseResult::Unsatisfiable;
        };
        if suffix == 0 {
            return RangeParseResult::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        return RangeParseResult::Valid(ByteRange {
            start,
            end: total_len - 1,
        });
    }
    let Ok(start) = start_s.parse::<u64>() else {
        return RangeParseResult::Unsatisfiable;
    };
    if start >= total_len {
        return RangeParseResult::Unsatisfiable;
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        let Ok(e) = end_s.parse::<u64>() else {
            return RangeParseResult::Unsatisfiable;
        };
        e.min(total_len - 1)
    };
    if start > end {
        return RangeParseResult::Unsatisfiable;
    }
    RangeParseResult::Valid(ByteRange { start, end })
}

pub fn handle_blob_get(
    stream: &mut TcpStream,
    sha_param: &str,
    range_header: Option<&str>,
    gateway: &StreamGateway,
    idle_timeout: Duration,
) {
    let mut resolved = match gateway.resolve_blob(sha_param) {
        Ok(b) => b,
        Err(e) => {
            let (code, msg) = e.into_http();
            crate::send_json(
                stream,
                code,
                &rhel_core::json::obj(vec![("error", rhel_core::json::JsonValue::String(msg))]),
            );
            return;
        }
    };
    let total_len = resolved.size;
    let hits = if resolved.cache_hit { 1 } else { 0 };
    let misses = if resolved.cache_hit { 0 } else { 1 };

    let (status, status_text, start, end, content_range_hdr) = match parse_http_range(
        range_header,
        total_len,
    ) {
        RangeParseResult::None => (200u16, "OK", 0u64, total_len.saturating_sub(1), None),
        RangeParseResult::Valid(r) => (
            206u16,
            "Partial Content",
            r.start,
            r.end,
            Some(format!(
                "Content-Range: bytes {}-{}/{total_len}\r\n",
                r.start, r.end
            )),
        ),
        RangeParseResult::Unsatisfiable => {
            let hdr = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total_len}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            let _ = stream.set_write_timeout(Some(idle_timeout));
            let _ = stream.write_all(hdr.as_bytes());
            return;
        }
    };

    let content_len = if total_len == 0 { 0 } else { end - start + 1 };
    if start > 0 && resolved.file.seek(SeekFrom::Start(start)).is_err() {
        crate::send_error(stream, 500, "seek failed");
        return;
    }

    let mut header = format!(
        "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/x-rpm\r\nContent-Length: {content_len}\r\nAccept-Ranges: bytes\r\nContent-Encoding: identity\r\nX-Content-Type-Options: nosniff\r\nX-Cache-Hits: {hits}\r\nX-Cache-Misses: {misses}\r\nConnection: close\r\n"
    );
    if let Some(cr) = content_range_hdr {
        header.push_str(&cr);
    }
    header.push_str("\r\n");

    let mut writer = IdleStreamWriter::new(stream, idle_timeout, gateway.bucket());
    if writer.write_all(header.as_bytes()).is_err() {
        return;
    }

    let mut remaining = content_len;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    while remaining > 0 {
        let want = buf.len().min(remaining as usize);
        match resolved.file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    return;
                }
                remaining -= n as u64;
            }
            Err(_) => return,
        }
    }
    let _ = writer.flush();
    gateway.record_streamed_bytes(content_len.saturating_sub(remaining));
}

#[derive(Deserialize)]
struct StreamBatchItem {
    sha256: String,
    filename: String,
}

#[derive(Deserialize)]
struct StreamBatchRequest {
    blobs: Vec<StreamBatchItem>,
}

pub fn handle_stream_batch(
    stream: &mut TcpStream,
    body: &[u8],
    gateway: &StreamGateway,
    idle_timeout: Duration,
) {
    let req: StreamBatchRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            crate::send_error(stream, 400, &format!("invalid batch request json: {e}"));
            return;
        }
    };
    if req.blobs.is_empty() {
        crate::send_error(stream, 400, "blobs array must not be empty");
        return;
    }

    let mut resolved_items: Vec<(ResolvedBlob, String)> = Vec::with_capacity(req.blobs.len());
    let mut batch_hits = 0u64;
    let mut batch_misses = 0u64;
    for item in &req.blobs {
        let safe_name = match validate_safe_rel_filename(&item.filename) {
            Ok(n) => n,
            Err(e) => {
                crate::send_error(stream, 400, &e);
                return;
            }
        };
        match gateway.resolve_blob(&item.sha256) {
            Ok(blob) => {
                if blob.cache_hit {
                    batch_hits += 1;
                } else {
                    batch_misses += 1;
                }
                resolved_items.push((blob, safe_name));
            }
            Err(e) => {
                let (code, msg) = e.into_http();
                crate::send_error(stream, code, &msg);
                return;
            }
        }
    }

    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-tar\r\nContent-Encoding: identity\r\nX-Content-Type-Options: nosniff\r\nX-Cache-Hits: {batch_hits}\r\nX-Cache-Misses: {batch_misses}\r\nConnection: close\r\n\r\n"
    );
    if stream.set_write_timeout(Some(idle_timeout)).is_err() {
        return;
    }
    if stream.write_all(header.as_bytes()).is_err() {
        return;
    }

    let writer = IdleStreamWriter::new(stream, idle_timeout, gateway.bucket());
    let buffered = BufWriter::with_capacity(STREAM_CHUNK_BYTES, writer);
    let mut tar_builder = tar::Builder::new(buffered);

    for (mut blob, filename) in resolved_items {
        let mut tar_hdr = tar::Header::new_gnu();
        tar_hdr.set_size(blob.size);
        tar_hdr.set_mode(0o644);
        tar_hdr.set_mtime(0);
        if tar_builder
            .append_data(&mut tar_hdr, &filename, &mut blob.file)
            .is_err()
        {
            return;
        }
    }
    if tar_builder.finish().is_err() {
        return;
    }
    if let Ok(mut buf_writer) = tar_builder.into_inner() {
        let _ = buf_writer.flush();
        let inner = buf_writer.into_inner();
        if let Ok(idle) = inner {
            gateway.record_streamed_bytes(idle.bytes_written);
        }
    }
}

// ---------------------------------------------------------------------------
// Mirror Repository XML Parser, Dependency Solver & Minimal Repodata Builder
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct XmlCap {
    pub name: String,
    pub flag: Option<String>,
    pub evr: String,
}

#[derive(Debug, Clone)]
pub struct MirrorPkg {
    pub primary_path: PathBuf,
    pub name: String,
    pub arch: String,
    pub epoch: String,
    pub version: String,
    pub release: String,
    pub sha256: String,
    pub size: u64,
    pub filename: String,
    pub provides: Vec<XmlCap>,
    pub requires: Vec<XmlCap>,
    pub obsoletes: Vec<XmlCap>,
    pub files: Vec<String>,
}

impl MirrorPkg {
    pub fn evr(&self) -> String {
        normalize_evr(&self.epoch, &self.version, &self.release)
    }
}

#[derive(Debug, Clone)]
pub struct MirrorRepoIndex {
    pub packages: Vec<MirrorPkg>,
    pub by_name: HashMap<String, Vec<usize>>,
    pub by_cap: HashMap<String, Vec<usize>>,
    pub by_file: HashMap<String, Vec<usize>>,
}

fn parse_repomd_primary_loc(bytes: &[u8]) -> Result<(String, Option<String>), String> {
    let mut xml = XmlReader::from_reader(bytes);
    xml.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut in_primary = false;
    let mut href: Option<String> = None;
    let mut sha256: Option<String> = None;

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => match e.local_name().as_ref() {
                b"data" => in_primary = xml_attr(e, b"type").as_deref() == Some("primary"),
                b"checksum" if in_primary && xml_attr(e, b"type").as_deref() == Some("sha256") => {
                    sha256 = Some(read_xml_text(&mut xml, e.name())?);
                }
                b"location" if in_primary => href = xml_attr(e, b"href"),
                _ => {}
            },
            Ok(Event::Empty(ref e)) => {
                if in_primary && e.local_name().as_ref() == b"location" {
                    href = xml_attr(e, b"href");
                }
            }
            Ok(Event::End(ref e)) if e.local_name().as_ref() == b"data" => in_primary = false,
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("repomd.xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    let loc = href.ok_or_else(|| "repomd.xml missing primary location".to_string())?;
    Ok((loc, sha256))
}

fn read_xml_text<R: io::BufRead>(
    xml: &mut XmlReader<R>,
    end_name: quick_xml::name::QName<'_>,
) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut out = String::new();
    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Text(t)) => out.push_str(&t.decode().map_err(|e| e.to_string())?),
            Ok(Event::CData(c)) => out.push_str(&c.decode().map_err(|e| e.to_string())?),
            Ok(Event::GeneralRef(g)) => {
                if let Some(ch) = g.resolve_char_ref().map_err(|e| e.to_string())? {
                    out.push(ch);
                } else {
                    let name = g.decode().map_err(|e| e.to_string())?;
                    if let Some(resolved) = quick_xml::escape::resolve_xml_entity(&name) {
                        out.push_str(resolved);
                    }
                }
            }
            Ok(Event::End(e)) if e.name() == end_name => return Ok(out.trim().to_string()),
            Ok(Event::Eof) => return Err("unexpected EOF reading XML element".to_string()),
            Err(e) => return Err(format!("XML element read error: {e}")),
            _ => {}
        }
        buf.clear();
    }
}

fn xml_attr(e: &BytesStart<'_>, key: &[u8]) -> Option<String> {
    for a in e.attributes().flatten() {
        if a.key.local_name().as_ref() == key {
            if let Ok(v) = a.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                return Some(v.into_owned());
            }
        }
    }
    None
}

fn parse_xml_cap(e: &BytesStart<'_>) -> Option<XmlCap> {
    let name = xml_attr(e, b"name")?;
    if name.is_empty() || name.starts_with("rpmlib(") || name.starts_with("solvable:") {
        return None;
    }
    let flag = xml_attr(e, b"flags").filter(|f| !f.is_empty());
    let ver = xml_attr(e, b"ver").unwrap_or_default();
    let rel = xml_attr(e, b"rel").unwrap_or_default();
    let epoch = xml_attr(e, b"epoch").unwrap_or_default();
    let evr = if ver.is_empty() {
        String::new()
    } else {
        normalize_evr(&epoch, &ver, &rel)
    };
    Some(XmlCap { name, flag, evr })
}

fn open_primary_reader(path: &Path) -> Result<Box<dyn Read>, String> {
    let file = open_regular_file(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let name = path.to_string_lossy();
    if name.ends_with(".gz") {
        Ok(Box::new(GzDecoder::new(BufReader::new(file))))
    } else if name.ends_with(".xz") {
        Ok(Box::new(liblzma::read::XzDecoder::new(BufReader::new(
            file,
        ))))
    } else if name.ends_with(".bz2") {
        Ok(Box::new(bzip2::read::BzDecoder::new(BufReader::new(file))))
    } else if name.ends_with(".zst") {
        let dec = zstd::stream::Decoder::new(BufReader::new(file))
            .map_err(|e| format!("zstd open {}: {e}", path.display()))?;
        Ok(Box::new(dec))
    } else {
        Ok(Box::new(BufReader::new(file)))
    }
}

#[allow(clippy::type_complexity)]
fn parse_mirror_primary_xml(
    repo_id: &str,
    repo_dir: Option<&Path>,
    primary_path: &Path,
    expected_sha: &str,
) -> Result<
    (
        MirrorRepoIndex,
        Vec<(String, PathBuf)>,
        Vec<(String, String)>,
    ),
    String,
> {
    if !expected_sha.is_empty() {
        let mut f = open_regular_file(primary_path)
            .map_err(|e| format!("open primary {}: {e}", primary_path.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("read primary {}: {e}", primary_path.display()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = format!("{:x}", hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha) {
            return Err(format!(
                "repomd primary sha256 mismatch for {repo_id}: expected {expected_sha}, got {actual}"
            ));
        }
    }

    let reader = open_primary_reader(primary_path)?;
    let mut xml = XmlReader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(true);
    let mut buf = Vec::with_capacity(8192);

    let mut packages: Vec<MirrorPkg> = Vec::new();
    let mut fallback_paths: Vec<(String, PathBuf)> = Vec::new();
    let mut remote_hrefs: Vec<(String, String)> = Vec::new();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_cap: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_file: HashMap<String, Vec<usize>> = HashMap::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum EntrySection {
        None,
        Provides,
        Requires,
        Obsoletes,
    }

    let mut in_pkg = false;
    let mut section = EntrySection::None;
    let mut name = String::new();
    let mut arch = String::new();
    let mut epoch = "0".to_string();
    let mut version = String::new();
    let mut release = String::new();
    let mut pkg_sha256 = String::new();
    let mut pkg_size = 0u64;
    let mut filename = String::new();
    let mut location_href = String::new();
    let mut provides: Vec<XmlCap> = Vec::new();
    let mut requires: Vec<XmlCap> = Vec::new();
    let mut obsoletes: Vec<XmlCap> = Vec::new();
    let mut files: Vec<String> = Vec::new();

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => match e.local_name().as_ref() {
                b"package" => {
                    in_pkg = true;
                    section = EntrySection::None;
                    name.clear();
                    arch.clear();
                    epoch = "0".to_string();
                    version.clear();
                    release.clear();
                    pkg_sha256.clear();
                    pkg_size = 0;
                    filename.clear();
                    location_href.clear();
                    provides.clear();
                    requires.clear();
                    obsoletes.clear();
                    files.clear();
                }
                b"name" if in_pkg => name = read_xml_text(&mut xml, e.name())?,
                b"arch" if in_pkg => arch = read_xml_text(&mut xml, e.name())?,
                b"checksum" if in_pkg && xml_attr(e, b"type").as_deref() == Some("sha256") => {
                    pkg_sha256 = read_xml_text(&mut xml, e.name())?.to_ascii_lowercase();
                }
                b"version" if in_pkg => {
                    epoch = rhel_core::rpmver::parse_epoch(xml_attr(e, b"epoch").as_deref())
                        .map_err(|err| err.to_string())?
                        .to_string();
                    version = xml_attr(e, b"ver").unwrap_or_default();
                    release = xml_attr(e, b"rel").unwrap_or_default();
                }
                b"size" if in_pkg => {
                    pkg_size = xml_attr(e, b"package")
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                }
                b"location" if in_pkg => {
                    if let Some(href) = xml_attr(e, b"href") {
                        filename = href.rsplit('/').next().unwrap_or(&href).to_string();
                        location_href = href;
                    }
                }
                b"provides" if in_pkg => section = EntrySection::Provides,
                b"requires" if in_pkg => section = EntrySection::Requires,
                b"obsoletes" if in_pkg => section = EntrySection::Obsoletes,
                b"entry" if in_pkg && section != EntrySection::None => {
                    if let Some(cap) = parse_xml_cap(e) {
                        match section {
                            EntrySection::Provides => provides.push(cap),
                            EntrySection::Requires => requires.push(cap),
                            EntrySection::Obsoletes => obsoletes.push(cap),
                            EntrySection::None => {}
                        }
                    }
                }
                b"file" if in_pkg => {
                    let fp = read_xml_text(&mut xml, e.name())?;
                    if !fp.is_empty() {
                        files.push(fp);
                    }
                }
                _ => {}
            },
            Ok(Event::Empty(ref e)) if in_pkg => match e.local_name().as_ref() {
                b"version" => {
                    epoch = rhel_core::rpmver::parse_epoch(xml_attr(e, b"epoch").as_deref())
                        .map_err(|err| err.to_string())?
                        .to_string();
                    version = xml_attr(e, b"ver").unwrap_or_default();
                    release = xml_attr(e, b"rel").unwrap_or_default();
                }
                b"size" => {
                    pkg_size = xml_attr(e, b"package")
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                }
                b"location" => {
                    if let Some(href) = xml_attr(e, b"href") {
                        filename = href.rsplit('/').next().unwrap_or(&href).to_string();
                        location_href = href;
                    }
                }
                b"entry" if section != EntrySection::None => {
                    if let Some(cap) = parse_xml_cap(e) {
                        match section {
                            EntrySection::Provides => provides.push(cap),
                            EntrySection::Requires => requires.push(cap),
                            EntrySection::Obsoletes => obsoletes.push(cap),
                            EntrySection::None => {}
                        }
                    }
                }
                _ => {}
            },
            Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                b"provides" | b"requires" | b"obsoletes" => section = EntrySection::None,
                b"package" if in_pkg => {
                    in_pkg = false;
                    if !name.is_empty() && validate_sha256_hex(&pkg_sha256).is_ok() {
                        let fname = if filename.is_empty() {
                            format!("{name}-{version}-{release}.{arch}.rpm")
                        } else {
                            filename.clone()
                        };
                        if validate_safe_rel_filename(&fname).is_ok() {
                            if !location_href.is_empty() {
                                if let Some(dir) = repo_dir {
                                    let parts: Vec<&str> = location_href
                                        .split('/')
                                        .filter(|s| !s.is_empty())
                                        .collect();
                                    if let Ok(p) = safe_join(dir, parts) {
                                        fallback_paths.push((pkg_sha256.clone(), p));
                                    }
                                } else {
                                    remote_hrefs.push((pkg_sha256.clone(), location_href.clone()));
                                }
                            }
                            let idx = packages.len();
                            by_name.entry(name.clone()).or_default().push(idx);
                            by_cap.entry(name.clone()).or_default().push(idx);
                            for pr in &provides {
                                by_cap.entry(pr.name.clone()).or_default().push(idx);
                            }
                            for fp in &files {
                                by_file.entry(fp.clone()).or_default().push(idx);
                            }
                            packages.push(MirrorPkg {
                                primary_path: primary_path.to_path_buf(),
                                name: name.clone(),
                                arch: arch.clone(),
                                epoch: epoch.clone(),
                                version: version.clone(),
                                release: release.clone(),
                                sha256: pkg_sha256.clone(),
                                size: pkg_size,
                                filename: fname,
                                provides: provides.clone(),
                                requires: requires.clone(),
                                obsoletes: obsoletes.clone(),
                                files: files.clone(),
                            });
                        }
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("parse primary XML for {repo_id}: {e}")),
            _ => {}
        }
        buf.clear();
    }

    Ok((
        MirrorRepoIndex {
            packages,
            by_name,
            by_cap,
            by_file,
        },
        fallback_paths,
        remote_hrefs,
    ))
}

#[derive(Debug, Clone)]
pub struct ResolvedPackagePlan {
    pub blobs: Vec<BlobRef>,
    pub repodata: RepoMetadataPlan,
    pub selected_nevras: Vec<String>,
}

type InstalledProvidesMap = HashMap<String, Vec<((String, String), String)>>;
type InstalledRevReqsMap = HashMap<String, Vec<((String, String), Option<String>, String)>>;

struct MergedRepos<'a> {
    indexes: Vec<&'a MirrorRepoIndex>,
    target_arch: String,
    installed_by_key: HashMap<(String, String), InstalledPackage>,
    installed_provides: InstalledProvidesMap,
    installed_rev_reqs: InstalledRevReqsMap,
    installed_by_srpm: HashMap<String, Vec<(String, String)>>,
    installed_files: HashMap<String, Vec<(String, String)>>,
    selected: BTreeMap<(String, String), MirrorPkg>,
}

impl<'a> MergedRepos<'a> {
    fn new(
        indexes: Vec<&'a MirrorRepoIndex>,
        target_arch: &str,
        installed: &[InstalledPackage],
    ) -> Self {
        let mut installed_by_key: HashMap<(String, String), InstalledPackage> = HashMap::new();
        let mut installed_provides: InstalledProvidesMap = HashMap::new();
        let mut installed_rev_reqs: InstalledRevReqsMap = HashMap::new();
        let mut installed_by_srpm: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut installed_files: HashMap<String, Vec<(String, String)>> = HashMap::new();

        for pkg in installed {
            if pkg.name == "gpg-pubkey" {
                continue;
            }
            let key = (pkg.name.clone(), pkg.arch.clone());
            let evr = normalize_evr(&pkg.epoch, &pkg.version, &pkg.release);
            installed_provides
                .entry(pkg.name.clone())
                .or_default()
                .push((key.clone(), evr.clone()));
            for raw_prov in &pkg.provides {
                let (cap_name, cap_evr) = parse_installed_provide(raw_prov);
                if !cap_name.is_empty() {
                    let effective_evr = if cap_evr.is_empty() {
                        evr.clone()
                    } else {
                        cap_evr
                    };
                    installed_provides
                        .entry(cap_name)
                        .or_default()
                        .push((key.clone(), effective_evr));
                }
            }
            for raw_req in &pkg.requires {
                let (req_name, req_flag, req_evr) = parse_installed_require(raw_req);
                if req_name.is_empty()
                    || req_name.starts_with("rpmlib(")
                    || req_name.starts_with("solvable:")
                    || req_name.starts_with("config(")
                    || is_rich_dep(&req_name)
                {
                    continue;
                }
                installed_rev_reqs.entry(req_name).or_default().push((
                    key.clone(),
                    req_flag,
                    req_evr,
                ));
            }
            if let Some(ref srpm) = pkg.source_rpm {
                let s = srpm.trim();
                if !s.is_empty() && s != "(none)" {
                    installed_by_srpm
                        .entry(s.to_string())
                        .or_default()
                        .push(key.clone());
                }
            }
            installed_by_key.insert(key, pkg.clone());
        }

        // Enrich installed file ownership from repo primary metadata so installed base packages
        // (e.g., bash owning /bin/sh) are recognized as already providing file dependencies.
        for idx in &indexes {
            for rpkg in &idx.packages {
                let key = (rpkg.name.clone(), rpkg.arch.clone());
                if installed_by_key.contains_key(&key) {
                    for fp in &rpkg.files {
                        installed_files
                            .entry(fp.clone())
                            .or_default()
                            .push(key.clone());
                    }
                }
            }
        }

        Self {
            indexes,
            target_arch: if target_arch.is_empty() {
                "x86_64".to_string()
            } else {
                target_arch.to_string()
            },
            installed_by_key,
            installed_provides,
            installed_rev_reqs,
            installed_by_srpm,
            installed_files,
            selected: BTreeMap::new(),
        }
    }

    fn arch_compatible(&self, pkg_arch: &str) -> bool {
        pkg_arch == self.target_arch || pkg_arch == "noarch"
    }

    fn find_package_spec(&self, spec: &str, downgrade_only: bool) -> Result<MirrorPkg, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("empty package spec".to_string());
        }

        let mut cands: Vec<&MirrorPkg> = Vec::new();
        let has_explicit_epoch = trimmed.contains(':');
        let parsed_nevra = parse_nevra(trimmed)
            .filter(|n| n.version.bytes().next().is_some_and(|b| b.is_ascii_digit()));
        if let Some(ref nevra) = parsed_nevra {
            for idx in &self.indexes {
                if let Some(ids) = idx.by_name.get(&nevra.name) {
                    for &i in ids {
                        let p = &idx.packages[i];
                        let arch_ok = if nevra.arch.is_empty() {
                            self.arch_compatible(&p.arch)
                        } else {
                            p.arch == nevra.arch
                        };
                        let epoch_ok = !has_explicit_epoch || p.epoch == nevra.epoch;
                        if arch_ok
                            && epoch_ok
                            && p.version == nevra.version
                            && p.release == nevra.release
                        {
                            cands.push(p);
                        }
                    }
                }
            }
        }

        if cands.is_empty() {
            let (name_q, arch_q) = split_name_arch(trimmed);
            for idx in &self.indexes {
                if let Some(ids) = idx.by_name.get(name_q) {
                    for &i in ids {
                        let p = &idx.packages[i];
                        let arch_ok = match arch_q {
                            Some(a) => p.arch == a,
                            None => self.arch_compatible(&p.arch),
                        };
                        if arch_ok {
                            cands.push(p);
                        }
                    }
                }
            }
        }

        if cands.is_empty() {
            return Err(format!("package not found in target repos: {trimmed}"));
        }

        cands.sort_by(|a, b| {
            compare_evr(
                &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
            )
            .then_with(|| (a.arch != self.target_arch).cmp(&(b.arch != self.target_arch)))
        });

        if downgrade_only && parsed_nevra.is_none() {
            let (name_q, _) = split_name_arch(trimmed);
            if let Some(inst) = self
                .installed_by_key
                .values()
                .find(|p| p.name == name_q && self.arch_compatible(&p.arch))
            {
                if let Some(older) = cands.into_iter().find(|c| {
                    compare_evr(
                        &c.epoch,
                        &c.version,
                        &c.release,
                        &inst.epoch,
                        &inst.version,
                        &inst.release,
                    ) == std::cmp::Ordering::Less
                }) {
                    return Ok(older.clone());
                }
                return Err(format!(
                    "no older version available in target repos to downgrade {trimmed}"
                ));
            }
        }

        Ok(cands[0].clone())
    }

    fn cap_matches_pkg(pkg: &MirrorPkg, cap_name: &str, flag: Option<&str>, req_evr: &str) -> bool {
        let alias = usrmove_alias(cap_name);
        if pkg.name == cap_name && check_evr_match(&pkg.evr(), flag, req_evr) {
            return true;
        }
        for pr in &pkg.provides {
            if pr.name == cap_name || alias.as_deref() == Some(pr.name.as_str()) {
                let prov_evr = if pr.evr.is_empty() {
                    pkg.evr()
                } else {
                    pr.evr.clone()
                };
                if check_evr_match(&prov_evr, flag, req_evr) {
                    return true;
                }
            }
        }
        if flag.is_none() && cap_name.starts_with('/') {
            for f in &pkg.files {
                if f == cap_name || alias.as_deref() == Some(f.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    fn is_satisfied_by_selected(&self, cap_name: &str, flag: Option<&str>, req_evr: &str) -> bool {
        if cap_name.starts_with("rpmlib(") || cap_name.starts_with("solvable:") {
            return true;
        }
        if let Some(cfg_pkg) = cap_name
            .strip_prefix("config(")
            .and_then(|s| s.strip_suffix(')'))
        {
            if self.selected.keys().any(|(n, _)| n == cfg_pkg) {
                return true;
            }
        }
        self.selected
            .values()
            .any(|pkg| Self::cap_matches_pkg(pkg, cap_name, flag, req_evr))
    }

    fn is_satisfied_by_installed(&self, cap_name: &str, flag: Option<&str>, req_evr: &str) -> bool {
        if cap_name.starts_with("rpmlib(") || cap_name.starts_with("solvable:") {
            return true;
        }
        if let Some(cfg_pkg) = cap_name
            .strip_prefix("config(")
            .and_then(|s| s.strip_suffix(')'))
        {
            if self.installed_by_key.keys().any(|(n, _)| n == cfg_pkg) {
                return true;
            }
        }
        let alias = usrmove_alias(cap_name);
        let mut names_to_check = vec![cap_name];
        if let Some(ref al) = alias {
            names_to_check.push(al.as_str());
        }
        for q in names_to_check {
            if let Some(provs) = self.installed_provides.get(q) {
                for (key, prov_evr) in provs {
                    // Do not let an older installed version satisfy when this package is being replaced in `selected`.
                    if self.selected.contains_key(key) {
                        continue;
                    }
                    if check_evr_match(prov_evr, flag, req_evr) {
                        return true;
                    }
                }
            }
            if flag.is_none() && q.starts_with('/') {
                if let Some(owners) = self.installed_files.get(q) {
                    for key in owners {
                        if !self.selected.contains_key(key) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn is_satisfied(&self, cap_name: &str, flag: Option<&str>, req_evr: &str) -> bool {
        self.is_satisfied_by_selected(cap_name, flag, req_evr)
            || self.is_satisfied_by_installed(cap_name, flag, req_evr)
    }

    fn best_provider(
        &self,
        cap_name: &str,
        flag: Option<&str>,
        req_evr: &str,
    ) -> Option<MirrorPkg> {
        let alias = usrmove_alias(cap_name);
        let mut candidates: Vec<(usize, &MirrorPkg)> = Vec::new();
        let mut seen_sha = BTreeSet::new();

        for (repo_rank, idx) in self.indexes.iter().enumerate() {
            let mut lookup_names = vec![cap_name];
            if let Some(ref al) = alias {
                lookup_names.push(al.as_str());
            }
            for q in lookup_names {
                if let Some(ids) = idx.by_cap.get(q) {
                    for &i in ids {
                        let p = &idx.packages[i];
                        if self.arch_compatible(&p.arch)
                            && Self::cap_matches_pkg(p, cap_name, flag, req_evr)
                            && seen_sha.insert(p.sha256.clone())
                        {
                            candidates.push((repo_rank, p));
                        }
                    }
                }
                if q.starts_with('/') {
                    if let Some(ids) = idx.by_file.get(q) {
                        for &i in ids {
                            let p = &idx.packages[i];
                            if self.arch_compatible(&p.arch)
                                && Self::cap_matches_pkg(p, cap_name, flag, req_evr)
                                && seen_sha.insert(p.sha256.clone())
                            {
                                candidates.push((repo_rank, p));
                            }
                        }
                    }
                }
            }
        }

        if candidates.is_empty() {
            return None;
        }

        candidates.sort_by(|(ra, a), (rb, b)| {
            let a_inst = self
                .installed_by_key
                .contains_key(&(a.name.clone(), a.arch.clone()));
            let b_inst = self
                .installed_by_key
                .contains_key(&(b.name.clone(), b.arch.clone()));
            b_inst
                .cmp(&a_inst)
                .then_with(|| (b.name == cap_name).cmp(&(a.name == cap_name)))
                .then_with(|| ra.cmp(rb))
                .then_with(|| a.name.len().cmp(&b.name.len()))
                .then_with(|| {
                    compare_evr(
                        &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
                    )
                })
        });

        Some(candidates[0].1.clone())
    }

    fn enqueue_pkg(&mut self, pkg: MirrorPkg, queue: &mut VecDeque<MirrorPkg>) {
        let key = (pkg.name.clone(), pkg.arch.clone());
        match self.selected.get(&key) {
            Some(existing)
                if compare_evr(
                    &existing.epoch,
                    &existing.version,
                    &existing.release,
                    &pkg.epoch,
                    &pkg.version,
                    &pkg.release,
                ) != std::cmp::Ordering::Less => {}
            _ => {
                self.selected.insert(key, pkg.clone());
                queue.push_back(pkg);
            }
        }
    }

    fn resolve_rich(&mut self, expr: &RichExpr, queue: &mut VecDeque<MirrorPkg>) {
        match expr {
            RichExpr::Atom(CapReq { name, flag, evr }) => {
                if !self.is_satisfied(name, flag.as_deref(), evr) {
                    if let Some(prov) = self.best_provider(name, flag.as_deref(), evr) {
                        self.enqueue_pkg(prov, queue);
                    }
                }
            }
            RichExpr::And(items) | RichExpr::With(items) => {
                for item in items {
                    self.resolve_rich(item, queue);
                }
            }
            RichExpr::Or(items) => {
                if items.iter().any(|it| self.rich_satisfied(it)) {
                    return;
                }
                for item in items {
                    if self.rich_has_provider(item) {
                        self.resolve_rich(item, queue);
                        return;
                    }
                }
            }
            RichExpr::If {
                then_branch,
                cond,
                else_branch,
            } => {
                if self.rich_satisfied(cond) {
                    self.resolve_rich(then_branch, queue);
                } else if let Some(eb) = else_branch {
                    self.resolve_rich(eb, queue);
                }
            }
            RichExpr::Unless {
                then_branch,
                cond,
                else_branch,
            } => {
                if !self.rich_satisfied(cond) {
                    self.resolve_rich(then_branch, queue);
                } else if let Some(eb) = else_branch {
                    self.resolve_rich(eb, queue);
                }
            }
            RichExpr::Without(lhs, _) => {
                self.resolve_rich(lhs, queue);
            }
        }
    }

    fn rich_satisfied(&self, expr: &RichExpr) -> bool {
        match expr {
            RichExpr::Atom(CapReq { name, flag, evr }) => {
                self.is_satisfied(name, flag.as_deref(), evr)
            }
            RichExpr::And(items) | RichExpr::With(items) => {
                items.iter().all(|it| self.rich_satisfied(it))
            }
            RichExpr::Or(items) => items.iter().any(|it| self.rich_satisfied(it)),
            RichExpr::If {
                then_branch,
                cond,
                else_branch,
            } => {
                if self.rich_satisfied(cond) {
                    self.rich_satisfied(then_branch)
                } else {
                    else_branch
                        .as_ref()
                        .is_none_or(|eb| self.rich_satisfied(eb))
                }
            }
            RichExpr::Unless {
                then_branch,
                cond,
                else_branch,
            } => {
                if !self.rich_satisfied(cond) {
                    self.rich_satisfied(then_branch)
                } else {
                    else_branch
                        .as_ref()
                        .is_none_or(|eb| self.rich_satisfied(eb))
                }
            }
            RichExpr::Without(lhs, _) => self.rich_satisfied(lhs),
        }
    }

    fn rich_has_provider(&self, expr: &RichExpr) -> bool {
        match expr {
            RichExpr::Atom(CapReq { name, flag, evr }) => {
                self.is_satisfied(name, flag.as_deref(), evr)
                    || self.best_provider(name, flag.as_deref(), evr).is_some()
            }
            RichExpr::And(items) | RichExpr::With(items) => {
                items.iter().all(|it| self.rich_has_provider(it))
            }
            RichExpr::Or(items) => items.iter().any(|it| self.rich_has_provider(it)),
            _ => true,
        }
    }

    fn best_upgrade_for_installed(&self, name: &str, arch: &str) -> Option<MirrorPkg> {
        let mut cands: Vec<&MirrorPkg> = Vec::new();
        let mut seen = BTreeSet::new();
        for idx in &self.indexes {
            if let Some(ids) = idx.by_name.get(name) {
                for &i in ids {
                    let p = &idx.packages[i];
                    if (p.arch == arch || p.arch == "noarch" || self.arch_compatible(&p.arch))
                        && seen.insert(p.sha256.clone())
                    {
                        cands.push(p);
                    }
                }
            }
        }
        cands.sort_by(|a, b| {
            (b.arch == arch).cmp(&(a.arch == arch)).then_with(|| {
                compare_evr(
                    &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
                )
            })
        });
        cands.first().map(|p| (*p).clone())
    }

    fn close_installed_reverse_dependents(
        &mut self,
        pkg: &MirrorPkg,
        queue: &mut VecDeque<MirrorPkg>,
    ) {
        let key = (pkg.name.clone(), pkg.arch.clone());
        let Some(old_inst) = self.installed_by_key.get(&key).cloned() else {
            return;
        };
        let old_evr = normalize_evr(&old_inst.epoch, &old_inst.version, &old_inst.release);
        let new_evr = pkg.evr();
        if old_evr == new_evr {
            return;
        }

        let mut to_enqueue: Vec<(String, String)> = Vec::new();
        let mut seen_deps: HashSet<(String, String)> = HashSet::new();

        // 1. Co-upgrade installed packages built from the same SRPM (e.g. openssl <-> openssl-libs,
        //    glibc <-> glibc-common, python3 <-> python3-libs) whose strict subpackage pins move together.
        if let Some(ref srpm) = old_inst.source_rpm {
            let s = srpm.trim();
            if let Some(siblings) = self.installed_by_srpm.get(s) {
                for sib_key in siblings {
                    if sib_key != &key
                        && !self.selected.contains_key(sib_key)
                        && seen_deps.insert(sib_key.clone())
                    {
                        to_enqueue.push(sib_key.clone());
                    }
                }
            }
        }

        // 2. Co-upgrade any installed reverse dependent whose Requires on a capability provided by
        //    the replaced package is no longer satisfied after upgrading to `pkg`.
        let mut caps: HashSet<String> = HashSet::new();
        caps.insert(old_inst.name.clone());
        for raw_prov in &old_inst.provides {
            let (cap_name, _) = parse_installed_provide(raw_prov);
            if !cap_name.is_empty() {
                caps.insert(cap_name);
            }
        }
        for pr in &pkg.provides {
            if !pr.name.is_empty() {
                caps.insert(pr.name.clone());
            }
        }

        for cap in &caps {
            if let Some(dependents) = self.installed_rev_reqs.get(cap) {
                for (dep_key, flag, req_evr) in dependents {
                    if dep_key == &key || self.selected.contains_key(dep_key) {
                        continue;
                    }
                    if !self.is_satisfied(cap, flag.as_deref(), req_evr)
                        && seen_deps.insert(dep_key.clone())
                    {
                        to_enqueue.push(dep_key.clone());
                    }
                }
            }
        }

        for (dep_name, dep_arch) in to_enqueue {
            if let Some(cand) = self.best_upgrade_for_installed(&dep_name, &dep_arch) {
                let dep_inst_evr = self
                    .installed_by_key
                    .get(&(dep_name.clone(), dep_arch.clone()))
                    .map(|p| normalize_evr(&p.epoch, &p.version, &p.release))
                    .unwrap_or_default();
                if cand.evr() != dep_inst_evr {
                    self.enqueue_pkg(cand, queue);
                }
            }
        }
    }

    fn close_dependencies(&mut self, mut queue: VecDeque<MirrorPkg>) {
        let mut visited_shas = BTreeSet::new();
        while let Some(pkg) = queue.pop_front() {
            if !visited_shas.insert(pkg.sha256.clone()) {
                continue;
            }
            for req in &pkg.requires {
                if is_rich_dep(&req.name) {
                    if let Some(expr) = parse_rich_dep(&req.name) {
                        self.resolve_rich(&expr, &mut queue);
                    }
                    continue;
                }
                if self.is_satisfied(&req.name, req.flag.as_deref(), &req.evr) {
                    continue;
                }
                if let Some(prov) = self.best_provider(&req.name, req.flag.as_deref(), &req.evr) {
                    self.enqueue_pkg(prov, &mut queue);
                }
            }
            self.close_installed_reverse_dependents(&pkg, &mut queue);
        }
    }
}

fn parse_installed_require(raw: &str) -> (String, Option<String>, String) {
    let trimmed = raw.trim();
    for (op, flag) in [
        (" >= ", "GE"),
        (" <= ", "LE"),
        (" = ", "EQ"),
        (" > ", "GT"),
        (" < ", "LT"),
    ] {
        if let Some((cap, evr)) = trimmed.split_once(op) {
            return (
                cap.trim().to_string(),
                Some(flag.to_string()),
                evr.trim().to_string(),
            );
        }
    }
    (trimmed.to_string(), None, String::new())
}

fn split_name_arch(spec: &str) -> (&str, Option<&str>) {
    if let Some((head, tail)) = spec.rsplit_once('.') {
        if matches!(
            tail,
            "x86_64" | "aarch64" | "noarch" | "i686" | "ppc64le" | "s390x"
        ) {
            return (head, Some(tail));
        }
    }
    (spec, None)
}

fn parse_installed_provide(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if let Some((cap, evr)) = trimmed.split_once(" = ") {
        (cap.trim().to_string(), evr.trim().to_string())
    } else {
        (trimmed.to_string(), String::new())
    }
}

pub fn resolve_package_action(
    gateway: &StreamGateway,
    repos: &[String],
    packages: &[String],
    action_kind: &str,
    target_arch: &str,
    installed: &[InstalledPackage],
) -> Result<ResolvedPackagePlan, String> {
    resolve_package_action_with_sources(
        gateway,
        repos,
        packages,
        action_kind,
        target_arch,
        installed,
        &[],
    )
}

pub fn resolve_package_action_with_sources(
    gateway: &StreamGateway,
    repos: &[String],
    packages: &[String],
    action_kind: &str,
    target_arch: &str,
    installed: &[InstalledPackage],
    external_sources: &[ExternalRepoSource],
) -> Result<ResolvedPackagePlan, String> {
    if repos.is_empty() {
        return Err("repos array is required for package actions".to_string());
    }
    if packages.is_empty() {
        return Err("packages array must not be empty".to_string());
    }
    let mut loaded = Vec::with_capacity(repos.len());
    for repo_id in repos {
        loaded.push(gateway.load_repo_index_with_sources(repo_id, external_sources)?);
    }
    let refs: Vec<&MirrorRepoIndex> = loaded.iter().collect();
    let mut merged = MergedRepos::new(refs, target_arch, installed);
    let mut queue = VecDeque::new();
    let downgrade_only = action_kind == "pkg_downgrade";
    let upgrade_all_same_os =
        action_kind == "pkg_upgrade" && packages.iter().any(|p| p.trim() == "*");

    if upgrade_all_same_os {
        if installed.is_empty() {
            return Err("agent snapshot is required before full same-OS update".to_string());
        }
        for inst in installed {
            if inst.name == "gpg-pubkey" {
                continue;
            }
            let mut best: Option<&MirrorPkg> = None;
            for idx in &merged.indexes {
                if let Some(ids) = idx.by_name.get(&inst.name) {
                    for &i in ids {
                        let cand = &idx.packages[i];
                        let arch_ok = if inst.arch.is_empty() {
                            merged.arch_compatible(&cand.arch)
                        } else {
                            cand.arch == inst.arch
                        };
                        if !arch_ok {
                            continue;
                        }
                        if best.is_none_or(|b| {
                            compare_evr(
                                &cand.epoch,
                                &cand.version,
                                &cand.release,
                                &b.epoch,
                                &b.version,
                                &b.release,
                            ) == std::cmp::Ordering::Greater
                        }) {
                            best = Some(cand);
                        }
                    }
                }
            }
            if let Some(cand) = best {
                if compare_evr(
                    &cand.epoch,
                    &cand.version,
                    &cand.release,
                    &inst.epoch,
                    &inst.version,
                    &inst.release,
                ) == std::cmp::Ordering::Greater
                {
                    merged.enqueue_pkg(cand.clone(), &mut queue);
                }
            }
        }
        merged.close_dependencies(queue);
        if merged.selected.is_empty() {
            return Err(
                "no package upgrades available in selected repositories (already up to date)"
                    .to_string(),
            );
        }
        return build_resolved_package_plan(&merged.selected);
    }

    let mut any_strictly_newer = false;
    for spec in packages {
        let pkg = merged.find_package_spec(spec, downgrade_only)?;
        if action_kind == "pkg_upgrade" && !installed.is_empty() {
            let inst_same = installed.iter().find(|i| {
                i.name == pkg.name && (i.arch.is_empty() || i.arch == pkg.arch || pkg.arch == "noarch")
            });
            let is_newer = match inst_same {
                Some(inst) => {
                    compare_evr(
                        &pkg.epoch,
                        &pkg.version,
                        &pkg.release,
                        &inst.epoch,
                        &inst.version,
                        &inst.release,
                    ) == std::cmp::Ordering::Greater
                }
                None => true,
            };
            if is_newer {
                any_strictly_newer = true;
                merged.enqueue_pkg(pkg, &mut queue);
            }
        } else {
            merged.enqueue_pkg(pkg, &mut queue);
        }
    }
    if action_kind == "pkg_upgrade" && !installed.is_empty() && !any_strictly_newer {
        return Err(
            "no package upgrades available in selected repositories (already at latest version in mirror; minor OS upgrade or mirror sync may be required)"
                .to_string(),
        );
    }
    merged.close_dependencies(queue);

    build_resolved_package_plan(&merged.selected)
}

pub fn resolve_os_minor_upgrade_with_sources(
    gateway: &StreamGateway,
    repos: &[String],
    target_arch: &str,
    installed: &[InstalledPackage],
    external_sources: &[ExternalRepoSource],
) -> Result<ResolvedPackagePlan, String> {
    if repos.is_empty() {
        return Err("repos array is required for os_minor_upgrade".to_string());
    }
    if installed.is_empty() {
        return Err("agent snapshot has no installed packages".to_string());
    }
    let mut loaded = Vec::with_capacity(repos.len());
    for repo_id in repos {
        loaded.push(gateway.load_repo_index_with_sources(repo_id, external_sources)?);
    }
    let refs: Vec<&MirrorRepoIndex> = loaded.iter().collect();
    let mut merged = MergedRepos::new(refs, target_arch, installed);
    let mut queue = VecDeque::new();

    // 1. Seed all installed packages that have a differing version in target repos.
    for inst in installed {
        if inst.name == "gpg-pubkey" {
            continue;
        }
        let mut best: Option<&MirrorPkg> = None;
        for idx in &merged.indexes {
            if let Some(ids) = idx.by_name.get(&inst.name) {
                for &i in ids {
                    let cand = &idx.packages[i];
                    let arch_ok = if inst.arch.is_empty() {
                        merged.arch_compatible(&cand.arch)
                    } else {
                        cand.arch == inst.arch
                    };
                    if !arch_ok {
                        continue;
                    }
                    if best.is_none_or(|b| {
                        compare_evr(
                            &cand.epoch,
                            &cand.version,
                            &cand.release,
                            &b.epoch,
                            &b.version,
                            &b.release,
                        ) == std::cmp::Ordering::Greater
                    }) {
                        best = Some(cand);
                    }
                }
            }
        }
        if let Some(cand) = best {
            let differs = compare_evr(
                &cand.epoch,
                &cand.version,
                &cand.release,
                &inst.epoch,
                &inst.version,
                &inst.release,
            ) != std::cmp::Ordering::Equal;
            if differs {
                merged.enqueue_pkg(cand.clone(), &mut queue);
            }
        }
    }

    // 2. Include any package that obsoletes an installed package within its declared EVR range.
    let mut obsoleted_cands = Vec::new();
    for idx in &merged.indexes {
        for cand in &idx.packages {
            if !merged.arch_compatible(&cand.arch) || cand.obsoletes.is_empty() {
                continue;
            }
            let obsoletes_installed = cand.obsoletes.iter().any(|obs| {
                merged.installed_by_key.values().any(|inst| {
                    inst.name == obs.name
                        && check_evr_match(
                            &normalize_evr(&inst.epoch, &inst.version, &inst.release),
                            obs.flag.as_deref(),
                            &obs.evr,
                        )
                })
            });
            if obsoletes_installed {
                obsoleted_cands.push(cand.clone());
            }
        }
    }
    for cand in obsoleted_cands {
        merged.enqueue_pkg(cand, &mut queue);
    }

    merged.close_dependencies(queue);
    if merged.selected.is_empty() {
        return Err("no package upgrades needed for target releasever".to_string());
    }

    build_resolved_package_plan(&merged.selected)
}

fn build_resolved_package_plan(
    selected: &BTreeMap<(String, String), MirrorPkg>,
) -> Result<ResolvedPackagePlan, String> {
    let mut seen_shas = BTreeSet::new();
    let mut blobs = Vec::new();
    let mut selected_nevras = Vec::new();
    let mut by_primary: BTreeMap<PathBuf, HashMap<String, String>> = BTreeMap::new();

    for pkg in selected.values() {
        if seen_shas.insert(pkg.sha256.clone()) {
            blobs.push(BlobRef {
                sha256: pkg.sha256.clone(),
                size: pkg.size,
                filename: pkg.filename.clone(),
            });
            selected_nevras.push(format!(
                "{}-{}:{}-{}.{}",
                pkg.name, pkg.epoch, pkg.version, pkg.release, pkg.arch
            ));
            by_primary
                .entry(pkg.primary_path.clone())
                .or_default()
                .insert(pkg.sha256.clone(), pkg.filename.clone());
        }
    }

    let repodata = build_minimal_repodata(&by_primary, blobs.len())?;
    Ok(ResolvedPackagePlan {
        blobs,
        repodata,
        selected_nevras,
    })
}

fn build_minimal_repodata(
    by_primary: &BTreeMap<PathBuf, HashMap<String, String>>,
    expected_count: usize,
) -> Result<RepoMetadataPlan, String> {
    let mut xml_out = Vec::with_capacity(64 * 1024);
    write!(
        xml_out,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"{expected_count}\">\n"
    )
    .map_err(|e| e.to_string())?;

    let mut emitted = BTreeSet::new();
    for (primary_path, wanted_shas) in by_primary {
        extract_selected_xml_packages(primary_path, wanted_shas, &mut emitted, &mut xml_out)?;
    }
    xml_out.extend_from_slice(b"</metadata>\n");

    let open_sha256 = sha256_hex(&xml_out);
    let open_size = xml_out.len();

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&xml_out)
        .map_err(|e| format!("gzip minimal primary.xml: {e}"))?;
    let primary_gz = gz
        .finish()
        .map_err(|e| format!("finish minimal primary.xml.gz: {e}"))?;
    let primary_sha256 = sha256_hex(&primary_gz);
    let gz_size = primary_gz.len();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let repomd_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <repomd xmlns=\"http://linux.duke.edu/metadata/repo\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n\
           <revision>1</revision>\n\
           <data type=\"primary\">\n\
             <checksum type=\"sha256\">{primary_sha256}</checksum>\n\
             <open-checksum type=\"sha256\">{open_sha256}</open-checksum>\n\
             <location href=\"repodata/primary.xml.gz\"/>\n\
             <timestamp>{now}</timestamp>\n\
             <size>{gz_size}</size>\n\
             <open-size>{open_size}</open-size>\n\
           </data>\n\
         </repomd>\n"
    );
    let repomd_sha256 = sha256_hex(repomd_xml.as_bytes());

    Ok(RepoMetadataPlan {
        repomd_xml_b64: BASE64.encode(repomd_xml.as_bytes()),
        primary_xml_gz_b64: BASE64.encode(&primary_gz),
        repomd_sha256,
        primary_sha256,
    })
}

fn extract_selected_xml_packages(
    primary_path: &Path,
    wanted_shas: &HashMap<String, String>,
    emitted: &mut BTreeSet<String>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let reader = open_primary_reader(primary_path)?;
    let mut xml = XmlReader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(false);
    let mut buf = Vec::with_capacity(8192);

    let mut in_pkg = false;
    let mut pkg_buf: Vec<u8> = Vec::with_capacity(8192);
    let mut pkg_sha = String::new();
    let mut depth_after_pkg = 0usize;
    let mut in_checksum = false;
    let mut in_location = false;
    let mut location_pos: Option<(usize, usize)> = None;

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                if !in_pkg && e.local_name().as_ref() == b"package" {
                    in_pkg = true;
                    pkg_buf.clear();
                    pkg_sha.clear();
                    depth_after_pkg = 1;
                    location_pos = None;
                    let mut w = XmlWriter::new(&mut pkg_buf);
                    w.write_event(Event::Start(e.borrow()))
                        .map_err(|err| err.to_string())?;
                } else if in_pkg {
                    depth_after_pkg += 1;
                    if depth_after_pkg == 2 && e.local_name().as_ref() == b"checksum" {
                        in_checksum = xml_attr(e, b"type").as_deref() == Some("sha256");
                    }
                    if depth_after_pkg == 2 && e.local_name().as_ref() == b"location" {
                        in_location = true;
                        let start = pkg_buf.len();
                        location_pos = Some((start, start));
                    } else {
                        let mut w = XmlWriter::new(&mut pkg_buf);
                        w.write_event(Event::Start(e.borrow()))
                            .map_err(|err| err.to_string())?;
                    }
                }
            }
            Ok(Event::Empty(ref e)) if in_pkg => {
                if depth_after_pkg == 1 && e.local_name().as_ref() == b"location" {
                    let start = pkg_buf.len();
                    pkg_buf.extend_from_slice(b"__LOC__");
                    location_pos = Some((start, pkg_buf.len()));
                } else {
                    let mut w = XmlWriter::new(&mut pkg_buf);
                    w.write_event(Event::Empty(e.borrow()))
                        .map_err(|err| err.to_string())?;
                }
            }
            Ok(Event::End(ref e)) if in_pkg => {
                if in_location && depth_after_pkg == 2 && e.local_name().as_ref() == b"location" {
                    in_location = false;
                    let start = location_pos.map(|x| x.0).unwrap_or(pkg_buf.len());
                    pkg_buf.extend_from_slice(b"__LOC__");
                    location_pos = Some((start, pkg_buf.len()));
                    depth_after_pkg -= 1;
                    buf.clear();
                    continue;
                }
                if in_checksum {
                    in_checksum = false;
                }
                let mut w = XmlWriter::new(&mut pkg_buf);
                w.write_event(Event::End(e.borrow()))
                    .map_err(|err| err.to_string())?;
                depth_after_pkg -= 1;
                if depth_after_pkg == 0 {
                    in_pkg = false;
                    if let Some(filename) = wanted_shas.get(&pkg_sha) {
                        if emitted.insert(pkg_sha.clone()) {
                            let rewritten_loc = format!(
                                "<location href=\"Packages/{}\" />",
                                xml_escape_attr(filename)
                            );
                            if let Some((start, end)) = location_pos {
                                out.extend_from_slice(&pkg_buf[..start]);
                                out.extend_from_slice(rewritten_loc.as_bytes());
                                out.extend_from_slice(&pkg_buf[end..]);
                            } else if let Some(close_pos) = pkg_buf
                                .windows(b"</package>".len())
                                .rposition(|w| w == b"</package>")
                            {
                                out.extend_from_slice(&pkg_buf[..close_pos]);
                                out.extend_from_slice(rewritten_loc.as_bytes());
                                out.extend_from_slice(&pkg_buf[close_pos..]);
                            } else {
                                out.extend_from_slice(&pkg_buf);
                            }
                            out.push(b'\n');
                        }
                    }
                }
            }
            Ok(Event::Text(ref t)) if in_pkg => {
                if in_checksum {
                    pkg_sha.push_str(
                        &String::from_utf8_lossy(t.as_ref())
                            .trim()
                            .to_ascii_lowercase(),
                    );
                }
                if !in_location {
                    let mut w = XmlWriter::new(&mut pkg_buf);
                    w.write_event(Event::Text(t.borrow()))
                        .map_err(|err| err.to_string())?;
                }
            }
            Ok(Event::CData(ref c)) if in_pkg && !in_location => {
                let mut w = XmlWriter::new(&mut pkg_buf);
                w.write_event(Event::CData(c.borrow()))
                    .map_err(|err| err.to_string())?;
            }
            Ok(Event::GeneralRef(ref g)) if in_pkg && !in_location => {
                let mut w = XmlWriter::new(&mut pkg_buf);
                w.write_event(Event::GeneralRef(g.borrow()))
                    .map_err(|err| err.to_string())?;
            }
            Ok(Event::Comment(_)) => {}
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("extract XML packages: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(())
}

fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}
