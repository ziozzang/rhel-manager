//! Incremental repodata (`repomd.xml` + `primary` + `modules` + `updateinfo` + `.rpm` directory fallback)
//! fetcher, live upstream server probe, local disk cache, streaming XML/YAML parsers, normalized
//! capability dictionary builder, and cross-repository dependency graph materializer.

use rhel_core::storage_path::{safe_join, StorageName};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use jiff::Timestamp;
use quick_xml::events::{BytesStart, Event};
use rhel_core::json::{obj, str_array, JsonValue};
use rhel_core::rpmver::compare_evr;
use rhel_core::sha256::sha256_hex;
use rhel_repodata::element;
use rhel_repodata::Reader;
use rhel_secdb_core::rpmver::{check_evr_match, normalize_evr, parse_nevra};
use rusqlite::{params, Connection};

use crate::config::RepoConnectionSettings;
use crate::richdep::{eval_rich_expr, is_rich_dep, parse_rich_dep, usrmove_alias, CapReq};
use crate::schema::optimize_repocache_db;

const MAX_REPOMD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_COMPRESSED_METADATA_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PRIMARY_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MODULES_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_UPDATEINFO_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RepoSourceSpec {
    pub repo_id: String,
    pub source_url: String,
    pub priority: i32,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub repo_id: String,
    pub cache_hit: bool,
    pub primary_sha256: String,
    pub pkg_count: usize,
    pub module_streams_count: usize,
    pub advisories_count: usize,
}

struct ResolvedMetadataFile {
    path: PathBuf,
    sha256: String,
}

enum ResolvedRepoInput {
    Repodata {
        primary: ResolvedMetadataFile,
        modules: Option<ResolvedMetadataFile>,
        updateinfo: Option<ResolvedMetadataFile>,
    },
    PlainRpmDir {
        root: PathBuf,
        sha256: String,
    },
}

struct BoundedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe) {
                Ok(0) => Ok(0),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "metadata stream exceeds maximum allowed size",
                )),
                Err(e) => Err(e),
            };
        }
        let max_read = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn read_bounded_bytes<R: Read>(mut reader: R, limit: u64, label: &str) -> Result<Vec<u8>> {
    let mut bounded = BoundedReader::new(&mut reader, limit);
    let mut out = Vec::new();
    bounded
        .read_to_end(&mut out)
        .with_context(|| format!("failed reading {label} within {limit} byte limit"))?;
    Ok(out)
}

fn read_local_bounded_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked metadata file {}", path.display());
    }
    if !meta.is_file() {
        bail!("metadata path is not a regular file: {}", path.display());
    }
    if meta.len() > limit {
        bail!(
            "metadata file {} ({} bytes) exceeds limit ({} bytes)",
            path.display(),
            meta.len(),
            limit
        );
    }
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    read_bounded_bytes(file, limit, &path.display().to_string())
}

fn fetch_http_bounded_bytes(
    client: &reqwest::blocking::Client,
    url: &str,
    limit: u64,
) -> Result<Vec<u8>> {
    let resp = client
        .get(url)
        .send()
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error from {url}"))?;
    if let Some(cl) = resp.content_length() {
        if cl > limit {
            bail!("HTTP response from {url} ({cl} bytes) exceeds limit ({limit} bytes)");
        }
    }
    read_bounded_bytes(resp, limit, url)
}

fn safe_join_relative(root: &Path, rel_href: &str) -> Result<PathBuf> {
    let trimmed = rel_href.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains('\\') {
        bail!("invalid relative metadata href '{rel_href}'");
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        bail!("unsafe relative metadata href '{rel_href}'");
    }
    safe_join(root, parts).with_context(|| format!("unsafe metadata path '{rel_href}'"))
}

fn safe_href_file_name(href: &str, default_name: &str) -> Result<String> {
    let name = Path::new(href)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(default_name);
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\']) {
        bail!("invalid metadata filename in href '{href}'");
    }
    Ok(name.to_string())
}

pub fn build_http_client(settings: &RepoConnectionSettings) -> Result<reqwest::blocking::Client> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(settings.timeout_secs.max(3)))
        .danger_accept_invalid_certs(!settings.verify_tls)
        .user_agent(&settings.user_agent);

    if !settings.proxy_url.trim().is_empty() {
        let proxy = reqwest::Proxy::all(settings.proxy_url.trim())
            .with_context(|| format!("invalid proxy_url '{}'", settings.proxy_url))?;
        builder = builder.proxy(proxy);
    }
    Ok(builder.build()?)
}

/// Builds an HTTP client tuned for large RPM payload downloads (offline bundle assembly):
/// separates connect timeout from full-body read timeout so multi-megabyte RPMs do not fail
/// mid-stream under the short metadata probe timeout.
pub fn build_payload_http_client(
    settings: &RepoConnectionSettings,
) -> Result<reqwest::blocking::Client> {
    let connect_secs = settings.timeout_secs.max(15);
    let total_secs = (settings.timeout_secs.saturating_mul(6)).max(300);
    let mut builder = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(connect_secs))
        .timeout(Duration::from_secs(total_secs))
        .danger_accept_invalid_certs(!settings.verify_tls)
        .user_agent(&settings.user_agent);

    if !settings.proxy_url.trim().is_empty() {
        let proxy = reqwest::Proxy::all(settings.proxy_url.trim())
            .with_context(|| format!("invalid proxy_url '{}'", settings.proxy_url))?;
        builder = builder.proxy(proxy);
    }
    Ok(builder.build()?)
}

/// Live-queries `<resolved_url>/repodata/repomd.xml` (external HTTP/HTTPS or local directory)
/// without downloading the full `primary.xml.gz` payload, returning upstream metadata health & checksums.
/// Compression of a repodata metadata file, decided by its leading bytes so a
/// mislabelled file name cannot send compressed bytes to the XML parser.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MetadataCompression {
    None,
    Gzip,
    Zstd,
    Xz,
    Bzip2,
}

impl MetadataCompression {
    pub fn label(self) -> &'static str {
        match self {
            MetadataCompression::None => "none",
            MetadataCompression::Gzip => "gzip",
            MetadataCompression::Zstd => "zstd",
            MetadataCompression::Xz => "xz",
            MetadataCompression::Bzip2 => "bzip2",
        }
    }
}

/// Compression a probe reports for the repository's package list, taken from
/// the file name in repomd.xml. Unknown suffixes are named so the operator can
/// see why a sync would fail.
fn compression_from_href(primary_href: &str) -> String {
    let name = primary_href.rsplit('/').next().unwrap_or(primary_href);
    match name.rsplit('.').next().unwrap_or("") {
        "gz" => "gzip".to_string(),
        "zst" => "zstd".to_string(),
        "xz" => "xz".to_string(),
        "bz2" => "bzip2".to_string(),
        "xml" => "none".to_string(),
        other => format!("unsupported ({other})"),
    }
}

/// Primary package list of a repository, in any compression we can read.
pub fn is_primary_metadata_name(file_name: &str) -> bool {
    [
        "primary.xml",
        "primary.xml.gz",
        "primary.xml.zst",
        "primary.xml.xz",
        "primary.xml.bz2",
    ]
    .iter()
    .any(|suffix| file_name.ends_with(suffix))
}

/// Magic numbers of the compression formats we can read.
pub fn detect_metadata_compression(head: &[u8]) -> Option<MetadataCompression> {
    if head.starts_with(&[0x1f, 0x8b]) {
        Some(MetadataCompression::Gzip)
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some(MetadataCompression::Zstd)
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Some(MetadataCompression::Xz)
    } else if head.starts_with(b"BZh") {
        Some(MetadataCompression::Bzip2)
    } else if head.starts_with(b"<?xml")
        || head.starts_with(b"<metadata")
        || head.starts_with(b"<updates")
        || head.starts_with(b"\xef\xbb\xbf")
    {
        Some(MetadataCompression::None)
    } else {
        None
    }
}

fn looks_like_plain_yaml(head: &[u8]) -> bool {
    let trimmed = head.trim_ascii_start();
    trimmed.is_empty()
        || trimmed.starts_with(b"---")
        || trimmed.starts_with(b"document:")
        || trimmed.starts_with(b"#")
}

/// Opens a repodata metadata file and decompresses it on the fly while bounding
/// the decompressed stream to `max_uncompressed` bytes.
fn open_metadata_reader_for(
    path: &Path,
    allow_plain_yaml: bool,
    max_uncompressed: u64,
) -> Result<(Box<dyn Read>, MetadataCompression)> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open metadata {}", path.display()))?;
    let mut head = [0u8; 64];
    let mut filled = 0usize;
    while filled < head.len() {
        match file.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) => {
                return Err(anyhow!("failed to read metadata {}: {e}", path.display()));
            }
        }
    }
    let slice = &head[..filled];
    let kind = detect_metadata_compression(slice)
        .or_else(|| detect_metadata_compression(slice.trim_ascii_start()))
        .or_else(|| {
            (allow_plain_yaml && looks_like_plain_yaml(slice)).then_some(MetadataCompression::None)
        })
        .ok_or_else(|| {
            anyhow!(
                "unsupported metadata compression in {}: leading bytes {} are not plain {}, gzip, zstd, xz or bzip2",
                path.display(),
                head[..filled.min(6)]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                if allow_plain_yaml { "XML/YAML" } else { "XML" }
            )
        })?;
    file.rewind()
        .with_context(|| format!("failed to rewind metadata {}", path.display()))?;
    let buffered = BufReader::with_capacity(128 * 1024, file);
    let reader: Box<dyn Read> = match kind {
        MetadataCompression::Gzip => Box::new(GzDecoder::new(buffered)),
        MetadataCompression::Zstd => Box::new(zstd::stream::Decoder::new(buffered)?),
        MetadataCompression::Xz => Box::new(liblzma::read::XzDecoder::new(buffered)),
        MetadataCompression::Bzip2 => Box::new(BzDecoder::new(buffered)),
        MetadataCompression::None => Box::new(buffered),
    };
    Ok((Box::new(BoundedReader::new(reader, max_uncompressed)), kind))
}

pub fn probe_repo_source(
    resolved_url: &str,
    settings: &RepoConnectionSettings,
) -> Result<JsonValue> {
    let started = Instant::now();
    let is_http = resolved_url.starts_with("http://") || resolved_url.starts_with("https://");
    if !is_http {
        let clean = resolved_url.strip_prefix("file://").unwrap_or(resolved_url);
        let root = Path::new(clean);
        let repomd_path = root.join("repodata/repomd.xml");
        if !repomd_path.is_file() {
            // Local repo with direct primary.xml or plain RPMs
            if root.is_dir() {
                let latency_ms = started.elapsed().as_millis() as u64;
                let mut primary_href = String::new();
                let mut primary_sha = String::new();
                let mut primary_size = 0u64;
                if let Ok(entries) = fs::read_dir(root.join("repodata")) {
                    for e in entries.flatten() {
                        let fname = e.file_name().to_string_lossy().to_string();
                        if is_primary_metadata_name(&fname) {
                            if let Ok(raw) =
                                read_local_bounded_bytes(&e.path(), MAX_COMPRESSED_METADATA_BYTES)
                            {
                                primary_size = raw.len() as u64;
                                primary_sha = sha256_hex(&raw);
                                primary_href = format!("repodata/{}", fname);
                            }
                            break;
                        }
                    }
                }
                return Ok(obj(vec![
                    ("reachable", JsonValue::Bool(true)),
                    ("kind", JsonValue::String("local".to_string())),
                    ("resolved_url", JsonValue::String(resolved_url.to_string())),
                    (
                        "repomd_endpoint",
                        JsonValue::String(root.to_string_lossy().to_string()),
                    ),
                    ("latency_ms", JsonValue::Number(latency_ms as f64)),
                    ("revision", JsonValue::String("local-direct".to_string())),
                    ("metadata_types", str_array(&["primary".to_string()])),
                    ("primary_href", JsonValue::String(primary_href)),
                    ("primary_sha256", JsonValue::String(primary_sha)),
                    ("primary_size_bytes", JsonValue::Number(primary_size as f64)),
                    (
                        "primary_open_size_bytes",
                        JsonValue::Number(primary_size as f64),
                    ),
                    ("primary_timestamp", JsonValue::String(String::new())),
                ]));
            }
        }
    }

    let (repomd_bytes, endpoint) = if is_http {
        let client = build_http_client(settings)?;
        let url = format!("{}/repodata/repomd.xml", resolved_url.trim_end_matches('/'));
        let b = fetch_http_bounded_bytes(&client, &url, MAX_REPOMD_BYTES)?;
        (b, url)
    } else {
        let clean = resolved_url.strip_prefix("file://").unwrap_or(resolved_url);
        let p = Path::new(clean).join("repodata/repomd.xml");
        let b = read_local_bounded_bytes(&p, MAX_REPOMD_BYTES)
            .with_context(|| format!("read local {}", p.display()))?;
        (b, p.to_string_lossy().to_string())
    };
    let latency_ms = started.elapsed().as_millis() as u64;

    let info = parse_repomd_detailed(&repomd_bytes)?;
    let compression = compression_from_href(&info.primary.href);
    Ok(obj(vec![
        ("reachable", JsonValue::Bool(true)),
        (
            "kind",
            JsonValue::String(if is_http { "http" } else { "local" }.to_string()),
        ),
        ("resolved_url", JsonValue::String(resolved_url.to_string())),
        ("repomd_endpoint", JsonValue::String(endpoint)),
        ("latency_ms", JsonValue::Number(latency_ms as f64)),
        ("revision", JsonValue::String(info.revision)),
        ("metadata_types", str_array(&info.data_types)),
        ("primary_href", JsonValue::String(info.primary.href)),
        ("primary_sha256", JsonValue::String(info.primary.sha256)),
        (
            "primary_size_bytes",
            JsonValue::Number(info.primary.size as f64),
        ),
        (
            "primary_open_size_bytes",
            JsonValue::Number(info.primary.open_size as f64),
        ),
        (
            "primary_timestamp",
            JsonValue::String(info.primary.timestamp),
        ),
        ("primary_compression", JsonValue::String(compression)),
    ]))
}

#[derive(Default, Clone)]
struct RepomdDataEntry {
    href: String,
    sha256: String,
    checksum_type: String,
    size: u64,
    open_size: u64,
    timestamp: String,
}

#[derive(Default)]
struct RepomdDetailed {
    revision: String,
    data_types: Vec<String>,
    primary: RepomdDataEntry,
    modules: Option<RepomdDataEntry>,
    updateinfo: Option<RepomdDataEntry>,
}

fn parse_repomd_detailed(bytes: &[u8]) -> Result<RepomdDetailed> {
    let mut xml = Reader::from_reader(bytes);
    xml.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut out = RepomdDetailed::default();

    let mut cur_data_type = String::new();
    let mut cur_entry = RepomdDataEntry::default();

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "data" => {
                        let dt = attr(e, b"type").unwrap_or_default();
                        if !dt.is_empty() && !out.data_types.contains(&dt) {
                            out.data_types.push(dt.clone());
                        }
                        cur_data_type = dt;
                        cur_entry = RepomdDataEntry::default();
                    }
                    "checksum" if !cur_data_type.is_empty() => {
                        let ctype = attr(e, b"type").unwrap_or_default();
                        let val = element(&mut xml, e.name())?;
                        if ctype.eq_ignore_ascii_case("sha256") {
                            cur_entry.checksum_type = ctype;
                            cur_entry.sha256 = val;
                        } else if cur_entry.checksum_type.is_empty() {
                            cur_entry.checksum_type = ctype;
                        }
                    }
                    "revision" if cur_data_type.is_empty() => {
                        out.revision = element(&mut xml, e.name())?
                    }
                    "size" if !cur_data_type.is_empty() => {
                        cur_entry.size = element(&mut xml, e.name())?.parse().unwrap_or(0)
                    }
                    "open-size" if !cur_data_type.is_empty() => {
                        cur_entry.open_size = element(&mut xml, e.name())?.parse().unwrap_or(0)
                    }
                    "timestamp" if !cur_data_type.is_empty() => {
                        cur_entry.timestamp = element(&mut xml, e.name())?
                    }
                    "location" if !cur_data_type.is_empty() => {
                        cur_entry.href = attr(e, b"href").unwrap_or_default();
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if !cur_data_type.is_empty() && e.local_name().as_ref() == b"location" {
                    cur_entry.href = attr(e, b"href").unwrap_or_default();
                }
            }
            Ok(Event::End(ref e)) if e.local_name().as_ref() == b"data" => {
                match cur_data_type.as_str() {
                    "primary" => out.primary = std::mem::take(&mut cur_entry),
                    "modules" => out.modules = Some(std::mem::take(&mut cur_entry)),
                    "updateinfo" => out.updateinfo = Some(std::mem::take(&mut cur_entry)),
                    _ => cur_entry = RepomdDataEntry::default(),
                }
                cur_data_type.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow!("repomd.xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    if out.primary.href.is_empty() {
        return Err(anyhow!(
            "repomd.xml missing <data type=\"primary\"> location"
        ));
    }
    Ok(out)
}

pub fn sync_repo_source(
    conn: &mut Connection,
    raw_cache_root: &Path,
    spec: &RepoSourceSpec,
    force: bool,
) -> Result<SyncOutcome> {
    sync_repo_source_with_settings(
        conn,
        raw_cache_root,
        spec,
        &RepoConnectionSettings::default(),
        force,
    )
}

/// Syncs a single repository source into the raw cache directory and normalized `repocache.sqlite`.
/// Skips re-downloading & re-parsing if `repomd.xml`'s `primary`, `modules`, and `updateinfo`
/// SHA-256 digests all match the cached DB state.
pub fn sync_repo_source_with_settings(
    conn: &mut Connection,
    raw_cache_root: &Path,
    spec: &RepoSourceSpec,
    settings: &RepoConnectionSettings,
    force: bool,
) -> Result<SyncOutcome> {
    let is_http = spec.source_url.starts_with("http://") || spec.source_url.starts_with("https://");
    let kind = if is_http { "http" } else { "local" };

    let existing: Option<(String, String, String, i64)> = conn
        .query_row(
            "SELECT primary_sha256, modules_sha256, updateinfo_sha256, pkg_count
             FROM repo_sources WHERE repo_id = ?1",
            params![spec.repo_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok();

    let name = StorageName::new(&spec.repo_id)?;
    fs::create_dir_all(raw_cache_root)?;
    let raw_repo_dir = name.under(raw_cache_root, &["repodata"])?;
    fs::create_dir_all(&raw_repo_dir)?;

    let resolved_input = if is_http {
        fetch_http_repodata(&spec.source_url, &raw_repo_dir, settings, force)?
    } else {
        resolve_local_repodata(&spec.source_url, &raw_repo_dir)?
    };

    let (primary_sha, modules_sha, updateinfo_sha) = match &resolved_input {
        ResolvedRepoInput::Repodata {
            primary,
            modules,
            updateinfo,
        } => (
            primary.sha256.clone(),
            modules
                .as_ref()
                .map(|m| m.sha256.clone())
                .unwrap_or_default(),
            updateinfo
                .as_ref()
                .map(|u| u.sha256.clone())
                .unwrap_or_default(),
        ),
        ResolvedRepoInput::PlainRpmDir { sha256, .. } => {
            (sha256.clone(), String::new(), String::new())
        }
    };

    if !force {
        if let Some((prev_p, prev_m, prev_u, prev_cnt)) = &existing {
            if !prev_p.is_empty()
                && prev_p.eq_ignore_ascii_case(&primary_sha)
                && prev_m.eq_ignore_ascii_case(&modules_sha)
                && prev_u.eq_ignore_ascii_case(&updateinfo_sha)
            {
                conn.execute(
                    "UPDATE repo_sources SET source_url = ?1, priority = ?2, enabled = ?3 WHERE repo_id = ?4",
                    params![spec.source_url, spec.priority, i32::from(spec.enabled), spec.repo_id],
                )?;
                let mod_cnt: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM repo_module_streams WHERE repo_id = ?1",
                        params![spec.repo_id],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                let adv_cnt: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM repo_advisories WHERE repo_id = ?1",
                        params![spec.repo_id],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                return Ok(SyncOutcome {
                    repo_id: spec.repo_id.clone(),
                    cache_hit: true,
                    primary_sha256: primary_sha,
                    pkg_count: (*prev_cnt).max(0) as usize,
                    module_streams_count: mod_cnt.max(0) as usize,
                    advisories_count: adv_cnt.max(0) as usize,
                });
            }
        }
    }

    let now_str = Timestamp::now().to_string();
    let local_root_opt = if is_http {
        None
    } else {
        Some(Path::new(
            spec.source_url
                .strip_prefix("file://")
                .unwrap_or(&spec.source_url),
        ))
    };

    let (pkg_count, module_streams_count, advisories_count) = match resolved_input {
        ResolvedRepoInput::Repodata {
            primary,
            modules,
            updateinfo,
        } => {
            let (primary_reader, _) =
                open_metadata_reader_for(&primary.path, false, MAX_PRIMARY_UNCOMPRESSED_BYTES)?;
            let modules_reader = match modules {
                Some(ref m) => {
                    Some(open_metadata_reader_for(&m.path, true, MAX_MODULES_UNCOMPRESSED_BYTES)?.0)
                }
                None => None,
            };
            let updateinfo_reader = match updateinfo {
                Some(ref u) => Some(
                    open_metadata_reader_for(&u.path, false, MAX_UPDATEINFO_UNCOMPRESSED_BYTES)?.0,
                ),
                None => None,
            };
            ingest_repo_repodata_into_sqlite(
                conn,
                spec,
                kind,
                &primary_sha,
                &modules_sha,
                &updateinfo_sha,
                &now_str,
                local_root_opt,
                primary_reader,
                modules_reader,
                updateinfo_reader,
            )?
        }
        ResolvedRepoInput::PlainRpmDir { root, .. } => {
            let cnt = ingest_plain_rpm_dir_into_sqlite(conn, spec, &primary_sha, &now_str, &root)?;
            (cnt, 0, 0)
        }
    };

    Ok(SyncOutcome {
        repo_id: spec.repo_id.clone(),
        cache_hit: false,
        primary_sha256: primary_sha,
        pkg_count,
        module_streams_count,
        advisories_count,
    })
}

fn validate_repomd_entry(entry: &RepomdDataEntry, max_uncompressed: u64) -> Result<()> {
    if entry.href.is_empty() {
        bail!("repomd entry is missing location href");
    }
    if entry.size > MAX_COMPRESSED_METADATA_BYTES {
        bail!(
            "repomd entry {} size ({}) exceeds {} byte limit",
            entry.href,
            entry.size,
            MAX_COMPRESSED_METADATA_BYTES
        );
    }
    if entry.open_size > max_uncompressed {
        bail!(
            "repomd entry {} open-size ({}) exceeds {} byte limit",
            entry.href,
            entry.open_size,
            max_uncompressed
        );
    }
    if !entry.checksum_type.is_empty() && !entry.checksum_type.eq_ignore_ascii_case("sha256") {
        bail!(
            "unsupported repomd checksum type '{}' for {}",
            entry.checksum_type,
            entry.href
        );
    }
    Ok(())
}

fn fetch_http_entry(
    client: &reqwest::blocking::Client,
    base: &str,
    raw_repo_dir: &Path,
    entry: &RepomdDataEntry,
    default_name: &str,
    max_uncompressed: u64,
    force: bool,
) -> Result<ResolvedMetadataFile> {
    validate_repomd_entry(entry, max_uncompressed)?;
    let file_name = safe_href_file_name(&entry.href, default_name)?;
    let cached_path = safe_join(raw_repo_dir, [file_name.as_str()])?;

    if !force && cached_path.is_file() && !entry.sha256.is_empty() {
        if let Ok(existing_bytes) =
            read_local_bounded_bytes(&cached_path, MAX_COMPRESSED_METADATA_BYTES)
        {
            let existing_sha = sha256_hex(&existing_bytes);
            if existing_sha.eq_ignore_ascii_case(&entry.sha256) {
                return Ok(ResolvedMetadataFile {
                    path: cached_path,
                    sha256: existing_sha,
                });
            }
        }
    }

    let url = format!("{base}/{}", entry.href.trim_start_matches('/'));
    let bytes = fetch_http_bounded_bytes(client, &url, MAX_COMPRESSED_METADATA_BYTES)?;
    let actual_sha = sha256_hex(&bytes);
    if !entry.sha256.is_empty() && !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
        return Err(anyhow!(
            "repomd sha256 mismatch for {}: expected {}, got {}",
            url,
            entry.sha256,
            actual_sha
        ));
    }
    let tmp_name = format!("{file_name}.tmp");
    let tmp_path = safe_join(raw_repo_dir, [tmp_name.as_str()])?;
    fs::write(&tmp_path, &bytes)?;
    fs::rename(&tmp_path, &cached_path)?;
    Ok(ResolvedMetadataFile {
        path: cached_path,
        sha256: actual_sha,
    })
}

fn fetch_http_repodata(
    base_url: &str,
    raw_repo_dir: &Path,
    settings: &RepoConnectionSettings,
    force: bool,
) -> Result<ResolvedRepoInput> {
    let client = build_http_client(settings)?;
    let base = base_url.trim_end_matches('/');
    let repomd_url = format!("{base}/repodata/repomd.xml");
    let repomd_bytes = fetch_http_bounded_bytes(&client, &repomd_url, MAX_REPOMD_BYTES)?;

    fs::write(safe_join(raw_repo_dir, ["repomd.xml"])?, &repomd_bytes)?;
    let info = parse_repomd_detailed(&repomd_bytes)?;

    let primary = fetch_http_entry(
        &client,
        base,
        raw_repo_dir,
        &info.primary,
        "primary.xml.gz",
        MAX_PRIMARY_UNCOMPRESSED_BYTES,
        force,
    )?;
    let modules = info
        .modules
        .as_ref()
        .map(|e| {
            fetch_http_entry(
                &client,
                base,
                raw_repo_dir,
                e,
                "modules.yaml.gz",
                MAX_MODULES_UNCOMPRESSED_BYTES,
                force,
            )
        })
        .transpose()?;
    let updateinfo = info
        .updateinfo
        .as_ref()
        .map(|e| {
            fetch_http_entry(
                &client,
                base,
                raw_repo_dir,
                e,
                "updateinfo.xml.gz",
                MAX_UPDATEINFO_UNCOMPRESSED_BYTES,
                force,
            )
        })
        .transpose()?;

    Ok(ResolvedRepoInput::Repodata {
        primary,
        modules,
        updateinfo,
    })
}

fn resolve_local_entry(
    root: &Path,
    raw_repo_dir: &Path,
    entry: &RepomdDataEntry,
    default_name: &str,
    max_uncompressed: u64,
) -> Result<ResolvedMetadataFile> {
    validate_repomd_entry(entry, max_uncompressed)?;
    let p = safe_join_relative(root, &entry.href)?;
    let raw = read_local_bounded_bytes(&p, MAX_COMPRESSED_METADATA_BYTES)?;
    let actual_sha = sha256_hex(&raw);
    if !entry.sha256.is_empty() && !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
        return Err(anyhow!(
            "local repomd sha256 mismatch for {}: expected {}, got {}",
            p.display(),
            entry.sha256,
            actual_sha
        ));
    }
    let file_name = safe_href_file_name(&entry.href, default_name)?;
    let cached_copy = safe_join(raw_repo_dir, [file_name.as_str()])?;
    if cached_copy != p {
        let _ = fs::write(&cached_copy, &raw);
    }
    Ok(ResolvedMetadataFile {
        path: p,
        sha256: actual_sha,
    })
}

fn resolve_local_repodata(source_url: &str, raw_repo_dir: &Path) -> Result<ResolvedRepoInput> {
    let clean = source_url.strip_prefix("file://").unwrap_or(source_url);
    let root = Path::new(clean);
    let root_meta = fs::symlink_metadata(root)
        .with_context(|| format!("local repo directory does not exist: {}", root.display()))?;
    if root_meta.file_type().is_symlink() {
        bail!(
            "refusing symlinked local repository root: {}",
            root.display()
        );
    }
    if !root_meta.is_dir() {
        bail!("local repo path is not a directory: {}", root.display());
    }
    let repodata = root.join("repodata");
    let repodata_meta = fs::symlink_metadata(&repodata).ok();
    if repodata_meta
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink())
    {
        bail!(
            "refusing symlinked repodata directory: {}",
            repodata.display()
        );
    }
    if !repodata_meta.as_ref().is_some_and(|m| m.is_dir()) {
        // Fallback: hash `.rpm` listing and ingest directly into SQLite
        let mut rpm_manifest = String::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(entries) = fs::read_dir(&d) else {
                continue;
            };
            let mut sorted: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            sorted.sort();
            for p in sorted {
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|s| s.to_str()) == Some("rpm") {
                    let len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    rpm_manifest.push_str(&format!("{}:{}\n", p.display(), len));
                }
            }
        }
        let sha = sha256_hex(rpm_manifest.as_bytes());
        return Ok(ResolvedRepoInput::PlainRpmDir {
            root: root.to_path_buf(),
            sha256: sha,
        });
    }

    let repomd_path = repodata.join("repomd.xml");
    if repomd_path.is_file() {
        let repomd_bytes = read_local_bounded_bytes(&repomd_path, MAX_REPOMD_BYTES)?;
        fs::write(safe_join(raw_repo_dir, ["repomd.xml"])?, &repomd_bytes)?;
        let info = parse_repomd_detailed(&repomd_bytes)?;

        let primary = resolve_local_entry(
            root,
            raw_repo_dir,
            &info.primary,
            "primary.xml",
            MAX_PRIMARY_UNCOMPRESSED_BYTES,
        )?;
        let modules = info
            .modules
            .as_ref()
            .map(|e| {
                resolve_local_entry(
                    root,
                    raw_repo_dir,
                    e,
                    "modules.yaml",
                    MAX_MODULES_UNCOMPRESSED_BYTES,
                )
            })
            .transpose()?;
        let updateinfo = info
            .updateinfo
            .as_ref()
            .map(|e| {
                resolve_local_entry(
                    root,
                    raw_repo_dir,
                    e,
                    "updateinfo.xml",
                    MAX_UPDATEINFO_UNCOMPRESSED_BYTES,
                )
            })
            .transpose()?;

        return Ok(ResolvedRepoInput::Repodata {
            primary,
            modules,
            updateinfo,
        });
    }

    let mut found = None;
    for entry in fs::read_dir(&repodata)? {
        let e = entry?;
        let fname = e.file_name().to_string_lossy().to_string();
        if is_primary_metadata_name(&fname) {
            found = Some(e.path());
            break;
        }
    }
    let primary_src =
        found.ok_or_else(|| anyhow!("no primary.xml(.gz|.zst) found in {}", repodata.display()))?;

    let raw = read_local_bounded_bytes(&primary_src, MAX_COMPRESSED_METADATA_BYTES)?;
    let actual_sha = sha256_hex(&raw);
    let cached_copy = safe_join(
        raw_repo_dir,
        [primary_src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("primary.xml")],
    )?;
    if cached_copy != primary_src {
        let _ = fs::write(&cached_copy, &raw);
    }
    Ok(ResolvedRepoInput::Repodata {
        primary: ResolvedMetadataFile {
            path: primary_src,
            sha256: actual_sha,
        },
        modules: None,
        updateinfo: None,
    })
}

#[derive(Default)]
struct CapEntry {
    name: String,
    flag: Option<String>,
    evr: String,
}

#[derive(Default)]
struct PkgBuilder {
    name: String,
    epoch: String,
    version: String,
    release: String,
    arch: String,
    srpm_name: String,
    location_href: String,
    pkg_sha256: String,
    size_bytes: i64,
    build_time: i64,
    file_time: i64,
    summary: String,
    description: String,
    url: String,
    license: String,
    provides: Vec<CapEntry>,
    requires: Vec<CapEntry>,
}

fn preload_capability_dict(conn: &Connection) -> Result<HashMap<(String, String, String), i64>> {
    let mut dict = HashMap::new();
    let mut stmt = conn.prepare("SELECT cap_id, name, flag, evr FROM repo_capabilities")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    for row in rows {
        let (id, n, f, e) = row?;
        dict.insert((n, f, e), id);
    }
    Ok(dict)
}

fn intern_capability(
    cap_stmt: &mut rusqlite::CachedStatement<'_>,
    dict: &mut HashMap<(String, String, String), i64>,
    name: &str,
    flag: Option<&str>,
    evr: &str,
) -> Result<i64> {
    let f_str = flag.unwrap_or("");
    let key = (name.to_string(), f_str.to_string(), evr.to_string());
    if let Some(&id) = dict.get(&key) {
        return Ok(id);
    }
    let id: i64 = cap_stmt.query_row(params![name, f_str, evr], |r| r.get(0))?;
    dict.insert(key, id);
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
fn ingest_repo_repodata_into_sqlite(
    conn: &mut Connection,
    spec: &RepoSourceSpec,
    kind: &str,
    primary_sha: &str,
    modules_sha: &str,
    updateinfo_sha: &str,
    synced_at: &str,
    local_root: Option<&Path>,
    primary_reader: Box<dyn Read>,
    modules_reader: Option<Box<dyn Read>>,
    updateinfo_reader: Option<Box<dyn Read>>,
) -> Result<(usize, usize, usize)> {
    let mut cap_dict = preload_capability_dict(conn)?;
    let tx = conn.transaction()?;

    tx.execute(
        "INSERT INTO repo_sources
           (repo_id, source_url, kind, priority, enabled, primary_sha256, modules_sha256, updateinfo_sha256, pkg_count, synced_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)
         ON CONFLICT(repo_id) DO UPDATE SET
           source_url = excluded.source_url,
           kind = excluded.kind,
           priority = excluded.priority,
           enabled = excluded.enabled,
           primary_sha256 = excluded.primary_sha256,
           modules_sha256 = excluded.modules_sha256,
           updateinfo_sha256 = excluded.updateinfo_sha256,
           synced_at = excluded.synced_at",
        params![
            spec.repo_id,
            spec.source_url,
            kind,
            spec.priority,
            i32::from(spec.enabled),
            primary_sha,
            modules_sha,
            updateinfo_sha,
            synced_at
        ],
    )?;
    tx.execute(
        "DELETE FROM repo_packages WHERE repo_id = ?1",
        params![spec.repo_id],
    )?;
    tx.execute(
        "DELETE FROM repo_module_streams WHERE repo_id = ?1",
        params![spec.repo_id],
    )?;
    tx.execute(
        "DELETE FROM repo_module_artifacts WHERE repo_id = ?1",
        params![spec.repo_id],
    )?;
    tx.execute(
        "DELETE FROM repo_advisories WHERE repo_id = ?1",
        params![spec.repo_id],
    )?;

    let pkg_count = ingest_primary_stream(
        &tx,
        &spec.repo_id,
        local_root,
        primary_reader,
        &mut cap_dict,
    )?;

    let module_streams_count = match modules_reader {
        Some(mr) => ingest_modules_stream(&tx, &spec.repo_id, mr)?,
        None => 0,
    };

    let advisories_count = match updateinfo_reader {
        Some(ur) => ingest_updateinfo_stream(&tx, &spec.repo_id, ur)?,
        None => 0,
    };

    tx.execute(
        "UPDATE repo_sources SET pkg_count = ?1 WHERE repo_id = ?2",
        params![pkg_count as i64, spec.repo_id],
    )?;
    tx.commit()?;
    Ok((pkg_count, module_streams_count, advisories_count))
}

fn ingest_primary_stream(
    tx: &rusqlite::Transaction<'_>,
    repo_id: &str,
    local_root: Option<&Path>,
    reader: Box<dyn Read>,
    cap_dict: &mut HashMap<(String, String, String), i64>,
) -> Result<usize> {
    let mut xml = Reader::from_reader(BufReader::with_capacity(128 * 1024, reader));
    xml.config_mut().trim_text(true);
    let mut buf = Vec::with_capacity(8192);

    let mut count = 0usize;
    let mut pkg_stmt = tx.prepare_cached(
        "INSERT OR REPLACE INTO repo_packages
           (repo_id, nevra, name, epoch, version, release, arch, srpm_name, location_href, pkg_sha256, size_bytes, build_time, file_time, summary, description, url, license)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
         RETURNING pkg_id",
    )?;
    let mut cap_stmt = tx.prepare_cached(
        "INSERT INTO repo_capabilities (name, flag, evr)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(name, flag, evr) DO UPDATE SET name = excluded.name
         RETURNING cap_id",
    )?;
    let mut prov_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO repo_pkg_provides (pkg_id, cap_id) VALUES (?1, ?2)",
    )?;
    let mut req_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO repo_pkg_requires (pkg_id, cap_id) VALUES (?1, ?2)",
    )?;

    let mut in_pkg = false;
    let mut in_prov = false;
    let mut in_req = false;
    let mut cur = PkgBuilder::default();

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "package" => {
                        in_pkg = true;
                        cur = PkgBuilder {
                            epoch: "0".to_string(),
                            ..Default::default()
                        };
                    }
                    "provides" if in_pkg => in_prov = true,
                    "requires" if in_pkg => in_req = true,
                    "checksum" if in_pkg => {
                        if attr(e, b"type").as_deref() == Some("sha256") {
                            cur.pkg_sha256 = element(&mut xml, e.name())?;
                        }
                    }
                    "version" if in_pkg => {
                        cur.epoch =
                            rhel_secdb_core::rpmver::parse_epoch(attr(e, b"epoch").as_deref())?
                                .to_string();
                        cur.version = attr(e, b"ver").unwrap_or_default();
                        cur.release = attr(e, b"rel").unwrap_or_default();
                    }
                    "location" if in_pkg => {
                        cur.location_href = attr(e, b"href").unwrap_or_default();
                    }
                    "size" if in_pkg => {
                        cur.size_bytes = attr(e, b"package")
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0);
                    }
                    "time" if in_pkg && !in_prov && !in_req => {
                        if let Some(b) = attr(e, b"build").and_then(|s| s.parse::<i64>().ok()) {
                            cur.build_time = b.max(0);
                        }
                        if let Some(f) = attr(e, b"file").and_then(|s| s.parse::<i64>().ok()) {
                            cur.file_time = f.max(0);
                        }
                    }
                    "entry" if in_pkg && (in_prov || in_req) => {
                        if let Some(ce) = parse_cap_entry(e) {
                            if in_prov {
                                cur.provides.push(ce);
                            } else {
                                cur.requires.push(ce);
                            }
                        }
                    }
                    "name" if in_pkg => cur.name = element(&mut xml, e.name())?,
                    "arch" if in_pkg => cur.arch = element(&mut xml, e.name())?,
                    "summary" if in_pkg => cur.summary = element(&mut xml, e.name())?,
                    "description" if in_pkg => cur.description = element(&mut xml, e.name())?,
                    "url" if in_pkg => cur.url = element(&mut xml, e.name())?,
                    "license" if in_pkg => cur.license = element(&mut xml, e.name())?,
                    "file" if in_pkg => {
                        let file_path = element(&mut xml, e.name())?;
                        let trimmed = file_path.trim();
                        if trimmed.starts_with('/') {
                            cur.provides.push(CapEntry {
                                name: trimmed.to_string(),
                                flag: None,
                                evr: String::new(),
                            });
                        }
                    }
                    "sourcerpm" if in_pkg => {
                        let srpm = element(&mut xml, e.name())?;
                        cur.srpm_name = parse_nevra(&srpm).map(|n| n.name).unwrap_or(srpm);
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if !in_pkg {
                    buf.clear();
                    continue;
                }
                match e.local_name().as_ref() {
                    b"version" => {
                        cur.epoch =
                            rhel_secdb_core::rpmver::parse_epoch(attr(e, b"epoch").as_deref())?
                                .to_string();
                        cur.version = attr(e, b"ver").unwrap_or_default();
                        cur.release = attr(e, b"rel").unwrap_or_default();
                    }
                    b"location" => cur.location_href = attr(e, b"href").unwrap_or_default(),
                    b"size" => {
                        cur.size_bytes = attr(e, b"package")
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0);
                    }
                    b"time" if !in_prov && !in_req => {
                        if let Some(b) = attr(e, b"build").and_then(|s| s.parse::<i64>().ok()) {
                            cur.build_time = b.max(0);
                        }
                        if let Some(f) = attr(e, b"file").and_then(|s| s.parse::<i64>().ok()) {
                            cur.file_time = f.max(0);
                        }
                    }
                    b"entry" if in_prov || in_req => {
                        if let Some(ce) = parse_cap_entry(e) {
                            if in_prov {
                                cur.provides.push(ce);
                            } else {
                                cur.requires.push(ce);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                b"provides" => in_prov = false,
                b"requires" => in_req = false,
                b"package" if in_pkg => {
                    in_pkg = false;
                    if !cur.name.is_empty()
                        && !cur.version.is_empty()
                        && cur.arch != "src"
                        && !cur.name.ends_with("-debuginfo")
                        && !cur.name.ends_with("-debugsource")
                    {
                        let ep = if cur.epoch.is_empty() {
                            "0"
                        } else {
                            &cur.epoch
                        };
                        if cur.location_href.is_empty() {
                            cur.location_href = format!(
                                "Packages/{}-{}-{}.{}.rpm",
                                cur.name, cur.version, cur.release, cur.arch
                            );
                        }
                        if let Some(lroot) = local_root {
                            let rpm_file = lroot.join(&cur.location_href);
                            if rpm_file.is_file() {
                                if cur.size_bytes <= 0 {
                                    cur.size_bytes = fs::metadata(&rpm_file)
                                        .map(|m| m.len() as i64)
                                        .unwrap_or(0);
                                }
                                if cur.pkg_sha256.is_empty() {
                                    if let Ok(b) = fs::read(&rpm_file) {
                                        cur.pkg_sha256 = sha256_hex(&b);
                                    }
                                }
                            }
                        }

                        let nevra = format!(
                            "{}-{}:{}-{}.{}",
                            cur.name, ep, cur.version, cur.release, cur.arch
                        );
                        let pkg_id: i64 = pkg_stmt.query_row(
                            params![
                                repo_id,
                                nevra,
                                cur.name,
                                ep,
                                cur.version,
                                cur.release,
                                cur.arch,
                                cur.srpm_name,
                                cur.location_href,
                                cur.pkg_sha256,
                                cur.size_bytes,
                                cur.build_time,
                                cur.file_time,
                                cur.summary,
                                cur.description,
                                cur.url,
                                cur.license,
                            ],
                            |r| r.get(0),
                        )?;
                        count += 1;

                        let self_evr = normalize_evr(ep, &cur.version, &cur.release);
                        let self_cap_id = intern_capability(
                            &mut cap_stmt,
                            cap_dict,
                            &cur.name,
                            Some("EQ"),
                            &self_evr,
                        )?;
                        prov_stmt.execute(params![pkg_id, self_cap_id])?;

                        for cap in &cur.provides {
                            let cid = intern_capability(
                                &mut cap_stmt,
                                cap_dict,
                                &cap.name,
                                cap.flag.as_deref(),
                                &cap.evr,
                            )?;
                            prov_stmt.execute(params![pkg_id, cid])?;
                        }
                        for req in &cur.requires {
                            let cid = intern_capability(
                                &mut cap_stmt,
                                cap_dict,
                                &req.name,
                                req.flag.as_deref(),
                                &req.evr,
                            )?;
                            req_stmt.execute(params![pkg_id, cid])?;
                        }
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow!("primary.xml stream error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    Ok(count)
}

#[derive(serde::Deserialize, Default)]
struct ModuleYamlArtifacts {
    #[serde(default)]
    rpms: Vec<String>,
}

#[derive(serde::Deserialize, Default)]
struct ModuleYamlData {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    module: Option<String>,
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    artifacts: Option<ModuleYamlArtifacts>,
}

#[derive(serde::Deserialize, Default)]
struct ModuleYamlDoc {
    #[serde(default)]
    document: Option<String>,
    #[serde(default)]
    data: Option<ModuleYamlData>,
}

struct ParsedModuleDoc {
    module_name: String,
    stream: String,
    version: String,
    context: String,
    arch: String,
    artifacts: Vec<String>,
}

fn ingest_modules_stream(
    tx: &rusqlite::Transaction<'_>,
    repo_id: &str,
    mut reader: Box<dyn Read>,
) -> Result<usize> {
    let options = serde_saphyr::options! {
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::AsString
    };
    let mut streams = Vec::new();
    let mut default_streams: HashSet<(String, String)> = HashSet::new();

    for (idx, parsed) in
        serde_saphyr::read_with_options::<_, Option<ModuleYamlDoc>>(&mut reader, options)
            .enumerate()
    {
        let Some(doc) =
            parsed.with_context(|| format!("modules.yaml document {} parse error", idx + 1))?
        else {
            continue;
        };
        match doc.document.as_deref().map(str::trim) {
            Some("modulemd") => {
                let d = doc
                    .data
                    .ok_or_else(|| anyhow!("modulemd document {} missing data", idx + 1))?;
                let module_name = d.name.unwrap_or_default().trim().to_string();
                let stream = d.stream.unwrap_or_default().trim().to_string();
                if module_name.is_empty() || stream.is_empty() {
                    bail!("modulemd document {} missing name or stream", idx + 1);
                }
                let version = d
                    .version
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "0".to_string());
                let context = d.context.unwrap_or_default().trim().to_string();
                let arch = d.arch.unwrap_or_default().trim().to_string();
                let artifacts = d
                    .artifacts
                    .map(|a| {
                        a.rpms
                            .into_iter()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                streams.push(ParsedModuleDoc {
                    module_name,
                    stream,
                    version,
                    context,
                    arch,
                    artifacts,
                });
            }
            Some("modulemd-defaults") => {
                let Some(d) = doc.data else {
                    continue;
                };
                let module_name = d.module.unwrap_or_default().trim().to_string();
                let stream = d.stream.unwrap_or_default().trim().to_string();
                if !module_name.is_empty() && !stream.is_empty() {
                    default_streams.insert((module_name, stream));
                }
            }
            _ => {}
        }
    }

    let mut stream_stmt = tx.prepare_cached(
        "INSERT OR REPLACE INTO repo_module_streams
           (repo_id, module_name, stream, version, context, arch, is_default)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    let mut art_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO repo_module_artifacts
           (repo_id, module_name, stream, version, context, arch, nevra)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;

    let mut inserted = 0usize;
    for m in &streams {
        let is_default =
            i32::from(default_streams.contains(&(m.module_name.clone(), m.stream.clone())));
        stream_stmt.execute(params![
            repo_id,
            m.module_name,
            m.stream,
            m.version,
            m.context,
            m.arch,
            is_default
        ])?;
        inserted += 1;
        for nevra in &m.artifacts {
            art_stmt.execute(params![
                repo_id,
                m.module_name,
                m.stream,
                m.version,
                m.context,
                m.arch,
                nevra
            ])?;
        }
    }
    Ok(inserted)
}

#[derive(Default)]
struct UpdateAdvisoryPkg {
    pkg_name: String,
    epoch: String,
    version: String,
    release: String,
    arch: String,
    filename: String,
}

#[derive(Default)]
struct UpdateAdvisoryBuilder {
    advisory_id: String,
    adv_type: String,
    severity: String,
    title: String,
    issued_at: String,
    updated_at: String,
    cves: BTreeSet<String>,
    packages: Vec<UpdateAdvisoryPkg>,
}

fn ingest_updateinfo_stream(
    tx: &rusqlite::Transaction<'_>,
    repo_id: &str,
    reader: Box<dyn Read>,
) -> Result<usize> {
    let mut xml = Reader::from_reader(BufReader::with_capacity(128 * 1024, reader));
    xml.config_mut().trim_text(true);
    let mut buf = Vec::with_capacity(8192);

    let mut adv_stmt = tx.prepare_cached(
        "INSERT INTO repo_advisories
           (repo_id, advisory_id, adv_type, severity, title, issued_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(repo_id, advisory_id) DO UPDATE SET
           adv_type = excluded.adv_type,
           severity = excluded.severity,
           title = excluded.title,
           issued_at = excluded.issued_at,
           updated_at = excluded.updated_at",
    )?;
    let mut cve_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO repo_advisory_cves (repo_id, advisory_id, cve_id)
         VALUES (?1, ?2, ?3)",
    )?;
    let mut pkg_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO repo_advisory_packages
           (repo_id, advisory_id, pkg_name, epoch, version, release, arch, filename)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;

    let mut in_update = false;
    let mut in_references = false;
    let mut in_pkglist = false;
    let mut collection_depth = 0usize;
    let mut cur_pkg: Option<UpdateAdvisoryPkg> = None;
    let mut cur = UpdateAdvisoryBuilder::default();
    let mut count = 0usize;

    let build_pkg_from_attrs = |e: &BytesStart<'_>| -> Result<UpdateAdvisoryPkg> {
        let ep = rhel_secdb_core::rpmver::parse_epoch(attr(e, b"epoch").as_deref())?.to_string();
        Ok(UpdateAdvisoryPkg {
            pkg_name: attr(e, b"name").unwrap_or_default(),
            epoch: ep,
            version: attr(e, b"version").unwrap_or_default(),
            release: attr(e, b"release").unwrap_or_default(),
            arch: attr(e, b"arch").unwrap_or_default(),
            filename: String::new(),
        })
    };

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "update" if !in_update => {
                        in_update = true;
                        in_references = false;
                        in_pkglist = false;
                        collection_depth = 0;
                        cur_pkg = None;
                        cur = UpdateAdvisoryBuilder {
                            adv_type: attr(e, b"type").unwrap_or_default(),
                            ..Default::default()
                        };
                    }
                    "id" if in_update && !in_references && !in_pkglist => {
                        cur.advisory_id = element(&mut xml, e.name())?;
                    }
                    "title" if in_update && !in_references && !in_pkglist => {
                        cur.title = element(&mut xml, e.name())?;
                    }
                    "severity" if in_update && !in_references && !in_pkglist => {
                        cur.severity = element(&mut xml, e.name())?;
                    }
                    "issued" if in_update && !in_references && !in_pkglist => {
                        let d = attr(e, b"date").unwrap_or_default();
                        let txt = element(&mut xml, e.name())?;
                        cur.issued_at = if !d.is_empty() { d } else { txt };
                    }
                    "updated" if in_update && !in_references && !in_pkglist => {
                        let d = attr(e, b"date").unwrap_or_default();
                        let txt = element(&mut xml, e.name())?;
                        cur.updated_at = if !d.is_empty() { d } else { txt };
                    }
                    "references" if in_update && !in_pkglist => {
                        in_references = true;
                    }
                    "reference" if in_update && in_references => {
                        if attr(e, b"type").is_some_and(|t| t.eq_ignore_ascii_case("cve")) {
                            if let Some(id) = attr(e, b"id").filter(|s| !s.is_empty()) {
                                cur.cves.insert(id);
                            }
                        }
                    }
                    "pkglist" if in_update => {
                        in_pkglist = true;
                    }
                    "collection" if in_update && in_pkglist => {
                        collection_depth += 1;
                    }
                    "package" if in_update && collection_depth > 0 && cur_pkg.is_none() => {
                        cur_pkg = Some(build_pkg_from_attrs(e)?);
                    }
                    "filename" if in_update && cur_pkg.is_some() => {
                        let fname = element(&mut xml, e.name())?;
                        if let Some(p) = cur_pkg.as_mut() {
                            p.filename = fname;
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) if in_update => match e.local_name().as_ref() {
                b"issued" if !in_references && !in_pkglist => {
                    if let Some(d) = attr(e, b"date").filter(|s| !s.is_empty()) {
                        cur.issued_at = d;
                    }
                }
                b"updated" if !in_references && !in_pkglist => {
                    if let Some(d) = attr(e, b"date").filter(|s| !s.is_empty()) {
                        cur.updated_at = d;
                    }
                }
                b"reference" if in_references => {
                    if attr(e, b"type").is_some_and(|t| t.eq_ignore_ascii_case("cve")) {
                        if let Some(id) = attr(e, b"id").filter(|s| !s.is_empty()) {
                            cur.cves.insert(id);
                        }
                    }
                }
                b"package" if collection_depth > 0 && cur_pkg.is_none() => {
                    let mut pkg = build_pkg_from_attrs(e)?;
                    if !pkg.pkg_name.is_empty() {
                        if !pkg.version.is_empty()
                            && !pkg.release.is_empty()
                            && !pkg.arch.is_empty()
                        {
                            pkg.filename = format!(
                                "{}-{}-{}.{}.rpm",
                                pkg.pkg_name, pkg.version, pkg.release, pkg.arch
                            );
                        }
                        cur.packages.push(pkg);
                    }
                }
                _ => {}
            },
            Ok(Event::End(ref e)) if in_update => match e.local_name().as_ref() {
                b"references" => in_references = false,
                b"pkglist" => {
                    in_pkglist = false;
                    collection_depth = 0;
                    cur_pkg = None;
                }
                b"collection" => {
                    collection_depth = collection_depth.saturating_sub(1);
                    cur_pkg = None;
                }
                b"package" => {
                    if let Some(mut pkg) = cur_pkg.take() {
                        if !pkg.pkg_name.is_empty() {
                            if pkg.filename.is_empty()
                                && !pkg.version.is_empty()
                                && !pkg.release.is_empty()
                                && !pkg.arch.is_empty()
                            {
                                pkg.filename = format!(
                                    "{}-{}-{}.{}.rpm",
                                    pkg.pkg_name, pkg.version, pkg.release, pkg.arch
                                );
                            }
                            cur.packages.push(pkg);
                        }
                    }
                }
                b"update" => {
                    in_update = false;
                    in_references = false;
                    in_pkglist = false;
                    collection_depth = 0;
                    cur_pkg = None;
                    if !cur.advisory_id.is_empty() {
                        adv_stmt.execute(params![
                            repo_id,
                            cur.advisory_id,
                            cur.adv_type,
                            cur.severity,
                            cur.title,
                            cur.issued_at,
                            cur.updated_at,
                        ])?;
                        for cve in &cur.cves {
                            cve_stmt.execute(params![repo_id, cur.advisory_id, cve])?;
                        }
                        for pkg in &cur.packages {
                            pkg_stmt.execute(params![
                                repo_id,
                                cur.advisory_id,
                                pkg.pkg_name,
                                pkg.epoch,
                                pkg.version,
                                pkg.release,
                                pkg.arch,
                                pkg.filename,
                            ])?;
                        }
                        count += 1;
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow!("updateinfo.xml stream error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    Ok(count)
}

fn ingest_plain_rpm_dir_into_sqlite(
    conn: &mut Connection,
    spec: &RepoSourceSpec,
    primary_sha: &str,
    synced_at: &str,
    root: &Path,
) -> Result<usize> {
    let mut cap_dict = preload_capability_dict(conn)?;
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO repo_sources (repo_id, source_url, kind, priority, enabled, primary_sha256, modules_sha256, updateinfo_sha256, pkg_count, synced_at)
         VALUES (?1, ?2, 'local', ?3, ?4, ?5, '', '', 0, ?6)
         ON CONFLICT(repo_id) DO UPDATE SET
           source_url = excluded.source_url,
           kind = 'local',
           priority = excluded.priority,
           enabled = excluded.enabled,
           primary_sha256 = excluded.primary_sha256,
           modules_sha256 = '',
           updateinfo_sha256 = '',
           synced_at = excluded.synced_at",
        params![
            spec.repo_id,
            spec.source_url,
            spec.priority,
            i32::from(spec.enabled),
            primary_sha,
            synced_at
        ],
    )?;
    tx.execute(
        "DELETE FROM repo_packages WHERE repo_id = ?1",
        params![spec.repo_id],
    )?;
    tx.execute(
        "DELETE FROM repo_module_streams WHERE repo_id = ?1",
        params![spec.repo_id],
    )?;
    tx.execute(
        "DELETE FROM repo_module_artifacts WHERE repo_id = ?1",
        params![spec.repo_id],
    )?;
    tx.execute(
        "DELETE FROM repo_advisories WHERE repo_id = ?1",
        params![spec.repo_id],
    )?;

    let mut count = 0usize;
    {
        let mut pkg_stmt = tx.prepare_cached(
            "INSERT OR REPLACE INTO repo_packages
               (repo_id, nevra, name, epoch, version, release, arch, srpm_name, location_href, pkg_sha256, size_bytes, summary)
             VALUES (?1, ?2, ?3, '0', ?4, ?5, ?6, ?3, ?7, ?8, ?9, '')
             RETURNING pkg_id",
        )?;
        let mut cap_stmt = tx.prepare_cached(
            "INSERT INTO repo_capabilities (name, flag, evr)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(name, flag, evr) DO UPDATE SET name = excluded.name
             RETURNING cap_id",
        )?;
        let mut prov_stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO repo_pkg_provides (pkg_id, cap_id) VALUES (?1, ?2)",
        )?;

        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                    if fname.ends_with(".rpm") {
                        if let Some((name, ver, rel, arch)) = parse_rpm_filename(fname) {
                            let raw = fs::read(&p).unwrap_or_default();
                            let sha = sha256_hex(&raw);
                            let rel_href = p
                                .strip_prefix(root)
                                .unwrap_or(&p)
                                .to_string_lossy()
                                .to_string();
                            let nevra = format!("{}-0:{}-{}.{}", name, ver, rel, arch);
                            let pkg_id: i64 = pkg_stmt.query_row(
                                params![
                                    spec.repo_id,
                                    nevra,
                                    name,
                                    ver,
                                    rel,
                                    arch,
                                    rel_href,
                                    sha,
                                    raw.len() as i64
                                ],
                                |r| r.get(0),
                            )?;
                            let self_evr = normalize_evr("0", &ver, &rel);
                            let cid = intern_capability(
                                &mut cap_stmt,
                                &mut cap_dict,
                                &name,
                                Some("EQ"),
                                &self_evr,
                            )?;
                            prov_stmt.execute(params![pkg_id, cid])?;
                            count += 1;
                        }
                    }
                }
            }
        }
    }

    tx.execute(
        "UPDATE repo_sources SET pkg_count = ?1 WHERE repo_id = ?2",
        params![count as i64, spec.repo_id],
    )?;
    tx.commit()?;
    Ok(count)
}

fn parse_rpm_filename(filename: &str) -> Option<(String, String, String, String)> {
    let base = filename.strip_suffix(".rpm")?;
    let (rest, arch) = base.rsplit_once('.')?;
    let (rest, rel) = rest.rsplit_once('-')?;
    let (name, ver) = rest.rsplit_once('-')?;
    Some((
        name.to_string(),
        ver.to_string(),
        rel.to_string(),
        arch.to_string(),
    ))
}

/// Recomputes `repo_resolved_deps` and `repo_missing_deps` across ALL enabled repositories
/// using normalized capability IDs, then runs `ANALYZE` & `PRAGMA optimize`.
pub fn rebuild_cross_repo_graph(conn: &mut Connection) -> Result<(usize, usize)> {
    #[derive(Clone)]
    struct ProvCand {
        pkg_id: i64,
        arch: String,
        priority: i32,
        epoch: String,
        version: String,
        release: String,
        cap_evr: String,
    }

    let mut pkg_arch: HashMap<i64, String> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT p.pkg_id, p.arch
             FROM repo_packages p
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        for r in rows {
            let (id, arch) = r?;
            pkg_arch.insert(id, arch);
        }
    }

    let mut providers: HashMap<String, Vec<ProvCand>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT pp.pkg_id, c.name, c.evr, p.arch, s.priority, p.epoch, p.version, p.release
             FROM repo_pkg_provides pp
             JOIN repo_capabilities c ON c.cap_id = pp.cap_id
             JOIN repo_packages p ON p.pkg_id = pp.pkg_id
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i32>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        for r in rows {
            let (pkg_id, cap_name, cap_evr, arch, priority, epoch, version, release) = r?;
            providers.entry(cap_name).or_default().push(ProvCand {
                pkg_id,
                arch,
                priority,
                epoch,
                version,
                release,
                cap_evr,
            });
        }
    }

    for list in providers.values_mut() {
        list.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| {
                    compare_evr(
                        &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
                    )
                })
                .then_with(|| arch_rank(&a.arch).cmp(&arch_rank(&b.arch)))
                .then_with(|| a.pkg_id.cmp(&b.pkg_id))
        });
    }

    // Collect distinct non-noarch native architectures present in enabled repos so
    // `noarch` packages resolve their best provider per target architecture rather
    // than locking onto whichever arch (e.g. `i686`) happened to appear first.
    let mut native_arches: Vec<String> = pkg_arch
        .values()
        .filter(|a| !a.is_empty() && a.as_str() != "noarch")
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    native_arches.sort_by(|a, b| arch_rank(a).cmp(&arch_rank(b)).then_with(|| a.cmp(b)));
    if native_arches.is_empty() {
        native_arches.push("noarch".to_string());
    }

    let lookup_matching = |src_arch: &str,
                           scope_arch: Option<&str>,
                           cap_name: &str,
                           flag_opt: Option<&str>,
                           req_evr: &str|
     -> Vec<i64> {
        let mut out = Vec::new();
        let try_name = |name: &str, acc: &mut Vec<i64>| {
            if let Some(cands) = providers.get(name) {
                for cand in cands {
                    if !arch_ok(src_arch, &cand.arch) {
                        continue;
                    }
                    if let Some(sa) = scope_arch {
                        if !arch_ok(sa, &cand.arch) {
                            continue;
                        }
                    }
                    if !check_evr_match(&cand.cap_evr, flag_opt, req_evr) {
                        continue;
                    }
                    acc.push(cand.pkg_id);
                }
            }
        };
        try_name(cap_name, &mut out);
        if out.is_empty() && cap_name.starts_with('/') {
            if let Some(alias) = usrmove_alias(cap_name) {
                try_name(&alias, &mut out);
            }
        }
        out
    };

    let mut resolved: Vec<(i64, i64, String)> = Vec::new();
    let mut missing: Vec<(i64, String, String, String)> = Vec::new();
    let mut seen_edges: HashSet<(i64, i64, String)> = HashSet::new();

    {
        let mut stmt = conn.prepare(
            "SELECT pr.pkg_id, c.name, c.flag, c.evr
             FROM repo_pkg_requires pr
             JOIN repo_capabilities c ON c.cap_id = pr.cap_id
             JOIN repo_packages p ON p.pkg_id = pr.pkg_id
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;

        for r in rows {
            let (src_id, cap_name, flag, req_evr) = r?;
            if cap_name.starts_with("rpmlib(") {
                continue;
            }
            let Some(src_arch) = pkg_arch.get(&src_id) else {
                continue;
            };
            let flag_opt = if flag.is_empty() {
                None
            } else {
                Some(flag.as_str())
            };

            let scopes: Vec<Option<&str>> = if src_arch == "noarch" {
                native_arches.iter().map(|a| Some(a.as_str())).collect()
            } else {
                vec![Some(src_arch.as_str())]
            };

            if is_rich_dep(&cap_name) {
                if let Some(expr) = parse_rich_dep(&cap_name) {
                    let mut any_satisfied = false;
                    for scope in &scopes {
                        let ev = eval_rich_expr(&expr, &|req: &CapReq| {
                            lookup_matching(
                                src_arch,
                                *scope,
                                &req.name,
                                req.flag.as_deref(),
                                &req.evr,
                            )
                        });
                        if ev.satisfied {
                            any_satisfied = true;
                            for (dst_id, via_cap) in ev.providers {
                                if dst_id != src_id {
                                    let key = (src_id, dst_id, via_cap);
                                    if seen_edges.insert(key.clone()) {
                                        resolved.push(key);
                                    }
                                }
                            }
                        }
                    }
                    if !any_satisfied {
                        missing.push((src_id, cap_name, flag, req_evr));
                    }
                    continue;
                }
            }

            let mut matched = false;
            for scope in &scopes {
                let cands = lookup_matching(src_arch, *scope, &cap_name, flag_opt, &req_evr);
                if let Some(&best_id) = cands.first() {
                    matched = true;
                    if best_id != src_id {
                        let key = (src_id, best_id, cap_name.clone());
                        if seen_edges.insert(key.clone()) {
                            resolved.push(key);
                        }
                    }
                }
            }
            if !matched {
                missing.push((src_id, cap_name, flag, req_evr));
            }
        }
    }

    let tx = conn.transaction()?;
    tx.execute("DELETE FROM repo_resolved_deps", [])?;
    tx.execute("DELETE FROM repo_missing_deps", [])?;
    {
        let mut ins_res = tx.prepare_cached(
            "INSERT OR IGNORE INTO repo_resolved_deps (src_pkg_id, dst_pkg_id, via_cap) VALUES (?1, ?2, ?3)",
        )?;
        for (s, d, c) in &resolved {
            ins_res.execute(params![s, d, c])?;
        }
        let mut ins_mis = tx.prepare_cached(
            "INSERT OR IGNORE INTO repo_missing_deps (src_pkg_id, missing_cap, req_flag, req_evr) VALUES (?1, ?2, ?3, ?4)",
        )?;
        for (s, c, f, e) in &missing {
            ins_mis.execute(params![s, c, f, e])?;
        }
    }
    tx.commit()?;
    let _ = optimize_repocache_db(conn);
    Ok((resolved.len(), missing.len()))
}

pub(crate) fn arch_ok(a: &str, b: &str) -> bool {
    a == b || a == "noarch" || b == "noarch" || a.is_empty() || b.is_empty()
}

fn arch_rank(arch: &str) -> u8 {
    match arch {
        "noarch" => 0,
        "x86_64" => 1,
        "aarch64" => 2,
        "ppc64le" => 3,
        "s390x" => 4,
        "i686" => 5,
        "i386" => 6,
        _ => 7,
    }
}

fn parse_cap_entry(e: &BytesStart<'_>) -> Option<CapEntry> {
    let name = attr(e, b"name")?;
    if name.is_empty() || name.starts_with("rpmlib(") {
        return None;
    }
    let flag = attr(e, b"flags").filter(|f| !f.is_empty());
    let epoch = attr(e, b"epoch").unwrap_or_else(|| "0".to_string());
    let ver = attr(e, b"ver").unwrap_or_default();
    let rel = attr(e, b"rel").unwrap_or_default();
    let evr = if ver.is_empty() {
        String::new()
    } else {
        normalize_evr(&epoch, &ver, &rel)
    };
    Some(CapEntry { name, flag, evr })
}

fn attr(e: &BytesStart<'_>, key: &[u8]) -> Option<String> {
    for a in e.attributes().flatten() {
        if a.key.local_name().as_ref() == key {
            if let Ok(v) = a.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                return Some(v.into_owned());
            }
        }
    }
    None
}
