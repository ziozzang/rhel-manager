//! Immutable mirror snapshots, Base & Incremental (delta) packed `.zip` export,
//! and verified atomic air-gap `.zip` import for `rhel-mirror` and `rhel-server`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::fetch::write_atomic;

pub const PACK_SCHEMA_VERSION: u32 = 1;
pub const PACK_MANIFEST_ENTRY: &str = "PACK_MANIFEST.json";
pub const PACK_SIGNATURE_ENTRY: &str = "PACK_SIGNATURE.json";
pub const PACK_SHA256SUMS_ENTRY: &str = "SHA256SUMS";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDigest {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoSnapshotEntry {
    pub repo_id: String,
    #[serde(default)]
    pub upstream_repomd_sha256: String,
    #[serde(default)]
    pub repodata: BTreeMap<String, FileDigest>,
    #[serde(default)]
    pub packages: BTreeMap<String, FileDigest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MirrorSnapshotManifest {
    pub schema_version: u32,
    pub snapshot_id: String,
    pub created_at: u64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub parent_snapshot_id: Option<String>,
    #[serde(default)]
    pub sequence_number: u64,
    #[serde(default)]
    pub repos: BTreeMap<String, RepoSnapshotEntry>,
    #[serde(default)]
    pub keys: BTreeMap<String, FileDigest>,
    #[serde(default)]
    pub security_feeds: BTreeMap<String, FileDigest>,
    #[serde(default)]
    pub runtimes: BTreeMap<String, FileDigest>,
    pub total_unique_blobs: usize,
    pub total_blob_bytes: u64,
    #[serde(default)]
    pub canonical_state_sha256: String,
    #[serde(default)]
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotOptions {
    pub snapshot_id: Option<String>,
    pub label: String,
    pub repos: Vec<String>,
    pub include_keys: bool,
    pub include_security_feeds: bool,
    pub include_runtimes: bool,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            snapshot_id: None,
            label: String::new(),
            repos: Vec::new(),
            include_keys: true,
            include_security_feeds: false,
            include_runtimes: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackProgress {
    pub stage: String,
    pub current_item: String,
    pub done_items: usize,
    pub total_items: usize,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub kind: String, // "base" or "incremental"
    pub base_snapshot_id: Option<String>,
    pub target_snapshot_id: String,
    pub changed_repos: Vec<String>,
    pub unchanged_repos: Vec<String>,
    pub added_blobs_count: usize,
    pub added_blob_bytes: u64,
    pub skipped_existing_blobs_count: usize,
    pub saved_bytes: u64,
    pub changed_repodata_files: usize,
    pub changed_extra_files: usize,
    pub removed_repo_paths: usize,
    pub estimated_pack_bytes: u64,
}

fn default_repo_artifact_type() -> String {
    "repo_mirror".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackManifest {
    pub schema_version: u32,
    #[serde(default = "default_repo_artifact_type")]
    pub artifact_type: String,
    pub kind: String, // "base" or "incremental"
    pub pack_id: String,
    pub created_at: u64,
    pub base_snapshot_id: Option<String>,
    pub snapshot_id: String,
    pub sequence_number: u64,
    pub changed_repos: Vec<String>,
    pub included_blobs: BTreeMap<String, u64>, // sha256 -> size
    pub included_files: BTreeMap<String, FileDigest>, // zip entry path -> sha256 + size
    pub skipped_existing_blobs_count: usize,
    pub saved_bytes: u64,
    pub snapshot: MirrorSnapshotManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackSignature {
    pub algorithm: String,
    pub key_id: String,
    pub pubkey_hex: String,
    pub manifest_sha256: String,
    pub signature_hex: String,
    pub signed_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportReport {
    pub kind: String,
    pub pack_id: String,
    pub zip_path: String,
    pub zip_filename: String,
    pub zip_bytes: u64,
    pub zip_sha256: String,
    pub base_snapshot_id: Option<String>,
    pub snapshot_id: String,
    pub changed_repos: Vec<String>,
    pub included_blobs_count: usize,
    pub included_blob_bytes: u64,
    pub skipped_existing_blobs_count: usize,
    pub saved_bytes: u64,
    pub signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportOptions {
    pub allow_missing_parent: bool,
    pub prune_removed: bool,
    pub require_signature: bool,
    pub expected_pubkey_hex: Option<String>,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            allow_missing_parent: false,
            prune_removed: true,
            require_signature: false,
            expected_pubkey_hex: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportReport {
    pub kind: String,
    pub pack_id: String,
    pub snapshot_id: String,
    pub base_snapshot_id: Option<String>,
    pub imported_at: u64,
    pub signature_status: String,
    #[serde(default)]
    pub identity_verified: bool,
    #[serde(default)]
    pub canonical_state_sha256: String,
    pub blobs_added: usize,
    pub blobs_reused: usize,
    pub bytes_extracted: u64,
    pub repos_updated: Vec<String>,
    pub removed_files_pruned: usize,
    pub keys_updated: usize,
    pub security_feeds_updated: usize,
    pub runtimes_updated: usize,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn validate_safe_id(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 96 {
        bail!("invalid identifier length: {s:?}");
    }
    if s == "." || s == ".." || s.contains("..") {
        bail!("disallowed path segments in identifier: {s:?}");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("identifier contains disallowed characters: {s:?}");
    }
    Ok(s.to_string())
}

pub fn validate_safe_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        bail!("disallowed relative path: {rel:?}");
    }
    let mut out = PathBuf::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("disallowed path component in {rel:?}");
        }
        out.push(seg);
    }
    Ok(out)
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hash_file_sha256(path: &Path) -> Result<FileDigest> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size = size.saturating_add(n as u64);
    }
    Ok(FileDigest {
        sha256: hex::encode(hasher.finalize()),
        size,
    })
}

fn pool_blob_rel(sha: &str) -> String {
    let prefix = &sha[..2];
    format!("pool/sha256/{prefix}/{sha}.rpm")
}

fn pool_blob_path(mirror_root: &Path, sha: &str) -> PathBuf {
    mirror_root.join(pool_blob_rel(sha))
}

fn snapshots_dir(mirror_root: &Path) -> PathBuf {
    mirror_root.join("snapshots")
}

pub fn exports_dir(mirror_root: &Path) -> PathBuf {
    mirror_root.join("exports")
}

pub fn compute_canonical_state_sha256(snap: &MirrorSnapshotManifest) -> String {
    let mut h = Sha256::new();
    for (rid, repo) in &snap.repos {
        h.update(format!("repo:{rid}\n").as_bytes());
        for (rel, dig) in &repo.repodata {
            h.update(format!("repodata:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
        }
        for (rel, dig) in &repo.packages {
            h.update(format!("pkg:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
        }
    }
    for (rel, dig) in &snap.keys {
        h.update(format!("key:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
    }
    for (rel, dig) in &snap.security_feeds {
        h.update(format!("feed:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
    }
    for (rel, dig) in &snap.runtimes {
        h.update(format!("runtime:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
    }
    hex::encode(h.finalize())
}

pub fn list_snapshot_pins(mirror_root: &Path) -> BTreeMap<String, String> {
    let path = snapshots_dir(mirror_root).join("pins.json");
    fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn set_snapshot_pin(mirror_root: &Path, site_name: &str, snapshot_id: &str) -> Result<BTreeMap<String, String>> {
    let site = validate_safe_id(site_name)?;
    let sid = validate_safe_id(snapshot_id)?;
    let mut pins = list_snapshot_pins(mirror_root);
    pins.insert(site, sid);
    let dir = snapshots_dir(mirror_root);
    fs::create_dir_all(&dir)?;
    write_atomic(&dir.join("pins.json"), &serde_json::to_vec_pretty(&pins)?)?;
    Ok(pins)
}

fn verify_imported_mirror_identity(
    mirror_root: &Path,
    expected: &MirrorSnapshotManifest,
) -> Result<String> {
    let mut h = Sha256::new();
    for (rid, repo) in &expected.repos {
        let rdir = mirror_root.join("repos").join(rid);
        h.update(format!("repo:{rid}\n").as_bytes());
        for rel in repo.repodata.keys() {
            let dig = hash_file_sha256(&rdir.join("repodata").join(rel))?;
            h.update(format!("repodata:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
        }
        for (rel, exp_dig) in &repo.packages {
            let p = rdir.join(rel);
            let md = fs::metadata(&p)
                .with_context(|| format!("missing imported rpm {}", p.display()))?;
            if md.len() != exp_dig.size {
                bail!(
                    "imported rpm size mismatch for {}/{}: expected {}, got {}",
                    rid,
                    rel,
                    exp_dig.size,
                    md.len()
                );
            }
            // Every RPM was hard-linked/copied from verified CAS pool blob `exp_dig.sha256`.
            let cas = pool_blob_path(mirror_root, &exp_dig.sha256);
            if !cas.is_file() {
                bail!("missing verified CAS blob {} for {}/{}", exp_dig.sha256, rid, rel);
            }
            h.update(format!("pkg:{rel}:{}:{}\n", exp_dig.sha256, md.len()).as_bytes());
        }
    }
    for rel in expected.keys.keys() {
        let dig = hash_file_sha256(&mirror_root.join("keys").join(rel))?;
        h.update(format!("key:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
    }
    for rel in expected.security_feeds.keys() {
        let dig = hash_file_sha256(&mirror_root.join("security-feeds").join(rel))?;
        h.update(format!("feed:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
    }
    for rel in expected.runtimes.keys() {
        let dig = hash_file_sha256(&mirror_root.join("runtimes").join(rel))?;
        h.update(format!("runtime:{rel}:{}:{}\n", dig.sha256, dig.size).as_bytes());
    }
    let actual = hex::encode(h.finalize());
    let expected_sha = if expected.canonical_state_sha256.is_empty() {
        compute_canonical_state_sha256(expected)
    } else {
        expected.canonical_state_sha256.clone()
    };
    if !actual.eq_ignore_ascii_case(&expected_sha) {
        bail!(
            "imported mirror canonical state SHA-256 mismatch: expected {expected_sha}, got {actual}"
        );
    }
    Ok(actual)
}

pub fn list_snapshots(mirror_root: &Path) -> Result<Vec<MirrorSnapshotManifest>> {
    let dir = snapshots_dir(mirror_root);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") || name == "import-history.json" || name == "pins.json" {
            continue;
        }
        if let Ok(raw) = fs::read(entry.path()) {
            if let Ok(snap) = serde_json::from_slice::<MirrorSnapshotManifest>(&raw) {
                out.push(snap);
            }
        }
    }
    out.sort_by(|a, b| {
        b.sequence_number
            .cmp(&a.sequence_number)
            .then_with(|| b.created_at.cmp(&a.created_at))
            .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
    });
    Ok(out)
}

pub fn delete_snapshot(mirror_root: &Path, snapshot_id: &str, force: bool) -> Result<bool> {
    let id = validate_safe_id(snapshot_id)?;
    let mut pins = list_snapshot_pins(mirror_root);
    let pinned_sites: Vec<String> = pins
        .iter()
        .filter(|(_, sid)| sid.as_str() == id)
        .map(|(site, _)| site.clone())
        .collect();
    if !pinned_sites.is_empty() && !force {
        bail!(
            "snapshot '{id}' is pinned by site(s) [{}]; unpin or pass force=true to delete",
            pinned_sites.join(", ")
        );
    }
    let path = snapshots_dir(mirror_root).join(format!("{id}.json"));
    if !path.is_file() {
        return Ok(false);
    }
    fs::remove_file(&path).with_context(|| format!("remove snapshot {}", path.display()))?;
    if !pinned_sites.is_empty() {
        for site in pinned_sites {
            pins.remove(&site);
        }
        let pins_path = snapshots_dir(mirror_root).join("pins.json");
        let bytes = serde_json::to_vec_pretty(&pins)?;
        let _ = write_atomic(&pins_path, &bytes);
    }
    Ok(true)
}

pub fn delete_export_pack(mirror_root: &Path, filename: &str) -> Result<Option<u64>> {
    if !filename.ends_with(".zip") {
        bail!("only .zip export files can be deleted");
    }
    let stem = filename.trim_end_matches(".zip");
    validate_safe_id(stem)?;
    let path = exports_dir(mirror_root).join(filename);
    if !path.is_file() {
        return Ok(None);
    }
    let sz = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    fs::remove_file(&path).with_context(|| format!("remove export {}", path.display()))?;
    Ok(Some(sz))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalMirrorRepoInfo {
    pub repo_id: String,
    pub path: String,
    pub rpm_count: usize,
    pub total_bytes: u64,
    pub published_at: String,
    pub upstream_repomd_sha256: String,
    pub has_repodata: bool,
}

pub fn list_local_mirror_repos(mirror_root: &Path) -> Vec<LocalMirrorRepoInfo> {
    let repos_dir = mirror_root.join("repos");
    if !repos_dir.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&repos_dir) {
        for ent in entries.flatten() {
            let repo_id = ent.file_name().to_string_lossy().into_owned();
            if repo_id.starts_with('.') || validate_safe_id(&repo_id).is_err() {
                continue;
            }
            let rpath = ent.path();
            if !rpath.is_dir() {
                continue;
            }
            let has_repodata = rpath.join("repodata/repomd.xml").is_file();
            let state_dir = mirror_root.join("state");
            let pub_path = state_dir.join(format!("{repo_id}.published.json"));
            let rep_path = state_dir.join(format!("{repo_id}.report.json"));
            let ver_path = state_dir.join(format!("{repo_id}.verified.json"));

            let mut rpm_count = 0usize;
            let mut total_bytes = 0u64;
            let mut published_at = String::new();
            let mut upstream_repomd_sha256 = String::new();

            if let Ok(raw) = fs::read(&ver_path) {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    if let Some(files_obj) = v.get("files").and_then(|f| f.as_object()) {
                        rpm_count = files_obj.len();
                    }
                }
            }
            if let Ok(raw) = fs::read(&pub_path) {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    if rpm_count == 0 {
                        if let Some(files) = v.get("files").and_then(|f| f.as_array()) {
                            rpm_count = files.len();
                        }
                    }
                    upstream_repomd_sha256 = v
                        .get("upstream_repomd_sha256")
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string();
                    published_at = v
                        .get("published_at")
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string();
                }
            }
            if let Ok(raw) = fs::read(&rep_path) {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    if published_at.is_empty() {
                        published_at = v
                            .get("finished_at")
                            .and_then(|s| s.as_str())
                            .unwrap_or("")
                            .to_string();
                    }
                    if rpm_count == 0 {
                        rpm_count = v
                            .get("selected_packages")
                            .and_then(|n| n.as_u64())
                            .unwrap_or(0) as usize;
                    }
                    if total_bytes == 0 {
                        total_bytes = v
                            .get("selected_bytes")
                            .and_then(|n| n.as_u64())
                            .unwrap_or(0);
                    }
                }
            }

            out.push(LocalMirrorRepoInfo {
                repo_id,
                path: rpath.display().to_string(),
                rpm_count,
                total_bytes,
                published_at,
                upstream_repomd_sha256,
                has_repodata,
            });
        }
    }
    out.sort_by(|a, b| a.repo_id.cmp(&b.repo_id));
    out
}

pub fn delete_local_mirror_repo(mirror_root: &Path, repo_id: &str) -> Result<bool> {
    let id = validate_safe_id(repo_id)?;
    let rpath = mirror_root.join("repos").join(&id);
    let existed = rpath.exists();
    if rpath.is_dir() {
        fs::remove_dir_all(&rpath)
            .with_context(|| format!("remove local mirror repo {}", rpath.display()))?;
    }
    let state_dir = mirror_root.join("state");
    for suffix in ["published.json", "report.json", "verified.json", "packages.txt"] {
        let p = state_dir.join(format!("{id}.{suffix}"));
        if p.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
    Ok(existed)
}

pub fn load_snapshot(mirror_root: &Path, snapshot_id: &str) -> Result<MirrorSnapshotManifest> {
    let id = validate_safe_id(snapshot_id)?;
    let path = snapshots_dir(mirror_root).join(format!("{id}.json"));
    let raw = fs::read(&path).with_context(|| format!("read snapshot {}", path.display()))?;
    let snap: MirrorSnapshotManifest =
        serde_json::from_slice(&raw).with_context(|| format!("parse snapshot {id}"))?;
    Ok(snap)
}

pub fn list_import_history(mirror_root: &Path) -> Vec<ImportReport> {
    let path = snapshots_dir(mirror_root).join("import-history.json");
    fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<ImportReport>>(&b).ok())
        .unwrap_or_default()
}

fn append_import_history(mirror_root: &Path, report: &ImportReport) -> Result<()> {
    let dir = snapshots_dir(mirror_root);
    fs::create_dir_all(&dir)?;
    let path = dir.join("import-history.json");
    let mut list = list_import_history(mirror_root);
    list.insert(0, report.clone());
    list.truncate(200);
    let bytes = serde_json::to_vec_pretty(&list)?;
    write_atomic(&path, &bytes)
}

fn collect_tree_digests(root: &Path, rel_prefix: &str) -> Result<BTreeMap<String, FileDigest>> {
    let mut out = BTreeMap::new();
    if !root.is_dir() {
        return Ok(out);
    }
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, sub)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)?.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || fname.ends_with(".part") || fname.ends_with(".tmp") {
                continue;
            }
            let p = ent.path();
            let rel = if sub.is_empty() {
                fname.clone()
            } else {
                format!("{sub}/{fname}")
            };
            let md = fs::symlink_metadata(&p)?;
            if md.is_dir() {
                stack.push((p, rel));
            } else if md.is_file() {
                let key = if rel_prefix.is_empty() {
                    rel
                } else {
                    format!("{rel_prefix}/{rel}")
                };
                out.insert(key, hash_file_sha256(&p)?);
            }
        }
    }
    Ok(out)
}

fn read_repo_packages_from_state(
    mirror_root: &Path,
    repo_id: &str,
    repo_dir: &Path,
) -> Result<BTreeMap<String, FileDigest>> {
    let pkg_list_path = mirror_root
        .join("state")
        .join(format!("{repo_id}.packages.txt"));
    if pkg_list_path.is_file() {
        let text = fs::read_to_string(&pkg_list_path)?;
        let mut map = BTreeMap::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            // Format: `sha256:<hex>  <size>  <rel_path>`
            let mut parts = trimmed.split_whitespace();
            let Some(algo_sha) = parts.next() else {
                continue;
            };
            let Some(size_str) = parts.next() else {
                continue;
            };
            let Some(rel) = parts.next() else {
                continue;
            };
            let sha = algo_sha.strip_prefix("sha256:").unwrap_or(algo_sha);
            if !is_valid_sha256(sha) {
                continue;
            }
            let Ok(size) = size_str.parse::<u64>() else {
                continue;
            };
            let rel_clean = rel.trim_start_matches("./");
            if validate_safe_rel_path(rel_clean).is_err() {
                continue;
            }
            // Verify either CAS blob or repo file exists before including in snapshot
            if pool_blob_path(mirror_root, sha).is_file() || repo_dir.join(rel_clean).is_file() {
                map.insert(
                    rel_clean.to_string(),
                    FileDigest {
                        sha256: sha.to_ascii_lowercase(),
                        size,
                    },
                );
            }
        }
        if !map.is_empty() {
            return Ok(map);
        }
    }

    // Fallback: walk repo directory for `.rpm` files and hash directly.
    let mut out = BTreeMap::new();
    let mut stack = vec![(repo_dir.to_path_buf(), String::new())];
    while let Some((dir, sub)) = stack.pop() {
        for ent in fs::read_dir(&dir)?.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if fname == "repodata" || fname.starts_with('.') || fname.ends_with(".part") {
                continue;
            }
            let p = ent.path();
            let rel = if sub.is_empty() {
                fname.clone()
            } else {
                format!("{sub}/{fname}")
            };
            if p.is_dir() {
                stack.push((p, rel));
            } else if p.is_file() && fname.ends_with(".rpm") {
                let dig = hash_file_sha256(&p)?;
                out.insert(rel, dig);
            }
        }
    }
    Ok(out)
}

fn read_published_repomd_sha(mirror_root: &Path, repo_id: &str) -> String {
    let p = mirror_root
        .join("state")
        .join(format!("{repo_id}.published.json"));
    fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| {
            v.get("upstream_repomd_sha256")
                .and_then(|s| s.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

/// Captures an immutable snapshot manifest of the current mirror state under `<mirror_root>/snapshots/`.
pub fn create_snapshot(
    mirror_root: &Path,
    opts: &SnapshotOptions,
) -> Result<MirrorSnapshotManifest> {
    create_snapshot_with_progress(mirror_root, opts, None)
}

/// Builds an in-memory snapshot manifest of the current mirror state without writing to disk.
pub fn build_live_snapshot_manifest(
    mirror_root: &Path,
    opts: &SnapshotOptions,
    progress: Option<&dyn Fn(PackProgress)>,
) -> Result<MirrorSnapshotManifest> {
    let existing = list_snapshots(mirror_root)?;
    let (parent_snapshot_id, next_seq) = match existing.first() {
        Some(prev) => (Some(prev.snapshot_id.clone()), prev.sequence_number + 1),
        None => (None, 1),
    };

    let now = unix_now();
    let snapshot_id = match &opts.snapshot_id {
        Some(custom) if !custom.trim().is_empty() => validate_safe_id(custom)?,
        _ => {
            let stamp = jiff::Timestamp::now()
                .strftime("%Y%m%d-%H%M%S")
                .to_string();
            format!("snap-{stamp}-s{next_seq:03}")
        }
    };

    let repos_root = mirror_root.join("repos");
    let mut selected_repos: Vec<String> = if opts.repos.is_empty() {
        let mut discovered = Vec::new();
        if repos_root.is_dir() {
            for ent in fs::read_dir(&repos_root)?.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if ent.path().join("repodata/repomd.xml").is_file()
                    && validate_safe_id(&name).is_ok()
                {
                    discovered.push(name);
                }
            }
        }
        discovered.sort();
        discovered
    } else {
        let mut cleaned = Vec::new();
        for r in &opts.repos {
            let id = validate_safe_id(r)?;
            if !repos_root.join(&id).join("repodata/repomd.xml").is_file() {
                bail!("repository {id} has no repodata/repomd.xml under {}", repos_root.display());
            }
            cleaned.push(id);
        }
        cleaned.sort();
        cleaned.dedup();
        cleaned
    };
    selected_repos.sort();

    let mut repos_map = BTreeMap::new();
    let mut unique_blobs: BTreeMap<String, u64> = BTreeMap::new();
    let total_repos = selected_repos.len();

    for (idx, repo_id) in selected_repos.into_iter().enumerate() {
        if let Some(cb) = progress {
            let pct = (idx * 85).checked_div(total_repos).unwrap_or(50).min(85) as u8;
            cb(PackProgress {
                stage: "scanning_repos".to_string(),
                current_item: repo_id.clone(),
                done_items: idx,
                total_items: total_repos,
                done_bytes: 0,
                total_bytes: 0,
                percent: pct,
            });
        }
        let repo_dir = repos_root.join(&repo_id);
        let repodata_dir = repo_dir.join("repodata");
        let repodata = collect_tree_digests(&repodata_dir, "")?;
        let packages = read_repo_packages_from_state(mirror_root, &repo_id, &repo_dir)?;
        for dig in packages.values() {
            unique_blobs.entry(dig.sha256.clone()).or_insert(dig.size);
        }
        let upstream_repomd_sha256 = read_published_repomd_sha(mirror_root, &repo_id);
        repos_map.insert(
            repo_id.clone(),
            RepoSnapshotEntry {
                repo_id,
                upstream_repomd_sha256,
                repodata,
                packages,
            },
        );
    }
    if let Some(cb) = progress {
        cb(PackProgress {
            stage: "finalizing_manifest".to_string(),
            current_item: "keys/feeds/runtimes".to_string(),
            done_items: total_repos,
            total_items: total_repos,
            done_bytes: 0,
            total_bytes: 0,
            percent: 90,
        });
    }

    let keys = if opts.include_keys {
        collect_tree_digests(&mirror_root.join("keys"), "")?
    } else {
        BTreeMap::new()
    };
    let security_feeds = if opts.include_security_feeds {
        collect_tree_digests(&mirror_root.join("security-feeds"), "")?
    } else {
        BTreeMap::new()
    };
    let runtimes = if opts.include_runtimes {
        collect_tree_digests(&mirror_root.join("runtimes"), "")?
    } else {
        BTreeMap::new()
    };

    let total_unique_blobs = unique_blobs.len();
    let total_blob_bytes: u64 = unique_blobs.values().copied().sum();

    let mut manifest = MirrorSnapshotManifest {
        schema_version: PACK_SCHEMA_VERSION,
        snapshot_id,
        created_at: now,
        label: opts.label.trim().to_string(),
        parent_snapshot_id,
        sequence_number: next_seq,
        repos: repos_map,
        keys,
        security_feeds,
        runtimes,
        total_unique_blobs,
        total_blob_bytes,
        canonical_state_sha256: String::new(),
        manifest_sha256: String::new(),
    };
    manifest.canonical_state_sha256 = compute_canonical_state_sha256(&manifest);
    let canonical = serde_json::to_vec(&manifest)?;
    manifest.manifest_sha256 = hex::encode(Sha256::digest(&canonical));
    Ok(manifest)
}

/// Persists a computed snapshot manifest under `<mirror_root>/snapshots/<id>.json`.
pub fn save_snapshot_manifest(
    mirror_root: &Path,
    manifest: &MirrorSnapshotManifest,
) -> Result<PathBuf> {
    let dir = snapshots_dir(mirror_root);
    fs::create_dir_all(&dir)?;
    let out_path = dir.join(format!("{}.json", manifest.snapshot_id));
    write_atomic(&out_path, &serde_json::to_vec_pretty(manifest)?)?;
    Ok(out_path)
}

/// Captures an immutable snapshot manifest with optional live progress reporting.
pub fn create_snapshot_with_progress(
    mirror_root: &Path,
    opts: &SnapshotOptions,
    progress: Option<&dyn Fn(PackProgress)>,
) -> Result<MirrorSnapshotManifest> {
    let manifest = build_live_snapshot_manifest(mirror_root, opts, progress)?;
    save_snapshot_manifest(mirror_root, &manifest)?;
    Ok(manifest)
}

fn collect_snapshot_blobs(snap: &MirrorSnapshotManifest) -> BTreeMap<String, u64> {
    let mut blobs = BTreeMap::new();
    for repo in snap.repos.values() {
        for dig in repo.packages.values() {
            blobs.entry(dig.sha256.clone()).or_insert(dig.size);
        }
    }
    blobs
}

/// Computes exact Base or Incremental delta statistics between two snapshot manifests.
pub fn diff_manifests(
    base: Option<&MirrorSnapshotManifest>,
    target: &MirrorSnapshotManifest,
) -> SnapshotDiff {
    let base_blobs = base.map(collect_snapshot_blobs).unwrap_or_default();
    let target_blobs = collect_snapshot_blobs(target);

    let mut added_blobs_count = 0usize;
    let mut added_blob_bytes = 0u64;
    let mut skipped_existing_blobs_count = 0usize;
    let mut saved_bytes = 0u64;

    for (sha, size) in &target_blobs {
        if base_blobs.contains_key(sha) {
            skipped_existing_blobs_count += 1;
            saved_bytes = saved_bytes.saturating_add(*size);
        } else {
            added_blobs_count += 1;
            added_blob_bytes = added_blob_bytes.saturating_add(*size);
        }
    }

    let mut changed_repos = Vec::new();
    let mut unchanged_repos = Vec::new();
    let mut changed_repodata_files = 0usize;
    let mut repodata_bytes = 0u64;
    let mut removed_repo_paths = 0usize;

    for (rid, trepo) in &target.repos {
        let brepo = base.and_then(|b| b.repos.get(rid));
        let repo_changed = match brepo {
            None => true,
            Some(br) => br.repodata != trepo.repodata || br.packages != trepo.packages,
        };
        if repo_changed {
            changed_repos.push(rid.clone());
            changed_repodata_files += trepo.repodata.len();
            repodata_bytes = repodata_bytes
                .saturating_add(trepo.repodata.values().map(|d| d.size).sum::<u64>());
            if let Some(br) = brepo {
                for old_rel in br.packages.keys() {
                    if !trepo.packages.contains_key(old_rel) {
                        removed_repo_paths += 1;
                    }
                }
            }
        } else {
            unchanged_repos.push(rid.clone());
        }
    }

    let mut changed_extra_files = 0usize;
    let mut extra_bytes = 0u64;
    let diff_extra = |target_map: &BTreeMap<String, FileDigest>,
                      base_map: Option<&BTreeMap<String, FileDigest>>,
                      cnt: &mut usize,
                      bytes: &mut u64| {
        for (k, dig) in target_map {
            let same = base_map
                .and_then(|m| m.get(k))
                .is_some_and(|bd| bd.sha256 == dig.sha256);
            if !same {
                *cnt += 1;
                *bytes = bytes.saturating_add(dig.size);
            }
        }
    };
    diff_extra(
        &target.keys,
        base.map(|b| &b.keys),
        &mut changed_extra_files,
        &mut extra_bytes,
    );
    diff_extra(
        &target.security_feeds,
        base.map(|b| &b.security_feeds),
        &mut changed_extra_files,
        &mut extra_bytes,
    );
    diff_extra(
        &target.runtimes,
        base.map(|b| &b.runtimes),
        &mut changed_extra_files,
        &mut extra_bytes,
    );

    SnapshotDiff {
        kind: if base.is_some() {
            "incremental".to_string()
        } else {
            "base".to_string()
        },
        base_snapshot_id: base.map(|b| b.snapshot_id.clone()),
        target_snapshot_id: target.snapshot_id.clone(),
        changed_repos,
        unchanged_repos,
        added_blobs_count,
        added_blob_bytes,
        skipped_existing_blobs_count,
        saved_bytes,
        changed_repodata_files,
        changed_extra_files,
        removed_repo_paths,
        estimated_pack_bytes: added_blob_bytes
            .saturating_add(repodata_bytes)
            .saturating_add(extra_bytes),
    }
}

/// Builds SnapshotOptions inheriting repo/extra scope from a base snapshot (or defaults for Base).
pub fn snapshot_options_from_base(
    base: Option<&MirrorSnapshotManifest>,
    label: String,
    repos_override: Vec<String>,
) -> SnapshotOptions {
    if let Some(b) = base {
        let repos = if !repos_override.is_empty() {
            repos_override
        } else {
            b.repos.keys().cloned().collect()
        };
        SnapshotOptions {
            snapshot_id: None,
            label,
            repos,
            include_keys: !b.keys.is_empty(),
            include_security_feeds: !b.security_feeds.is_empty(),
            include_runtimes: !b.runtimes.is_empty(),
        }
    } else {
        SnapshotOptions {
            snapshot_id: None,
            label,
            repos: repos_override,
            include_keys: true,
            include_security_feeds: false,
            include_runtimes: false,
        }
    }
}

/// Computes exact Base or Incremental delta against the LIVE current mirror state without saving a snapshot.
pub fn diff_against_live(
    mirror_root: &Path,
    from_snapshot_id: Option<&str>,
    repos_override: Vec<String>,
) -> Result<SnapshotDiff> {
    let base = match from_snapshot_id {
        Some(id) if !id.trim().is_empty() => Some(load_snapshot(mirror_root, id)?),
        _ => None,
    };
    let opts = snapshot_options_from_base(base.as_ref(), String::new(), repos_override);
    let mut live = build_live_snapshot_manifest(mirror_root, &opts, None)?;
    live.snapshot_id = "LIVE".to_string();
    Ok(diff_manifests(base.as_ref(), &live))
}

/// Computes exact Base or Incremental delta statistics between two snapshots without writing a ZIP.
pub fn diff_snapshots(
    mirror_root: &Path,
    from_snapshot_id: Option<&str>,
    to_snapshot_id: &str,
) -> Result<SnapshotDiff> {
    let target = load_snapshot(mirror_root, to_snapshot_id)?;
    let base = match from_snapshot_id {
        Some(id) if !id.trim().is_empty() => Some(load_snapshot(mirror_root, id)?),
        _ => None,
    };
    Ok(diff_manifests(base.as_ref(), &target))
}

fn locate_source_blob(
    mirror_root: &Path,
    sha: &str,
    target: &MirrorSnapshotManifest,
) -> Option<PathBuf> {
    let cas = pool_blob_path(mirror_root, sha);
    if cas.is_file() {
        return Some(cas);
    }
    for (rid, repo) in &target.repos {
        for (rel, dig) in &repo.packages {
            if dig.sha256 == sha {
                let p = mirror_root.join("repos").join(rid).join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn write_zip_file_stream(
    zw: &mut ZipWriter<File>,
    entry_name: &str,
    src_path: &Path,
    compress: bool,
) -> Result<FileDigest> {
    let method = if compress {
        CompressionMethod::Deflated
    } else {
        CompressionMethod::Stored
    };
    let opts = SimpleFileOptions::default()
        .compression_method(method)
        .large_file(true);
    zw.start_file(entry_name, opts)?;
    let mut f = File::open(src_path).with_context(|| format!("open {}", src_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        zw.write_all(&buf[..n])?;
        size = size.saturating_add(n as u64);
    }
    Ok(FileDigest {
        sha256: hex::encode(hasher.finalize()),
        size,
    })
}

/// Exports either a Base (`from_snapshot_id = None`) or Incremental (`from_snapshot_id = Some(...)`)
/// packed `.zip` archive ready for air-gap file transfer.
pub fn export_pack_zip<F>(
    mirror_root: &Path,
    from_snapshot_id: Option<&str>,
    to_snapshot_id: &str,
    out_zip_path: &Path,
    signer: Option<F>,
) -> Result<ExportReport>
where
    F: FnOnce(&[u8]) -> Result<PackSignature>,
{
    export_pack_zip_with_progress(
        mirror_root,
        from_snapshot_id,
        to_snapshot_id,
        out_zip_path,
        signer,
        None,
    )
}

/// Exports Base/Incremental packed `.zip` archive with live progress reporting.
pub fn export_pack_zip_with_progress<F>(
    mirror_root: &Path,
    from_snapshot_id: Option<&str>,
    to_snapshot_id: &str,
    out_zip_path: &Path,
    signer: Option<F>,
    progress: Option<&dyn Fn(PackProgress)>,
) -> Result<ExportReport>
where
    F: FnOnce(&[u8]) -> Result<PackSignature>,
{
    let target = load_snapshot(mirror_root, to_snapshot_id)?;
    let base = match from_snapshot_id {
        Some(id) if !id.trim().is_empty() => Some(load_snapshot(mirror_root, id)?),
        _ => None,
    };

    let base_blobs = base
        .as_ref()
        .map(collect_snapshot_blobs)
        .unwrap_or_default();
    let target_blobs = collect_snapshot_blobs(&target);

    let mut blobs_to_pack: BTreeMap<String, u64> = BTreeMap::new();
    let mut skipped_existing_blobs_count = 0usize;
    let mut saved_bytes = 0u64;
    for (sha, size) in &target_blobs {
        if base_blobs.contains_key(sha) {
            skipped_existing_blobs_count += 1;
            saved_bytes = saved_bytes.saturating_add(*size);
        } else {
            blobs_to_pack.insert(sha.clone(), *size);
        }
    }

    let mut changed_repos = Vec::new();
    for (rid, trepo) in &target.repos {
        let brepo = base.as_ref().and_then(|b| b.repos.get(rid));
        let changed = match brepo {
            None => true,
            Some(br) => br.repodata != trepo.repodata || br.packages != trepo.packages,
        };
        if changed {
            changed_repos.push(rid.clone());
        }
    }

    if let Some(parent) = out_zip_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = out_zip_path.with_extension("zip.part");
    let file = File::create(&tmp_path).with_context(|| format!("create {}", tmp_path.display()))?;
    let mut zw = ZipWriter::new(file);

    let mut included_blobs: BTreeMap<String, u64> = BTreeMap::new();
    let mut included_files: BTreeMap<String, FileDigest> = BTreeMap::new();

    // 1. Pack new CAS RPM blobs (Stored — RPMs are already compressed).
    let total_blobs = blobs_to_pack.len();
    let total_blob_bytes: u64 = blobs_to_pack.values().copied().sum();
    let mut done_blob_bytes = 0u64;
    if let Some(cb) = progress {
        cb(PackProgress {
            stage: "packing_blobs".to_string(),
            current_item: format!("RPM 블롭 {total_blobs}개 패킹 시작"),
            done_items: 0,
            total_items: total_blobs,
            done_bytes: 0,
            total_bytes: total_blob_bytes,
            percent: 5,
        });
    }
    for (idx, (sha, expected_size)) in blobs_to_pack.iter().enumerate() {
        let src = locate_source_blob(mirror_root, sha, &target)
            .ok_or_else(|| anyhow!("missing source RPM blob sha256={sha} in mirror"))?;
        let entry = pool_blob_rel(sha);
        let dig = write_zip_file_stream(&mut zw, &entry, &src, false)?;
        if dig.sha256 != *sha {
            let _ = fs::remove_file(&tmp_path);
            bail!(
                "source blob integrity mismatch for {}: expected {}, got {}",
                src.display(),
                sha,
                dig.sha256
            );
        }
        let sz = dig.size.max(*expected_size);
        done_blob_bytes = done_blob_bytes.saturating_add(sz);
        included_blobs.insert(sha.clone(), sz);
        included_files.insert(entry, dig);
        if let Some(cb) = progress {
            let pct = done_blob_bytes
                .saturating_mul(80)
                .checked_div(total_blob_bytes)
                .map(|v| (5 + v) as u8)
                .or_else(|| {
                    ((idx + 1) * 80)
                        .checked_div(total_blobs)
                        .map(|v| (5 + v) as u8)
                })
                .unwrap_or(85);
            cb(PackProgress {
                stage: "packing_blobs".to_string(),
                current_item: src
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| sha[..12.min(sha.len())].to_string()),
                done_items: idx + 1,
                total_items: total_blobs,
                done_bytes: done_blob_bytes,
                total_bytes: total_blob_bytes,
                percent: pct.min(85),
            });
        }
    }

    // 2. Pack repodata for all changed repositories.
    if let Some(cb) = progress {
        cb(PackProgress {
            stage: "packing_metadata".to_string(),
            current_item: format!("변경 리포 {}개 메타데이터 패킹", changed_repos.len()),
            done_items: total_blobs,
            total_items: total_blobs,
            done_bytes: done_blob_bytes,
            total_bytes: total_blob_bytes,
            percent: 88,
        });
    }
    for rid in &changed_repos {
        if let Some(trepo) = target.repos.get(rid) {
            for rel in trepo.repodata.keys() {
                let src = mirror_root.join("repos").join(rid).join("repodata").join(rel);
                if !src.is_file() {
                    let _ = fs::remove_file(&tmp_path);
                    bail!("missing repodata file {}", src.display());
                }
                let entry = format!("repos/{rid}/repodata/{rel}");
                let compress = !(rel.ends_with(".gz") || rel.ends_with(".zst") || rel.ends_with(".xz"));
                let dig = write_zip_file_stream(&mut zw, &entry, &src, compress)?;
                included_files.insert(entry, dig);
            }
        }
    }

    // 3. Pack changed keys, security-feeds, runtimes.
    let mut pack_extra = |subdir: &str,
                          target_map: &BTreeMap<String, FileDigest>,
                          base_map: Option<&BTreeMap<String, FileDigest>>|
     -> Result<()> {
        for (rel, exp) in target_map {
            let same = base_map
                .and_then(|m| m.get(rel))
                .is_some_and(|bd| bd.sha256 == exp.sha256);
            if same {
                continue;
            }
            let src = mirror_root.join(subdir).join(rel);
            if !src.is_file() {
                bail!("missing file {}", src.display());
            }
            let entry = format!("{subdir}/{rel}");
            let compress = !(rel.ends_with(".gz")
                || rel.ends_with(".zst")
                || rel.ends_with(".xz")
                || rel.ends_with(".zip")
                || rel.ends_with(".tar.gz"));
            let dig = write_zip_file_stream(&mut zw, &entry, &src, compress)?;
            included_files.insert(entry, dig);
        }
        Ok(())
    };
    pack_extra("keys", &target.keys, base.as_ref().map(|b| &b.keys))?;
    pack_extra(
        "security-feeds",
        &target.security_feeds,
        base.as_ref().map(|b| &b.security_feeds),
    )?;
    pack_extra(
        "runtimes",
        &target.runtimes,
        base.as_ref().map(|b| &b.runtimes),
    )?;

    let kind = if base.is_some() {
        "incremental".to_string()
    } else {
        "base".to_string()
    };
    let pack_id = match &base {
        Some(b) => format!("delta-{}-to-{}", b.snapshot_id, target.snapshot_id),
        None => format!("base-{}", target.snapshot_id),
    };

    let manifest = PackManifest {
        schema_version: PACK_SCHEMA_VERSION,
        artifact_type: "repo_mirror".to_string(),
        kind: kind.clone(),
        pack_id: pack_id.clone(),
        created_at: unix_now(),
        base_snapshot_id: base.as_ref().map(|b| b.snapshot_id.clone()),
        snapshot_id: target.snapshot_id.clone(),
        sequence_number: target.sequence_number,
        changed_repos: changed_repos.clone(),
        included_blobs: included_blobs.clone(),
        included_files: included_files.clone(),
        skipped_existing_blobs_count,
        saved_bytes,
        snapshot: target.clone(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    let text_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .large_file(true);
    zw.start_file(PACK_MANIFEST_ENTRY, text_opts)?;
    zw.write_all(&manifest_bytes)?;

    let mut sums = String::new();
    for (path, dig) in &included_files {
        sums.push_str(&format!("{}  {}\n", dig.sha256, path));
    }
    zw.start_file(PACK_SHA256SUMS_ENTRY, text_opts)?;
    zw.write_all(sums.as_bytes())?;

    let mut signed = false;
    if let Some(sign_fn) = signer {
        let sig = sign_fn(&manifest_bytes)?;
        let sig_bytes = serde_json::to_vec_pretty(&sig)?;
        zw.start_file(PACK_SIGNATURE_ENTRY, text_opts)?;
        zw.write_all(&sig_bytes)?;
        signed = true;
    }

    let finished = zw.finish()?;
    finished.sync_all()?;
    drop(finished);
    fs::rename(&tmp_path, out_zip_path)?;

    let zip_dig = hash_file_sha256(out_zip_path)?;
    let included_blob_bytes: u64 = included_blobs.values().copied().sum();
    let zip_filename = out_zip_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    Ok(ExportReport {
        kind,
        pack_id,
        zip_path: out_zip_path.display().to_string(),
        zip_filename,
        zip_bytes: zip_dig.size,
        zip_sha256: zip_dig.sha256,
        base_snapshot_id: base.map(|b| b.snapshot_id),
        snapshot_id: target.snapshot_id,
        changed_repos,
        included_blobs_count: included_blobs.len(),
        included_blob_bytes,
        skipped_existing_blobs_count,
        saved_bytes,
        signed,
    })
}

fn link_or_copy(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if dst.exists() {
        let _ = fs::remove_file(dst);
    }
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    fs::copy(src, dst)?;
    Ok(())
}

fn extract_verified_entry<R: Read>(
    reader: &mut R,
    dst_path: &Path,
    expected_sha256: &str,
) -> Result<u64> {
    if let Some(parent) = dst_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dst_path.with_extension("import.part");
    let mut out = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        size = size.saturating_add(n as u64);
    }
    out.sync_all()?;
    drop(out);
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(&tmp);
        bail!(
            "SHA-256 verification failed for {}: expected {}, got {}",
            dst_path.display(),
            expected_sha256,
            actual
        );
    }
    fs::rename(&tmp, dst_path)?;
    Ok(size)
}

/// Imports a Base or Incremental packed `.zip` bundle into `<mirror_root>` with full SHA-256
/// verification, optional Ed25519 signature check, incremental continuity validation, and atomic swap.
pub fn import_pack_zip<V>(
    mirror_root: &Path,
    zip_path: &Path,
    opts: &ImportOptions,
    verifier: Option<V>,
) -> Result<ImportReport>
where
    V: FnOnce(&[u8], &PackSignature) -> Result<()>,
{
    import_pack_zip_with_progress(mirror_root, zip_path, opts, verifier, None)
}

/// Imports a Base or Incremental packed `.zip` bundle with live progress reporting.
pub fn import_pack_zip_with_progress<V>(
    mirror_root: &Path,
    zip_path: &Path,
    opts: &ImportOptions,
    verifier: Option<V>,
    progress: Option<&dyn Fn(PackProgress)>,
) -> Result<ImportReport>
where
    V: FnOnce(&[u8], &PackSignature) -> Result<()>,
{
    let file = File::open(zip_path).with_context(|| format!("open {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(file).context("open ZIP archive")?;

    // 1. Validate every entry path inside the ZIP before reading anything (zero zip-slip).
    for i in 0..archive.len() {
        let ent = archive.by_index(i)?;
        let name = ent.name()?;
        validate_safe_rel_path(name.as_ref())?;
    }

    // 2. Read PACK_MANIFEST.json and optional PACK_SIGNATURE.json.
    let manifest_bytes = {
        let mf = archive
            .by_name(PACK_MANIFEST_ENTRY)
            .context("ZIP archive is missing PACK_MANIFEST.json")?;
        let mut buf = Vec::new();
        mf.take(32 << 20).read_to_end(&mut buf)?;
        buf
    };
    let manifest: PackManifest =
        serde_json::from_slice(&manifest_bytes).context("parse PACK_MANIFEST.json")?;
    if manifest.schema_version != PACK_SCHEMA_VERSION {
        bail!(
            "unsupported pack schema_version: {}",
            manifest.schema_version
        );
    }
    validate_safe_id(&manifest.snapshot_id)?;

    let sig_opt: Option<PackSignature> = match archive.by_name(PACK_SIGNATURE_ENTRY) {
        Ok(sf) => {
            let mut buf = Vec::new();
            sf.take(1 << 20).read_to_end(&mut buf)?;
            Some(serde_json::from_slice(&buf).context("parse PACK_SIGNATURE.json")?)
        }
        Err(_) => None,
    };

    let signature_status = match (sig_opt, verifier) {
        (Some(sig), Some(verify_fn)) => {
            if let Some(ref exp_pk) = opts.expected_pubkey_hex {
                if !exp_pk.trim().is_empty() && !sig.pubkey_hex.eq_ignore_ascii_case(exp_pk.trim())
                {
                    bail!(
                        "pack signing pubkey mismatch: pack={} expected={}",
                        sig.pubkey_hex,
                        exp_pk
                    );
                }
            }
            verify_fn(&manifest_bytes, &sig)?;
            format!("verified ({})", sig.key_id)
        }
        (Some(sig), None) => {
            if opts.require_signature {
                bail!("signature verification required but no verifier configured");
            }
            format!("present_unverified ({})", sig.key_id)
        }
        (None, _) => {
            if opts.require_signature {
                bail!("PACK_SIGNATURE.json is missing while require_signature=true");
            }
            "unsigned".to_string()
        }
    };

    // 3. Incremental continuity check: ensure base snapshot exists and all prerequisite blobs are available.
    if manifest.kind == "incremental" {
        let base_id = manifest
            .base_snapshot_id
            .as_deref()
            .ok_or_else(|| anyhow!("incremental pack missing base_snapshot_id"))?;
        validate_safe_id(base_id)?;
        if !opts.allow_missing_parent && load_snapshot(mirror_root, base_id).is_err() {
            bail!(
                "base snapshot '{base_id}' is not present in {}; import the base (or preceding incremental) pack first",
                mirror_root.display()
            );
        }
        let target_blobs = collect_snapshot_blobs(&manifest.snapshot);
        let mut missing_blobs = Vec::new();
        for sha in target_blobs.keys() {
            if !manifest.included_blobs.contains_key(sha)
                && !pool_blob_path(mirror_root, sha).is_file()
            {
                missing_blobs.push(sha.clone());
                if missing_blobs.len() >= 5 {
                    break;
                }
            }
        }
        if !missing_blobs.is_empty() {
            bail!(
                "incremental pack cannot be applied: prerequisite RPM blobs missing from local CAS pool (sample: {:?}); import base snapshot '{}' first",
                missing_blobs,
                base_id
            );
        }
    }

    // 4. Extract all included CAS RPM blobs with SHA-256 verification.
    let mut blobs_added = 0usize;
    let mut blobs_reused = 0usize;
    let mut bytes_extracted = 0u64;
    let total_blobs = manifest.included_blobs.len();
    let total_bytes: u64 = manifest.included_blobs.values().copied().sum();
    let mut done_bytes = 0u64;

    if let Some(cb) = progress {
        cb(PackProgress {
            stage: "extracting_blobs".to_string(),
            current_item: format!("RPM 블롭 {total_blobs}개 무결성 검증·반입 중"),
            done_items: 0,
            total_items: total_blobs,
            done_bytes: 0,
            total_bytes,
            percent: 15,
        });
    }

    for (idx, (sha, exp_sz)) in manifest.included_blobs.iter().enumerate() {
        if !is_valid_sha256(sha) {
            bail!("invalid sha256 in pack manifest: {sha}");
        }
        let dst = pool_blob_path(mirror_root, sha);
        let mut reused = false;
        if dst.is_file() {
            if let Ok(existing) = hash_file_sha256(&dst) {
                if existing.sha256.eq_ignore_ascii_case(sha) {
                    blobs_reused += 1;
                    done_bytes = done_bytes.saturating_add(*exp_sz);
                    reused = true;
                }
            }
        }
        if !reused {
            let entry_name = pool_blob_rel(sha);
            let mut ent = archive
                .by_name(&entry_name)
                .with_context(|| format!("missing blob {entry_name} in ZIP"))?;
            let n = extract_verified_entry(&mut ent, &dst, sha)?;
            blobs_added += 1;
            bytes_extracted = bytes_extracted.saturating_add(n);
            done_bytes = done_bytes.saturating_add(n);
        }
        if let Some(cb) = progress {
            let pct = done_bytes
                .saturating_mul(65)
                .checked_div(total_bytes)
                .map(|v| (15 + v) as u8)
                .or_else(|| {
                    ((idx + 1) * 65)
                        .checked_div(total_blobs)
                        .map(|v| (15 + v) as u8)
                })
                .unwrap_or(80);
            cb(PackProgress {
                stage: "extracting_blobs".to_string(),
                current_item: sha[..12.min(sha.len())].to_string(),
                done_items: idx + 1,
                total_items: total_blobs,
                done_bytes,
                total_bytes,
                percent: pct.min(80),
            });
        }
    }

    if let Some(cb) = progress {
        cb(PackProgress {
            stage: "applying_repos".to_string(),
            current_item: "리포지터리 원자적 교체 및 SHA-256 동일성 검증".to_string(),
            done_items: total_blobs,
            total_items: total_blobs,
            done_bytes,
            total_bytes,
            percent: 85,
        });
    }

    // 5. Update changed repositories atomically (link RPMs from CAS -> swap repodata last -> update state).
    let mut repos_updated = Vec::new();
    let mut removed_files_pruned = 0usize;
    let state_dir = mirror_root.join("state");
    fs::create_dir_all(&state_dir)?;

    let repos_to_apply: Vec<String> = if manifest.kind == "base" {
        manifest.snapshot.repos.keys().cloned().collect()
    } else {
        manifest.changed_repos.clone()
    };

    for rid in repos_to_apply {
        validate_safe_id(&rid)?;
        let Some(repo) = manifest.snapshot.repos.get(&rid) else {
            continue;
        };
        let repo_dir = mirror_root.join("repos").join(&rid);
        fs::create_dir_all(&repo_dir)?;

        // Link all RPMs listed in target snapshot from CAS pool into repo dir.
        let mut keep_rel_paths = BTreeSet::new();
        for (rel, dig) in &repo.packages {
            let safe_rel = validate_safe_rel_path(rel)?;
            let cas = pool_blob_path(mirror_root, &dig.sha256);
            if !cas.is_file() {
                bail!("CAS blob {} missing while populating repo {}", dig.sha256, rid);
            }
            let dst = repo_dir.join(&safe_rel);
            link_or_copy(&cas, &dst)?;
            keep_rel_paths.insert(rel.clone());
        }

        // Optionally prune obsolete RPMs no longer listed in the new snapshot.
        if opts.prune_removed {
            let mut stack = vec![(repo_dir.clone(), String::new())];
            while let Some((dir, sub)) = stack.pop() {
                for ent in fs::read_dir(&dir)?.flatten() {
                    let fname = ent.file_name().to_string_lossy().into_owned();
                    if fname == "repodata" || fname.starts_with("repodata.") {
                        continue;
                    }
                    let p = ent.path();
                    let rel = if sub.is_empty() {
                        fname.clone()
                    } else {
                        format!("{sub}/{fname}")
                    };
                    if p.is_dir() {
                        stack.push((p, rel));
                    } else if p.is_file()
                        && fname.ends_with(".rpm")
                        && !keep_rel_paths.contains(&rel)
                        && fs::remove_file(&p).is_ok()
                    {
                        removed_files_pruned += 1;
                    }
                }
            }
        }

        // Stage repodata into `repodata.new`, verify every file's SHA-256, then atomically swap.
        let stage_repodata = repo_dir.join("repodata.new");
        if stage_repodata.exists() {
            let _ = fs::remove_dir_all(&stage_repodata);
        }
        fs::create_dir_all(&stage_repodata)?;
        for (rel, dig) in &repo.repodata {
            let safe_rel = validate_safe_rel_path(rel)?;
            let zip_entry = format!("repos/{rid}/repodata/{rel}");
            let mut ent = archive
                .by_name(&zip_entry)
                .with_context(|| format!("missing {zip_entry} in ZIP"))?;
            let dst = stage_repodata.join(safe_rel);
            let n = extract_verified_entry(&mut ent, &dst, &dig.sha256)?;
            bytes_extracted = bytes_extracted.saturating_add(n);
        }
        let live_repodata = repo_dir.join("repodata");
        let old_repodata = repo_dir.join("repodata.old");
        if old_repodata.exists() {
            let _ = fs::remove_dir_all(&old_repodata);
        }
        if live_repodata.exists() {
            fs::rename(&live_repodata, &old_repodata)?;
        }
        fs::rename(&stage_repodata, &live_repodata)?;
        if old_repodata.exists() {
            let _ = fs::remove_dir_all(&old_repodata);
        }

        // Write `state/<rid>.packages.txt` and `state/<rid>.published.json`.
        let mut pkg_lines = String::new();
        for (rel, dig) in &repo.packages {
            pkg_lines.push_str(&format!("sha256:{}  {}  {}\n", dig.sha256, dig.size, rel));
        }
        write_atomic(
            &state_dir.join(format!("{rid}.packages.txt")),
            pkg_lines.as_bytes(),
        )?;
        let pub_meta = serde_json::json!({
            "upstream_repomd_sha256": repo.upstream_repomd_sha256,
            "imported_snapshot_id": manifest.snapshot_id,
            "imported_at": unix_now(),
        });
        write_atomic(
            &state_dir.join(format!("{rid}.published.json")),
            &serde_json::to_vec_pretty(&pub_meta)?,
        )?;
        repos_updated.push(rid);
    }

    // 6. Extract changed keys, security-feeds, runtimes with SHA-256 verification.
    let mut keys_updated = 0usize;
    let mut security_feeds_updated = 0usize;
    let mut runtimes_updated = 0usize;

    for (zip_path_str, dig) in &manifest.included_files {
        if zip_path_str.starts_with("pool/") || zip_path_str.starts_with("repos/") {
            continue;
        }
        let safe_rel = validate_safe_rel_path(zip_path_str)?;
        let dst = mirror_root.join(&safe_rel);
        let mut ent = archive
            .by_name(zip_path_str)
            .with_context(|| format!("missing {zip_path_str} in ZIP"))?;
        let n = extract_verified_entry(&mut ent, &dst, &dig.sha256)?;
        bytes_extracted = bytes_extracted.saturating_add(n);
        if zip_path_str.starts_with("keys/") {
            keys_updated += 1;
        } else if zip_path_str.starts_with("security-feeds/") {
            security_feeds_updated += 1;
        } else if zip_path_str.starts_with("runtimes/") {
            runtimes_updated += 1;
        }
    }

    // 7. Verify post-import canonical mirror state SHA-256 identity before recording snapshot.
    let canonical_state_sha256 = verify_imported_mirror_identity(mirror_root, &manifest.snapshot)?;

    let snap_dir = snapshots_dir(mirror_root);
    fs::create_dir_all(&snap_dir)?;
    write_atomic(
        &snap_dir.join(format!("{}.json", manifest.snapshot_id)),
        &serde_json::to_vec_pretty(&manifest.snapshot)?,
    )?;

    let report = ImportReport {
        kind: manifest.kind,
        pack_id: manifest.pack_id,
        snapshot_id: manifest.snapshot_id,
        base_snapshot_id: manifest.base_snapshot_id,
        imported_at: unix_now(),
        signature_status,
        identity_verified: true,
        canonical_state_sha256,
        blobs_added,
        blobs_reused,
        bytes_extracted,
        repos_updated,
        removed_files_pruned,
        keys_updated,
        security_feeds_updated,
        runtimes_updated,
    };
    append_import_history(mirror_root, &report)?;
    Ok(report)
}

pub fn list_export_packs(mirror_root: &Path) -> Vec<serde_json::Value> {
    let dir = exports_dir(mirror_root);
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut rows = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".zip") {
                continue;
            }
            let Ok(md) = ent.metadata() else { continue };
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let (artifact_type, kind) = if name.starts_with("release-") {
                ("release", "release")
            } else if name.starts_with("secdb-delta-") {
                ("secdb", "incremental")
            } else if name.starts_with("secdb-") {
                ("secdb", "base")
            } else if name.starts_with("delta-") {
                ("repo_mirror", "incremental")
            } else if name.starts_with("base-") {
                ("repo_mirror", "base")
            } else {
                ("repo_mirror", "pack")
            };
            rows.push(serde_json::json!({
                "filename": name,
                "artifact_type": artifact_type,
                "kind": kind,
                "size_bytes": md.len(),
                "modified_at": mtime,
                "download_url": format!("/api/v1/mirror-ops/exports/{}", name),
            }));
        }
    }
    rows.sort_by(|a, b| {
        b["modified_at"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["modified_at"].as_u64().unwrap_or(0))
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_synthetic_repo(root: &Path, repo_id: &str, rpms: &[(&str, &[u8])], repomd: &[u8]) {
        let rdir = root.join("repos").join(repo_id);
        fs::create_dir_all(rdir.join("repodata")).unwrap();
        fs::write(rdir.join("repodata/repomd.xml"), repomd).unwrap();
        fs::write(rdir.join("repodata/primary.xml.gz"), b"fake-primary-gz").unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        let mut lines = String::new();
        for (name, bytes) in rpms {
            let sha = hex::encode(Sha256::digest(bytes));
            let cas = pool_blob_path(root, &sha);
            fs::create_dir_all(cas.parent().unwrap()).unwrap();
            fs::write(&cas, bytes).unwrap();
            link_or_copy(&cas, &rdir.join(name)).unwrap();
            lines.push_str(&format!("sha256:{sha}  {}  {name}\n", bytes.len()));
        }
        fs::write(root.join("state").join(format!("{repo_id}.packages.txt")), lines).unwrap();
    }

    #[test]
    fn base_and_incremental_zip_export_import_roundtrip() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let xfer = tempfile::tempdir().unwrap();

        fs::create_dir_all(src.path().join("keys")).unwrap();
        fs::write(src.path().join("keys/RPM-GPG-KEY-test"), b"PUBLIC KEY V1").unwrap();
        write_synthetic_repo(
            src.path(),
            "test-baseos",
            &[
                ("pkg-a-1.0.x86_64.rpm", b"RPM-PAYLOAD-A-V1"),
                ("pkg-b-1.0.x86_64.rpm", b"RPM-PAYLOAD-B-V1"),
            ],
            b"<repomd>v1</repomd>",
        );

        // 1. Base snapshot + Base ZIP export
        let snap1 = create_snapshot(
            src.path(),
            &SnapshotOptions {
                snapshot_id: Some("snap-base-1".into()),
                label: "initial base".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(snap1.total_unique_blobs, 2);

        let base_zip = xfer.path().join("base-snap-base-1.zip");
        let exp1 = export_pack_zip(
            src.path(),
            None,
            &snap1.snapshot_id,
            &base_zip,
            None::<fn(&[u8]) -> Result<PackSignature>>,
        )
        .unwrap();
        assert_eq!(exp1.kind, "base");
        assert_eq!(exp1.included_blobs_count, 2);

        // 2. Import Base ZIP into clean air-gap destination
        let imp1 = import_pack_zip(
            dst.path(),
            &base_zip,
            &ImportOptions::default(),
            None::<fn(&[u8], &PackSignature) -> Result<()>>,
        )
        .unwrap();
        assert_eq!(imp1.blobs_added, 2);
        assert_eq!(imp1.repos_updated, vec!["test-baseos"]);
        assert!(dst.path().join("repos/test-baseos/pkg-a-1.0.x86_64.rpm").is_file());
        assert!(dst.path().join("keys/RPM-GPG-KEY-test").is_file());

        // 3. Mutate source repo: keep pkg-a unchanged, replace pkg-b with pkg-b-2.0
        let _ = fs::remove_file(src.path().join("repos/test-baseos/pkg-b-1.0.x86_64.rpm"));
        write_synthetic_repo(
            src.path(),
            "test-baseos",
            &[
                ("pkg-a-1.0.x86_64.rpm", b"RPM-PAYLOAD-A-V1"),
                ("pkg-b-2.0.x86_64.rpm", b"RPM-PAYLOAD-B-V2-UPDATED"),
            ],
            b"<repomd>v2</repomd>",
        );
        let snap2 = create_snapshot(
            src.path(),
            &SnapshotOptions {
                snapshot_id: Some("snap-inc-2".into()),
                label: "weekly update".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(snap2.parent_snapshot_id.as_deref(), Some("snap-base-1"));

        // 4. Diff & Incremental ZIP export must only pack 1 new blob (skipping unchanged pkg-a)
        let diff = diff_snapshots(src.path(), Some("snap-base-1"), "snap-inc-2").unwrap();
        assert_eq!(diff.kind, "incremental");
        assert_eq!(diff.added_blobs_count, 1);
        assert_eq!(diff.skipped_existing_blobs_count, 1);
        assert_eq!(diff.removed_repo_paths, 1);

        let delta_zip = xfer.path().join("delta-snap-base-1-to-snap-inc-2.zip");
        let exp2 = export_pack_zip(
            src.path(),
            Some("snap-base-1"),
            "snap-inc-2",
            &delta_zip,
            None::<fn(&[u8]) -> Result<PackSignature>>,
        )
        .unwrap();
        assert_eq!(exp2.kind, "incremental");
        assert_eq!(exp2.included_blobs_count, 1);
        assert_eq!(exp2.skipped_existing_blobs_count, 1);

        // 5. Importing incremental ZIP into an EMPTY mirror must fail closed (missing base!)
        let empty_dst = tempfile::tempdir().unwrap();
        let err = import_pack_zip(
            empty_dst.path(),
            &delta_zip,
            &ImportOptions::default(),
            None::<fn(&[u8], &PackSignature) -> Result<()>>,
        );
        assert!(err.is_err());

        // 6. Importing incremental ZIP into dst (which has snap-base-1) succeeds & prunes old pkg-b-1.0
        let imp2 = import_pack_zip(
            dst.path(),
            &delta_zip,
            &ImportOptions::default(),
            None::<fn(&[u8], &PackSignature) -> Result<()>>,
        )
        .unwrap();
        assert_eq!(imp2.kind, "incremental");
        assert_eq!(imp2.blobs_added, 1);
        assert_eq!(imp2.removed_files_pruned, 1);
        assert!(dst.path().join("repos/test-baseos/pkg-a-1.0.x86_64.rpm").is_file());
        assert!(dst.path().join("repos/test-baseos/pkg-b-2.0.x86_64.rpm").is_file());
        assert!(!dst.path().join("repos/test-baseos/pkg-b-1.0.x86_64.rpm").exists());
        assert_eq!(
            fs::read(dst.path().join("repos/test-baseos/repodata/repomd.xml")).unwrap(),
            b"<repomd>v2</repomd>"
        );
    }
}
