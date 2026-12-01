//! Post-build artifact checksum (`.sha256`), fast sync metadata sidecar (`.meta.json`),
//! and server hot-reload webhook notification.

use anyhow::{Context, Result};
use jiff::Timestamp;
use rhel_core::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbMetaSidecar {
    pub sha256: String,
    pub size_bytes: u64,
    pub updated_at: String,
    pub sync_timestamps: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReloadPayload {
    pub db_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub rebuilt_at: String,
}

/// Compute SHA-256 hex digest of a file on disk.
pub fn compute_file_sha256(path: &Path) -> Result<(u64, String)> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read {} for sha256", path.display()))?;
    let size = bytes.len() as u64;
    let digest = sha256_hex(&bytes);
    Ok((size, digest))
}

/// Atomically write a `<file>.sha256` sidecar in standard `sha256sum` format.
pub fn write_sha256_sidecar(db_path: &Path, sha256: &str) -> Result<PathBuf> {
    let sidecar = PathBuf::from(format!("{}.sha256", db_path.display()));
    let file_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secdb.sqlite.zst");
    let content = format!("{sha256}  {file_name}\n");
    atomic_write(&sidecar, content.as_bytes())?;
    Ok(sidecar)
}

/// Atomically write `<file>.meta.json` so `sync` can check `changes.csv` in <1ms
/// without decompressing `.sqlite.zst` when zero remote files changed.
pub fn write_meta_sidecar(
    db_path: &Path,
    size_bytes: u64,
    sha256: &str,
    sync_timestamps: BTreeMap<String, String>,
) -> Result<PathBuf> {
    let sidecar = meta_sidecar_path(db_path);
    let payload = DbMetaSidecar {
        sha256: sha256.to_string(),
        size_bytes,
        updated_at: Timestamp::now().to_string(),
        sync_timestamps,
    };
    let json = serde_json::to_vec_pretty(&payload)?;
    atomic_write(&sidecar, &json)?;
    Ok(sidecar)
}

/// Read `<file>.meta.json` if present.
pub fn read_meta_sidecar(db_path: &Path) -> Option<DbMetaSidecar> {
    let sidecar = meta_sidecar_path(db_path);
    let raw = fs::read(sidecar).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn meta_sidecar_path(db_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.meta.json", db_path.display()))
}

fn atomic_write(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    std::io::Write::write_all(tmp.as_file_mut(), bytes)?;
    tmp.persist(target)
        .map_err(|e| anyhow::anyhow!("failed to write {}: {}", target.display(), e.error))?;
    Ok(())
}

/// Send an HTTP POST force-refresh trigger to the analysis server (e.g. `/api/v1/secdb/reload`).
pub fn notify_server_reload(
    client: &reqwest::blocking::Client,
    reload_url: &str,
    bearer_token: Option<&str>,
    db_path: &Path,
    size_bytes: u64,
    sha256: &str,
) -> Result<String> {
    let canonical_path = fs::canonicalize(db_path).unwrap_or_else(|_| db_path.to_path_buf());
    let payload = ReloadPayload {
        db_path: canonical_path.display().to_string(),
        size_bytes,
        sha256: sha256.to_string(),
        rebuilt_at: Timestamp::now().to_string(),
    };
    let json_bytes = serde_json::to_vec(&payload)?;

    let mut req = client
        .post(reload_url)
        .header("Content-Type", "application/json")
        .body(json_bytes);
    if let Some(tok) = bearer_token.filter(|t| !t.trim().is_empty()) {
        req = req.bearer_auth(tok.trim());
    }

    let resp = req
        .send()
        .with_context(|| format!("failed to POST reload trigger to {reload_url}"))?;
    let status = resp.status();
    let body = resp.text().context("failed to read reload response")?;
    if !status.is_success() {
        anyhow::bail!(
            "server reload endpoint {reload_url} returned HTTP {}: {}",
            status,
            body
        );
    }
    Ok(body)
}
