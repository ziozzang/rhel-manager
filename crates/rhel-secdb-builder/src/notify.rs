//! Post-build artifact checksum (.sha256) and server hot-reload webhook notification.

use anyhow::{Context, Result};
use chrono::Utc;
use rhel_core::sha256::sha256_hex;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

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

    let parent = sidecar
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    std::io::Write::write_all(tmp.as_file_mut(), content.as_bytes())?;
    tmp.persist(&sidecar)
        .map_err(|e| anyhow::anyhow!("failed to write {}: {}", sidecar.display(), e.error))?;
    Ok(sidecar)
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
        rebuilt_at: Utc::now().to_rfc3339(),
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
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!(
            "server reload endpoint {reload_url} returned HTTP {}: {}",
            status,
            body
        );
    }
    Ok(body)
}
