//! Secure unpacking and SHA-256 integrity verification of `.tar.gz` patch bundles.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use rhel_core::json;
use rhel_core::sha256::sha256_hex;
use tar::Archive;

#[derive(Debug, Clone)]
pub struct UnpackedRpmItem {
    pub name: String,
    pub action: String,
    pub installed_evr: String,
    pub target_evr: String,
    pub filename: String,
    pub expected_sha256: String,
    pub disk_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub bundle_root: PathBuf,
    pub hostname: String,
    pub scan_id: String,
    pub items: Vec<UnpackedRpmItem>,
}

/// Safely extracts a `rhel-patch-bundle.tar.gz` into `dest_dir`, blocking path traversal,
/// and verifies every RPM file against both `SHA256SUMS` and `manifest.json`.
pub fn unpack_and_verify_bundle(
    bundle_bytes: &[u8],
    dest_dir: &Path,
) -> Result<VerifiedBundle, String> {
    fs::create_dir_all(dest_dir).map_err(|e| format!("create bundle workdir: {}", e))?;

    let gz = GzDecoder::new(bundle_bytes);
    let mut archive = Archive::new(gz);

    let entries = archive
        .entries()
        .map_err(|e| format!("read tar.gz header: {}", e))?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("tar entry error: {}", e))?;
        let rel_path = entry
            .path()
            .map_err(|e| format!("invalid tar entry path: {}", e))?
            .into_owned();

        // Reject any path traversal (`..`, root `/`, prefix)
        if rel_path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err(format!(
                "unsafe path in patch bundle rejected: {}",
                rel_path.display()
            ));
        }

        let out_path = dest_dir.join(&rel_path);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| format!("extract {}: {}", rel_path.display(), e))?;
        fs::write(&out_path, &buf).map_err(|e| format!("write {}: {}", out_path.display(), e))?;
    }

    let bundle_root = {
        let candidate = dest_dir.join("rhel-patch-bundle");
        if candidate.is_dir() {
            candidate
        } else {
            dest_dir.to_path_buf()
        }
    };

    // 1. Parse and verify SHA256SUMS
    let sha_file = bundle_root.join("SHA256SUMS");
    let sha_raw = fs::read_to_string(&sha_file).map_err(|e| {
        format!(
            "missing SHA256SUMS in bundle ({}): {}",
            sha_file.display(),
            e
        )
    })?;

    let mut verified_hashes: HashMap<String, String> = HashMap::new();
    for line in sha_raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(expected_hex) = parts.next() else {
            continue;
        };
        let Some(rel_file) = parts.next() else {
            return Err(format!("malformed SHA256SUMS line: {}", line));
        };
        let target_path = bundle_root.join(rel_file);
        let bytes = fs::read(&target_path)
            .map_err(|e| format!("missing RPM referenced in SHA256SUMS ({}): {}", rel_file, e))?;
        let actual_hex = sha256_hex(&bytes);
        if !actual_hex.eq_ignore_ascii_case(expected_hex) {
            return Err(format!(
                "SHA256 mismatch for {}: expected {}, got {}",
                rel_file, expected_hex, actual_hex
            ));
        }
        let fname = Path::new(rel_file)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| rel_file.to_string());
        verified_hashes.insert(fname, actual_hex);
    }

    // 2. Parse manifest.json and cross-verify resolved items
    let manifest_path = bundle_root.join("manifest.json");
    let manifest_raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("missing manifest.json in bundle: {}", e))?;
    let manifest_val =
        json::parse(&manifest_raw).map_err(|e| format!("parse manifest.json: {}", e))?;

    let hostname = manifest_val.get_str("hostname");
    let scan_id = manifest_val.get_str("scan_id");
    let mut items = Vec::new();

    if let Some(arr) = manifest_val
        .get("resolved_items")
        .and_then(|v| v.as_array())
    {
        for it in arr {
            let name = it.get_str("name");
            let action = it.get_str("action");
            let installed_evr = it.get_str("installed_evr");
            let target_evr = it.get_str("target_evr");
            let filename = it.get_str("filename");
            let manifest_sha = it.get_str("sha256");

            let rpm_path = bundle_root.join("rpms").join(&filename);
            if !rpm_path.is_file() {
                return Err(format!("bundle missing RPM file rpms/{}", filename));
            }
            let Some(checked_sha) = verified_hashes.get(&filename) else {
                return Err(format!("RPM rpms/{} not covered by SHA256SUMS", filename));
            };
            if !manifest_sha.is_empty() && !checked_sha.eq_ignore_ascii_case(&manifest_sha) {
                return Err(format!(
                    "manifest.json sha256 mismatch for {}: manifest={}, actual={}",
                    filename, manifest_sha, checked_sha
                ));
            }

            items.push(UnpackedRpmItem {
                name,
                action,
                installed_evr,
                target_evr,
                filename,
                expected_sha256: checked_sha.clone(),
                disk_path: rpm_path,
            });
        }
    }

    Ok(VerifiedBundle {
        bundle_root,
        hostname,
        scan_id,
        items,
    })
}
