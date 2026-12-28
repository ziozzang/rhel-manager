//! Generalized Air-Gap Sec-DB & Program Release Snapshot / Base / Incremental Packed ZIP engine.
//!
//! Guarantees **100% bit-for-bit exact SHA-256 identity** for Sec-DB SQLite databases across
//! Base ZIP (`secdb-base-<S1>.zip`) and Incremental zstd-patch ZIP (`secdb-delta-<Sk>-to-<Sn>.zip`)
//! from ANY historical snapshot `Sk` to `Sn` (arbitrary re-delta).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::fetch::write_atomic;
use crate::pack::{
    validate_safe_id, validate_safe_rel_path, FileDigest, PackSignature, PACK_MANIFEST_ENTRY,
    PACK_SCHEMA_VERSION, PACK_SHA256SUMS_ENTRY, PACK_SIGNATURE_ENTRY,
};

pub const ARTIFACT_TYPE_REPO_MIRROR: &str = "repo_mirror";
pub const ARTIFACT_TYPE_SECDB: &str = "secdb";
pub const ARTIFACT_TYPE_RELEASE: &str = "release";

const ZSTD_CLI_THRESHOLD_BYTES: u64 = 64 << 20; // Use streaming `zstd --patch-from` above 64 MiB when available.

fn default_storage_full() -> String {
    "full".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecDbSnapshotManifest {
    pub schema_version: u32,
    pub artifact_type: String,
    pub snapshot_id: String,
    pub created_at: u64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub parent_snapshot_id: Option<String>,
    pub sequence_number: u64,
    #[serde(default)]
    pub secdb_version: String,
    pub raw_sqlite_sha256: String,
    pub raw_sqlite_size: u64,
    pub zst_sha256: String,
    pub zst_size: u64,
    /// `"full"` (stores `secdb.sqlite.zst`) or `"delta"` (virtual snapshot storing compact `secdb.zstpatch` against `delta_base_snapshot_id`).
    #[serde(default = "default_storage_full")]
    pub storage_kind: String,
    #[serde(default)]
    pub delta_base_snapshot_id: Option<String>,
    /// Actual bytes stored on disk (`zst_size` for full, or `secdb.zstpatch` size for delta).
    #[serde(default)]
    pub stored_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecDbPackManifest {
    pub schema_version: u32,
    pub artifact_type: String, // "secdb"
    pub kind: String,          // "base" | "incremental"
    pub pack_id: String,
    pub created_at: u64,
    pub base_snapshot_id: Option<String>,
    pub base_raw_sqlite_sha256: Option<String>,
    pub snapshot_id: String,
    pub sequence_number: u64,
    pub target_raw_sqlite_sha256: String,
    pub target_raw_sqlite_size: u64,
    pub payload_entry: String, // "secdb.sqlite.zst" or "secdb.zstpatch"
    pub payload_sha256: String,
    pub payload_size: u64,
    pub saved_bytes: u64,
    pub snapshot: SecDbSnapshotManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecDbExportReport {
    pub artifact_type: String,
    pub kind: String,
    pub pack_id: String,
    pub zip_path: String,
    pub zip_filename: String,
    pub zip_bytes: u64,
    pub zip_sha256: String,
    pub base_snapshot_id: Option<String>,
    pub snapshot_id: String,
    pub target_raw_sqlite_sha256: String,
    pub target_raw_sqlite_size: u64,
    pub payload_size: u64,
    pub saved_bytes: u64,
    pub signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecDbImportReport {
    pub artifact_type: String,
    pub kind: String,
    pub pack_id: String,
    pub snapshot_id: String,
    pub base_snapshot_id: Option<String>,
    pub imported_at: u64,
    pub signature_status: String,
    pub identity_verified: bool,
    pub raw_sqlite_sha256: String,
    pub raw_sqlite_size: u64,
    pub zst_path: String,
    pub zst_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleasePackManifest {
    pub schema_version: u32,
    pub artifact_type: String, // "release"
    pub kind: String,          // "base"
    pub pack_id: String,
    pub version: String,
    pub arch: String,
    pub created_at: u64,
    pub binaries: BTreeMap<String, FileDigest>, // filename -> sha256 + size
    pub canonical_state_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseExportReport {
    pub artifact_type: String,
    pub pack_id: String,
    pub version: String,
    pub arch: String,
    pub zip_path: String,
    pub zip_filename: String,
    pub zip_bytes: u64,
    pub zip_sha256: String,
    pub binaries: Vec<String>,
    pub signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseImportReport {
    pub artifact_type: String,
    pub pack_id: String,
    pub version: String,
    pub arch: String,
    pub imported_at: u64,
    pub signature_status: String,
    pub identity_verified: bool,
    pub installed_binaries: Vec<String>,
    pub staged_binaries: Vec<String>,
    pub canonical_state_sha256: String,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn secdb_snapshots_dir(mirror_root: &Path) -> PathBuf {
    mirror_root.join("secdb-snapshots")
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

fn is_zstd_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && magic == [0x28, 0xB5, 0x2F, 0xFD]
}

fn decompress_zst_to_file_and_hash(src_zst: &Path, dst_raw: &Path) -> Result<FileDigest> {
    let f = File::open(src_zst).with_context(|| format!("open {}", src_zst.display()))?;
    let mut dec = zstd::stream::Decoder::new(BufReader::with_capacity(256 * 1024, f))
        .context("init zstd decoder")?;
    let out_f = File::create(dst_raw).with_context(|| format!("create {}", dst_raw.display()))?;
    let mut out = BufWriter::with_capacity(256 * 1024, out_f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = dec.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        size = size.saturating_add(n as u64);
    }
    out.flush()?;
    Ok(FileDigest {
        sha256: hex::encode(hasher.finalize()),
        size,
    })
}

fn compress_raw_to_zst_and_hash(src_raw: &Path, dst_zst: &Path) -> Result<FileDigest> {
    let mut f = File::open(src_raw).with_context(|| format!("open {}", src_raw.display()))?;
    let out_f = File::create(dst_zst).with_context(|| format!("create {}", dst_zst.display()))?;
    let mut enc = zstd::stream::Encoder::new(BufWriter::with_capacity(256 * 1024, out_f), 3)
        .context("init zstd encoder")?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        enc.write_all(&buf[..n])?;
    }
    let inner = enc.finish()?;
    inner.into_inner()?.sync_all()?;
    hash_file_sha256(dst_zst)
}

fn has_zstd_cli() -> bool {
    Command::new("zstd")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Computes a binary zstd delta patch (`patch_out`) that transforms `base_raw` into `target_raw`
/// bit-for-bit identically. Uses `zstd --patch-from` for multi-hundred-MB DBs when installed,
/// and pure-Rust `zstd::stream::Encoder::with_dictionary` otherwise.
fn create_zstd_binary_patch(base_raw: &Path, target_raw: &Path, patch_out: &Path) -> Result<()> {
    let base_len = fs::metadata(base_raw)?.len();
    if base_len >= ZSTD_CLI_THRESHOLD_BYTES && has_zstd_cli() {
        let status = Command::new("zstd")
            .args(["--patch-from", &base_raw.to_string_lossy(), "--long=31", "-3", "-f", "-q", "-o"])
            .arg(patch_out)
            .arg(target_raw)
            .status()
            .context("spawn zstd --patch-from")?;
        if status.success() {
            return Ok(());
        }
    }

    let dict = fs::read(base_raw).with_context(|| format!("read base {}", base_raw.display()))?;
    let mut target_f = File::open(target_raw)?;
    let out_f = File::create(patch_out)?;
    let mut enc = zstd::stream::Encoder::with_dictionary(BufWriter::new(out_f), 3, &dict)
        .context("init zstd dictionary patch encoder")?;
    let _ = enc.long_distance_matching(true);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = target_f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        enc.write_all(&buf[..n])?;
    }
    let inner = enc.finish()?;
    inner.into_inner()?.sync_all()?;
    Ok(())
}

/// Applies `patch_file` to `base_raw` to reconstruct `target_out` bit-for-bit identically.
fn apply_zstd_binary_patch(base_raw: &Path, patch_file: &Path, target_out: &Path) -> Result<()> {
    let base_len = fs::metadata(base_raw)?.len();
    if base_len >= ZSTD_CLI_THRESHOLD_BYTES && has_zstd_cli() {
        let status = Command::new("zstd")
            .args([
                "-d",
                "--patch-from",
                &base_raw.to_string_lossy(),
                "--long=31",
                "-f",
                "-q",
                "-o",
            ])
            .arg(target_out)
            .arg(patch_file)
            .status()
            .context("spawn zstd -d --patch-from")?;
        if status.success() {
            return Ok(());
        }
    }

    let dict = fs::read(base_raw).with_context(|| format!("read base {}", base_raw.display()))?;
    let patch_f = File::open(patch_file)?;
    let mut dec = zstd::stream::Decoder::with_dictionary(BufReader::new(patch_f), &dict)
        .context("init zstd dictionary patch decoder")?;
    let out_f = File::create(target_out)?;
    let mut out = BufWriter::with_capacity(256 * 1024, out_f);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = dec.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
    }
    out.flush()?;
    Ok(())
}

/// Lists all stored Sec-DB snapshots under `<mirror_root>/secdb-snapshots/`.
pub fn list_secdb_snapshots(mirror_root: &Path) -> Result<Vec<SecDbSnapshotManifest>> {
    let dir = secdb_snapshots_dir(mirror_root);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for ent in fs::read_dir(&dir)?.flatten() {
        if !ent.path().is_dir() {
            continue;
        }
        let mf = ent.path().join("manifest.json");
        if let Ok(raw) = fs::read(&mf) {
            if let Ok(snap) = serde_json::from_slice::<SecDbSnapshotManifest>(&raw) {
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

pub fn load_secdb_snapshot(mirror_root: &Path, snapshot_id: &str) -> Result<SecDbSnapshotManifest> {
    let id = validate_safe_id(snapshot_id)?;
    let path = secdb_snapshots_dir(mirror_root).join(&id).join("manifest.json");
    let raw = fs::read(&path).with_context(|| format!("read secdb snapshot {}", path.display()))?;
    serde_json::from_slice(&raw).with_context(|| format!("parse secdb snapshot {id}"))
}

pub fn secdb_snapshot_zst_path(mirror_root: &Path, snapshot_id: &str) -> Result<PathBuf> {
    let id = validate_safe_id(snapshot_id)?;
    Ok(secdb_snapshots_dir(mirror_root)
        .join(id)
        .join("secdb.sqlite.zst"))
}

pub fn secdb_snapshot_patch_path(mirror_root: &Path, snapshot_id: &str) -> Result<PathBuf> {
    let id = validate_safe_id(snapshot_id)?;
    Ok(secdb_snapshots_dir(mirror_root)
        .join(id)
        .join("secdb.zstpatch"))
}

/// Reconstructs the exact raw SQLite bytes of any Sec-DB snapshot (whether stored as `"full"`
/// or virtual `"delta"`) into `dst_raw`, verifying 100% `raw_sqlite_sha256` identity.
pub fn materialize_secdb_snapshot_raw(
    mirror_root: &Path,
    snapshot_id: &str,
    dst_raw: &Path,
) -> Result<SecDbSnapshotManifest> {
    let snap = load_secdb_snapshot(mirror_root, snapshot_id)?;
    let full_zst = secdb_snapshot_zst_path(mirror_root, &snap.snapshot_id)?;
    if full_zst.is_file() {
        let dig = decompress_zst_to_file_and_hash(&full_zst, dst_raw)?;
        if !dig.sha256.eq_ignore_ascii_case(&snap.raw_sqlite_sha256) {
            bail!(
                "Sec-DB snapshot '{}' full archive integrity mismatch: expected {}, got {}",
                snap.snapshot_id,
                snap.raw_sqlite_sha256,
                dig.sha256
            );
        }
        return Ok(snap);
    }

    let patch_path = secdb_snapshot_patch_path(mirror_root, &snap.snapshot_id)?;
    let Some(ref base_id) = snap.delta_base_snapshot_id else {
        bail!(
            "Sec-DB snapshot '{}' is missing secdb.sqlite.zst and has no delta_base_snapshot_id",
            snap.snapshot_id
        );
    };
    if !patch_path.is_file() {
        bail!(
            "Sec-DB virtual delta snapshot '{}' missing patch file {}",
            snap.snapshot_id,
            patch_path.display()
        );
    }
    let tmp_base = dst_raw.with_extension(format!("base-{}.sqlite", unix_now()));
    let _ = materialize_secdb_snapshot_raw(mirror_root, base_id, &tmp_base)?;
    let res = (|| -> Result<()> {
        apply_zstd_binary_patch(&tmp_base, &patch_path, dst_raw)?;
        let actual = hash_file_sha256(dst_raw)?;
        if !actual.sha256.eq_ignore_ascii_case(&snap.raw_sqlite_sha256)
            || actual.size != snap.raw_sqlite_size
        {
            bail!(
                "Sec-DB virtual delta snapshot '{}' reconstruction SHA-256 mismatch: expected {}, got {}",
                snap.snapshot_id,
                snap.raw_sqlite_sha256,
                actual.sha256
            );
        }
        Ok(())
    })();
    let _ = fs::remove_file(&tmp_base);
    res?;
    Ok(snap)
}

/// Ensures a deployable `.sqlite.zst` file exists for `snapshot_id` (returning the existing file
/// for `"full"` snapshots, or materializing a verified `.sqlite.zst` under `secdb-snapshots/.active-cache/`
/// for virtual `"delta"` snapshots).
pub fn materialize_secdb_snapshot_for_deploy(
    mirror_root: &Path,
    snapshot_id: &str,
) -> Result<(SecDbSnapshotManifest, PathBuf, FileDigest)> {
    let snap = load_secdb_snapshot(mirror_root, snapshot_id)?;
    let full_zst = secdb_snapshot_zst_path(mirror_root, &snap.snapshot_id)?;
    if full_zst.is_file() {
        let dig = hash_file_sha256(&full_zst)?;
        return Ok((snap, full_zst, dig));
    }
    let cache_dir = secdb_snapshots_dir(mirror_root).join(".materialized");
    fs::create_dir_all(&cache_dir)?;
    let tmp_raw = cache_dir.join(format!(".raw-{}-{}.sqlite", snap.snapshot_id, unix_now()));
    let out_zst = cache_dir.join(format!("{}.sqlite.zst", snap.snapshot_id));
    let tmp_zst = cache_dir.join(format!(".{}-{}.sqlite.zst.part", snap.snapshot_id, unix_now()));
    let res = (|| -> Result<FileDigest> {
        materialize_secdb_snapshot_raw(mirror_root, &snap.snapshot_id, &tmp_raw)?;
        let zst_dig = compress_raw_to_zst_and_hash(&tmp_raw, &tmp_zst)?;
        fs::rename(&tmp_zst, &out_zst)?;
        Ok(zst_dig)
    })();
    let _ = fs::remove_file(&tmp_raw);
    let _ = fs::remove_file(&tmp_zst);
    let zst_dig = res?;
    Ok((snap, out_zst, zst_dig))
}

/// Deletes a stored Sec-DB snapshot directory `<mirror_root>/secdb-snapshots/<id>/` and returns freed bytes.
/// Refuses to delete a `"full"` base snapshot if any virtual `"delta"` snapshot still depends on it.
pub fn delete_secdb_snapshot(mirror_root: &Path, snapshot_id: &str) -> Result<Option<u64>> {
    let id = validate_safe_id(snapshot_id)?;
    let dir = secdb_snapshots_dir(mirror_root).join(&id);
    if !dir.is_dir() {
        return Ok(None);
    }
    if let Ok(all) = list_secdb_snapshots(mirror_root) {
        let dependents: Vec<String> = all
            .into_iter()
            .filter(|s| s.snapshot_id != id && s.delta_base_snapshot_id.as_deref() == Some(id.as_str()))
            .map(|s| s.snapshot_id)
            .collect();
        if !dependents.is_empty() {
            bail!(
                "cannot delete base Sec-DB snapshot '{id}': virtual delta snapshots depend on it ({})",
                dependents.join(", ")
            );
        }
    }
    let mut freed = 0u64;
    if let Ok(entries) = fs::read_dir(&dir) {
        for ent in entries.flatten() {
            if let Ok(md) = ent.metadata() {
                freed = freed.saturating_add(md.len());
            }
        }
    }
    fs::remove_dir_all(&dir)
        .with_context(|| format!("remove secdb snapshot {}", dir.display()))?;
    Ok(Some(freed))
}

/// Captures an immutable Sec-DB snapshot from either a `.sqlite` or `.sqlite.zst` file.
/// Automatically stores subsequent snapshots as compact virtual delta patches (`secdb.zstpatch`)
/// against the latest full base snapshot whenever doing so saves >50% disk space.
pub fn create_secdb_snapshot(
    mirror_root: &Path,
    source_secdb_path: &Path,
    custom_id: Option<&str>,
    label: &str,
    secdb_version: &str,
) -> Result<SecDbSnapshotManifest> {
    if !source_secdb_path.is_file() {
        bail!("source Sec-DB file not found: {}", source_secdb_path.display());
    }
    let existing = list_secdb_snapshots(mirror_root)?;
    let (parent_snapshot_id, next_seq) = match existing.first() {
        Some(prev) => (Some(prev.snapshot_id.clone()), prev.sequence_number + 1),
        None => (None, 1),
    };
    let latest_full_base = existing
        .iter()
        .find(|s| {
            s.storage_kind != "delta"
                && secdb_snapshot_zst_path(mirror_root, &s.snapshot_id)
                    .map(|p| p.is_file())
                    .unwrap_or(false)
        })
        .cloned();

    let snapshot_id = match custom_id {
        Some(c) if !c.trim().is_empty() => validate_safe_id(c)?,
        _ => {
            let stamp = jiff::Timestamp::now()
                .strftime("%Y%m%d-%H%M%S")
                .to_string();
            format!("secdb-{stamp}-s{next_seq:03}")
        }
    };

    let snap_dir = secdb_snapshots_dir(mirror_root).join(&snapshot_id);
    fs::create_dir_all(&snap_dir)?;
    let dst_zst = snap_dir.join("secdb.sqlite.zst");
    let dst_patch = snap_dir.join("secdb.zstpatch");
    let tmp_raw = snap_dir.join(".tmp-raw.sqlite");

    let (raw_dig, zst_dig, storage_kind, delta_base_snapshot_id, stored_bytes) = (|| -> Result<_> {
        let (raw_d, zst_d, src_raw_for_delta) = if is_zstd_file(source_secdb_path) {
            let zst_d = hash_file_sha256(source_secdb_path)?;
            let raw_d = decompress_zst_to_file_and_hash(source_secdb_path, &tmp_raw)?;
            (raw_d, zst_d, tmp_raw.clone())
        } else {
            let raw_d = hash_file_sha256(source_secdb_path)?;
            let zst_d = compress_raw_to_zst_and_hash(source_secdb_path, &dst_zst)?;
            (raw_d, zst_d, source_secdb_path.to_path_buf())
        };

        // Try storing as a compact virtual delta against the latest full base snapshot!
        if let Some(ref base_snap) = latest_full_base {
            let tmp_base_raw = snap_dir.join(".tmp-base.sqlite");
            if materialize_secdb_snapshot_raw(mirror_root, &base_snap.snapshot_id, &tmp_base_raw)
                .is_ok()
                && create_zstd_binary_patch(&tmp_base_raw, &src_raw_for_delta, &dst_patch).is_ok()
            {
                let _ = fs::remove_file(&tmp_base_raw);
                let patch_len = fs::metadata(&dst_patch).map(|m| m.len()).unwrap_or(u64::MAX);
                if patch_len.saturating_mul(2) < zst_d.size {
                    let _ = fs::remove_file(&dst_zst);
                    return Ok((
                        raw_d,
                        zst_d,
                        "delta".to_string(),
                        Some(base_snap.snapshot_id.clone()),
                        patch_len,
                    ));
                }
            }
            let _ = fs::remove_file(&tmp_base_raw);
            let _ = fs::remove_file(&dst_patch);
        }

        // Fall back to full `.sqlite.zst` storage
        if !dst_zst.is_file() {
            fs::copy(source_secdb_path, &dst_zst)?;
        }
        let zst_sz = zst_d.size;
        Ok((raw_d, zst_d, "full".to_string(), None, zst_sz))
    })()?;
    let _ = fs::remove_file(&tmp_raw);

    let manifest = SecDbSnapshotManifest {
        schema_version: PACK_SCHEMA_VERSION,
        artifact_type: ARTIFACT_TYPE_SECDB.to_string(),
        snapshot_id: snapshot_id.clone(),
        created_at: unix_now(),
        label: label.trim().to_string(),
        parent_snapshot_id,
        sequence_number: next_seq,
        secdb_version: secdb_version.trim().to_string(),
        raw_sqlite_sha256: raw_dig.sha256,
        raw_sqlite_size: raw_dig.size,
        zst_sha256: zst_dig.sha256,
        zst_size: zst_dig.size,
        storage_kind,
        delta_base_snapshot_id,
        stored_bytes,
    };
    write_atomic(
        &snap_dir.join("manifest.json"),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    Ok(manifest)
}

/// Exports a Base (`from_snapshot_id = None`) or Incremental zstd-patch (`from_snapshot_id = Some(Sk)`)
/// Sec-DB Packed `.zip` archive from ANY historical snapshot `Sk` to `Sn` (supports both full and virtual delta snapshots).
pub fn export_secdb_pack_zip<F>(
    mirror_root: &Path,
    from_snapshot_id: Option<&str>,
    to_snapshot_id: &str,
    out_zip_path: &Path,
    signer: Option<F>,
) -> Result<SecDbExportReport>
where
    F: FnOnce(&[u8]) -> Result<PackSignature>,
{
    let target = load_secdb_snapshot(mirror_root, to_snapshot_id)?;
    let base = match from_snapshot_id {
        Some(id) if !id.trim().is_empty() => Some(load_secdb_snapshot(mirror_root, id)?),
        _ => None,
    };

    if let Some(parent) = out_zip_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let work_dir = out_zip_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".secdb-export-{}", unix_now()));
    fs::create_dir_all(&work_dir)?;

    let res = (|| -> Result<SecDbExportReport> {
        let (kind, pack_id, payload_entry, payload_src, saved_bytes) = if let Some(ref b) = base {
            // Fast path: if target is already stored as a virtual delta against `b`, reuse `secdb.zstpatch` directly!
            let direct_patch = secdb_snapshot_patch_path(mirror_root, &target.snapshot_id)?;
            let patch_path = if target.storage_kind == "delta"
                && target.delta_base_snapshot_id.as_deref() == Some(b.snapshot_id.as_str())
                && direct_patch.is_file()
            {
                direct_patch
            } else {
                let base_raw = work_dir.join("base.sqlite");
                let target_raw = work_dir.join("target.sqlite");
                let out_patch = work_dir.join("secdb.zstpatch");
                materialize_secdb_snapshot_raw(mirror_root, &b.snapshot_id, &base_raw)?;
                materialize_secdb_snapshot_raw(mirror_root, &target.snapshot_id, &target_raw)?;
                create_zstd_binary_patch(&base_raw, &target_raw, &out_patch)?;
                out_patch
            };
            let patch_len = fs::metadata(&patch_path)?.len();
            let saved = target.zst_size.saturating_sub(patch_len);
            (
                "incremental".to_string(),
                format!("secdb-delta-{}-to-{}", b.snapshot_id, target.snapshot_id),
                "secdb.zstpatch".to_string(),
                patch_path,
                saved,
            )
        } else {
            let full_zst = secdb_snapshot_zst_path(mirror_root, &target.snapshot_id)?;
            let src_zst = if full_zst.is_file() {
                full_zst
            } else {
                let target_raw = work_dir.join("target.sqlite");
                let built_zst = work_dir.join("secdb.sqlite.zst");
                materialize_secdb_snapshot_raw(mirror_root, &target.snapshot_id, &target_raw)?;
                compress_raw_to_zst_and_hash(&target_raw, &built_zst)?;
                built_zst
            };
            (
                "base".to_string(),
                format!("secdb-base-{}", target.snapshot_id),
                "secdb.sqlite.zst".to_string(),
                src_zst,
                0u64,
            )
        };

        let payload_dig = hash_file_sha256(&payload_src)?;
        let tmp_zip = out_zip_path.with_extension("zip.part");
        let file = File::create(&tmp_zip)?;
        let mut zw = ZipWriter::new(file);

        let bin_opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .large_file(true);
        zw.start_file(&payload_entry, bin_opts)?;
        {
            let mut pf = File::open(&payload_src)?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = pf.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                zw.write_all(&buf[..n])?;
            }
        }

        let manifest = SecDbPackManifest {
            schema_version: PACK_SCHEMA_VERSION,
            artifact_type: ARTIFACT_TYPE_SECDB.to_string(),
            kind: kind.clone(),
            pack_id: pack_id.clone(),
            created_at: unix_now(),
            base_snapshot_id: base.as_ref().map(|b| b.snapshot_id.clone()),
            base_raw_sqlite_sha256: base.as_ref().map(|b| b.raw_sqlite_sha256.clone()),
            snapshot_id: target.snapshot_id.clone(),
            sequence_number: target.sequence_number,
            target_raw_sqlite_sha256: target.raw_sqlite_sha256.clone(),
            target_raw_sqlite_size: target.raw_sqlite_size,
            payload_entry: payload_entry.clone(),
            payload_sha256: payload_dig.sha256.clone(),
            payload_size: payload_dig.size,
            saved_bytes,
            snapshot: target.clone(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

        let text_opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .large_file(true);
        zw.start_file(PACK_MANIFEST_ENTRY, text_opts)?;
        zw.write_all(&manifest_bytes)?;

        let sums = format!("{}  {}\n", payload_dig.sha256, payload_entry);
        zw.start_file(PACK_SHA256SUMS_ENTRY, text_opts)?;
        zw.write_all(sums.as_bytes())?;

        let mut signed = false;
        if let Some(sign_fn) = signer {
            let sig = sign_fn(&manifest_bytes)?;
            zw.start_file(PACK_SIGNATURE_ENTRY, text_opts)?;
            zw.write_all(&serde_json::to_vec_pretty(&sig)?)?;
            signed = true;
        }

        let finished = zw.finish()?;
        finished.sync_all()?;
        drop(finished);
        fs::rename(&tmp_zip, out_zip_path)?;

        let zip_dig = hash_file_sha256(out_zip_path)?;
        let zip_filename = out_zip_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        Ok(SecDbExportReport {
            artifact_type: ARTIFACT_TYPE_SECDB.to_string(),
            kind,
            pack_id,
            zip_path: out_zip_path.display().to_string(),
            zip_filename,
            zip_bytes: zip_dig.size,
            zip_sha256: zip_dig.sha256,
            base_snapshot_id: base.map(|b| b.snapshot_id),
            snapshot_id: target.snapshot_id,
            target_raw_sqlite_sha256: target.raw_sqlite_sha256,
            target_raw_sqlite_size: target.raw_sqlite_size,
            payload_size: payload_dig.size,
            saved_bytes,
            signed,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    res
}

/// Imports a Base or Incremental Sec-DB `.zip` pack into `<mirror_root>/secdb-snapshots/`,
/// reconstructing the target SQLite DB and verifying **100% bit-for-bit SHA-256 identity**.
pub fn import_secdb_pack_zip<V>(
    mirror_root: &Path,
    zip_path: &Path,
    require_signature: bool,
    verifier: Option<V>,
) -> Result<SecDbImportReport>
where
    V: FnOnce(&[u8], &PackSignature) -> Result<()>,
{
    let file = File::open(zip_path).with_context(|| format!("open {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(file).context("open Sec-DB ZIP")?;
    for i in 0..archive.len() {
        let ent = archive.by_index(i)?;
        let name = ent.name()?;
        validate_safe_rel_path(name.as_ref())?;
    }

    let manifest_bytes = {
        let mf = archive
            .by_name(PACK_MANIFEST_ENTRY)
            .context("Sec-DB ZIP missing PACK_MANIFEST.json")?;
        let mut buf = Vec::new();
        mf.take(16 << 20).read_to_end(&mut buf)?;
        buf
    };
    let manifest: SecDbPackManifest =
        serde_json::from_slice(&manifest_bytes).context("parse Sec-DB PACK_MANIFEST.json")?;
    if manifest.artifact_type != ARTIFACT_TYPE_SECDB {
        bail!("expected artifact_type='secdb', got '{}'", manifest.artifact_type);
    }
    validate_safe_id(&manifest.snapshot_id)?;
    validate_safe_rel_path(&manifest.payload_entry)?;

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
            verify_fn(&manifest_bytes, &sig)?;
            format!("verified ({})", sig.key_id)
        }
        (Some(sig), None) => {
            if require_signature {
                bail!("signature required but no verifier configured");
            }
            format!("present_unverified ({})", sig.key_id)
        }
        (None, _) => {
            if require_signature {
                bail!("PACK_SIGNATURE.json missing while require_signature=true");
            }
            "unsigned".to_string()
        }
    };

    let snap_dir = secdb_snapshots_dir(mirror_root).join(&manifest.snapshot_id);
    fs::create_dir_all(&snap_dir)?;
    let work_dir = snap_dir.join(format!(".import-{}", unix_now()));
    fs::create_dir_all(&work_dir)?;

    let res = (|| -> Result<SecDbImportReport> {
        // Extract payload & verify SHA-256
        let extracted_payload = work_dir.join(&manifest.payload_entry);
        {
            let mut ent = archive
                .by_name(&manifest.payload_entry)
                .with_context(|| format!("missing {} in ZIP", manifest.payload_entry))?;
            let mut out = File::create(&extracted_payload)?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = ent.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n])?;
            }
            out.sync_all()?;
            let actual = hex::encode(hasher.finalize());
            if !actual.eq_ignore_ascii_case(&manifest.payload_sha256) {
                bail!(
                    "Sec-DB payload SHA-256 mismatch: expected {}, got {}",
                    manifest.payload_sha256,
                    actual
                );
            }
        }

        let target_zst = snap_dir.join("secdb.sqlite.zst");
        let target_raw = work_dir.join("reconstructed.sqlite");

        if manifest.kind == "base" {
            let raw_dig = decompress_zst_to_file_and_hash(&extracted_payload, &target_raw)?;
            if !raw_dig
                .sha256
                .eq_ignore_ascii_case(&manifest.target_raw_sqlite_sha256)
                || raw_dig.size != manifest.target_raw_sqlite_size
            {
                bail!(
                    "Sec-DB base identity verification FAILED: expected raw sha256={}, got {}",
                    manifest.target_raw_sqlite_sha256,
                    raw_dig.sha256
                );
            }
            fs::rename(&extracted_payload, &target_zst)?;
        } else if manifest.kind == "incremental" {
            let base_id = manifest
                .base_snapshot_id
                .as_deref()
                .ok_or_else(|| anyhow!("incremental Sec-DB pack missing base_snapshot_id"))?;
            let base_expected_sha = manifest
                .base_raw_sqlite_sha256
                .as_deref()
                .ok_or_else(|| anyhow!("incremental Sec-DB pack missing base_raw_sqlite_sha256"))?;
            let base_raw = work_dir.join("base.sqlite");
            let base_snap = materialize_secdb_snapshot_raw(mirror_root, base_id, &base_raw)
                .with_context(|| {
                    format!("base Sec-DB snapshot '{base_id}' not found or invalid on this host; import base Sec-DB pack first")
                })?;
            if !base_snap.raw_sqlite_sha256.eq_ignore_ascii_case(base_expected_sha) {
                bail!(
                    "local base Sec-DB '{base_id}' SHA-256 mismatch: expected {base_expected_sha}, got {}",
                    base_snap.raw_sqlite_sha256
                );
            }
            apply_zstd_binary_patch(&base_raw, &extracted_payload, &target_raw)?;
            let actual_target = hash_file_sha256(&target_raw)?;
            if !actual_target
                .sha256
                .eq_ignore_ascii_case(&manifest.target_raw_sqlite_sha256)
                || actual_target.size != manifest.target_raw_sqlite_size
            {
                bail!(
                    "Sec-DB incremental bit-for-bit identity check FAILED: expected sha256={} (size {}), got {} (size {})",
                    manifest.target_raw_sqlite_sha256,
                    manifest.target_raw_sqlite_size,
                    actual_target.sha256,
                    actual_target.size
                );
            }
            let tmp_zst = work_dir.join("reconstructed.sqlite.zst");
            compress_raw_to_zst_and_hash(&target_raw, &tmp_zst)?;
            fs::rename(&tmp_zst, &target_zst)?;
        } else {
            bail!("unsupported Sec-DB pack kind: {}", manifest.kind);
        }

        let zst_dig = hash_file_sha256(&target_zst)?;
        let mut stored_manifest = manifest.snapshot.clone();
        stored_manifest.zst_sha256 = zst_dig.sha256.clone();
        stored_manifest.zst_size = zst_dig.size;
        stored_manifest.storage_kind = "full".to_string();
        stored_manifest.delta_base_snapshot_id = None;
        stored_manifest.stored_bytes = zst_dig.size;
        write_atomic(
            &snap_dir.join("manifest.json"),
            &serde_json::to_vec_pretty(&stored_manifest)?,
        )?;

        Ok(SecDbImportReport {
            artifact_type: ARTIFACT_TYPE_SECDB.to_string(),
            kind: manifest.kind,
            pack_id: manifest.pack_id,
            snapshot_id: manifest.snapshot_id,
            base_snapshot_id: manifest.base_snapshot_id,
            imported_at: unix_now(),
            signature_status,
            identity_verified: true,
            raw_sqlite_sha256: manifest.target_raw_sqlite_sha256,
            raw_sqlite_size: manifest.target_raw_sqlite_size,
            zst_path: target_zst.display().to_string(),
            zst_sha256: zst_dig.sha256,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    res
}

/// Inspects `PACK_MANIFEST.json` inside any EL-Manager air-gap `.zip` pack and returns
/// its `artifact_type` (`"repo_mirror"`, `"secdb"`, or `"release"`).
pub fn inspect_pack_artifact_type(zip_path: &Path) -> Result<String> {
    let file = File::open(zip_path).with_context(|| format!("open {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(file).context("open ZIP archive")?;
    let mf = archive
        .by_name(PACK_MANIFEST_ENTRY)
        .context("ZIP missing PACK_MANIFEST.json")?;
    let mut buf = Vec::new();
    mf.take(16 << 20).read_to_end(&mut buf)?;
    let val: serde_json::Value = serde_json::from_slice(&buf)?;
    Ok(val
        .get("artifact_type")
        .and_then(|v| v.as_str())
        .unwrap_or(ARTIFACT_TYPE_REPO_MIRROR)
        .to_string())
}

/// Exports a signed Program Release Packed `.zip` containing server, scanner, and mirror binaries.
pub fn export_release_pack_zip<F>(
    bin_dir: &Path,
    version: &str,
    arch: &str,
    out_zip_path: &Path,
    signer: Option<F>,
) -> Result<ReleaseExportReport>
where
    F: FnOnce(&[u8]) -> Result<PackSignature>,
{
    let ver = validate_safe_id(version)?;
    let ar = validate_safe_id(arch)?;
    let candidates = [
        "rhel-sec-server",
        "rhel-sec-scanner-linux-x86_64",
        "rhel-sec-scanner-linux-aarch64",
        "rhel-mirror",
    ];
    let mut found: Vec<(String, PathBuf)> = Vec::new();
    for name in candidates {
        let p = bin_dir.join(name);
        if p.is_file() {
            found.push((name.to_string(), p));
        }
    }
    if found.is_empty() {
        bail!("no EL-Manager release binaries found under {}", bin_dir.display());
    }

    if let Some(parent) = out_zip_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_zip = out_zip_path.with_extension("zip.part");
    let file = File::create(&tmp_zip)?;
    let mut zw = ZipWriter::new(file);
    let bin_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .large_file(true);

    let mut binaries_map = BTreeMap::new();
    for (name, path) in &found {
        let entry = format!("bin/{name}");
        zw.start_file(&entry, bin_opts)?;
        let mut f = File::open(path)?;
        let mut h = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut sz = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            zw.write_all(&buf[..n])?;
            sz = sz.saturating_add(n as u64);
        }
        let sha = hex::encode(h.finalize());
        binaries_map.insert(name.clone(), FileDigest { sha256: sha, size: sz });
    }
    let mut hasher_state = Sha256::new();
    for (name, dig) in &binaries_map {
        hasher_state.update(format!("{name}:{}:{}\n", dig.sha256, dig.size).as_bytes());
    }
    let canonical_state_sha256 = hex::encode(hasher_state.finalize());
    let pack_id = format!("release-{ver}-linux-{ar}");
    let manifest = ReleasePackManifest {
        schema_version: PACK_SCHEMA_VERSION,
        artifact_type: ARTIFACT_TYPE_RELEASE.to_string(),
        kind: "base".to_string(),
        pack_id: pack_id.clone(),
        version: ver.clone(),
        arch: ar.clone(),
        created_at: unix_now(),
        binaries: binaries_map.clone(),
        canonical_state_sha256,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let text_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .large_file(true);
    zw.start_file(PACK_MANIFEST_ENTRY, text_opts)?;
    zw.write_all(&manifest_bytes)?;

    let mut sums = String::new();
    for (name, dig) in &binaries_map {
        sums.push_str(&format!("{}  bin/{}\n", dig.sha256, name));
    }
    zw.start_file(PACK_SHA256SUMS_ENTRY, text_opts)?;
    zw.write_all(sums.as_bytes())?;

    let mut signed = false;
    if let Some(sign_fn) = signer {
        let sig = sign_fn(&manifest_bytes)?;
        zw.start_file(PACK_SIGNATURE_ENTRY, text_opts)?;
        zw.write_all(&serde_json::to_vec_pretty(&sig)?)?;
        signed = true;
    }

    let finished = zw.finish()?;
    finished.sync_all()?;
    drop(finished);
    fs::rename(&tmp_zip, out_zip_path)?;
    let zip_dig = hash_file_sha256(out_zip_path)?;
    let zip_filename = out_zip_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    Ok(ReleaseExportReport {
        artifact_type: ARTIFACT_TYPE_RELEASE.to_string(),
        pack_id,
        version: ver,
        arch: ar,
        zip_path: out_zip_path.display().to_string(),
        zip_filename,
        zip_bytes: zip_dig.size,
        zip_sha256: zip_dig.sha256,
        binaries: binaries_map.keys().cloned().collect(),
        signed,
    })
}

/// Imports a verified Program Release `.zip` pack: installs scanner binaries live into `target_bin_dir`
/// (enabling automatic fleet rollout) and stages server/mirror binaries safely into `target_bin_dir/staged/`.
pub fn import_release_pack_zip<V>(
    target_bin_dir: &Path,
    zip_path: &Path,
    require_signature: bool,
    verifier: Option<V>,
) -> Result<ReleaseImportReport>
where
    V: FnOnce(&[u8], &PackSignature) -> Result<()>,
{
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;
    for i in 0..archive.len() {
        let ent = archive.by_index(i)?;
        let name = ent.name()?;
        validate_safe_rel_path(name.as_ref())?;
    }
    let manifest_bytes = {
        let mf = archive.by_name(PACK_MANIFEST_ENTRY)?;
        let mut buf = Vec::new();
        mf.take(8 << 20).read_to_end(&mut buf)?;
        buf
    };
    let manifest: ReleasePackManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.artifact_type != ARTIFACT_TYPE_RELEASE {
        bail!("expected artifact_type='release', got '{}'", manifest.artifact_type);
    }

    let sig_opt: Option<PackSignature> = match archive.by_name(PACK_SIGNATURE_ENTRY) {
        Ok(sf) => {
            let mut buf = Vec::new();
            sf.take(1 << 20).read_to_end(&mut buf)?;
            Some(serde_json::from_slice(&buf)?)
        }
        Err(_) => None,
    };
    let signature_status = match (sig_opt, verifier) {
        (Some(sig), Some(verify_fn)) => {
            verify_fn(&manifest_bytes, &sig)?;
            format!("verified ({})", sig.key_id)
        }
        (Some(sig), None) => {
            if require_signature {
                bail!("signature required but no verifier configured");
            }
            format!("present_unverified ({})", sig.key_id)
        }
        (None, _) => {
            if require_signature {
                bail!("PACK_SIGNATURE.json missing while require_signature=true");
            }
            "unsigned".to_string()
        }
    };

    fs::create_dir_all(target_bin_dir)?;
    let staged_dir = target_bin_dir.join("staged");
    fs::create_dir_all(&staged_dir)?;

    let mut installed_binaries = Vec::new();
    let mut staged_binaries = Vec::new();
    let mut state_hasher = Sha256::new();

    for (name, dig) in &manifest.binaries {
        validate_safe_id(name)?;
        let entry = format!("bin/{name}");
        let mut ent = archive
            .by_name(&entry)
            .with_context(|| format!("missing {entry} in release ZIP"))?;
        let is_agent_bin = name.starts_with("rhel-sec-scanner");
        let dst = if is_agent_bin {
            target_bin_dir.join(name)
        } else {
            staged_dir.join(name)
        };
        let tmp = dst.with_extension("import.part");
        let mut out = File::create(&tmp)?;
        let mut h = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut sz = 0u64;
        loop {
            let n = ent.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            sz = sz.saturating_add(n as u64);
        }
        out.sync_all()?;
        drop(out);
        let actual_sha = hex::encode(h.finalize());
        if !actual_sha.eq_ignore_ascii_case(&dig.sha256) || sz != dig.size {
            let _ = fs::remove_file(&tmp);
            bail!("release binary SHA-256 mismatch for {name}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
        }
        fs::rename(&tmp, &dst)?;
        state_hasher.update(format!("{name}:{actual_sha}:{sz}\n").as_bytes());
        if is_agent_bin {
            installed_binaries.push(name.clone());
        } else {
            staged_binaries.push(name.clone());
        }
    }

    let actual_state_sha = hex::encode(state_hasher.finalize());
    if !actual_state_sha.eq_ignore_ascii_case(&manifest.canonical_state_sha256) {
        bail!("release pack canonical state SHA-256 mismatch");
    }

    Ok(ReleaseImportReport {
        artifact_type: ARTIFACT_TYPE_RELEASE.to_string(),
        pack_id: manifest.pack_id,
        version: manifest.version,
        arch: manifest.arch,
        imported_at: unix_now(),
        signature_status,
        identity_verified: true,
        installed_binaries,
        staged_binaries,
        canonical_state_sha256: actual_state_sha,
    })
}

/// Packs an explicit list of `(archive_entry_name, local_file_path)` pairs into a deflated ZIP file.
pub fn pack_files_to_zip(entries: &[(String, PathBuf)], out_zip: &Path) -> Result<u64> {
    if let Some(parent) = out_zip.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = out_zip.with_extension("zip.tmp");
    let f = File::create(&tmp)?;
    let mut zw = ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (arc_name, path) in entries {
        if !path.is_file() {
            continue;
        }
        zw.start_file(arc_name, opts)?;
        let mut src = File::open(path)?;
        std::io::copy(&mut src, &mut zw)?;
    }
    zw.finish()?;
    fs::rename(&tmp, out_zip)?;
    Ok(fs::metadata(out_zip)?.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secdb_base_incremental_and_arbitrary_redelta_preserve_exact_sha256() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let xfer = tempfile::tempdir().unwrap();

        // Build 3 realistic synthetic Sec-DB payloads (incompressible base + small incremental edits)
        let mut db1 = vec![0u8; 256 * 1024];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for b in &mut db1 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        let mut db2 = db1.clone();
        db2[1000..1200].fill(0xAA);
        db2.extend_from_slice(b"CVE-2026-90001|RHSA-2026:9001|openssl|fixed\n");

        let mut db3 = db2.clone();
        db3[20000..20300].fill(0x55);
        db3.extend_from_slice(b"CVE-2026-90002|RHSA-2026:9002|glibc|fixed\n");

        let p1 = xfer.path().join("db1.sqlite");
        let p2 = xfer.path().join("db2.sqlite");
        let p3 = xfer.path().join("db3.sqlite");
        fs::write(&p1, &db1).unwrap();
        fs::write(&p2, &db2).unwrap();
        fs::write(&p3, &db3).unwrap();

        let s1 = create_secdb_snapshot(src.path(), &p1, Some("secdb-s1"), "base", "2026-12-01").unwrap();
        let s2 = create_secdb_snapshot(src.path(), &p2, Some("secdb-s2"), "wk1", "2026-12-08").unwrap();
        let s3 = create_secdb_snapshot(src.path(), &p3, Some("secdb-s3"), "wk2", "2026-12-15").unwrap();
        assert_eq!(s3.parent_snapshot_id.as_deref(), Some("secdb-s2"));

        // 1. Export Base S1 + Incremental S1->S2 + Re-delta Jump S1->S3!
        let z_base = xfer.path().join("secdb-base-s1.zip");
        let z_12 = xfer.path().join("secdb-delta-s1-to-s2.zip");
        let z_13 = xfer.path().join("secdb-delta-s1-to-s3.zip");

        let e1 = export_secdb_pack_zip(src.path(), None, "secdb-s1", &z_base, None::<fn(&[u8]) -> Result<PackSignature>>).unwrap();
        let e12 = export_secdb_pack_zip(src.path(), Some("secdb-s1"), "secdb-s2", &z_12, None::<fn(&[u8]) -> Result<PackSignature>>).unwrap();
        let e13 = export_secdb_pack_zip(src.path(), Some("secdb-s1"), "secdb-s3", &z_13, None::<fn(&[u8]) -> Result<PackSignature>>).unwrap();

        assert_eq!(e1.kind, "base");
        assert_eq!(e12.kind, "incremental");
        assert_eq!(e13.kind, "incremental");
        // Delta patch must be DRAMATICALLY smaller than full base!
        assert!(e12.payload_size < e1.zip_bytes / 10, "expected tiny delta, got {} vs {}", e12.payload_size, e1.zip_bytes);
        assert!(e13.payload_size < e1.zip_bytes / 10);
        assert_eq!(inspect_pack_artifact_type(&z_13).unwrap(), ARTIFACT_TYPE_SECDB);

        // 2. Importing delta without base must fail closed!
        assert!(import_secdb_pack_zip(dst.path(), &z_12, false, None::<fn(&[u8], &PackSignature) -> Result<()>>).is_err());

        // 3. Import Base S1 -> Import Jump Re-delta S1->S3 directly -> verify BIT-FOR-BIT EXACT SHA-256!
        let i1 = import_secdb_pack_zip(dst.path(), &z_base, false, None::<fn(&[u8], &PackSignature) -> Result<()>>).unwrap();
        assert!(i1.identity_verified);
        assert_eq!(i1.raw_sqlite_sha256, s1.raw_sqlite_sha256);

        let i13 = import_secdb_pack_zip(dst.path(), &z_13, false, None::<fn(&[u8], &PackSignature) -> Result<()>>).unwrap();
        assert!(i13.identity_verified);
        assert_eq!(i13.raw_sqlite_sha256, s3.raw_sqlite_sha256);
        assert_eq!(i13.raw_sqlite_size, s3.raw_sqlite_size);

        // 4. Verify virtual delta-chain storage saved space on source & materializes cleanly for deploy!
        assert_eq!(s1.storage_kind, "full");
        assert_eq!(s2.storage_kind, "delta");
        assert_eq!(s2.delta_base_snapshot_id.as_deref(), Some("secdb-s1"));
        assert!(s2.stored_bytes < s1.stored_bytes / 2, "expected compact virtual delta, got {} vs {}", s2.stored_bytes, s1.stored_bytes);
        // Deleting base while delta children depend on it must fail closed!
        assert!(delete_secdb_snapshot(src.path(), "secdb-s1").is_err());
        let (mat_snap, mat_zst, _) = materialize_secdb_snapshot_for_deploy(src.path(), "secdb-s3").unwrap();
        assert_eq!(mat_snap.raw_sqlite_sha256, s3.raw_sqlite_sha256);
        assert!(mat_zst.is_file());
    }

    #[test]
    fn release_pack_export_and_import_roundtrip() {
        let src_bin = tempfile::tempdir().unwrap();
        let dst_bin = tempfile::tempdir().unwrap();
        let xfer = tempfile::tempdir().unwrap();
        fs::write(src_bin.path().join("rhel-sec-server"), b"ELF-SERVER-BYTES").unwrap();
        fs::write(src_bin.path().join("rhel-sec-scanner-linux-x86_64"), b"ELF-SCANNER-BYTES").unwrap();

        let rel_zip = xfer.path().join("release-0.7.0-linux-x86_64.zip");
        let exp = export_release_pack_zip(
            src_bin.path(),
            "0.7.0",
            "x86_64",
            &rel_zip,
            None::<fn(&[u8]) -> Result<PackSignature>>,
        )
        .unwrap();
        assert_eq!(exp.binaries.len(), 2);
        assert_eq!(inspect_pack_artifact_type(&rel_zip).unwrap(), ARTIFACT_TYPE_RELEASE);

        let imp = import_release_pack_zip(
            dst_bin.path(),
            &rel_zip,
            false,
            None::<fn(&[u8], &PackSignature) -> Result<()>>,
        )
        .unwrap();
        assert!(imp.identity_verified);
        assert_eq!(imp.installed_binaries, vec!["rhel-sec-scanner-linux-x86_64"]);
        assert_eq!(imp.staged_binaries, vec!["rhel-sec-server"]);
        assert!(dst_bin.path().join("rhel-sec-scanner-linux-x86_64").is_file());
        assert!(dst_bin.path().join("staged/rhel-sec-server").is_file());
    }
}
