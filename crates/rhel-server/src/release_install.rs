//! Local release installation. Callers supply only the executable path and release selection.
use super::*;
use rhel_crypto::{decode_release, sha256, ServerRelease};
use rhel_trust_store::{bounded_file, LocalPolicy};
use std::os::unix::fs::PermissionsExt;

fn trust_dir() -> Result<PathBuf, String> {
    env::var_os("RHEL_TRUST_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME").map(|p| PathBuf::from(p).join(".config/rhel-manager/trust"))
        })
        .ok_or_else(|| "release trust directory unavailable".into())
}

fn authenticate(proof: &[u8], trust: &Path) -> anyhow::Result<ServerRelease> {
    let now = unix_now();
    let policy = LocalPolicy::open(trust)?.current(now)?;
    let signed = decode_release(proof)?;
    let release = signed.verify_release(&policy, now)?;
    anyhow::ensure!(
        release.os == env::consts::OS && release.arch == env::consts::ARCH,
        "release targets a different platform"
    );
    Ok(release.clone())
}

fn publish(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing install directory"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub(crate) fn apply_update_to_binary(
    cfg: &UpdaterConfig,
    check: &UpdateCheckResult,
    exe: &Path,
) -> Result<UpdateApplyResult, String> {
    install(cfg, check, exe, &trust_dir()?).map_err(|e| e.to_string())
}

fn install(
    cfg: &UpdaterConfig,
    check: &UpdateCheckResult,
    exe: &Path,
    trust: &Path,
) -> anyhow::Result<UpdateApplyResult> {
    let asset = check
        .asset
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing server release asset"))?;
    let base = if check.endpoint.starts_with("https://") || check.endpoint.starts_with("http://") {
        None
    } else {
        let parent = Path::new(
            check
                .endpoint
                .strip_prefix("file://")
                .unwrap_or(&check.endpoint),
        )
        .parent();
        Some(
            parent
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )
    };
    let fetch = |location: &str, limit| {
        fetch_bytes_from_url_or_path(location, cfg, Some("application/octet-stream"), base, limit)
            .map_err(anyhow::Error::msg)
    };
    let proof = fetch(
        &format!("{}.sig", asset.download_url),
        rhel_crypto::MAX_WIRE_BYTES,
    )
    .map_err(|_| anyhow::anyhow!("signed server release required"))?;
    let release = authenticate(&proof, trust)?;
    anyhow::ensure!(
        release.version == check.latest_version
            && release.asset_name == asset.name
            && compare_versions(&release.version, &check.current_version) == Ordering::Greater,
        "release version or asset mismatch"
    );
    let raw = fetch(&asset.download_url, MAX_RELEASE_ASSET)?;
    anyhow::ensure!(
        sha256(&raw) == release.asset_sha256,
        "release asset digest mismatch"
    );
    if !asset.sha256.trim().is_empty() {
        anyhow::ensure!(
            rhel_core::sha256::sha256_hex(&raw).eq_ignore_ascii_case(asset.sha256.trim()),
            "published checksum mismatch"
        );
    }
    let bytes = if asset.name.ends_with(".tar.gz") || asset.name.ends_with(".tgz") {
        extract_server_binary_from_targz(&raw, "rhel-sec-server").map_err(anyhow::Error::msg)?
    } else {
        raw
    };
    anyhow::ensure!(
        sha256(&bytes) == release.binary_sha256,
        "release executable digest mismatch"
    );
    verify_executable_magic(&bytes).map_err(anyhow::Error::msg)?;
    let dir = fs::File::open(
        exe.parent()
            .ok_or_else(|| anyhow::anyhow!("missing install directory"))?,
    )?;
    dir.lock()?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let running = fs::metadata("/proc/self/exe")?;
        let current = fs::metadata(exe)?;
        anyhow::ensure!(
            (running.dev(), running.ino()) == (current.dev(), current.ino()),
            "installed server changed during update"
        );
    }
    let previous = bounded_file(exe, MAX_RELEASE_ASSET)?;
    let backup = exe.with_extension("prev");
    // Content-addressed receipts remain usable across an interrupted publication.
    publish(&receipt(exe, &bytes), &proof, 0o644)?;
    publish(&backup, &previous, 0o755)?;
    publish(exe, &bytes, 0o755)?;
    Ok(UpdateApplyResult {
        previous_version: check.current_version.clone(),
        new_version: release.version,
        binary_path: exe.display().to_string(),
        backup_path: backup.display().to_string(),
        sha256: rhel_core::sha256::sha256_hex(&bytes),
        bytes_written: bytes.len(),
    })
}

fn receipt(exe: &Path, bytes: &[u8]) -> PathBuf {
    exe.with_extension(format!("{}.sig", rhel_core::sha256::sha256_hex(bytes)))
}

pub(crate) fn rollback_binary(exe: &Path) -> Result<JsonValue, String> {
    restore(exe, &trust_dir()?).map_err(|e| e.to_string())
}

fn restore(exe: &Path, trust: &Path) -> anyhow::Result<JsonValue> {
    let dir = fs::File::open(
        exe.parent()
            .ok_or_else(|| anyhow::anyhow!("missing install directory"))?,
    )?;
    dir.lock()?;
    let backup = exe.with_extension("prev");
    let bytes = bounded_file(&backup, MAX_RELEASE_ASSET)?;
    let proof = bounded_file(&receipt(exe, &bytes), rhel_crypto::MAX_WIRE_BYTES)?;
    let release = authenticate(&proof, trust)?;
    anyhow::ensure!(
        release.binary_sha256 == sha256(&bytes),
        "backup executable digest mismatch"
    );
    verify_executable_magic(&bytes).map_err(anyhow::Error::msg)?;
    publish(exe, &bytes, 0o755)?;
    Ok(obj(vec![
        ("status", JsonValue::String("rolled_back".into())),
        ("binary_path", JsonValue::String(exe.display().to_string())),
        (
            "restored_from",
            JsonValue::String(backup.display().to_string()),
        ),
        (
            "sha256",
            JsonValue::String(rhel_core::sha256::sha256_hex(&bytes)),
        ),
    ]))
}
