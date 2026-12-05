use rhel_core::json;
use rhel_core::model::HostScan;
use rhel_core::sha256::sha256_hex;
use rhel_core::storage_path::{safe_join, StorageName};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Scan files live in a dedicated directory alongside the Sec-DB directory.
/// Only the server's fixed-size digest and a fixed suffix reach a file name.
pub(super) struct ScanStorage(PathBuf);

impl ScanStorage {
    pub fn open(upload_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(upload_dir)?;
        let records = safe_join(upload_dir, ["records"])?;
        fs::create_dir_all(&records)?;
        let store = Self(records);
        // Move only recognizable legacy uploads. Moving the optional RPM database
        // first leaves the JSON available to retry after an interrupted migration.
        let mut summaries = Vec::new();
        let mut databases = BTreeMap::new();
        for entry in fs::read_dir(upload_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                summaries.push(path);
            } else if let Some(id) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".rpmdb.sqlite"))
            {
                databases.insert(id.to_owned(), path);
            }
        }
        for path in summaries {
            let data = fs::read(&path)?;
            let Ok(text) = std::str::from_utf8(&data) else {
                continue;
            };
            let Ok(value) = json::parse(text) else {
                continue;
            };
            let Ok(scan) = HostScan::from_json(&value) else {
                continue;
            };
            let id = scan.scan_id;
            // A differently named JSON document may be an operator-provided
            // seed. Keep it in place and preserve the existing read-only import.
            if path.file_stem().and_then(|n| n.to_str()) != Some(id.as_str()) {
                continue;
            }
            // Source paths come only from the directory enumeration. Old IDs may
            // exceed today's character or length limit and are only ever hashed.
            if let Some(raw) = databases.remove(&id) {
                store.move_legacy(&raw, &id, ".rpmdb.sqlite")?;
            }
            store.move_legacy(&path, &id, ".json")?;
        }
        Ok(store)
    }

    fn move_legacy(&self, old: &Path, id: &str, suffix: &str) -> io::Result<()> {
        let destination = self.path(id, suffix)?;
        // Both locations are on the upload filesystem. Resume a move interrupted
        // after the link was published without replacing another record.
        use std::os::unix::fs::MetadataExt;
        match fs::hard_link(old, &destination) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let a = fs::symlink_metadata(old)?;
                let b = fs::symlink_metadata(destination)?;
                if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                    return Err(e);
                }
            }
            result => result?,
        }
        fs::remove_file(old)
    }

    fn path(&self, id: &str, suffix: &str) -> io::Result<PathBuf> {
        safe_join(&self.0, [format!("{}{suffix}", sha256_hex(id.as_bytes()))])
    }

    pub fn load(&self, scans: &mut BTreeMap<String, HostScan>) {
        super::load_scans_from_dir(&self.0.to_string_lossy(), scans)
    }

    pub fn save(&self, scan: &HostScan, rpmdb: Option<&[u8]>) -> io::Result<()> {
        let path = self.path(&scan.scan_id, ".json")?;
        let mut data = tempfile::NamedTempFile::new_in(&self.0)?;
        data.write_all(scan.to_json().to_json_pretty().as_bytes())?;
        if let Some(bytes) = rpmdb {
            let raw = self.path(&scan.scan_id, ".rpmdb.sqlite")?;
            let mut file = tempfile::NamedTempFile::new_in(&self.0)?;
            file.write_all(bytes)?;
            file.persist_noclobber(&raw)?;
            if let Err(e) = data.persist_noclobber(path) {
                fs::remove_file(raw)?;
                return Err(e.error);
            }
        } else {
            data.persist_noclobber(path)?;
        }
        Ok(())
    }

    /// Only an authenticated administrative edit of a record already in memory.
    pub fn save_admin_assignment(&self, scan: &HostScan) -> io::Result<()> {
        let path = self.path(&scan.scan_id, ".json")?;
        let mut file = tempfile::NamedTempFile::new_in(&self.0)?;
        file.write_all(scan.to_json().to_json_pretty().as_bytes())?;
        file.persist(path)?;
        Ok(())
    }

    pub fn remove(&self, id: &str) -> io::Result<()> {
        for suffix in [".rpmdb.sqlite", ".json"] {
            match fs::remove_file(self.path(id, suffix)?) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                result => result?,
            }
        }
        Ok(())
    }
}

/// Preserve readable generated IDs while keeping a long valid hostname in bounds.
pub(super) fn generated_id(host: &str, prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let suffix = format!("{prefix}{time}-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let id = format!("{host}-{suffix}");
    if StorageName::new(&id).is_ok() {
        id
    } else {
        format!("{}-{suffix}", sha256_hex(host.as_bytes()))
    }
}

pub(super) fn authorize_upload(
    host: &str,
    id: &str,
    agent_host: Option<&str>,
) -> Result<(), (u16, &'static str)> {
    if StorageName::new(host).is_err() || StorageName::new(id).is_err() {
        return Err((400, "invalid scan or host name"));
    }
    if agent_host.is_some_and(|owner| owner != host) {
        return Err((403, "scan hostname does not match registered agent"));
    }
    Ok(())
}
