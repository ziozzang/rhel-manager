//! Bounded local disk spool for agent snapshot uploads during server outages.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

/// Maximum total bytes retained in the local offline spool directory (50 MiB).
pub const MAX_SPOOL_BYTES: u64 = 50 * 1024 * 1024;

static SPOOL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct SpoolManager {
    dir: PathBuf,
    max_bytes: u64,
}

impl SpoolManager {
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self::with_limit(dir, MAX_SPOOL_BYTES)
    }

    pub fn with_limit(dir: impl AsRef<Path>, max_bytes: u64) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
            max_bytes,
        }
    }

    /// Lists pending spooled snapshot files in chronological (oldest-first) order.
    pub fn list_pending(&self) -> Result<Vec<(PathBuf, u64)>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(&self.dir)
            .with_context(|| format!("read spool dir {}", self.dir.display()))?
        {
            let entry = entry?;
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".json") && !name.starts_with('.') {
                entries.push((name, entry.path(), meta.len()));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(entries.into_iter().map(|(_, p, sz)| (p, sz)).collect())
    }

    #[cfg(test)]
    pub fn total_bytes(&self) -> Result<u64> {
        Ok(self.list_pending()?.into_iter().map(|(_, sz)| sz).sum())
    }

    /// Persists a serialized snapshot payload into the spool, evicting the oldest entries
    /// first so total spooled bytes never exceed `self.max_bytes` (50 MiB by default).
    pub fn push(&self, label: &str, payload: &[u8]) -> Result<PathBuf> {
        let len = payload.len() as u64;
        if len > self.max_bytes {
            bail!(
                "snapshot payload ({} bytes) exceeds max spool quota ({} bytes)",
                len,
                self.max_bytes
            );
        }
        ensure_private_dir(&self.dir)?;

        let mut existing = self.list_pending()?;
        let mut current_total: u64 = existing.iter().map(|(_, sz)| *sz).sum();
        for (old_path, old_size) in existing.drain(..) {
            if current_total.saturating_add(len) <= self.max_bytes {
                break;
            }
            if fs::remove_file(&old_path).is_ok() {
                current_total = current_total.saturating_sub(old_size);
            }
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
        let safe_label: String = label
            .chars()
            .take(40)
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let fname = format!("{now_ms:016}-{seq:06}-{safe_label}.json");
        let dest = self.dir.join(&fname);

        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)
            .with_context(|| format!("create temp spool file in {}", self.dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        tmp.write_all(payload)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&dest)
            .map_err(|e| anyhow::anyhow!("persist spool {}: {}", dest.display(), e.error))?;
        Ok(dest)
    }

    pub fn remove(&self, path: &Path) -> Result<()> {
        match fs::remove_file(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            res => res.map_err(Into::into),
        }
    }
}

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create dir {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let _ = OpenOptions::new().read(true).open(dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_spool_cap_is_50_mib_and_evicts_oldest() {
        assert_eq!(MAX_SPOOL_BYTES, 50 * 1024 * 1024);
        let tmp = tempfile::tempdir().unwrap();
        let mgr = SpoolManager::with_limit(tmp.path().join("spool"), 1024);

        let p1 = mgr.push("snap-1", &[b'a'; 400]).unwrap();
        let p2 = mgr.push("snap-2", &[b'b'; 400]).unwrap();
        assert!(p1.exists() && p2.exists());
        assert_eq!(mgr.total_bytes().unwrap(), 800);

        // Adding 400 bytes exceeds 1024 -> evicts p1 first!
        let p3 = mgr.push("snap-3", &[b'c'; 400]).unwrap();
        assert!(!p1.exists(), "oldest spool file must be evicted");
        assert!(p2.exists());
        assert!(p3.exists());
        assert_eq!(mgr.total_bytes().unwrap(), 800);

        // Payload larger than cap is rejected cleanly.
        assert!(mgr.push("huge", &[b'x'; 2048]).is_err());
    }
}
