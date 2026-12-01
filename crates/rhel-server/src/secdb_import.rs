//! Import from operator-managed sources into the service's writable data directory.
use super::*;

#[derive(Debug)]
pub(super) enum ImportError {
    Denied(&'static str),
    Signature(maintenance::SignatureError),
    Failed(&'static str),
    Unavailable,
}

impl ImportError {
    pub(super) fn respond(
        self,
        stream: &mut TcpStream,
        state: &AppState,
        actor: &str,
        action: &str,
    ) {
        let (status, outcome, message, detail) = match self {
            Self::Denied(msg) => (400, "denied", msg, msg),
            Self::Signature(reason) => (
                400,
                "denied",
                "Sec-DB signature verification rejected",
                reason.description(),
            ),
            Self::Failed(msg) => (500, "failed", msg, msg),
            Self::Unavailable => (
                503,
                "failed",
                "Sec-DB verifier unavailable",
                "Sec-DB verifier unavailable",
            ),
        };
        state.audit.record(actor, action, "secdb", outcome, detail);
        send_json(
            stream,
            status,
            &obj(vec![("error", JsonValue::String(message.into()))]),
        );
    }
}

pub(super) fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

impl AppState {
    fn read_import(&self, requested: Option<&str>) -> Result<(Vec<u8>, bool), ImportError> {
        use ImportError::{Denied, Failed};
        let active = self.secdb_path.read().unwrap().clone();
        let configured = &self.secdb_source;
        let path = requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(Path::new)
            .unwrap_or(Path::new(&active));
        let deployed = path == configured;
        let source = if deployed || path == Path::new(&active) {
            path.to_owned()
        } else {
            let staging = &self.secdb_import_dir;
            let name = path.file_name().ok_or(Denied("invalid Sec-DB source"))?;
            let dir = fs::canonicalize(staging)
                .map_err(|_| Failed("Sec-DB source directory unavailable"))?;
            if path != Path::new(name) {
                let parent =
                    fs::canonicalize(parent_dir(path)).map_err(|error| match error.kind() {
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => {
                            Denied("invalid Sec-DB source")
                        }
                        _ => Failed("Sec-DB source directory unavailable"),
                    })?;
                if parent != dir {
                    return Err(Denied("invalid Sec-DB source"));
                }
            }
            // Use the configured directory, never the caller's parent path.
            dir.join(name)
        };
        let invalid = Denied("invalid Sec-DB source");
        let metadata = if deployed {
            fs::metadata(&source)
        } else {
            fs::symlink_metadata(&source)
        };
        let meta = metadata.map_err(|e| {
            if !deployed && path != Path::new(&active) && e.kind() == std::io::ErrorKind::NotFound {
                Denied("invalid Sec-DB source")
            } else {
                Failed("Sec-DB source unavailable")
            }
        })?;
        if !meta.is_file() || meta.len() > MAX_SECDB_BYTES {
            return Err(invalid);
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        // O_NONBLOCK prevents a simultaneous replacement with a FIFO from stalling
        // the worker. O_NOFOLLOW applies to client-selected leaf names only.
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "powerpc64",
                target_arch = "s390x"
            )
        ))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NONBLOCK: i32 = 0x800;
            const O_NOFOLLOW: i32 = if cfg!(any(target_arch = "aarch64", target_arch = "powerpc64"))
            {
                0x8000
            } else {
                0x20000
            };
            options.custom_flags(if deployed {
                O_NONBLOCK
            } else {
                O_NONBLOCK | O_NOFOLLOW
            });
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NONBLOCK: i32 = 4;
            const O_NOFOLLOW: i32 = 0x100;
            options.custom_flags(if deployed {
                O_NONBLOCK
            } else {
                O_NONBLOCK | O_NOFOLLOW
            });
        }
        // Operators control these directories. Also check the opened file identity
        // before reading, so an atomic deployment swap cannot substitute a different inode.
        let file = options
            .open(&source)
            .map_err(|_| Failed("Sec-DB source unavailable"))?;
        let opened = file
            .metadata()
            .map_err(|_| Failed("Sec-DB source unavailable"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                return Err(Failed("Sec-DB source changed during reload"));
            }
        }
        if !opened.is_file() || opened.len() > MAX_SECDB_BYTES {
            return Err(invalid);
        }
        let mut bytes = Vec::new();
        file.take(MAX_SECDB_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Failed("Sec-DB source read failed"))?;
        if bytes.len() as u64 > MAX_SECDB_BYTES {
            return Err(Denied("Sec-DB size limit exceeded"));
        }
        Ok((bytes, deployed))
    }

    pub(super) fn reload_secdb(
        &self,
        new_path: Option<&str>,
        hash: Option<&str>,
        manifest: &str,
    ) -> Result<(String, String, usize, String), ImportError> {
        self.require_secdb_verifier(manifest)?;
        let (bytes, deployed) = self.read_import(new_path)?;
        let (version, kind, count, digest, _) =
            self.publish_secdb(&bytes, hash, manifest, deployed)?;
        Ok((version, kind, count, digest))
    }

    fn require_secdb_verifier(&self, manifest: &str) -> Result<&dyn SecDbVerifier, ImportError> {
        let verifier = self
            .secdb_verifier
            .as_deref()
            .ok_or(ImportError::Unavailable)?;
        if manifest.trim().is_empty() {
            return Err(ImportError::Denied("signed manifest required"));
        }
        Ok(verifier)
    }

    pub(super) fn upload_and_reload_secdb(
        &self,
        bytes: &[u8],
        hash: Option<&str>,
        manifest: &str,
    ) -> Result<(String, String, usize, String, String), ImportError> {
        self.publish_secdb(bytes, hash, manifest, false)
    }

    fn publish_secdb(
        &self,
        bytes: &[u8],
        expected_sha256: Option<&str>,
        manifest: &str,
        deployed: bool,
    ) -> Result<(String, String, usize, String, String), ImportError> {
        use ImportError::{Denied, Failed};
        let verifier = self.require_secdb_verifier(manifest)?;
        verifier
            .verify(bytes, manifest, &Default::default())
            .map_err(ImportError::Signature)?;
        let dir = self.scan_dir.join("secdb");
        fs::create_dir_all(&dir).map_err(|_| Failed("Sec-DB staging unavailable"))?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("publish.lock"))
            .map_err(|_| Failed("Sec-DB publication lock unavailable"))?;
        lock.lock()
            .map_err(|_| Failed("Sec-DB publication lock unavailable"))?;
        let previous = checkpoint(&dir)
            .map_err(|_| Failed("invalid Sec-DB checkpoint"))?
            .map(|p| p.history)
            .unwrap_or_default();
        let digest = sha256_hex(bytes);
        if expected_sha256
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .is_some_and(|hash| !digest.eq_ignore_ascii_case(hash))
        {
            return Err(Denied("Sec-DB SHA-256 mismatch"));
        }
        let suffix = if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            ".sqlite.zst"
        } else if bytes.starts_with(b"SQLite format 3") {
            ".sqlite"
        } else {
            ".json"
        };
        let dest = dir.join(format!("secdb-{digest}{suffix}"));
        let mut staged = tempfile::Builder::new()
            .suffix(suffix)
            .tempfile_in(&dir)
            .map_err(|_| Failed("Sec-DB staging unavailable"))?;
        staged
            .write_all(bytes)
            .map_err(|_| Failed("Sec-DB staging write failed"))?;
        let next =
            Matcher::load_from_file(staged.path()).map_err(|_| Failed("invalid Sec-DB format"))?;
        let path = dest.to_string_lossy().into_owned();
        let result = (
            next.version.clone(),
            next.backend_kind.clone(),
            next.advisory_count,
            digest.clone(),
            path.clone(),
        );
        let mut matcher = self.matcher.write().unwrap();
        let history = verifier
            .verify(bytes, manifest, &previous)
            .map_err(ImportError::Signature)?;
        staged
            .as_file()
            .sync_all()
            .map_err(|_| Failed("Sec-DB staging sync failed"))?;
        staged
            .persist(&dest)
            .map_err(|_| Failed("Sec-DB publication failed"))?;
        let directory = fs::File::open(&dir).map_err(|_| Failed("Sec-DB directory unavailable"))?;
        directory
            .sync_all()
            .map_err(|_| Failed("Sec-DB directory sync failed"))?;
        let current = Checkpoint {
            digest: digest.clone(),
            suffix: suffix.into(),
            history,
        };
        let mut file = tempfile::NamedTempFile::new_in(&dir)
            .map_err(|_| Failed("checkpoint staging failed"))?;
        serde_json::to_writer(&mut file, &current)
            .map_err(|_| Failed("checkpoint write failed"))?;
        file.as_file()
            .sync_all()
            .map_err(|_| Failed("checkpoint sync failed"))?;
        file.persist(dir.join("active.json"))
            .map_err(|_| Failed("checkpoint publication failed"))?;
        directory
            .sync_all()
            .map_err(|_| Failed("checkpoint directory sync failed"))?;
        *self.secdb_path.write().unwrap() = if deployed {
            self.secdb_source.to_string_lossy().into_owned()
        } else {
            path
        };
        *self.secdb_sha256.write().unwrap() = digest;
        *matcher = next;
        Ok(result)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    digest: String,
    suffix: String,
    history: rhel_crypto::BundleHistory,
}

fn checkpoint(dir: &Path) -> std::io::Result<Option<Checkpoint>> {
    match rhel_trust_store::bounded_file(&dir.join("active.json"), 4096) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) fn restore(scan_dir: &Path, initial: &Path) -> std::io::Result<(PathBuf, String)> {
    let dir = scan_dir.join("secdb");
    let active = checkpoint(&dir)?;
    let path = match &active {
        None => initial.to_owned(),
        Some(p)
            if p.digest.len() == 64
                && p.digest.bytes().all(|c| c.is_ascii_hexdigit())
                && matches!(p.suffix.as_str(), ".json" | ".sqlite" | ".sqlite.zst") =>
        {
            dir.join(format!("secdb-{}{}", p.digest, p.suffix))
        }
        Some(_) => {
            return Err(std::io::Error::other(
                "invalid security database checkpoint",
            ))
        }
    };
    let bytes = rhel_trust_store::bounded_file(&path, MAX_SECDB_BYTES as usize)?;
    let digest = sha256_hex(&bytes);
    if active.is_some_and(|p| p.digest != digest) {
        return Err(std::io::Error::other(
            "published security database digest mismatch",
        ));
    }
    Ok((path, digest))
}

impl SecDbVerifier for rhel_trust_store::LocalPolicy {
    fn verify(
        &self,
        bytes: &[u8],
        manifest: &str,
        previous: &rhel_crypto::BundleHistory,
    ) -> Result<rhel_crypto::BundleHistory, maintenance::SignatureError> {
        use maintenance::SignatureError as S;
        let reason = |e| match e {
            rhel_crypto::Error::Expired(_) => S::Expired,
            rhel_crypto::Error::UnknownKey | rhel_crypto::Error::Revoked => S::UnknownKey,
            _ => S::Invalid,
        };
        let clock = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|v| v.as_secs())
                .map_err(|_| S::Invalid)
        };
        let at = clock()?;
        let policy = self.current(at).map_err(|_| S::Invalid)?;
        let signed = rhel_crypto::decode_bundle(manifest.as_bytes()).map_err(|_| S::Malformed)?;
        let mut verified = signed
            .verify_bundle(&policy, at, previous)
            .map_err(reason)?;
        if verified.manifest().snapshot_id != "secdb" || verified.manifest().blobs.len() != 1 {
            return Err(S::Invalid);
        }
        let digest = *verified.manifest().blobs.keys().next().ok_or(S::Invalid)?;
        verified.verify_blob(digest, bytes).map_err(reason)?;
        let at = clock()?;
        verified
            .finish(&self.current(at).map_err(|_| S::Invalid)?, at, previous)
            .map_err(reason)
    }
}
