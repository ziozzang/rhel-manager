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
        self.require_secdb_verifier(manifest)?
            .verify(bytes, manifest)
            .map_err(ImportError::Signature)?;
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
        let dir = self.scan_dir.join("secdb");
        fs::create_dir_all(&dir).map_err(|_| Failed("Sec-DB staging unavailable"))?;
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
        staged
            .persist(&dest)
            .map_err(|_| Failed("Sec-DB publication failed"))?;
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
