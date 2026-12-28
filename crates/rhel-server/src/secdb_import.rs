//! Import from operator-managed sources into the service's writable data directory.
use super::*;
use rhel_secdb_core::delivery;
use ImportError::{Denied, Failed};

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

fn read_regular(
    source: &Path,
    deployed: bool,
    client_selected: bool,
    limit: u64,
) -> Result<Vec<u8>, ImportError> {
    let invalid = Denied("invalid Sec-DB source");
    let metadata = if deployed {
        fs::metadata(source)
    } else {
        fs::symlink_metadata(source)
    };
    let meta = metadata.map_err(|e| {
        if client_selected && e.kind() == std::io::ErrorKind::NotFound {
            Denied("invalid Sec-DB source")
        } else {
            Failed("Sec-DB source unavailable")
        }
    })?;
    if !meta.is_file() || meta.len() > limit {
        return Err(invalid);
    }
    use rustix::fs::{open, Mode, OFlags};
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if !deployed {
        flags |= OFlags::NOFOLLOW;
    }
    let file = fs::File::from(
        open(source, flags, Mode::empty()).map_err(|_| Failed("Sec-DB source unavailable"))?,
    );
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
    if !opened.is_file() || opened.len() > limit {
        return Err(invalid);
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failed("Sec-DB source read failed"))?;
    if bytes.len() as u64 > limit {
        return Err(Denied("Sec-DB size limit exceeded"));
    }
    Ok(bytes)
}

impl AppState {
    fn read_import(&self, requested: Option<&str>) -> Result<(Vec<u8>, bool), ImportError> {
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
        let bytes = read_regular(
            &source,
            deployed,
            !deployed && path != Path::new(&active),
            MAX_SECDB_BYTES,
        )?;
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
            self.admit(&bytes, hash, manifest, deployed, None)?;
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
        self.admit(bytes, hash, manifest, false, None)
    }

    fn admit(
        &self,
        bytes: &[u8],
        expected_sha256: Option<&str>,
        manifest: &str,
        deployed: bool,
        refresh_force: Option<bool>,
    ) -> Result<Publication, ImportError> {
        let verifier = self.require_secdb_verifier(manifest)?;
        verifier
            .verify(bytes, manifest, &Default::default())
            .map_err(ImportError::Signature)?;
        let dir = self.scan_dir.join("secdb");
        let _lock = publication_lock(&dir)?;
        let current = checkpoint(&dir)
            .map_err(|_| Failed("invalid Sec-DB checkpoint"))?
            .unwrap_or_default();
        let digest = sha256_hex(bytes);
        if expected_sha256
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .is_some_and(|hash| !digest.eq_ignore_ascii_case(hash))
        {
            return Err(Denied("Sec-DB SHA-256 mismatch"));
        }
        let envelope_digest = sha256_hex(manifest.as_bytes());
        let same_publication = refresh_force.is_some()
            && current.digest == digest
            && current
                .editions
                .get(&digest)
                .is_some_and(|e| e.manifest_sha256 == envelope_digest);
        let previous = if same_publication {
            Default::default()
        } else {
            current.history.clone()
        };
        let verify = || {
            verifier
                .verify(bytes, manifest, &previous)
                .map_err(ImportError::Signature)
        };
        if same_publication
            && refresh_force == Some(false)
            && *self.secdb_sha256.read().unwrap() == digest
        {
            let matcher = self.matcher.read().unwrap();
            return Ok((
                matcher.version.clone(),
                matcher.backend_kind.clone(),
                matcher.advisory_count,
                digest,
                self.secdb_path.read().unwrap().clone(),
            ));
        }
        self.activate(current, bytes, digest, &envelope_digest, deployed, |c| {
            let checked = verify()?;
            let mut signed = tempfile::NamedTempFile::new_in(&dir)
                .map_err(|_| Failed("manifest staging failed"))?;
            signed
                .write_all(manifest.as_bytes())
                .and_then(|_| signed.as_file().sync_all())
                .map_err(|_| Failed("manifest staging failed"))?;
            signed
                .persist(dir.join(format!("manifest-{envelope_digest}.json")))
                .map_err(|_| Failed("manifest publication failed"))?;
            if !same_publication {
                c.history = checked;
            }
            Ok(())
        })
    }

    fn activate(
        &self,
        mut current: Checkpoint,
        bytes: &[u8],
        digest: String,
        manifest_sha256: &str,
        deployed: bool,
        verify: impl FnOnce(&mut Checkpoint) -> Result<(), ImportError>,
    ) -> Result<Publication, ImportError> {
        let dir = self.scan_dir.join("secdb");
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
        let mut next =
            Matcher::load_active(staged.path(), &self.scan_dir.join("secdb-cache"), &digest)
                .map_err(|_| Failed("invalid Sec-DB format"))?;
        let path = dest.to_string_lossy().into_owned();
        let result = (
            next.version.clone(),
            next.backend_kind.clone(),
            next.advisory_count,
            digest.clone(),
            path.clone(),
        );
        let mut matcher = self.matcher.write().unwrap();
        next.set_threat_intel(matcher.threat_intel().clone());
        verify(&mut current)?;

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
        current.digest.clone_from(&digest);
        current.suffix = suffix.into();
        current.editions.insert(
            digest.clone(),
            Edition {
                version: next.version.clone(),
                suffix: suffix.into(),
                manifest_sha256: manifest_sha256.into(),
            },
        );
        let mut file = tempfile::NamedTempFile::new_in(&dir)
            .map_err(|_| Failed("checkpoint staging failed"))?;
        serde_json::to_writer(&mut file, &current)
            .map_err(|_| Failed("checkpoint write failed"))?;
        if file
            .as_file()
            .metadata()
            .map_err(|_| Failed("checkpoint unavailable"))?
            .len()
            > MAX_CATALOG as u64
        {
            return Err(Failed("Sec-DB catalog size limit exceeded"));
        }
        file.as_file()
            .sync_all()
            .map_err(|_| Failed("checkpoint sync failed"))?;
        file.persist(dir.join("active.json"))
            .map_err(|_| Failed("checkpoint publication failed"))?;

        *self.secdb_path.write().unwrap() = if deployed {
            self.secdb_source.to_string_lossy().into_owned()
        } else {
            path
        };
        *self.secdb_sha256.write().unwrap() = digest;
        *matcher = next;
        if let Ok(mut fcache) = self.fleet_summary_cache.write() {
            fcache.clear();
        }
        directory
            .sync_all()
            .map_err(|_| Failed("checkpoint directory sync failed"))?;
        Ok(result)
    }

    fn refresh_package(&self, name: &str, force: bool) -> Result<Publication, ImportError> {
        if Path::new(name).file_name().and_then(|s| s.to_str()) != Some(name) {
            return Err(Denied(
                "expected a file name in the Sec-DB import directory",
            ));
        }
        let package = read_regular(
            &self.secdb_import_dir.join(name),
            false,
            true,
            delivery::MAX_PACKAGE as u64,
        )?;
        let (manifest, bytes) =
            delivery::split(&package).map_err(|_| Denied("invalid Sec-DB package"))?;
        self.admit(bytes, None, manifest, false, Some(force))
    }

    fn switch(&self, digest: &str) -> Result<Publication, ImportError> {
        let dir = self.scan_dir.join("secdb");
        let _lock = publication_lock(&dir)?;
        let current = checkpoint(&dir)
            .map_err(|_| Failed("invalid Sec-DB checkpoint"))?
            .unwrap_or_default();
        let entry = current
            .editions
            .get(digest)
            .ok_or(Denied("unknown Sec-DB edition"))?;
        let bytes = entry.read_database(&dir, digest)?;
        let manifest_sha256 = entry.manifest_sha256.clone();
        self.activate(
            current,
            &bytes,
            digest.into(),
            &manifest_sha256,
            false,
            |_| Ok(()),
        )
    }

    pub(super) fn export(&self, selected: Option<&str>) -> Result<Vec<u8>, ImportError> {
        let dir = self.scan_dir.join("secdb");
        let current = checkpoint(&dir)
            .map_err(|_| Failed("invalid Sec-DB checkpoint"))?
            .ok_or(Denied("no signed Sec-DB edition available"))?;
        let digest = selected.unwrap_or(&current.digest);
        let entry = current
            .editions
            .get(digest)
            .ok_or(Denied("unknown Sec-DB edition"))?;
        if entry.manifest_sha256.len() != 64
            || !entry.manifest_sha256.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(Denied("edition requires a signed import before export"));
        }
        let manifest = read_regular(
            &dir.join(format!("manifest-{}.json", entry.manifest_sha256)),
            false,
            false,
            rhel_crypto::MAX_WIRE_BYTES as u64,
        )?;
        if sha256_hex(&manifest) != entry.manifest_sha256 {
            return Err(Denied("stored manifest SHA-256 mismatch"));
        }
        let bytes = entry.read_database(&dir, digest)?;
        let mut package = Vec::with_capacity(manifest.len() + 1 + bytes.len());
        delivery::write(&mut package, &manifest, &bytes)
            .map_err(|_| Failed("invalid stored package"))?;
        Ok(package)
    }

    pub(super) fn signing_available(&self) -> bool {
        self.secdb_verifier.is_some()
            && self.trust_dir.is_some()
            && self.secdb_signing_key.is_some()
    }

    pub(super) fn next_sequence(&self) -> u64 {
        checkpoint(&self.scan_dir.join("secdb"))
            .ok()
            .flatten()
            .map(|c| c.history.sequence_number().saturating_add(1).max(1))
            .unwrap_or(1)
    }

    /// 데이터베이스 파일과 Ed25519 서명 매니페스트를 하나의 `.secdb` 패키지로 묶어 저장한다.
    pub(super) fn sign_artifact_to_package(
        &self,
        artifact_path: &Path,
        output_secdb_path: &Path,
    ) -> Result<(Vec<u8>, String, u64, u64), ImportError> {
        use rhel_crypto::{BundleManifest, Document, SigningKey, Validity};
        use zeroize::Zeroizing;

        let Some(trust_dir) = self.trust_dir.as_deref() else {
            return Err(ImportError::Unavailable);
        };
        let Some(key_path) = self.secdb_signing_key.as_deref() else {
            return Err(ImportError::Unavailable);
        };
        if self.secdb_verifier.is_none() {
            return Err(ImportError::Unavailable);
        }

        let bytes = read_regular(artifact_path, false, true, delivery::MAX_DATABASE as u64)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|v| v.as_secs())
            .map_err(|_| Failed("system clock unavailable"))?;
        let policy = rhel_trust_store::LocalPolicy::open(trust_dir)
            .and_then(|p| p.current(now))
            .map_err(|_| Failed("trust policy unavailable"))?;
        let seed = Zeroizing::new(
            rhel_trust_store::protected_file(key_path, 32, true)
                .map_err(|_| Failed("Sec-DB signing key unavailable or insecure permissions"))?,
        );
        let key_bytes: [u8; 32] = seed
            .as_slice()
            .try_into()
            .map_err(|_| Failed("Sec-DB signing key must be 32 bytes"))?;
        let signer = SigningKey::from_bytes(&key_bytes);

        let current_history = checkpoint(&self.scan_dir.join("secdb"))
            .map_err(|_| Failed("invalid Sec-DB checkpoint"))?
            .map(|c| c.history)
            .unwrap_or_default();
        let sequence = current_history.sequence_number().saturating_add(1).max(1);
        let created_at = now.max(current_history.created_at());
        let policy_expiry = policy.checkpoint().policy.validity.expires_at;
        let expires_at = created_at
            .saturating_add(rhel_crypto::MAX_DOCUMENT_SECONDS)
            .min(policy_expiry);
        if expires_at <= created_at {
            return Err(ImportError::Signature(maintenance::SignatureError::Expired));
        }

        let digest = rhel_crypto::sha256(&bytes);
        let signed = BundleManifest {
            snapshot_id: "secdb".into(),
            sequence_number: sequence,
            validity: Validity {
                created_at,
                expires_at,
            },
            blobs: [(digest, bytes.len() as u64)].into(),
        }
        .sign(&signer, policy.checkpoint().clone())
        .map_err(|_| Failed("Sec-DB signing failed"))?;

        let manifest_bytes =
            rhel_crypto::encode(&signed).map_err(|_| Failed("Sec-DB manifest encoding failed"))?;
        let manifest_str = std::str::from_utf8(&manifest_bytes)
            .map_err(|_| Failed("Sec-DB manifest invalid"))?
            .to_string();

        // 작성 전에 동일 검증기로 서명 유효성을 확인한다.
        self.require_secdb_verifier(&manifest_str)?
            .verify(&bytes, &manifest_str, &current_history)
            .map_err(ImportError::Signature)?;

        let parent = parent_dir(output_secdb_path);
        let mut tmp = tempfile::NamedTempFile::new_in(parent)
            .map_err(|_| Failed("Sec-DB package staging failed"))?;
        delivery::write(&mut tmp, &manifest_bytes, &bytes)
            .map_err(|_| Failed("Sec-DB package write failed"))?;
        tmp.as_file()
            .sync_all()
            .map_err(|_| Failed("Sec-DB package sync failed"))?;
        let package_len = tmp
            .as_file()
            .metadata()
            .map(|m| m.len())
            .unwrap_or((manifest_bytes.len() + 1 + bytes.len()) as u64);
        tmp.persist(output_secdb_path)
            .map_err(|_| Failed("Sec-DB package publication failed"))?;

        Ok((bytes, manifest_str, sequence, package_len))
    }

    pub(super) fn sign_and_publish_artifact(
        &self,
        artifact_path: &Path,
        output_secdb_path: &Path,
    ) -> Result<(Publication, u64, u64), ImportError> {
        let (bytes, manifest_str, sequence, package_len) =
            self.sign_artifact_to_package(artifact_path, output_secdb_path)?;
        let publication = self.upload_and_reload_secdb(&bytes, None, &manifest_str)?;
        Ok((publication, sequence, package_len))
    }

    fn catalog(&self) -> Result<serde_json::Value, ImportError> {
        let matcher = self.matcher.read().unwrap();
        let active = self.secdb_sha256.read().unwrap().clone();
        let current = checkpoint(&self.scan_dir.join("secdb"))
            .map_err(|_| Failed("invalid Sec-DB checkpoint"))?
            .unwrap_or_default();
        let editions: Vec<_> = current
            .editions
            .iter()
            .map(|(id, e)| serde_json::json!({"sha256": id, "version": e.version}))
            .collect();
        Ok(serde_json::json!({"active": active, "version": matcher.version, "editions": editions}))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshRequest {
    file: String,
    #[serde(default)]
    force: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchRequest {
    sha256: String,
}

pub(super) fn handle(
    state: &AppState,
    stream: &mut TcpStream,
    action: &str,
    actor: &str,
    body: &[u8],
) {
    let result = match action {
        "secdb.catalog" => state.catalog(),
        _ => {
            let publication = match action {
                "secdb.import" => delivery::split(body)
                    .map_err(|_| Denied("invalid Sec-DB package"))
                    .and_then(|(manifest, bytes)| {
                        state.upload_and_reload_secdb(bytes, None, manifest)
                    }),
                "secdb.refresh" => serde_json::from_slice::<RefreshRequest>(body)
                    .map_err(|_| Denied("invalid refresh request"))
                    .and_then(|r| state.refresh_package(&r.file, r.force)),
                "secdb.switch" => serde_json::from_slice::<SwitchRequest>(body)
                    .map_err(|_| Denied("invalid switch request"))
                    .and_then(|r| state.switch(&r.sha256)),
                _ => Err(Denied("unknown Sec-DB operation")),
            };
            publication.map(|(version,backend,count,digest,_)| {
                state.audit.record(actor, action, "secdb", "ok", &digest);
                let rescan = crate::vuln_review_api::reanalyze_all_inventories(state, actor, action);
                serde_json::json!({
                    "version": version,
                    "backend": backend,
                    "advisory_count": count,
                    "active": digest,
                    "rescan": rescan,
                })
            })
        }
    };
    match result {
        Ok(data) => send_response(
            stream,
            200,
            "application/json",
            data.to_string().as_bytes(),
            None,
        ),
        Err(e) => e.respond(stream, state, actor, action),
    }
}

type Publication = (String, String, usize, String, String);
const MAX_CATALOG: usize = 8 << 20;

fn publication_lock(dir: &Path) -> Result<fs::File, ImportError> {
    fs::create_dir_all(dir).map_err(|_| Failed("Sec-DB staging unavailable"))?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("publish.lock"))
        .map_err(|_| Failed("Sec-DB publication lock unavailable"))?;
    file.lock()
        .map_err(|_| Failed("Sec-DB publication lock unavailable"))?;
    Ok(file)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Edition {
    version: String,
    suffix: String,
    manifest_sha256: String,
}

impl Edition {
    fn read_database(&self, dir: &Path, digest: &str) -> Result<Vec<u8>, ImportError> {
        let path =
            stored_path(dir, digest, &self.suffix).ok_or(Failed("invalid Sec-DB catalog"))?;
        let bytes = read_regular(&path, false, false, MAX_SECDB_BYTES)?;
        if sha256_hex(&bytes) != digest {
            return Err(Denied("stored Sec-DB SHA-256 mismatch"));
        }
        Ok(bytes)
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    digest: String,
    suffix: String,
    history: rhel_crypto::BundleHistory,
    #[serde(default)]
    editions: BTreeMap<String, Edition>,
}

fn checkpoint(dir: &Path) -> std::io::Result<Option<Checkpoint>> {
    match rhel_trust_store::bounded_file(&dir.join("active.json"), MAX_CATALOG) {
        Ok(bytes) => {
            let mut current: Checkpoint = serde_json::from_slice(&bytes)?;
            // Older checkpoints attest to exactly their active file.
            if current.editions.is_empty() {
                current.editions.insert(
                    current.digest.clone(),
                    Edition {
                        version: "previous publication".into(),
                        suffix: current.suffix.clone(),
                        manifest_sha256: String::new(),
                    },
                );
            }
            Ok(Some(current))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn stored_path(dir: &Path, digest: &str, suffix: &str) -> Option<PathBuf> {
    (digest.len() == 64
        && digest.bytes().all(|c| c.is_ascii_hexdigit())
        && matches!(suffix, ".json" | ".sqlite" | ".sqlite.zst"))
    .then(|| dir.join(format!("secdb-{digest}{suffix}")))
}

pub(super) fn restore(scan_dir: &Path, initial: &Path) -> std::io::Result<(PathBuf, String)> {
    let dir = scan_dir.join("secdb");
    let active = checkpoint(&dir)?;
    let path = match &active {
        None => initial.to_owned(),
        Some(p) => stored_path(&dir, &p.digest, &p.suffix)
            .ok_or_else(|| std::io::Error::other("invalid security database checkpoint"))?,
    };
    let digest = if active.is_none() && rhel_secdb_core::archive::is_zst_path(&path) {
        // Operator-configured archives can exceed the network import budget.
        rhel_secdb_core::archive::archive_digest(&mut fs::File::open(&path)?)?
    } else {
        sha256_hex(&rhel_trust_store::bounded_file(
            &path,
            MAX_SECDB_BYTES as usize,
        )?)
    };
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
