//! Signed v1 offline repositories. The signing and trust adapters use PR #11's
//! canonical envelope. The previous bundle API remains independently callable.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod rpm;
pub use rpm::{MissingRequirement, RpmTrust};

use rhel_cas::{Channel, Checkpoint, Repository, Store};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};
use tar::{Archive, Builder, Header};

const MAX_ENVELOPE: u64 = 4 << 20;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Store(#[from] rhel_cas::Error),
    #[error("signature or delegated trust: {0}")]
    Signature(String),
    #[error("invalid archive: {0}")]
    Archive(&'static str),
    #[error("document has expired")]
    Expired,
    #[error("document creation is in the future")]
    Future,
    #[error("RPM vendor signature rejected: {0}")]
    Rpm(String),
    #[error("dependency check failed: {0}")]
    Closure(String),
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validity {
    pub created_at: u64,
    pub expires_at: u64,
}

/// Same field order and lowercase digest ordering as rhel_crypto::BundleManifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub snapshot_id: String,
    pub sequence_number: u64,
    pub validity: Validity,
    pub blobs: BTreeMap<String, u64>,
}

impl Manifest {
    fn validate(&self) -> Result<()> {
        if self.sequence_number == 0
            || self.validity.created_at >= self.validity.expires_at
            || !rhel_cas::valid_digest(&self.snapshot_id)
            || self.blobs.is_empty()
            || self.blobs.len() > 32768
            || self.validity.expires_at - self.validity.created_at > 7 * 86400
            || self
                .blobs
                .iter()
                .any(|(id, len)| !rhel_cas::valid_digest(id) || *len > 8 << 30)
            || self.blobs.values().sum::<u64>() > 1 << 40
        {
            return Err(Error::Archive("invalid manifest fields"));
        }
        Ok(())
    }
    fn cursor(&self) -> Checkpoint {
        Checkpoint {
            sequence_number: self.sequence_number,
            created_at: self.validity.created_at,
        }
    }
    fn check(&self, previous: Checkpoint, now: u64) -> Result<()> {
        self.validate()?;
        previous.advance(self.cursor())?;
        if now >= self.validity.expires_at {
            return Err(Error::Expired);
        }
        if now < self.validity.created_at {
            return Err(Error::Future);
        }
        Ok(())
    }
}

/// Return encode(BundleManifest::sign(...)), including the root-signed policy.
pub trait Signer {
    fn sign(&self, manifest: &Manifest) -> Result<Vec<u8>>;
}
/// Decode the canonical envelope, verify current root delegation, key role,
/// revocation, and signature. Return only the successfully authenticated payload.
pub trait Verifier {
    fn authenticate(&self, envelope: &[u8], now: u64, previous: Checkpoint) -> Result<Manifest>;
}

impl Verifier for rhel_trust_store::LocalPolicy {
    fn authenticate(&self, envelope: &[u8], now: u64, previous: Checkpoint) -> Result<Manifest> {
        let trust = self.current(now)?;
        let history = rhel_crypto::BundleHistory::from_checkpoint(
            previous.sequence_number,
            previous.created_at,
        );
        let fail = |e: rhel_crypto::Error| match e {
            rhel_crypto::Error::Expired(_) => Error::Expired,
            rhel_crypto::Error::Future(_) => Error::Future,
            rhel_crypto::Error::Sequence => Error::Store(rhel_cas::Error::Sequence),
            rhel_crypto::Error::TimeRollback => Error::Store(rhel_cas::Error::TimeRollback),
            other => Error::Signature(other.to_string()),
        };
        let signed = rhel_crypto::decode_bundle(envelope).map_err(fail)?;
        let verified = signed.verify_bundle(&trust, now, &history).map_err(fail)?;
        serde_json::to_value(verified.manifest())
            .and_then(serde_json::from_value)
            .map_err(|e| Error::Signature(e.to_string()))
    }
}

pub trait Clock {
    fn now(&self) -> Result<u64>;
}
pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> Result<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|t| t.as_secs())
            .map_err(|_| Error::Archive("invalid system clock"))
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub compressed_bytes: u64,
    pub entries: usize,
    pub file_bytes: u64,
    pub total_bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            compressed_bytes: 130 << 30,
            entries: 65_536,
            file_bytes: 8 << 30,
            total_bytes: 128 << 30,
        }
    }
}

fn append<W: Write>(tar: &mut Builder<W>, name: &str, size: u64, input: impl Read) -> Result<()> {
    let mut h = Header::new_ustar();
    h.set_path(name)?;
    h.set_size(size);
    h.set_mode(0o444);
    h.set_mtime(0);
    h.set_cksum();
    tar.append(&h, input)?;
    Ok(())
}

fn blob_sizes(repo: &Repository) -> Result<BTreeMap<String, u64>> {
    repo.files()
        .iter()
        .map(|(name, digest)| Ok((digest.clone(), repo.root().join(name).metadata()?.len())))
        .collect()
}

/// Writes the signed envelope first, followed by the consumable mini repo.
/// Use a temporary output file and persist it only after success.
pub fn export<W: Write>(
    output: W,
    repo: &Repository,
    sequence_number: u64,
    validity: Validity,
    signer: &impl Signer,
) -> Result<W> {
    let manifest = Manifest {
        snapshot_id: repo.id(),
        sequence_number,
        validity,
        blobs: blob_sizes(repo)?,
    };
    manifest.validate()?;
    repo.check_metadata(validity.created_at)?;
    let envelope = signer.sign(&manifest)?;
    if envelope.len() as u64 > MAX_ENVELOPE {
        return Err(Error::Archive("oversized envelope"));
    }
    let zst = zstd::Encoder::new(output, 3)?;
    let mut tar = Builder::new(zst);
    append(
        &mut tar,
        "manifest.json",
        envelope.len() as u64,
        envelope.as_slice(),
    )?;
    for (name, id) in repo.files() {
        let file = File::open(repo.root().join(name))?;
        let size = file.metadata()?.len();
        if manifest.blobs.get(id) != Some(&size) {
            return Err(Error::Archive("staged length changed during export"));
        }
        let mut input = HashReader::new(file);
        append(&mut tar, &format!("repo/{name}"), size, &mut input)?;
        if input.digest() != *id {
            return Err(Error::Archive("staged bytes changed during export"));
        }
    }
    Ok(tar.into_inner()?.finish()?)
}

use sha2::{Digest, Sha256};
struct HashReader<R> {
    input: R,
    hash: Sha256,
}
impl<R: Read> HashReader<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            hash: Sha256::new(),
        }
    }
    fn digest(self) -> String {
        format!("{:x}", self.hash.finalize())
    }
}
impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(out)?;
        self.hash.update(
            out.get(..n)
                .ok_or_else(|| io::Error::other("invalid read length"))?,
        );
        Ok(n)
    }
}

pub struct Imported {
    pub snapshot_id: String,
    pub warnings: Vec<MissingRequirement>,
}

fn entry_name<R: Read>(entry: &tar::Entry<'_, R>) -> Result<String> {
    let header = entry.header();
    if header.as_ustar().is_none()
        || header.entry_type() != tar::EntryType::Regular
        || header.link_name_bytes().is_some()
    {
        return Err(Error::Archive("expected a regular ustar member"));
    }
    String::from_utf8(header.path_bytes().into_owned())
        .map_err(|_| Error::Archive("invalid path encoding"))
}

/// The caller serializes trust-policy changes with import or supplies an adapter
/// that reads the current protected policy on each authenticate call.
pub fn import(
    input: impl Read,
    store: &Store,
    trust: &impl Verifier,
    rpms: &RpmTrust,
    clock: &impl Clock,
    limits: Limits,
) -> Result<Imported> {
    // Bound the media bytes too: zstd may consume empty/skippable frames without
    // yielding any bytes to tar. Read one extra byte to distinguish EOF at the limit.
    let mut media = input.take(limits.compressed_bytes.saturating_add(1));
    let mut zst = zstd::Decoder::new(&mut media)?;
    zst.window_log_max(27)?;
    let mut archive = Archive::new(zst);
    let mut entries = archive.entries()?.raw(true);
    let mut first = entries.next().ok_or(Error::Archive("missing manifest"))??;
    if entry_name(&first)? != "manifest.json" || first.size() > MAX_ENVELOPE {
        return Err(Error::Archive("expected bounded manifest first"));
    }
    let mut envelope = Vec::new();
    first.read_to_end(&mut envelope)?;
    let now = clock.now()?;
    let previous = store.checkpoint()?;
    let manifest = trust.authenticate(&envelope, now, previous)?;
    manifest.check(previous, now)?;
    let mut repo = Repository::empty(&store.staging())?;
    let signed_sizes: BTreeSet<_> = manifest.blobs.values().copied().collect();
    let mut total = 0u64;
    for (i, entry) in entries.enumerate() {
        let entry = entry?;
        let size = entry.size();
        total = total
            .checked_add(size)
            .ok_or(Error::Archive("length overflow"))?;
        if i >= limits.entries || size > limits.file_bytes || total > limits.total_bytes {
            return Err(Error::Archive("repository exceeds limit"));
        }
        let name = entry_name(&entry)?;
        let path = name
            .strip_prefix("repo/")
            .ok_or(Error::Archive("unexpected member"))?;
        if let Some(id) = path
            .strip_prefix("Packages/")
            .and_then(|p| p.strip_suffix(".rpm"))
        {
            if manifest.blobs.get(id) != Some(&size) {
                return Err(Error::Archive("unsigned RPM digest or length"));
            }
        } else if !signed_sizes.contains(&size) {
            return Err(Error::Archive("unsigned metadata length"));
        }
        repo.receive(path, entry)?;
        let actual = repo.files().get(path).and_then(|id| manifest.blobs.get(id));
        if actual != Some(&size) {
            return Err(Error::Archive("unlisted blob"));
        }
    }
    // tar stops on the first zero block. Require the second and the zstd EOF.
    let mut tail = Vec::new();
    archive.into_inner().take(513).read_to_end(&mut tail)?;
    if media.limit() == 0 {
        return Err(Error::Archive("compressed media exceeds limit"));
    }
    if tail.len() != 512 || tail.iter().any(|b| *b != 0) {
        return Err(Error::Archive("invalid end of archive"));
    }
    if repo.id() != manifest.snapshot_id || blob_sizes(&repo)? != manifest.blobs {
        return Err(Error::Archive("repository differs from signed inventory"));
    }
    for path in repo.files().keys().filter(|p| p.starts_with("Packages/")) {
        let rpm = repo.root().join(path);
        if let Err(error) = rpms.check(&rpm) {
            if matches!(error, Error::Rpm(_)) {
                store.quarantine(&rpm)?;
            }
            return Err(error);
        }
    }
    repo.check_metadata(manifest.validity.created_at)?;
    let warnings = rpm::closure(repo.root())?;
    let snapshot_id = store.publish(&repo, manifest.cursor(), Channel::Stage, |history| {
        let recheck = || -> Result<()> {
            let now = clock.now()?;
            if trust.authenticate(&envelope, now, history)? != manifest {
                return Err(Error::Signature("verified payload changed".to_string()));
            }
            manifest.check(history, now)
        };
        recheck().map_err(|e| rhel_cas::Error::Authorization(e.to_string()))
    })?;
    Ok(Imported {
        snapshot_id,
        warnings,
    })
}
