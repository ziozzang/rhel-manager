//! Reads the operator-provisioned current checkpoint. Neither path comes from a peer.
use rhel_crypto::{decode_policy, encode, Bytes, Root, TrustedPolicy, MAX_WIRE_BYTES};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

pub fn bounded_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    read_bounded(file, limit)
}
fn read_bounded(file: File, limit: usize) -> io::Result<Vec<u8>> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular configuration file"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("oversized configuration file"));
    }
    Ok(bytes)
}

fn trusted(meta: &std::fs::Metadata, mask: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if (meta.uid() != 0 && meta.uid() != rustix::process::geteuid().as_raw())
        || meta.mode() & mask != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted file ownership or mode",
        ));
    }
    Ok(())
}
pub fn protected_file(path: &Path, limit: usize, private: bool) -> io::Result<Vec<u8>> {
    use rustix::fs::{open, Mode, OFlags};
    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    trusted(&file.metadata()?, if private { 0o077 } else { 0o022 })?;
    read_bounded(file, limit)
}
pub struct LocalPolicy {
    directory: PathBuf,
    root: Root,
    current: Mutex<TrustedPolicy>,
}
impl LocalPolicy {
    /// The directory stores the operator-signed candidate and the last accepted
    /// checkpoint. Pre-provision the checkpoint for read-only consumers.
    pub fn open(directory: &Path) -> io::Result<Self> {
        let meta = std::fs::symlink_metadata(directory)?;
        if !meta.is_dir() {
            return Err(io::Error::other("expected trust directory"));
        }
        trusted(&meta, 0o022)?;
        let key = protected_file(&directory.join("root.pub"), 128, false)?;
        let mut public = [0; 32];
        hex::decode_to_slice(key.trim_ascii(), &mut public).map_err(io::Error::other)?;
        let root = Root::from_public(Bytes(public)).map_err(io::Error::other)?;
        let bytes =
            match protected_file(&directory.join("policy.checkpoint"), MAX_WIRE_BYTES, false) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    protected_file(&directory.join("policy.json"), MAX_WIRE_BYTES, false)?
                }
                other => other?,
            };
        let policy = root
            .restore(decode_policy(&bytes).map_err(io::Error::other)?)
            .map_err(io::Error::other)?;
        Ok(Self {
            directory: directory.into(),
            root,
            current: Mutex::new(policy),
        })
    }
    pub fn current(&self, now: u64) -> io::Result<TrustedPolicy> {
        let mut guard = self
            .current
            .lock()
            .map_err(|_| io::Error::other("trust state unavailable"))?;
        let dir = File::open(&self.directory)?;
        dir.lock()?;
        let path = self.directory.join("policy.checkpoint");
        let candidate = decode_policy(&protected_file(
            &self.directory.join("policy.json"),
            MAX_WIRE_BYTES,
            false,
        )?)
        .map_err(io::Error::other)?;
        let next = guard
            .update(candidate.clone(), now)
            .map_err(io::Error::other)?;
        let already_saved = match protected_file(&path, MAX_WIRE_BYTES, false) {
            Ok(bytes) => {
                let saved = self
                    .root
                    .restore(decode_policy(&bytes).map_err(io::Error::other)?)
                    .map_err(io::Error::other)?;
                saved
                    .update(candidate.clone(), now)
                    .map_err(io::Error::other)?;
                saved.checkpoint() == &candidate
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        if !already_saved {
            let mut tmp = tempfile::NamedTempFile::new_in(&self.directory)?;
            tmp.write_all(&encode(&candidate).map_err(io::Error::other)?)?;
            // Signed policy material is public and shared by read-only consumers.
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o644))?;
            tmp.as_file().sync_all()?;
            tmp.persist(path)?;
            dir.sync_all()?;
        }
        *guard = next.clone();
        Ok(next)
    }
}
