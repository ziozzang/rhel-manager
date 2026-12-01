//! Reads the operator-provisioned current checkpoint. Neither path comes from a peer.
use rhel_crypto::{decode_policy, Bytes, Root, TrustedPolicy, MAX_WIRE_BYTES};
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Mutex,
};

pub fn bounded_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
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

pub struct LocalPolicy {
    path: PathBuf,
    current: Mutex<TrustedPolicy>,
}

impl LocalPolicy {
    /// The provisioning service atomically replaces policy.json, preserving monotonic
    /// generation and revocations across process restarts. The root key is pinned at startup.
    pub fn open(directory: &Path) -> io::Result<Self> {
        let key = bounded_file(&directory.join("root.pub"), 128)?;
        let mut public = [0; 32];
        hex::decode_to_slice(key.trim_ascii(), &mut public).map_err(io::Error::other)?;
        let root = Root::from_public(Bytes(public)).map_err(io::Error::other)?;
        let path = directory.join("policy.json");
        let signed =
            decode_policy(&bounded_file(&path, MAX_WIRE_BYTES)?).map_err(io::Error::other)?;
        let current = Mutex::new(root.restore(signed).map_err(io::Error::other)?);
        Ok(Self { path, current })
    }

    pub fn current(&self, now: u64) -> io::Result<TrustedPolicy> {
        let mut guard = self
            .current
            .lock()
            .map_err(|_| io::Error::other("trust state unavailable"))?;
        let candidate =
            decode_policy(&bounded_file(&self.path, MAX_WIRE_BYTES)?).map_err(io::Error::other)?;
        *guard = guard.update(candidate, now).map_err(io::Error::other)?;
        Ok(guard.clone())
    }
}
