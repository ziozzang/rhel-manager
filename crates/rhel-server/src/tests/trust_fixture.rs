use rhel_crypto::{encode, KeyId, SignedPolicy};
use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use tempfile::{Builder, TempDir};

pub(super) fn trust_directory(root: KeyId, policy: &SignedPolicy) -> anyhow::Result<TempDir> {
    let dir = Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()?;
    let root_hex: String = serde_json::from_value(serde_json::to_value(root)?)?;
    for (name, bytes) in [
        ("root.pub", root_hex.into_bytes()),
        ("policy.json", encode(policy)?),
    ] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.path().join(name))?
            .write_all(&bytes)?;
    }
    Ok(dir)
}
