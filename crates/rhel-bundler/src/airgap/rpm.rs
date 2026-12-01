use super::{Error, Result};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// Dedicated local RPM database containing only operator-provisioned vendor keys.
pub struct RpmTrust {
    database: PathBuf,
}
impl RpmTrust {
    pub fn new(database: &Path) -> Result<Self> {
        let database = database.canonicalize()?;
        if !database.is_dir() {
            return Err(Error::Rpm("vendor keyring is not a directory".into()));
        }
        Ok(Self { database })
    }
    pub(super) fn check(&self, path: &Path) -> Result<()> {
        let out = Command::new("rpmkeys")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .arg("--dbpath")
            .arg(&self.database)
            .args(["--checksig", "--verbose", "--"])
            .arg(path)
            .env("LC_ALL", "C")
            .output()?;
        let report = String::from_utf8_lossy(&out.stdout);
        // On EL8/9, rpmkeys can exit zero when an unsigned RPM has valid digests.
        let lines = report.lines().skip(1).map(str::trim);
        let signed = |s: &str| s.contains(" Signature, key ID ") && s.ends_with(": OK");
        let full_signature = lines
            .clone()
            .any(|s| !s.starts_with("Header ") && signed(s));
        let header_signature = lines.clone().any(|s| s.starts_with("Header ") && signed(s));
        let payload_digest = lines.clone().any(|s| {
            matches!(
                s,
                "Payload SHA256 digest: OK"
                    | "Payload SHA384 digest: OK"
                    | "Payload SHA512 digest: OK"
            )
        });
        let signature_ok = full_signature || (header_signature && payload_digest);
        if !out.status.success() || !signature_ok {
            return Err(Error::Rpm(
                path.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct MissingRequirement {
    pub package: String,
    pub requirement: String,
}

pub(super) fn closure(root: &Path) -> Result<Vec<MissingRequirement>> {
    let out = Command::new(if Path::new("/usr/libexec/platform-python").is_file() {
        "/usr/libexec/platform-python"
    } else {
        "/usr/bin/python3"
    })
    .env_clear()
    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    .env("LC_ALL", "C")
    .args(["-I", "-c", include_str!("closure.py")])
    .arg(root)
    .env("LC_ALL", "C")
    .output()?;
    if !out.status.success() {
        return Err(Error::Closure(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| Error::Closure(e.to_string()))
}
