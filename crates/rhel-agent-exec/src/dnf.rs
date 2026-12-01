use crate::process::run;
use crate::{Change, CommandResult, HostPatchAction, Nevra, Operation};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::{
    fs,
    io::{self, Read},
    path::Path,
    process::Command,
    time::Instant,
};
use tempfile::TempDir;

pub(crate) fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > 8 * 1024 * 1024 {
        return Err(io::Error::other("oversized evidence"));
    }
    Ok(serde_json::from_reader(file)?)
}

pub(crate) struct Dnf {
    dir: TempDir,
    args: Vec<String>,
}
impl Dnf {
    pub fn new(
        state: &Path,
        repo: &Path,
        digest: &str,
        a: &HostPatchAction,
        expires_at: u64,
        undo: Option<u64>,
    ) -> io::Result<Self> {
        let path = repo.canonicalize()?;
        let path = path
            .to_str()
            .filter(|p| {
                p.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/-._".contains(&c))
            })
            .ok_or_else(|| io::Error::other("unsupported repository path"))?;
        let mut metadata = Vec::new();
        fs::File::open(repo.join("repodata/repomd.xml"))?
            .take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut metadata)?;
        if metadata.len() > 4 * 1024 * 1024 || rhel_core::sha256::sha256_hex(&metadata) != digest {
            return Err(io::Error::other("snapshot_metadata_mismatch"));
        }
        let dir = tempfile::tempdir_in(state)?;
        let baseurl = format!("file://{path}");
        let repo_config = format!("[rhelmgr-snapshot]\nname=Verified snapshot\nbaseurl={baseurl}\nenabled=1\ngpgcheck=1\nskip_if_unavailable=0\n");
        fs::write(dir.path().join("snapshot.repo"), repo_config)?;
        fs::write(
            dir.path().join("request"),
            serde_json::to_vec(
                &json!({"baseurl":baseurl,"changes":a.changes,"expires_at":expires_at}),
            )?,
        )?;
        let mut args = vec![
            "--assumeno".into(),
            format!("--setopt=reposdir={}", dir.path().display()),
            format!("--setopt=cachedir={}/cache", dir.path().display()),
            "--disablerepo=*".into(),
            "--enablerepo=rhelmgr-snapshot".into(),
            "--disableplugin=*".into(),
            "--enableplugin=versionlock".into(),
            "--setopt=gpgcheck=1".into(),
            "--setopt=localpkg_gpgcheck=1".into(),
            "--setopt=history_record=1".into(),
            "--setopt=exit_on_lock=1".into(),
        ];
        let targets = match &a.operation {
            Operation::Install(v) => Some(("install", v)),
            Operation::Upgrade(v) => Some(("upgrade", v)),
            Operation::Downgrade(v) => Some(("downgrade", v)),
            Operation::Undo { .. } => None,
        };
        if let Some((verb, packages)) = targets {
            args.push(verb.into());
            args.extend(packages.iter().map(Nevra::spec));
        } else {
            let tid = undo.ok_or_else(|| io::Error::other("missing recorded history id"))?;
            args.extend(["history".into(), "undo".into(), tid.to_string()]);
        }
        Ok(Self { dir, args })
    }
    pub fn call(
        &self,
        mode: &str,
        deadline: Instant,
        log: &mut Vec<CommandResult>,
    ) -> io::Result<()> {
        let mut cmd = Command::new("/usr/libexec/platform-python");
        cmd.args(["-I", "-c", include_str!("dnf4.py")])
            .arg(self.dir.path())
            .arg(mode)
            .args(&self.args);
        let result = run(&mut cmd, mode, deadline)?;
        let ok = !result.timed_out
            && if mode == "preview" {
                (result.exit_code == Some(1) && self.read::<bool>("aborted").unwrap_or(false))
                    || (result.exit_code == Some(0) && self.read::<bool>("empty").unwrap_or(false))
            } else {
                result.exit_code == Some(0)
            };
        result.record(log);
        if !ok {
            return Err(io::Error::other(format!("dnf_{mode}_failed")));
        }
        Ok(())
    }
    pub fn read<T: DeserializeOwned>(&self, name: &str) -> io::Result<T> {
        read_json(&self.dir.path().join(name))
    }
    pub fn rows(&self) -> io::Result<Vec<Change>> {
        self.read("preview-rows")
    }
}
