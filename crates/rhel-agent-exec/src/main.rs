use rhel_agent_exec::{socket, Executor, LocalPlanVerifier};
use rhel_trust_store::{bounded_file, LocalPolicy};
use serde::Deserialize;
use std::{collections::BTreeSet, io, path::PathBuf, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    host_id: String,
    snapshot_id: String,
    repo: PathBuf,
    repomd_sha256: String,
    #[serde(default)]
    protected_packages: BTreeSet<String>,
}

fn main() -> io::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--help")) {
        println!("rhel-agent-exec\nReceives one length-prefixed signed plan on the systemd Unix socket.\nConfiguration: /etc/rhel-manager/executor.json, root.pub, policy.json");
        return Ok(());
    }
    // systemd supplies these paths for ConfigurationDirectory and StateDirectory.
    let directory = std::env::var_os("CONFIGURATION_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/rhel-manager"));
    let state_dir = std::env::var_os("STATE_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/rhel-agent-exec"));
    if !directory.is_absolute() || !state_dir.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service directories must be absolute",
        ));
    }
    let config: Config =
        serde_json::from_slice(&bounded_file(&directory.join("executor.json"), 65536)?)?;
    let verifier = LocalPlanVerifier {
        policy: LocalPolicy::open(&directory)?,
        host: config.host_id.clone(),
        snapshot: config.snapshot_id.clone(),
    };
    socket::serve_activated(&Executor {
        verifier,
        host_id: config.host_id,
        snapshot_id: config.snapshot_id,
        repo: config.repo,
        repomd_sha256: config.repomd_sha256,
        state_dir,
        timeout: Duration::from_secs(1700),
        protected_packages: config.protected_packages,
    })
}
