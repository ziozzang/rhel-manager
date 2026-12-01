//! Local server-side planning over operator-provisioned, immutable repository metadata.
use anyhow::{ensure, Context, Result};
use rhel_control::control as ctl;
use rhel_mirror_policy as mirror;
use rhel_solv as solv;
use rhel_trust_store::bounded_file;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Blob {
    path: PathBuf,
    sha256: String,
}
impl Blob {
    fn read(&self) -> Result<Vec<u8>> {
        let bytes = bounded_file(&self.path, 32 << 20)?;
        ensure!(
            rhel_core::sha256::sha256_hex(&bytes) == self.sha256,
            "snapshot digest mismatch"
        );
        Ok(bytes)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    host_id: String,
    snapshot_id: String,
    architecture: String,
    primary: Blob,
    filelists: Option<Blob>,
    installed_primary: Option<Blob>,
    installed_filelists: Option<Blob>,
    installed: BTreeSet<solv::Nevra>,
    active_modules: BTreeSet<String>,
    installonly_names: BTreeSet<String>,
    versionlocks: BTreeMap<String, BTreeSet<solv::Nevra>>,
    modules: Vec<solv::ModuleContext>,
    target: solv::Nevra,
    allow_erasing: bool,
}
fn preview(file: &Path) -> Result<serde_json::Value> {
    let input: Input = serde_json::from_slice(&bounded_file(file, 8 << 20)?)?;
    let primary = input.primary.read()?;
    let filelists = input.filelists.as_ref().map(Blob::read).transpose()?;
    let ip = input
        .installed_primary
        .as_ref()
        .map(Blob::read)
        .transpose()?;
    let il = input
        .installed_filelists
        .as_ref()
        .map(Blob::read)
        .transpose()?;
    ensure!(
        il.is_none() || ip.is_some(),
        "installed filelists require installed primary"
    );
    let host = solv::HostSnapshot {
        id: &input.host_id,
        architecture: &input.architecture,
        installed: &input.installed,
        installed_metadata: ip.as_ref().map(|primary| solv::RpmMd {
            primary,
            filelists: il.as_deref(),
        }),
        active_modules: &input.active_modules,
        installonly_names: &input.installonly_names,
        versionlocks: &input.versionlocks,
    };
    let repo = solv::RepositorySnapshot {
        id: &input.snapshot_id,
        metadata: solv::RpmMd {
            primary: &primary,
            filelists: filelists.as_deref(),
        },
        security_fixes: None,
        modules: &input.modules,
    };
    let preview = solv::preview(
        &host,
        &repo,
        solv::Upgrade::Exact(&input.target),
        input.allow_erasing,
    )?;
    let changes: BTreeSet<ctl::PkgTransition> =
        serde_json::from_value(serde_json::to_value(preview.changes)?)?;
    let hash = ctl::preflight_hash(&changes);
    ensure!(
        rhel_crypto::Bytes(preview.dnf_preflight_hash)
            == serde_json::from_value(serde_json::Value::String(hash.clone()))?,
        "solver and control transaction hashes disagree"
    );
    let target = serde_json::from_value(serde_json::to_value(input.target)?)?;
    let action = ctl::HostPatchAction {
        host_id: preview.host_id,
        operation: ctl::RpmOperation::Upgrade([target].into()),
        changes,
        dnf_preflight_hash: hash,
        services: Default::default(),
        restart: ctl::RestartPolicy::ReportOnly,
        dry_run: true,
    };
    Ok(serde_json::json!({"snapshot_id":preview.snapshot_id,"action":action}))
}
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let verb = args.next().context(
        "usage: rhel-repository-plan mirror POLICY.toml REPO=PRIMARY... | preview INPUT.json",
    )?;
    let path = PathBuf::from(args.next().context("expected input file")?);
    let stdout = io::stdout().lock();
    match verb.as_str() {
        "preview" => {
            ensure!(args.next().is_none(), "unexpected arguments");
            serde_json::to_writer(stdout, &preview(&path)?)?;
        }
        "mirror" => {
            let policy = String::from_utf8(bounded_file(&path, 1 << 20)?)?;
            let policy = if path.extension().is_some_and(|s| s == "toml") {
                mirror::Policy::from_toml(&policy)?
            } else {
                mirror::Policy::from_yaml(&policy)?
            };
            let repos = args
                .map(|arg| {
                    let (id, path) = arg.split_once('=').context("expected REPO=PRIMARY")?;
                    Ok(mirror::Repository {
                        id: id.into(),
                        primary: path.into(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            ensure!(!repos.is_empty(), "expected at least one repository");
            let plan = mirror::resolve(&policy, &repos)?;
            serde_json::to_writer(stdout, &plan)?;
            ensure!(plan.is_complete(), "mirror plan incomplete");
        }
        _ => anyhow::bail!("unknown planning command"),
    }
    Ok(())
}
