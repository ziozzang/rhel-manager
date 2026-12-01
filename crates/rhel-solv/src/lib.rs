//! Server-only simulation against one authenticated, immutable repository snapshot.
//! A resource-limited local worker reads caller-supplied data and returns a preview.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod metadata;
mod worker;
use serde::{Deserialize, Serialize};
#[doc(hidden)]
pub use worker::worker_main;
mod native;

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Canonical DNF spelling is name-epoch:version-release.arch (including epoch zero).
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Nevra {
    pub name: String,
    pub epoch: u32,
    pub version: String,
    pub release: String,
    pub arch: String,
}

impl std::fmt::Display for Nevra {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}-{}:{}-{}.{}",
            self.name, self.epoch, self.version, self.release, self.arch
        )
    }
}

impl Nevra {
    fn from_parts(name: &str, evr: &str, arch: &str) -> Option<Self> {
        let (epoch, vr) = match evr.split_once(':') {
            Some((epoch, vr)) => (epoch.parse().ok()?, vr),
            None => (0, evr),
        };
        let (version, release) = vr.rsplit_once('-')?;
        fn atom(s: &str, extra: &[u8]) -> bool {
            !s.is_empty()
                && s.len() <= 255
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
        }
        if !atom(name, b"-_.+")
            || !atom(version, b"._+~^")
            || !atom(release, b"._+~^")
            || !atom(arch, b"_")
        {
            return None;
        }
        Some(Self {
            name: name.into(),
            epoch,
            version: version.into(),
            release: release.into(),
            arch: arch.into(),
        })
    }
}

/// Uncompressed, authenticated RPM-MD buffers. Filelists extend primary by package checksum.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct RpmMd<'a> {
    #[serde(borrow, with = "serde_bytes")]
    pub primary: &'a [u8],
    #[serde(borrow, with = "serde_bytes")]
    pub filelists: Option<&'a [u8]>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ModuleContext {
    /// Resolved name:stream:version:context:arch from modulemd, also used by HostSnapshot.
    pub id: String,
    pub artifacts: BTreeSet<Nevra>,
    pub demodularized: BTreeSet<String>,
}

pub struct RepositorySnapshot<'a> {
    pub id: &'a str,
    pub metadata: RpmMd<'a>,
    /// updateinfo security collection entries applicable to this platform/module context.
    /// None means unavailable. An authenticated empty set means no security updates.
    pub security_fixes: Option<&'a BTreeSet<Nevra>>,
    pub modules: &'a [ModuleContext],
}

pub struct HostSnapshot<'a> {
    pub id: &'a str,
    pub architecture: &'a str,
    pub installed: &'a BTreeSet<Nevra>,
    /// Optional independent RPM-MD for installed packages outside the rollback closure.
    pub installed_metadata: Option<RpmMd<'a>>,
    /// Effective contexts including defaults and module dependencies.
    pub active_modules: &'a BTreeSet<String>,
    /// Effective installonly package names (including matches by virtual provide).
    /// Kernel retention depends on running-kernel state outside this preview profile.
    pub installonly_names: &'a BTreeSet<String>,
    /// DNF versionlocks resolved to their allowed NEVRAs by name.
    pub versionlocks: &'a BTreeMap<String, BTreeSet<Nevra>>,
}

pub enum Upgrade<'a> {
    Security,
    Package(&'a str),
    Exact(&'a Nevra),
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Stable libsolv SolverRuleinfo code.
    pub kind: i32,
    pub description: String,
}
#[derive(Debug, Error, Serialize, Deserialize)]
pub enum Error {
    #[error("isolated solver unavailable or terminated")]
    Worker,
    #[error("could not start isolated solver (OS error {0})")]
    WorkerStart(i32),
    #[error("preview resource limit exceeded")]
    Limit,
    #[error("invalid or incomplete snapshot: {0}")]
    Input(String),
    #[error("upgrade has dependency conflicts: {0:?}")]
    Conflict(Vec<Vec<Rule>>),
    #[error("installonly package requires host retention policy: {0}")]
    InstallOnly(String),
    #[error("unrecognized transaction step or invalid native result")]
    NativeResult,
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Change {
    /// DNF transaction action, including the outgoing side of replacements.
    pub kind: String,
    pub package: Nevra,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preview {
    pub host_id: String,
    pub snapshot_id: String,
    pub changes: BTreeSet<Change>,
    pub dnf_preflight_hash: [u8; 32],
}

fn result_hash(changes: &BTreeSet<Change>) -> [u8; 32] {
    let mut rows: Vec<_> = changes
        .iter()
        .map(|c| format!("{}\t{}\n", c.kind, c.package))
        .collect();
    rows.sort_unstable();
    let mut hash = Sha256::new();
    for row in rows {
        hash.update(row);
    }
    hash.finalize().into()
}

type PackageIndex = BTreeMap<Nevra, i32>;

fn security_jobs(
    pool: &mut native::Pool,
    installed: &PackageIndex,
    available: &PackageIndex,
    fixes: &BTreeSet<Nevra>,
) -> Result<(), Error> {
    // updateinfo can still refer to a superseded build no longer in primary.xml.
    // Restrict the comparison to the same name and arch after modular/lock filtering.
    let mut newest = BTreeMap::new();
    for (pkg, id) in available {
        let best = newest.entry((&pkg.name, &pkg.arch)).or_insert(*id);
        if pool.compare(*id, *best) > 0 {
            *best = *id;
        }
    }
    let mut applicable = BTreeMap::<_, std::ffi::CString>::new();
    for fix in fixes {
        let key = (&fix.name, &fix.arch);
        let evr = format!("{}:{}-{}", fix.epoch, fix.version, fix.release);
        if Nevra::from_parts(&fix.name, &evr, &fix.arch).as_ref() != Some(fix) {
            return Err(Error::Input("invalid security advisory NEVRA".into()));
        }
        let evr =
            std::ffi::CString::new(evr).map_err(|_| Error::Input("invalid advisory EVR".into()))?;
        if newest
            .get(&key)
            .is_some_and(|best| pool.compare_evr(*best, &evr) >= 0)
            && applicable
                .get(&key)
                .is_none_or(|prev| pool.compare_versions(&evr, prev) > 0)
        {
            applicable.insert(key, evr);
        }
    }
    for (pkg, id) in installed {
        if applicable
            .get(&(&pkg.name, &pkg.arch))
            .is_some_and(|evr| pool.compare_evr(*id, evr) < 0)
        {
            pool.update(*id);
        }
    }
    Ok(())
}

fn load_packages(
    pool: &mut native::Pool,
    host: &HostSnapshot<'_>,
    repo: &RepositorySnapshot<'_>,
) -> Result<(PackageIndex, PackageIndex), Error> {
    let shared = host.installed_metadata.is_none().then_some(host.installed);
    let primary = metadata::inspect(repo.metadata.primary, false, shared)?;
    let files = repo
        .metadata
        .filelists
        .map(|xml| metadata::inspect(xml, true, shared))
        .transpose()?;
    if let Some(installed) = host.installed_metadata {
        metadata::inspect(installed.primary, false, None)?;
        if let Some(f) = installed.filelists {
            metadata::inspect(f, true, None)?;
        }
        pool.load(installed, true)?;
    } else {
        pool.load(
            RpmMd {
                primary: &primary,
                filelists: files.as_deref(),
            },
            true,
        )?;
    }
    pool.load(repo.metadata, false)?;
    pool.index_files();
    let mut installed = BTreeMap::new();
    let mut available = BTreeMap::new();
    for id in pool.ids() {
        if let Some((package, is_installed)) = pool.package(id)? {
            if is_installed && !host.installed.contains(&package) {
                pool.remove(id);
                continue;
            }
            let index = if is_installed {
                &mut installed
            } else {
                &mut available
            };
            if index.insert(package.clone(), id).is_some() {
                return Err(Error::Input(format!(
                    "ambiguous RPM metadata for {package}"
                )));
            }
        }
    }
    if let Some(missing) = host.installed.iter().find(|p| !installed.contains_key(p)) {
        return Err(Error::Input(format!(
            "missing installed RPM metadata for {missing}"
        )));
    }

    Ok((installed, available))
}

fn apply_filters(
    pool: &mut native::Pool,
    host: &HostSnapshot<'_>,
    repo: &RepositorySnapshot<'_>,
    installed: &PackageIndex,
    available: &mut PackageIndex,
) -> Result<(), Error> {
    let mut contexts = BTreeSet::new();
    let mut modular = BTreeSet::new();
    let mut active = BTreeSet::new();
    let mut shadow_names = BTreeSet::new();
    for module in repo.modules {
        if !contexts.insert(module.id.clone()) {
            return Err(Error::Input(format!(
                "duplicate module context {}",
                module.id
            )));
        }
        modular.extend(&module.artifacts);
        if host.active_modules.contains(&module.id) {
            active.extend(&module.artifacts);
            shadow_names.extend(
                module
                    .artifacts
                    .iter()
                    .filter(|p| {
                        p.arch != "src"
                            && p.arch != "nosrc"
                            && !module.demodularized.contains(&p.name)
                    })
                    .map(|p| p.name.as_str()),
            );
        }
    }
    if let Some(missing) = host.active_modules.difference(&contexts).next() {
        return Err(Error::Input(format!(
            "missing active module context {missing}"
        )));
    }
    let mut locked_ids = BTreeSet::new();
    for p in host.versionlocks.values().flatten() {
        if let Some(id) = installed.get(p).or_else(|| available.get(p)) {
            locked_ids.insert(*id);
        }
    }
    let (shadowed, obsoleters) = pool.masks(&shadow_names, &locked_ids)?;
    available.retain(|p, id| {
        let excluded = if modular.contains(p) {
            !active.contains(p)
        } else {
            shadowed.get(*id as usize) == Some(&1) || shadow_names.contains(p.name.as_str())
        };
        let locked_out = obsoleters.get(*id as usize) == Some(&1)
            || host
                .versionlocks
                .get(&p.name)
                .is_some_and(|allowed| !allowed.contains(p));
        if excluded || locked_out {
            pool.remove(*id);
            false
        } else {
            true
        }
    });
    Ok(())
}

/// Calculate a read-only preview. A conflict has no partial transaction or hash.
pub fn preview(
    host: &HostSnapshot<'_>,
    repo: &RepositorySnapshot<'_>,
    upgrade: Upgrade<'_>,
    allow_erasing: bool,
) -> Result<Preview, Error> {
    let path = std::env::current_exe()
        .map_err(|_| Error::Worker)?
        .with_file_name("rhel-solv-worker");
    preview_with_worker(&path, host, repo, upgrade, allow_erasing)
}

/// Use the matching worker installed at this administrator-controlled absolute path.
pub fn preview_with_worker(
    path: &std::path::Path,
    host: &HostSnapshot<'_>,
    repo: &RepositorySnapshot<'_>,
    upgrade: Upgrade<'_>,
    allow_erasing: bool,
) -> Result<Preview, Error> {
    worker::run(path, host, repo, upgrade, allow_erasing)
}

fn calculate(
    host: &HostSnapshot<'_>,
    repo: &RepositorySnapshot<'_>,
    upgrade: Upgrade<'_>,
    allow_erasing: bool,
) -> Result<Preview, Error> {
    if host.id.is_empty()
        || repo.id.is_empty()
        || !matches!(
            host.architecture,
            "x86_64" | "aarch64" | "s390x" | "ppc64le"
        )
    {
        return Err(Error::Input(
            "missing identity or unsupported RPM architecture".into(),
        ));
    }
    let mut pool = native::Pool::new(host.architecture)?;
    let (installed, mut available) = load_packages(&mut pool, host, repo)?;
    apply_filters(&mut pool, host, repo, &installed, &mut available)?;
    for (pkg, id) in &available {
        if host.installonly_names.contains(&pkg.name) {
            pool.multiversion(*id);
        }
    }
    match upgrade {
        Upgrade::Package(name) => {
            let targets: Vec<_> = installed.iter().filter(|(p, _)| p.name == name).collect();
            if targets.is_empty() {
                return Err(Error::Input(format!("package is not installed: {name}")));
            }
            for (_, id) in targets {
                pool.update(*id);
            }
        }
        Upgrade::Exact(p) => {
            let to = *available
                .get(p)
                .ok_or_else(|| Error::Input(format!("target absent or masked: {p}")))?;
            if !pool.compatible(to) {
                return Err(Error::Input(format!("incompatible architecture: {p}")));
            }
            let mut same = installed
                .iter()
                .filter(|(i, _)| i.name == p.name && i.arch == p.arch)
                .peekable();
            if same.peek().is_none() || same.any(|(_, id)| pool.compare(*id, to) > 0) {
                return Err(Error::Input(format!(
                    "target is not an upgrade of an installed RPM: {p}"
                )));
            }
            // DNF synchronizes installed multilib variants when the requested
            // build is available for both arches. Never pull in an uninstalled arch.
            for (old, id) in &installed {
                if old.name != p.name || old.arch == "noarch" && p.arch != "noarch" {
                    continue;
                }
                let sibling = Nevra {
                    arch: old.arch.clone(),
                    ..p.clone()
                };
                if let Some(&target) = available.get(&sibling) {
                    if pool.compatible(target) && pool.compare(*id, target) < 0 {
                        pool.install_target(target);
                    }
                }
            }
        }
        Upgrade::Security => {
            let fixes = repo
                .security_fixes
                .ok_or_else(|| Error::Input("missing updateinfo security collection".into()))?;
            security_jobs(&mut pool, &installed, &available, fixes)?;
        }
    }
    let changes = pool.solve(allow_erasing)?;
    if let Some(change) = changes
        .iter()
        .find(|c| host.installonly_names.contains(&c.package.name))
    {
        return Err(Error::InstallOnly(change.package.name.clone()));
    }
    Ok(Preview {
        host_id: host.id.into(),
        snapshot_id: repo.id.into(),
        dnf_preflight_hash: result_hash(&changes),
        changes,
    })
}
