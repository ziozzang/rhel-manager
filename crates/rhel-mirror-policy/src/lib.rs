//! Server-side mirror selection over immutable, locally cached RPM-MD primary files.
//! Each retained root has its own empty-installroot transaction.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod policy;
pub use policy::{Evr, Policy};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid policy: {0}")]
    Policy(String),
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    #[error(transparent)]
    Yaml(#[from] serde_saphyr::Error),
    #[error(transparent)]
    Pattern(#[from] glob::PatternError),
    #[error("solver process I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid solver response: {0}")]
    Json(#[from] serde_json::Error),
    #[error("RPM solver: {0}")]
    Solver(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct Repository {
    pub id: String,
    /// A regular primary.xml or primary.xml.gz file from a verified snapshot.
    pub primary: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Package {
    pub repository: String,
    pub name: String,
    pub evr: Evr,
    pub arch: String,
    /// Untrusted repository-relative RPM location. The caller owns URL/path validation.
    pub location: String,
    /// Algorithm and hex digest as published in primary metadata.
    pub checksum: String,
}

pub type PackageId = u32;

#[derive(Debug, Serialize)]
pub struct Selected {
    pub package: Package,
    /// All matching root rules. Empty for dependency-only entries.
    pub rules: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Decision {
    pub package: PackageId,
    /// libsolv's causing package when available. References this transaction's selected set.
    pub parent: Option<PackageId>,
    /// Exact dependency or solver decision for choices without a single parent.
    pub reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Transaction {
    Solved {
        root: PackageId,
        decisions: Vec<Decision>,
    },
    Unresolved {
        root: PackageId,
        problems: Vec<String>,
    },
}

#[derive(Debug, Serialize)]
pub struct Plan {
    /// IDs are local to this plan. Persist repository + checksum to identify artifacts.
    pub selected: BTreeMap<PackageId, Selected>,
    pub transactions: Vec<Transaction>,
    /// Include rules which retained no root after architecture and excludes.
    pub unmatched_rules: Vec<String>,
}

impl Plan {
    /// Every requested rule matched and every retained root has a solution.
    pub fn is_complete(&self) -> bool {
        self.unmatched_rules.is_empty()
            && self
                .transactions
                .iter()
                .all(|t| matches!(t, Transaction::Solved { .. }))
    }
}

/// Metadata from the same authenticated snapshot as primary. For modular
/// repositories the caller supplies the checksums visible in the target DNF
/// sack after applying module defaults, enabled streams and dependencies.
#[derive(Default, Serialize)]
pub struct RepositoryMetadata {
    pub filelists: Option<PathBuf>,
    pub visible_checksums: Option<BTreeSet<String>>,
}

#[derive(Serialize)]
struct Sources<'a> {
    repositories: &'a [Repository],
    metadata: &'a BTreeMap<String, RepositoryMetadata>,
    architecture: &'a str,
}

#[derive(Serialize)]
struct Jobs<'a> {
    allowed: &'a BTreeSet<PackageId>,
    roots: Vec<PackageId>,
    weak: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reply<T> {
    Error(String),
    Value(T),
}

fn send<T: Serialize>(pipe: &mut ChildStdin, request: &T) -> Result<(), Error> {
    serde_json::to_writer(&mut *pipe, request)?;
    pipe.write_all(b"\n")?;
    pipe.flush()?;
    Ok(())
}

fn receive<T: DeserializeOwned>(pipe: &mut BufReader<ChildStdout>) -> Result<T, Error> {
    let mut line = String::new();
    use std::io::Read;
    const MAX_REPLY: u64 = 64 << 20;
    let n = pipe.take(MAX_REPLY + 1).read_line(&mut line)?;
    if n as u64 > MAX_REPLY {
        return Err(Error::Solver("backend reply exceeds limit".into()));
    }
    if n == 0 {
        return Err(Error::Solver(
            "backend exited without a reply (requires python3-solv)".into(),
        ));
    }
    match serde_json::from_str(&line)? {
        Reply::Value(value) => Ok(value),
        Reply::Error(error) => Err(Error::Solver(error)),
    }
}

fn run(
    child: &mut Child,
    policy: &Policy,
    repositories: &[Repository],
    metadata: &BTreeMap<String, RepositoryMetadata>,
) -> Result<Plan, Error> {
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| Error::Solver("missing stdin".into()))?;
    let mut output = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| Error::Solver("missing stdout".into()))?,
    );
    send(
        &mut input,
        &Sources {
            repositories,
            metadata,
            architecture: &policy.architecture,
        },
    )?;
    let catalog: BTreeMap<PackageId, Package> = receive(&mut output)?;
    let selection = policy.select(&catalog);
    let roots = selection.roots.keys().copied().collect();
    send(
        &mut input,
        &Jobs {
            allowed: &selection.allowed,
            roots,
            weak: policy.weak,
        },
    )?;
    drop(input);
    let mut selected_ids: BTreeSet<_> = selection.roots.keys().copied().collect();
    let mut transactions = Vec::with_capacity(selection.roots.len());
    for &expected in selection.roots.keys() {
        let transaction = receive(&mut output)?;
        match &transaction {
            Transaction::Solved { root, decisions }
                if *root == expected && decisions.iter().any(|d| d.package == expected) =>
            {
                for d in decisions {
                    if !selection.allowed.contains(&d.package) {
                        return Err(Error::Solver(
                            "transaction contains an excluded/unknown package".into(),
                        ));
                    }
                    selected_ids.insert(d.package);
                }
            }
            Transaction::Unresolved { root, problems }
                if *root == expected && !problems.is_empty() => {}
            _ => return Err(Error::Solver("invalid transaction response".into())),
        }
        transactions.push(transaction);
    }
    let mut rules = selection.roots;
    let selected = catalog
        .into_iter()
        .filter(|(id, _)| selected_ids.contains(id))
        .map(|(id, package)| {
            (
                id,
                Selected {
                    package,
                    rules: rules.remove(&id).unwrap_or_default(),
                },
            )
        })
        .collect();
    Ok(Plan {
        selected,
        transactions,
        unmatched_rules: selection.unmatched,
    })
}

/// Uses libsolv's RPM-MD and SAT solver bindings in an isolated Python process.
/// Only reads the supplied primary files. Never reads an installed RPM database.
/// An unsatisfiable transaction is a reportable result; inspect `Plan::is_complete`
/// before publishing. Invalid policy/metadata and backend failures return `Err`.
pub fn resolve(policy: &Policy, repositories: &[Repository]) -> Result<Plan, Error> {
    resolve_with_metadata(policy, repositories, &BTreeMap::new())
}

/// Use authenticated full file lists and the target's module visibility when
/// present. Unconfigured modular repositories cannot return a complete plan.
pub fn resolve_with_metadata(
    policy: &Policy,
    repositories: &[Repository],
    metadata: &BTreeMap<String, RepositoryMetadata>,
) -> Result<Plan, Error> {
    if metadata
        .keys()
        .any(|id| !repositories.iter().any(|r| &r.id == id))
    {
        return Err(Error::Policy("metadata for unknown repository".into()));
    }
    let mut ids = BTreeSet::new();
    if repositories.is_empty()
        || repositories
            .iter()
            .any(|r| r.id.trim().is_empty() || !ids.insert(&r.id))
    {
        return Err(Error::Policy(
            "expected repositories with unique nonempty IDs".into(),
        ));
    }
    for r in repositories {
        if !r.primary.is_file() {
            return Err(Error::Solver(format!("missing primary file for {}", r.id)));
        }
    }
    let mut child = Command::new(
        if std::path::Path::new("/usr/libexec/platform-python").is_file() {
            "/usr/libexec/platform-python"
        } else {
            "/usr/bin/python3"
        },
    )
    .env_clear()
    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    .env("LC_ALL", "C")
    .args(["-I", "-c", include_str!("solver.py")])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()?;
    let result = run(&mut child, policy, repositories, metadata);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let plan = result?;
    if !status.success() {
        return Err(Error::Solver(format!("backend exited {status}")));
    }
    Ok(plan)
}
