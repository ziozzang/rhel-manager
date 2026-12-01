use super::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    SuperAdmin,
    Operator,
    Approver,
    Viewer,
}
impl Role {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::SuperAdmin => "super_admin",
            Self::Operator => "operator",
            Self::Approver => "approver",
            Self::Viewer => "viewer",
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Window {
    pub opens_ms: i64,
    pub closes_ms: i64,
}
impl Window {
    pub const ALWAYS: Self = Self {
        opens_ms: 0,
        closes_ms: i64::MAX,
    };
    pub(super) fn validate(self) -> Result<()> {
        if self.opens_ms >= 0 && self.closes_ms > self.opens_ms {
            Ok(())
        } else {
            Err(Error::Invalid("window"))
        }
    }
}

/// Secret bearer credential. Intentionally has no Debug, Display or Serialize implementation.
pub struct Secret(pub(super) String);
impl Drop for Secret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}
impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub(crate) fn generate() -> Result<Self> {
        let mut bytes = zeroize::Zeroizing::new([0; 32]);
        getrandom::getrandom(bytes.as_mut()).map_err(|_| Error::Entropy)?;
        Ok(Self(hex::encode(bytes.as_slice())))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Nevra {
    pub name: String,
    pub epoch: u32,
    pub version: String,
    pub release: String,
    pub arch: String,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Install,
    Upgrade,
    Upgraded,
    Downgrade,
    Downgraded,
    Remove,
    Obsolete,
    Obsoleted,
    Reinstall,
    Reinstalled,
}
impl ChangeKind {
    fn label(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Upgrade => "upgrade",
            Self::Upgraded => "upgraded",
            Self::Downgrade => "downgrade",
            Self::Downgraded => "downgraded",
            Self::Remove => "remove",
            Self::Obsolete => "obsolete",
            Self::Obsoleted => "obsoleted",
            Self::Reinstall => "reinstall",
            Self::Reinstalled => "reinstalled",
        }
    }
    pub(super) fn inverse(self) -> Self {
        match self {
            Self::Install | Self::Obsolete => Self::Remove,
            Self::Remove | Self::Obsoleted => Self::Install,
            Self::Upgrade => Self::Downgraded,
            Self::Upgraded => Self::Downgrade,
            Self::Downgrade => Self::Upgraded,
            Self::Downgraded => Self::Upgrade,
            Self::Reinstall => Self::Reinstalled,
            Self::Reinstalled => Self::Reinstall,
        }
    }
    fn present(self) -> bool {
        matches!(
            self,
            Self::Install | Self::Upgrade | Self::Downgrade | Self::Obsolete | Self::Reinstall
        )
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct PkgTransition {
    pub kind: ChangeKind,
    pub package: Nevra,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RpmOperation {
    Install(BTreeSet<Nevra>),
    Upgrade(BTreeSet<Nevra>),
    Downgrade(BTreeSet<Nevra>),
    Undo { original_plan: String },
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    Automatic,
    ApprovalRequired,
    ReportOnly,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostPatchAction {
    pub host_id: String,
    pub dnf_preflight_hash: String,
    pub operation: RpmOperation,
    pub changes: BTreeSet<PkgTransition>,
    pub restart: RestartPolicy,
    pub services: BTreeSet<String>,
    pub dry_run: bool,
}
/// Hash the exact transaction set in the executor's byte-sorted TSV format.
pub fn preflight_hash(changes: &BTreeSet<PkgTransition>) -> String {
    let mut lines: Vec<_> = changes
        .iter()
        .map(|c| {
            let p = &c.package;
            format!(
                "{}\t{}-{}:{}-{}.{}\n",
                c.kind.label(),
                p.name,
                p.epoch,
                p.version,
                p.release,
                p.arch
            )
        })
        .collect();
    lines.sort_unstable();
    hex::encode(super::hash(lines.concat().as_bytes()))
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Validity {
    pub created_at: u64,
    pub expires_at: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PatchPlan {
    pub plan_id: String,
    pub snapshot_id: String,
    pub validity: Validity,
    pub action: HostPatchAction,
}
impl PatchPlan {
    pub(super) fn into_undo(mut self, changes: &str, validity: Validity) -> Result<Self> {
        self.action.operation = RpmOperation::Undo {
            original_plan: self.plan_id.clone(),
        };
        self.plan_id.push_str("-undo");
        self.action.changes = serde_json::from_str(changes)?;
        if !undo_allowed(&self.action.changes) {
            return Err(Error::Invalid("protected rollback"));
        }
        self.action.dnf_preflight_hash = preflight_hash(&self.action.changes);
        self.validity = validity;
        Ok(self)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CollectorPrivilege {
    Root,
    NonRootWithCaps,
    NonRoot,
}
pub struct Target {
    pub inventory_digest: String,
    pub action: HostPatchAction,
    pub undo_changes: BTreeSet<PkgTransition>,
}
pub(super) fn token(s: &str, extra: &[u8]) -> bool {
    s.len() <= 255
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}
pub(super) fn id(s: &str) -> bool {
    s.len() <= 128 && token(s, b"-_")
}
pub(super) fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn valid_changes(changes: &BTreeSet<PkgTransition>) -> bool {
    (1..=2048).contains(&changes.len())
        && changes.iter().all(|c| {
            let p = &c.package;
            token(&p.name, b"-+._")
                && token(&p.version, b".+_~^")
                && token(&p.release, b".+_~^")
                && token(&p.arch, b"_")
        })
}
fn allowed_transition(c: &PkgTransition, undo: bool) -> bool {
    let n = c.package.name.as_str();
    if n == "kernel" || n.starts_with("kernel-") {
        return !undo && c.kind.present();
    }
    if matches!(n, "rpm" | "dnf" | "libdnf" | "systemd" | "glibc")
        || n.starts_with("rhel-agent")
        || n.starts_with("rhel-manager")
    {
        return matches!(
            c.kind,
            ChangeKind::Install | ChangeKind::Upgrade | ChangeKind::Upgraded
        );
    }
    true
}
pub(super) fn undo_allowed(changes: &BTreeSet<PkgTransition>) -> bool {
    changes.iter().all(|c| allowed_transition(c, true))
}
impl HostPatchAction {
    pub(super) fn valid(&self) -> bool {
        let targets = match &self.operation {
            RpmOperation::Install(t) | RpmOperation::Upgrade(t) | RpmOperation::Downgrade(t) => t,
            RpmOperation::Undo { .. } => return false,
        };
        id(&self.host_id)
            && self.changes.iter().all(|c| allowed_transition(c, false))
            && valid_changes(&self.changes)
            && preflight_hash(&self.changes) == self.dnf_preflight_hash
            && (1..=2048).contains(&targets.len())
            && targets.iter().all(|p| {
                self.changes
                    .iter()
                    .any(|c| c.kind.present() && &c.package == p)
            })
            && self.services.len() <= 256
            && self
                .services
                .iter()
                .all(|s| token(s, b".-_@:") && s.ends_with(".service"))
    }
}
pub trait Signer {
    /// Return the self-contained Ed25519 envelope for exactly this immutable plan.
    /// The adapter owns canonical encoding, delegation and key use.
    fn sign(&self, plan: &PatchPlan) -> Result<Vec<u8>>;
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Kind {
    Apply,
    Undo,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub campaign: String,
    pub plan_id: String,
    pub kind: Kind,
    pub envelope: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Outcome {
    pub verified: bool,
    pub units_healthy: bool,
    pub dnf_history_id: Option<u64>,
    pub exit_code: i32,
}
impl Outcome {
    pub(super) fn success(&self) -> bool {
        self.verified && self.units_healthy && self.exit_code == 0
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostState {
    pub received: Option<i64>,
    pub undo_received: Option<i64>,
    pub status: String,
    pub progress: u8,
    pub result: Option<Outcome>,
    pub undo: String,
    pub undo_result: Option<Outcome>,
}
