use rhel_core::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_FRAME: usize = rhel_crypto::MAX_PLAN_BYTES;

/// Authenticate the entire envelope under the delegated Ed25519 plan-signing
/// policy and current revocations, then return only signed fields. The crypto
/// provider owns serialization and domain separation. This read-only check may
/// be repeated before commit. Replay is claimed in the executor's journal.
pub trait PlanVerifier {
    fn verify(&self, envelope: &[u8]) -> Result<PatchPlan, String>;
}

/// Supplied by the receiving adapter, never deserialized from the request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    AuthenticatedTls,
    LocalSocket,
    ImportedBundle,
    PlainHttp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchPlan {
    pub plan_id: String,
    pub expires_at: u64,
    pub snapshot_id: String,
    pub action: HostPatchAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPatchAction {
    pub host_id: String,
    pub operation: Operation,
    pub changes: Vec<Change>,
    pub dnf_preflight_hash: String,
    pub restart: RestartPolicy,
    pub services: Vec<String>,
    pub dry_run: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Install(Vec<Nevra>),
    Upgrade(Vec<Nevra>),
    Downgrade(Vec<Nevra>),
    Undo { original_plan: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    Automatic,
    ApprovalRequired,
    ReportOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nevra {
    pub name: String,
    pub epoch: u32,
    pub version: String,
    pub release: String,
    pub arch: String,
}

impl Nevra {
    pub fn spec(&self) -> String {
        format!(
            "{}-{}:{}-{}.{}",
            self.name, self.epoch, self.version, self.release, self.arch
        )
    }
    pub(crate) fn valid(&self) -> bool {
        atom(&self.name, b"._+-")
            && atom(&self.version, b"._+~^")
            && atom(&self.release, b"._+~^")
            && atom(&self.arch, b"_")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub kind: Kind,
    pub package: Nevra,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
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

impl Kind {
    pub(crate) fn present(self) -> bool {
        matches!(
            self,
            Self::Install | Self::Upgrade | Self::Downgrade | Self::Obsolete | Self::Reinstall
        )
    }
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
}

/// SHA-256 of byte-sorted "action TAB name-epoch:version-release.arch LF" records.
pub fn preflight_hash(changes: &[Change]) -> String {
    let mut rows: Vec<_> = changes
        .iter()
        .map(|c| format!("{}\t{}\n", c.kind.label(), c.package.spec()))
        .collect();
    rows.sort();
    sha256_hex(rows.concat().as_bytes())
}

fn atom(s: &str, extra: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}
pub(crate) fn id(s: &str) -> bool {
    atom(s, b"_-") && s.len() <= 128
}
pub(crate) fn unit(s: &str) -> bool {
    s.strip_suffix(".service")
        .is_some_and(|v| atom(v, b"@_.:-"))
}

impl PatchPlan {
    pub(crate) fn validate(&self, protected: &BTreeSet<String>) -> Result<(), String> {
        let a = &self.action;
        if !id(&self.plan_id)
            || !id(&self.snapshot_id)
            || !id(&a.host_id)
            || a.services.len() > 256
            || !a.services.iter().all(|s| unit(s))
            || a.changes.is_empty()
            || a.changes.len() > 2048
            || a.changes.iter().collect::<BTreeSet<_>>().len() != a.changes.len()
            || a.changes.iter().any(|c| !c.package.valid())
        {
            return Err("invalid_plan".into());
        }
        if a.dnf_preflight_hash.len() != 64
            || !a.dnf_preflight_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid_digest".into());
        }
        for c in &a.changes {
            let n = &c.package.name;
            let kernel = n == "kernel" || n.starts_with("kernel-");
            let is_protected = protected.contains(n)
                || matches!(n.as_str(), "rpm" | "dnf" | "libdnf" | "systemd" | "glibc")
                || n.starts_with("rhel-agent")
                || n.starts_with("rhel-manager");
            let protected_change_ok = match c.kind {
                Kind::Upgrade | Kind::Install => true,
                // Lean 4 invariant (`TrustDelivery.protected_package_preservation`):
                // `Upgraded` (removing the old version of a protected package) is ONLY valid
                // when paired with an `Upgrade` or `Install` replacement for the same package.
                Kind::Upgraded => a.changes.iter().any(|other| {
                    other.package.name == *n && matches!(other.kind, Kind::Upgrade | Kind::Install)
                }),
                _ => false,
            };
            if (kernel && (!c.kind.present() || matches!(a.operation, Operation::Undo { .. })))
                || (is_protected && !protected_change_ok)
            {
                return Err(format!("protected_package: {n}"));
            }
        }
        match &a.operation {
            Operation::Undo { original_plan }
                if id(original_plan) && original_plan != &self.plan_id =>
            {
                Ok(())
            }
            Operation::Install(v) | Operation::Upgrade(v) | Operation::Downgrade(v)
                if !v.is_empty()
                    && v.len() <= 2048
                    && v.iter().all(|p| {
                        p.valid()
                            && a.changes
                                .iter()
                                .any(|c| c.kind.present() && &c.package == p)
                    }) =>
            {
                Ok(())
            }
            _ => Err("invalid_operation".into()),
        }
    }
}

/// Trust, host identity and repository snapshot supplied by local provisioning.
pub struct LocalPlanVerifier {
    pub policy: rhel_trust_store::LocalPolicy,
    pub host: String,
    pub snapshot: String,
}
impl PlanVerifier for LocalPlanVerifier {
    fn verify(&self, envelope: &[u8]) -> Result<PatchPlan, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let trusted = self.policy.current(now).map_err(|e| e.to_string())?;
        let signed = rhel_crypto::decode_plan(envelope).map_err(|e| e.to_string())?;
        let verified = signed
            .verify_target(&trusted, now, &self.host, &self.snapshot)
            .map_err(|e| e.to_string())?;
        let plan = verified.plan();
        Ok(PatchPlan {
            plan_id: plan.plan_id.clone(),
            snapshot_id: plan.snapshot_id.clone(),
            expires_at: plan.validity.expires_at,
            action: serde_json::from_value(
                serde_json::to_value(&plan.action).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nevra(name: &str, version: &str, release: &str) -> Nevra {
        Nevra {
            name: name.into(),
            epoch: 0,
            version: version.into(),
            release: release.into(),
            arch: "x86_64".into(),
        }
    }

    #[test]
    fn standalone_upgraded_on_protected_package_is_rejected() {
        let old_glibc = nevra("glibc", "2.34", "60.el9_2.7");
        let jq_pkg = nevra("jq", "1.6", "16.el9_4.2");
        let changes = vec![
            Change {
                kind: Kind::Install,
                package: jq_pkg.clone(),
            },
            Change {
                kind: Kind::Upgraded,
                package: old_glibc,
            },
        ];
        let plan = PatchPlan {
            plan_id: "plan-1".into(),
            expires_at: 2_000_000_000,
            snapshot_id: "snap-1".into(),
            action: HostPatchAction {
                host_id: "node-1".into(),
                operation: Operation::Install(vec![jq_pkg]),
                dnf_preflight_hash: preflight_hash(&changes),
                changes,
                restart: RestartPolicy::ReportOnly,
                services: vec![],
                dry_run: false,
            },
        };
        let err = plan
            .validate(&BTreeSet::new())
            .expect_err("standalone Upgraded on glibc must be rejected");
        assert!(err.contains("protected_package: glibc"), "got {err}");
    }

    #[test]
    fn paired_upgrade_and_upgraded_on_protected_package_is_allowed() {
        let old_glibc = nevra("glibc", "2.34", "60.el9_2.7");
        let new_glibc = nevra("glibc", "2.34", "100.el9_4.12");
        let changes = vec![
            Change {
                kind: Kind::Upgrade,
                package: new_glibc.clone(),
            },
            Change {
                kind: Kind::Upgraded,
                package: old_glibc,
            },
        ];
        let plan = PatchPlan {
            plan_id: "plan-2".into(),
            expires_at: 2_000_000_000,
            snapshot_id: "snap-1".into(),
            action: HostPatchAction {
                host_id: "node-1".into(),
                operation: Operation::Upgrade(vec![new_glibc]),
                dnf_preflight_hash: preflight_hash(&changes),
                changes,
                restart: RestartPolicy::ApprovalRequired,
                services: vec![],
                dry_run: false,
            },
        };
        plan.validate(&BTreeSet::new())
            .expect("paired Upgrade+Upgraded on glibc must be allowed");
    }
}
