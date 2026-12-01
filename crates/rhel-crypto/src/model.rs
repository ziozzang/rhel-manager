use crate::Error;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Version marker on every v1 envelope and persisted journal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchemaV1;

impl Serialize for SchemaV1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(1)
    }
}
impl<'de> Deserialize<'de> for SchemaV1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u8::deserialize(deserializer)? {
            1 => Ok(Self),
            _ => Err(serde::de::Error::custom("unsupported schema_version")),
        }
    }
}

/// Fixed-width byte strings use lowercase hex in v1 JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>(pub [u8; N]);

impl<const N: usize> Serialize for Bytes<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<str>>::deserialize(d)?;
        let mut bytes = [0; N];
        hex::decode_to_slice(s.as_bytes(), &mut bytes).map_err(serde::de::Error::custom)?;
        Ok(Self(bytes))
    }
}

pub type Sha256Digest = Bytes<32>;
pub fn sha256(bytes: &[u8]) -> Sha256Digest {
    Bytes(Sha256::digest(bytes).into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validity {
    /// UTC Unix seconds. The interval includes creation and excludes expiry.
    pub created_at: u64,
    pub expires_at: u64,
}

pub const MAX_POLICY_SECONDS: u64 = 90 * 86400;
pub const MAX_DOCUMENT_SECONDS: u64 = 7 * 86400;
pub const MAX_BLOB_BYTES: u64 = 8 << 30;
pub const MAX_BUNDLE_BYTES: u64 = 1 << 40;
pub const MAX_BLOBS: usize = 32768;

impl Validity {
    pub(crate) fn validate_interval(self, max_seconds: u64) -> Result<(), Error> {
        if self.created_at >= self.expires_at || self.expires_at - self.created_at > max_seconds {
            return Err(Error::Field("validity interval"));
        }
        Ok(())
    }

    pub(crate) fn check(
        self,
        now: u64,
        subject: &'static str,
        max_seconds: u64,
    ) -> Result<(), Error> {
        self.validate_interval(max_seconds)?;
        if now < self.created_at {
            return Err(Error::Future(subject));
        }
        if now >= self.expires_at {
            return Err(Error::Expired(subject));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub snapshot_id: String,
    pub sequence_number: u64,
    pub validity: Validity,
    /// Each blob is addressed by its digest. No filesystem paths are accepted.
    pub blobs: BTreeMap<Sha256Digest, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchPlan {
    pub plan_id: String,
    pub snapshot_id: String,
    pub validity: Validity,
    pub action: HostPatchAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPatchAction {
    pub host_id: String,
    pub dnf_preflight_hash: Sha256Digest,
    pub operation: RpmOperation,
    pub changes: BTreeSet<PkgTransition>,
    pub restart: RestartPolicy,
    pub services: BTreeSet<String>,
    pub dry_run: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    Automatic,
    ApprovalRequired,
    ReportOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RpmOperation {
    Install(BTreeSet<Nevra>),
    Upgrade(BTreeSet<Nevra>),
    Downgrade(BTreeSet<Nevra>),
    Undo { original_plan: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PkgTransition {
    pub kind: ChangeKind,
    pub package: Nevra,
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

fn token(s: &str, punctuation: &[u8]) -> bool {
    s.len() <= 255
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || punctuation.contains(&c))
}

pub(crate) fn id(s: &str) -> bool {
    token(s, b".-_:")
}

/// SHA-256 of byte-sorted DNF transaction rows, including the trailing LF.
pub fn dnf_preflight_hash(changes: &BTreeSet<PkgTransition>) -> Sha256Digest {
    let mut rows: Vec<_> = changes
        .iter()
        .map(|change| {
            let kind = match change.kind {
                ChangeKind::Install => "install",
                ChangeKind::Upgrade => "upgrade",
                ChangeKind::Upgraded => "upgraded",
                ChangeKind::Downgrade => "downgrade",
                ChangeKind::Downgraded => "downgraded",
                ChangeKind::Remove => "remove",
                ChangeKind::Obsolete => "obsolete",
                ChangeKind::Obsoleted => "obsoleted",
                ChangeKind::Reinstall => "reinstall",
                ChangeKind::Reinstalled => "reinstalled",
            };
            let p = &change.package;
            format!(
                "{kind}\t{}-{}:{}-{}.{}\n",
                p.name, p.epoch, p.version, p.release, p.arch
            )
        })
        .collect();
    rows.sort_unstable();
    let mut hash = Sha256::new();
    for row in rows {
        hash.update(row);
    }
    Bytes(hash.finalize().into())
}

/// Optional time-bound plan ID. '@' is outside the legacy ID alphabet.
pub(crate) fn timed_id(id: &str) -> Option<u64> {
    let (time, suffix) = id.split_once('@')?;
    let seconds: u64 = time.parse().ok()?;
    (time == seconds.to_string() && id.len() <= 255 && self::id(suffix)).then_some(seconds)
}

impl PatchPlan {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if (!id(&self.plan_id) && timed_id(&self.plan_id) != Some(self.validity.created_at))
            || !id(&self.snapshot_id)
            || !id(&self.action.host_id)
        {
            return Err(Error::Field("plan, snapshot or host ID"));
        }
        let valid_nevra = |p: &Nevra| {
            token(&p.name, b"-+._")
                && token(&p.arch, b"_")
                && token(&p.version, b".+_~^")
                && token(&p.release, b".+_~^")
        };
        let action = &self.action;
        if action.changes.is_empty()
            || action.changes.len() > 2048
            || !action
                .changes
                .iter()
                .all(|change| valid_nevra(&change.package))
        {
            return Err(Error::Field("transaction changes"));
        }
        if dnf_preflight_hash(&action.changes) != action.dnf_preflight_hash {
            return Err(Error::Preflight);
        }
        match &action.operation {
            RpmOperation::Undo { original_plan } => {
                if (!id(original_plan) && timed_id(original_plan).is_none())
                    || original_plan == &self.plan_id
                {
                    return Err(Error::Field("original plan ID"));
                }
            }
            RpmOperation::Install(targets)
            | RpmOperation::Upgrade(targets)
            | RpmOperation::Downgrade(targets) => {
                if targets.is_empty() || targets.len() > 2048 || !targets.iter().all(valid_nevra) {
                    return Err(Error::Field("target RPM NEVRA"));
                }
                let kind = match action.operation {
                    RpmOperation::Install(_) => ChangeKind::Install,
                    RpmOperation::Downgrade(_) => ChangeKind::Downgrade,
                    _ => ChangeKind::Upgrade,
                };
                if !targets.iter().all(|package| {
                    action.changes.contains(&PkgTransition {
                        kind,
                        package: package.clone(),
                    })
                }) {
                    return Err(Error::Field("target missing from transaction"));
                }
            }
        }
        if action.services.len() > 256
            || !action
                .services
                .iter()
                .all(|u| token(u, b".-_@:") && u.ends_with(".service"))
        {
            return Err(Error::Field("restart service unit"));
        }
        Ok(())
    }
}
