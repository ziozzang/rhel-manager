use crate::{
    encode, key_id, BundleManifest, Bytes, Error, KeyId, PatchPlan, Role, Sha256Digest,
    SignedPolicy, SigningKey, TrustedPolicy, Validity,
};
use crate::{Exchange, ExchangeCover, ExchangePurpose, SchemaV1};
use ed25519_dalek::{Signature, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Read};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// The unverified payload cannot be used directly through this envelope.
/// ```compile_fail
/// use rhel_crypto::{Signed, PatchPlan};
/// fn bypass(signed: Signed<PatchPlan>) -> PatchPlan { signed.payload }
/// ```
pub struct Signed<T> {
    schema_version: SchemaV1,
    pub policy: SignedPolicy,
    pub key_id: KeyId,
    payload: T,
    pub signature: Bytes<64>,
}

mod sealed {
    pub trait Sealed {}
}

/// Closed set of v1 document types. The domain tag prevents cross-type signing.
pub trait Document: sealed::Sealed + Serialize {
    const DOMAIN: &'static str;
    const ROLE: Role;
    fn validity(&self) -> Validity;
    fn validate_fields(&self) -> Result<(), Error>;

    fn signing_bytes(&self, signer: KeyId, policy: &SignedPolicy) -> Result<Vec<u8>, Error> {
        encode(&(Self::DOMAIN, signer, policy, self))
    }
    fn sign(self, key: &SigningKey, policy: SignedPolicy) -> Result<Signed<Self>, Error>
    where
        Self: Sized,
    {
        self.validity()
            .validate_interval(crate::MAX_DOCUMENT_SECONDS)?;
        self.validate_fields()?;
        let key_id = key_id(key);
        let signature = Bytes(key.sign(&self.signing_bytes(key_id, &policy)?).to_bytes());
        let signed = Signed {
            schema_version: SchemaV1,
            policy,
            key_id,
            payload: self,
            signature,
        };
        // Guarantee that any signed envelope can also be transported.
        encode(&signed)?;
        Ok(signed)
    }
}

impl sealed::Sealed for crate::ExchangeCover {}
impl Document for crate::ExchangeCover {
    const DOMAIN: &'static str = "rhel-manager/exchange-cover/v1";
    const ROLE: Role = Role::Exchange;
    fn validity(&self) -> Validity {
        self.validity
    }
    fn validate_fields(&self) -> Result<(), Error> {
        self.exchange.validate()
    }
}

/// Release signatures bind the downloaded asset and the exact installed executable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRelease {
    pub validity: Validity,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub asset_name: String,
    pub asset_sha256: Sha256Digest,
    pub binary_sha256: Sha256Digest,
}

impl sealed::Sealed for ServerRelease {}
impl Document for ServerRelease {
    const DOMAIN: &'static str = "rhel-manager/server-release/v1";
    const ROLE: Role = Role::ServerRelease;
    fn validity(&self) -> Validity {
        self.validity
    }
    fn validate_fields(&self) -> Result<(), Error> {
        if [&self.version, &self.os, &self.arch, &self.asset_name]
            .iter()
            .all(|s| crate::model::id(s))
        {
            Ok(())
        } else {
            Err(Error::Field("release identity"))
        }
    }
}

impl Signed<ServerRelease> {
    pub fn verify_release(
        &self,
        trusted: &TrustedPolicy,
        now: u64,
    ) -> Result<&ServerRelease, Error> {
        self.authenticate(trusted, now)?;
        Ok(&self.payload)
    }
}

impl sealed::Sealed for PatchPlan {}
impl Document for PatchPlan {
    const DOMAIN: &'static str = "rhel-manager/patch-plan/v1";
    const ROLE: Role = Role::Plan;
    fn validity(&self) -> Validity {
        self.validity
    }
    fn validate_fields(&self) -> Result<(), Error> {
        self.validate()
    }
}

impl sealed::Sealed for BundleManifest {}
impl Document for BundleManifest {
    const DOMAIN: &'static str = "rhel-manager/bundle-manifest/v1";
    const ROLE: Role = Role::Bundle;
    fn validity(&self) -> Validity {
        self.validity
    }
    fn validate_fields(&self) -> Result<(), Error> {
        if self.blobs.len() > crate::MAX_BLOBS
            || self.blobs.values().any(|&n| n > crate::MAX_BLOB_BYTES)
            || self.blobs.values().sum::<u64>() > crate::MAX_BUNDLE_BYTES
        {
            return Err(Error::BlobSize);
        }
        if !crate::model::id(&self.snapshot_id) || self.sequence_number == 0 {
            return Err(Error::Field("bundle snapshot ID or sequence number"));
        }
        Ok(())
    }
}

impl<T: Document> Signed<T> {
    fn authenticate(&self, trusted: &TrustedPolicy, now: u64) -> Result<(), Error> {
        let key = trusted.signer(self.key_id, T::ROLE, now)?;
        if &self.policy != trusted.checkpoint() {
            return Err(Error::PolicyMismatch);
        }
        key.verify_strict(
            &self.payload.signing_bytes(self.key_id, &self.policy)?,
            &Signature::from_bytes(&self.signature.0),
        )
        .map_err(|_| Error::Signature)?;
        let validity = self.payload.validity();
        validity.check(now, "document", crate::MAX_DOCUMENT_SECONDS)?;
        if validity.created_at < self.policy.policy.validity.created_at {
            return Err(Error::Field("document predates its delegation"));
        }
        self.payload.validate_fields()
    }
}

impl Signed<ExchangeCover> {
    /// Use the policy provisioned for the expected issuer. Hash the same
    /// immutable object the inner importer will open. Returns metadata only.
    pub fn verify_exchange(
        &self,
        issuer_policy: &TrustedPolicy,
        now: u64,
        issuer: &str,
        recipient: &str,
        purpose: ExchangePurpose,
        original: impl Read,
    ) -> Result<&Exchange, Error> {
        self.authenticate(issuer_policy, now)?;
        let exchange = &self.payload.exchange;
        if exchange.issuer != issuer
            || exchange.recipient != recipient
            || exchange.purpose != purpose
        {
            return Err(Error::Field("exchange route or purpose"));
        }
        let mut hash = Sha256::new();
        if std::io::copy(&mut original.take(exchange.length + 1), &mut hash)? != exchange.length {
            return Err(Error::BlobSize);
        }
        if Bytes(hash.finalize().into()) != exchange.digest {
            return Err(Error::BlobDigest);
        }
        Ok(exchange)
    }
}

/// Keep one protected checkpoint for all bundles in this trust domain. A transaction
/// must persist this together with successful import, after RPM/closure checks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleHistory {
    schema_version: SchemaV1,
    sequence_number: u64,
    created_at: u64,
}

impl BundleHistory {
    /// Restore the sequence and creation time from an atomically committed CAS journal.
    pub fn from_checkpoint(sequence_number: u64, created_at: u64) -> Self {
        Self {
            schema_version: SchemaV1,
            sequence_number,
            created_at,
        }
    }

    pub fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }
}

#[must_use = "verify every blob before committing the import"]
pub struct VerifiedManifest<'a> {
    signed: &'a Signed<BundleManifest>,
    remaining: BTreeSet<Sha256Digest>,
}

impl<'a> VerifiedManifest<'a> {
    pub fn manifest(&self) -> &'a BundleManifest {
        &self.signed.payload
    }

    /// Hash the contents of the same immutable CAS object that will be published.
    pub fn verify_blob(&mut self, id: Sha256Digest, reader: impl Read) -> Result<(), Error> {
        let size = *self.manifest().blobs.get(&id).ok_or(Error::UnknownBlob)?;
        // A failed recheck must leave this digest pending again.
        self.remaining.insert(id);
        let mut hash = Sha256::new();
        if std::io::copy(&mut reader.take(size + 1), &mut hash)? != size {
            return Err(Error::BlobSize);
        }
        if hash.finalize().as_slice() != id.0 {
            return Err(Error::BlobDigest);
        }
        self.remaining.remove(&id);
        Ok(())
    }

    /// Recheck current trust, clock and cursor inside the publication transaction.
    pub fn finish(
        self,
        trusted: &TrustedPolicy,
        now: u64,
        current: &BundleHistory,
    ) -> Result<BundleHistory, Error> {
        if !self.remaining.is_empty() {
            return Err(Error::MissingBlobs(self.remaining.len()));
        }
        self.signed.check_bundle(trusted, now, current)
    }
}

impl Signed<BundleManifest> {
    fn check_bundle(
        &self,
        trusted: &TrustedPolicy,
        now: u64,
        previous: &BundleHistory,
    ) -> Result<BundleHistory, Error> {
        self.authenticate(trusted, now)?;
        let m = &self.payload;
        if m.sequence_number <= previous.sequence_number {
            return Err(Error::Sequence);
        }
        if m.validity.created_at < previous.created_at {
            return Err(Error::TimeRollback);
        }
        Ok(BundleHistory {
            schema_version: SchemaV1,
            sequence_number: m.sequence_number,
            created_at: m.validity.created_at,
        })
    }

    pub fn verify_bundle(
        &self,
        trusted: &TrustedPolicy,
        now: u64,
        current: &BundleHistory,
    ) -> Result<VerifiedManifest<'_>, Error> {
        self.check_bundle(trusted, now, current)?;
        Ok(VerifiedManifest {
            signed: self,
            remaining: self.payload.blobs.keys().copied().collect(),
        })
    }
}

/// Durable per-host journal. Keep across key changes and process restarts.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct PlanHistory {
    schema_version: SchemaV1,
    consumed: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    completed: BTreeSet<String>,
    created_at: u64,
}

/// A verified preview cannot be passed to an executor expecting a claim.
/// ```compile_fail
/// use rhel_crypto::{ClaimedPlan, VerifiedPlan};
/// fn execute(_: ClaimedPlan<'_>) {}
/// fn preview(p: VerifiedPlan<'_>) { execute(p); }
/// ```
pub struct VerifiedPlan<'a>(&'a PatchPlan);
impl<'a> VerifiedPlan<'a> {
    pub fn plan(&self) -> &'a PatchPlan {
        self.0
    }
}
pub struct ClaimedPlan<'a>(&'a PatchPlan);
impl<'a> ClaimedPlan<'a> {
    pub fn plan(&self) -> &'a PatchPlan {
        self.0
    }
}

pub const MAX_PLAN_IDS: usize = 4096;

impl Signed<PatchPlan> {
    /// Authenticate a plan for delivery. The executor checks its own durable journal
    /// under the host lock before applying it, including the completed original for undo.
    pub fn verify_target(
        &self,
        trusted: &TrustedPolicy,
        now: u64,
        host_id: &str,
        snapshot: &str,
    ) -> Result<VerifiedPlan<'_>, Error> {
        self.authenticate(trusted, now)?;
        if self.payload.action.host_id != host_id {
            return Err(Error::Host);
        }
        if self.payload.snapshot_id != snapshot {
            return Err(Error::Snapshot);
        }
        Ok(VerifiedPlan(&self.payload))
    }
    /// Authenticate before using any field to prepare a DNF dry run.
    pub fn verify_plan(
        &self,
        trusted: &TrustedPolicy,
        now: u64,
        host_id: &str,
        pinned_snapshot: &str,
        previous: &PlanHistory,
    ) -> Result<VerifiedPlan<'_>, Error> {
        let verified = self.verify_target(trusted, now, host_id, pinned_snapshot)?;
        let plan = verified.plan();
        if previous.consumed.contains(&plan.plan_id) {
            return Err(Error::PlanReplay);
        }
        if plan.validity.created_at < previous.created_at {
            return Err(Error::TimeRollback);
        }
        if let crate::RpmOperation::Undo { original_plan } = &plan.action.operation {
            if !previous.completed.contains(original_plan) {
                return Err(Error::UnknownUndo);
            }
        }
        Ok(verified)
    }

    /// Re-check trust and freshness under the caller's transaction lock just
    /// before execution. Durably claim the updated journal before changing RPMs.
    pub fn claim_plan(
        &self,
        trusted: &TrustedPolicy,
        now: u64,
        host_id: &str,
        pinned_snapshot: &str,
        actual_preflight: Sha256Digest,
        history: &mut PlanHistory,
    ) -> Result<ClaimedPlan<'_>, Error> {
        let plan = self
            .verify_plan(trusted, now, host_id, pinned_snapshot, history)?
            .plan();
        if plan.action.dry_run {
            return Err(Error::DryRunOnly);
        }
        if actual_preflight != plan.action.dnf_preflight_hash {
            return Err(Error::Preflight);
        }
        if history.consumed.len() >= MAX_PLAN_IDS {
            // A time-bound ID can never be re-signed at a later creation time.
            // Keep legacy IDs and unfinished reservations for crash recovery.
            let oldest = history
                .completed
                .iter()
                .filter_map(|id| {
                    crate::model::timed_id(id)
                        .filter(|time| *time < plan.validity.created_at)
                        .map(|time| (time, id))
                })
                .min()
                .map(|(_, id)| id.clone())
                .ok_or(Error::JournalFull)?;
            history.completed.remove(&oldest);
            history.consumed.remove(&oldest);
        }
        history.consumed.insert(plan.plan_id.clone());
        history.created_at = plan.validity.created_at;
        Ok(ClaimedPlan(plan))
    }
}

impl PlanHistory {
    /// Record a successful DNF result under the same per-host journal lock.
    pub fn mark_completed(&mut self, claim: ClaimedPlan<'_>) -> Result<(), Error> {
        let id = &claim.plan().plan_id;
        if !self.consumed.contains(id) {
            return Err(Error::UnknownUndo);
        }
        self.completed.insert(id.clone());
        Ok(())
    }

    pub fn restore(bytes: &[u8]) -> Result<Self, Error> {
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Stored {
            schema_version: SchemaV1,
            consumed: BTreeSet<String>,
            #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
            completed: BTreeSet<String>,
            created_at: u64,
        }
        let stored: Stored = crate::wire::decode(bytes)?;
        let history = Self {
            schema_version: stored.schema_version,
            consumed: stored.consumed,
            completed: stored.completed,
            created_at: stored.created_at,
        };
        if history.consumed.len() > MAX_PLAN_IDS
            || !history.completed.is_subset(&history.consumed)
            || !history.consumed.iter().all(|id| {
                crate::model::id(id)
                    || crate::model::timed_id(id).is_some_and(|time| time <= history.created_at)
            })
        {
            return Err(Error::Field("plan history"));
        }
        Ok(history)
    }
}
