use crate::SchemaV1;
use crate::{
    encode, key_id, BundleManifest, Bytes, Error, KeyId, PatchPlan, Role, Sha256Digest,
    SignedPolicy, SigningKey, TrustedPolicy, Validity,
};
use ed25519_dalek::{Signature, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Read};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed<T> {
    schema_version: SchemaV1,
    pub policy: SignedPolicy,
    pub key_id: KeyId,
    pub payload: T,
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
        self.validity().validate_interval()?;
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
        validity.check(now, "document")?;
        if validity.created_at < self.policy.policy.validity.created_at {
            return Err(Error::Field("document predates its delegation"));
        }
        self.payload.validate_fields()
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
    pub fn verify_blob(&mut self, id: Sha256Digest, mut reader: impl Read) -> Result<(), Error> {
        if !self.manifest().blobs.contains(&id) {
            return Err(Error::UnknownBlob);
        }
        // A failed recheck must leave this digest pending again.
        self.remaining.insert(id);
        let mut hash = Sha256::new();
        std::io::copy(&mut reader, &mut hash)?;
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
            remaining: self.payload.blobs.clone(),
        })
    }
}

/// Durable per-host journal. Keep across key changes and process restarts.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanHistory {
    schema_version: SchemaV1,
    consumed: BTreeSet<String>,
    created_at: u64,
}

impl Signed<PatchPlan> {
    /// Authenticate before using any field to prepare a DNF dry run.
    pub fn verify_plan(
        &self,
        trusted: &TrustedPolicy,
        now: u64,
        host_id: &str,
        pinned_snapshot: &str,
        previous: &PlanHistory,
    ) -> Result<&PatchPlan, Error> {
        self.authenticate(trusted, now)?;
        let plan = &self.payload;
        if plan.action.host_id != host_id {
            return Err(Error::Host);
        }
        if plan.snapshot_id != pinned_snapshot {
            return Err(Error::Snapshot);
        }
        if previous.consumed.contains(&plan.plan_id) {
            return Err(Error::PlanReplay);
        }
        if plan.validity.created_at < previous.created_at {
            return Err(Error::TimeRollback);
        }
        Ok(plan)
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
    ) -> Result<&PatchPlan, Error> {
        let plan = self.verify_plan(trusted, now, host_id, pinned_snapshot, history)?;
        if actual_preflight != plan.action.dnf_preflight_hash {
            return Err(Error::Preflight);
        }
        history.consumed.insert(plan.plan_id.clone());
        history.created_at = plan.validity.created_at;
        Ok(plan)
    }
}
