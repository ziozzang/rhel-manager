use crate::SchemaV1;
use crate::{encode, Bytes, Error, SigningKey, Validity};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The Ed25519 public key itself identifies a signer; there is no mutable alias.
pub type KeyId = Bytes<32>;

pub fn key_id(key: &SigningKey) -> KeyId {
    Bytes(key.verifying_key().to_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Plan,
    Bundle,
    Exchange,
    ServerRelease,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPolicy {
    pub generation: u64,
    pub validity: Validity,
    pub active: BTreeMap<KeyId, Role>,
    pub revoked: BTreeSet<KeyId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicy {
    schema_version: SchemaV1,
    pub policy: KeyPolicy,
    pub signature: Bytes<64>,
}

impl KeyPolicy {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        encode(&("rhel-manager/key-policy/v1", self))
    }
    pub fn sign(self, offline: &SigningKey) -> Result<SignedPolicy, Error> {
        let signature = Bytes(offline.sign(&self.signing_bytes()?).to_bytes());
        Ok(SignedPolicy {
            schema_version: SchemaV1,
            policy: self,
            signature,
        })
    }
}

pub(crate) fn public(id: KeyId) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_bytes(&id.0)
        .ok()
        .filter(|k| !k.is_weak())
        .ok_or(Error::Field("Ed25519 public key"))
}

#[derive(Clone, Debug)]
pub struct Root(VerifyingKey);

impl Root {
    /// For provisioning or tests. The argument must come from a trusted local source.
    pub fn from_public(key: KeyId) -> Result<Self, Error> {
        Ok(Self(public(key)?))
    }

    pub fn embedded() -> Result<Self, Error> {
        #[cfg(feature = "embedded-root")]
        let configured = Some(env!("RHEL_CRYPTO_ROOT_PUBLIC_KEY"));
        #[cfg(not(feature = "embedded-root"))]
        let configured = option_env!("RHEL_CRYPTO_ROOT_PUBLIC_KEY");
        let mut key = [0; 32];
        hex::decode_to_slice(configured.ok_or(Error::MissingRoot)?, &mut key)
            .map_err(|_| Error::Field("build-time root public key"))?;
        Self::from_public(Bytes(key))
    }

    /// Bootstrap from an independently provisioned current policy, or reopen the
    /// last committed policy from protected storage (which may have expired).
    /// Time is checked at each use, so an expired checkpoint can still rotate.
    pub fn restore(&self, signed: SignedPolicy) -> Result<TrustedPolicy, Error> {
        let policy = &signed.policy;
        self.0
            .verify_strict(
                &policy.signing_bytes()?,
                &Signature::from_bytes(&signed.signature.0),
            )
            .map_err(|_| Error::Delegation)?;
        if policy.generation == 0
            || policy
                .validity
                .validate_interval(crate::MAX_POLICY_SECONDS)
                .is_err()
        {
            return Err(Error::Field("key policy generation or interval"));
        }
        for key in policy.active.keys() {
            if policy.revoked.contains(key) || key.0 == self.0.to_bytes() {
                return Err(Error::Field("overlapping root, active or revoked key"));
            }
            public(*key)?;
        }
        Ok(TrustedPolicy {
            root: self.clone(),
            signed,
        })
    }
}

#[derive(Clone, Debug)]
pub struct TrustedPolicy {
    root: Root,
    pub(crate) signed: SignedPolicy,
}

impl TrustedPolicy {
    pub fn checkpoint(&self) -> &SignedPolicy {
        &self.signed
    }

    /// Can be committed independently, including an emergency revoke-all update.
    pub fn update(&self, candidate: SignedPolicy, now: u64) -> Result<Self, Error> {
        let next = self.root.restore(candidate)?;
        let old = &self.signed.policy;
        let new = &next.signed.policy;
        new.validity
            .check(now, "key policy", crate::MAX_POLICY_SECONDS)?;
        if new.generation < old.generation
            || (new.generation == old.generation && new != old)
            || new.validity.created_at < old.validity.created_at
        {
            return Err(Error::PolicyRollback);
        }
        if !old.revoked.is_subset(&new.revoked)
            || old
                .active
                .iter()
                .any(|(id, role)| new.active.get(id) != Some(role) && !new.revoked.contains(id))
        {
            return Err(Error::RevocationRollback);
        }
        Ok(next)
    }

    pub fn authorize_plan_key(&self, key: KeyId, now: u64) -> Result<(), Error> {
        self.signer(key, Role::Plan, now).map(|_| ())
    }

    pub(crate) fn signer(&self, key: KeyId, role: Role, now: u64) -> Result<VerifyingKey, Error> {
        let policy = &self.signed.policy;
        policy
            .validity
            .check(now, "key policy", crate::MAX_POLICY_SECONDS)?;
        if policy.revoked.contains(&key) {
            return Err(Error::Revoked);
        }
        if policy.active.get(&key).ok_or(Error::UnknownKey)? != &role {
            return Err(Error::Role);
        }
        public(key)
    }
}
