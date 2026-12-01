//! v1 wire boundary shared by signing and compensation. Trust is supplied by
//! the server's independently provisioned key policy, never by the signer.
use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

pub trait PlanTrust: Send + Sync {
    fn ready(&self) -> Result<()> {
        Ok(())
    }
    /// Accept only the canonical, current root-authenticated policy and a live,
    /// non-revoked plan key in that policy at the supplied Unix second.
    fn authorize(&self, policy: &str, key: &[u8; 32], now: u64) -> Result<()>;
}

#[derive(Default)]
pub struct DenyPlanTrust;
impl PlanTrust for DenyPlanTrust {
    fn ready(&self) -> Result<()> {
        Err(Error::TrustUnavailable)
    }
    fn authorize(&self, _: &str, _: &[u8; 32], _: u64) -> Result<()> {
        self.ready()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    schema_version: u8,
    #[serde(borrow)]
    policy: &'a RawValue,
    key_id: String,
    payload: PatchPlan,
    signature: String,
}

pub fn verify_envelope(
    trust: &dyn PlanTrust,
    bytes: &[u8],
    plan: &PatchPlan,
    now: u64,
) -> Result<()> {
    if bytes.len() > rhel_crypto::MAX_PLAN_BYTES {
        return Err(Error::Signing);
    }
    let wire: Envelope =
        serde_json::from_slice(bytes).map_err(|_| Error::Invalid("envelope format"))?;
    if wire.payload != *plan {
        return Err(Error::Invalid("signed payload"));
    }
    if wire.schema_version != 1
        || serde_json::to_vec(&wire)? != bytes
        || now < plan.validity.created_at
        || now >= plan.validity.expires_at
    {
        return Err(Error::Invalid("envelope encoding or validity"));
    }
    let mut key = [0; 32];
    let mut signature = [0; 64];
    hex::decode_to_slice(&wire.key_id, &mut key).map_err(|_| Error::Signing)?;
    hex::decode_to_slice(&wire.signature, &mut signature).map_err(|_| Error::Signing)?;
    if hex::encode(key) != wire.key_id || hex::encode(signature) != wire.signature {
        return Err(Error::Signing);
    }
    trust.authorize(wire.policy.get(), &key, now)?;
    let public = VerifyingKey::from_bytes(&key).map_err(|_| Error::Signing)?;
    let message =
        serde_json::to_vec(&("rhel-manager/patch-plan/v1", wire.key_id, wire.policy, plan))?;
    public
        .verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| Error::Signing)
}

impl PlanTrust for rhel_trust_store::LocalPolicy {
    fn authorize(&self, policy: &str, key: &[u8; 32], now: u64) -> Result<()> {
        let trusted = self.current(now).map_err(|_| Error::TrustUnavailable)?;
        let signed = rhel_crypto::decode_policy(policy.as_bytes()).map_err(|_| Error::Signing)?;
        if trusted.checkpoint() != &signed {
            return Err(Error::Signing);
        }
        trusted
            .authorize_plan_key(rhel_crypto::Bytes(*key), now)
            .map_err(|_| Error::Signing)
    }
}
