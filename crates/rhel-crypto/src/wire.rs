use crate::{BundleManifest, Error, PatchPlan, Signed, SignedPolicy};
use serde::{de::DeserializeOwned, Serialize};

pub const MAX_WIRE_BYTES: usize = 4 * 1024 * 1024;

/// Compact UTF-8 JSON. v1 structs have a fixed field order and sorted sets/maps.
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(Error::Size);
    }
    Ok(bytes)
}

pub(crate) fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(Error::Size);
    }
    let parsed = serde_json::from_slice(bytes)?;
    if encode(&parsed)? != bytes {
        return Err(Error::Encoding);
    }
    Ok(parsed)
}

pub fn decode_bundle(bytes: &[u8]) -> Result<Signed<BundleManifest>, Error> {
    decode(bytes)
}
pub const MAX_PLAN_BYTES: usize = 1024 * 1024;

pub fn decode_plan(bytes: &[u8]) -> Result<Signed<PatchPlan>, Error> {
    if bytes.len() > MAX_PLAN_BYTES {
        return Err(Error::Size);
    }
    decode(bytes)
}
pub fn decode_policy(bytes: &[u8]) -> Result<SignedPolicy, Error> {
    decode(bytes)
}

pub fn decode_release(bytes: &[u8]) -> Result<Signed<crate::ServerRelease>, Error> {
    decode(bytes)
}
