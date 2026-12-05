#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
//! Authenticated data only. See the crate README for the wire and persistence contracts.

mod exchange;
mod keys;
mod model;
mod verify;
mod wire;

pub use ed25519_dalek::SigningKey;
pub use exchange::*;
pub use keys::*;
pub use model::*;
pub use verify::*;
pub use wire::{
    decode_bundle, decode_plan, decode_policy, decode_release, encode, MAX_PLAN_BYTES,
    MAX_WIRE_BYTES,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("encoded document exceeds {MAX_WIRE_BYTES} bytes")]
    Size,
    #[error("invalid JSON document: {0}")]
    Json(#[from] serde_json::Error),
    #[error("document differs from its canonical v1 encoding")]
    Encoding,
    #[error("invalid value in {0}")]
    Field(&'static str),
    #[error("no root public key was configured at build time")]
    MissingRoot,
    #[error("offline root signature verification failed")]
    Delegation,
    #[error("key policy generation decreased or conflicts with the installed generation")]
    PolicyRollback,
    #[error("the key policy omits a previous revocation or removes a key without revoking it")]
    RevocationRollback,
    #[error("document has a different key policy from the installed policy")]
    PolicyMismatch,
    #[error("document signer is revoked")]
    Revoked,
    #[error("document signer is absent from the root delegation")]
    UnknownKey,
    #[error("signing key was delegated for a different purpose")]
    Role,
    #[error("online document signature verification failed")]
    Signature,
    #[error("signed {0} has expired")]
    Expired(&'static str),
    #[error("signed {0} is not yet valid")]
    Future(&'static str),
    #[error("non-increasing bundle sequence number")]
    Sequence,
    #[error("signed creation time precedes the last accepted creation time")]
    TimeRollback,
    #[error("plan ID already consumed on this host")]
    PlanReplay,
    #[error("preview-only plan cannot authorize execution")]
    DryRunOnly,
    #[error("plan journal capacity reached")]
    JournalFull,
    #[error("undo requires a completed original plan on this host")]
    UnknownUndo,
    #[error("signed blob length or inventory exceeds its limit")]
    BlobSize,
    #[error("plan targets a different host")]
    Host,
    #[error("plan references a different snapshot")]
    Snapshot,
    #[error("actual DNF preflight differs from the signed transaction hash")]
    Preflight,
    #[error("blob is absent from the signed manifest")]
    UnknownBlob,
    #[error("{0} signed blobs still need verification")]
    MissingBlobs(usize),
    #[error("blob bytes do not match the signed digest")]
    BlobDigest,
    #[error("reading blob bytes failed: {0}")]
    BlobIo(#[from] std::io::Error),
}
