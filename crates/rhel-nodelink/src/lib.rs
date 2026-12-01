//! Node-initiated enrollment, certificate renewal and resumable desired-state delivery.
//! Enable `server` only on the control plane. Timestamps are UTC Unix milliseconds; configured durations are explicitly in seconds.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod assignment;
pub use assignment::*;
mod client;
mod wire;
pub use client::*;
pub use wire::*;
#[cfg(feature = "server")]
mod server;
#[cfg(feature = "server")]
pub use server::*;
#[cfg(feature = "server")]
mod issuer;
#[cfg(feature = "server")]
pub use issuer::*;

use thiserror::Error;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid node protocol field: {0}")]
    Invalid(&'static str),
    #[error("message exceeds protocol size limit")]
    TooLarge,
    #[error("invalid protocol JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("could not parse or issue certificate: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("TLS configuration: {0}")]
    Tls(#[from] rustls::Error),
    #[error("server CA public key pin mismatch")]
    Pin,
    #[error("registration denied")]
    Enrollment,
    #[error("node credential is missing, expired or revoked")]
    Unauthorized,
    #[error("node state conflicts with the request")]
    Conflict,
    #[error("secure randomness unavailable")]
    Random,
    #[cfg(feature = "server")]
    #[error("node registry database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("node registry unavailable")]
    Unavailable,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Random)?;
    Ok(bytes)
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut result = [0; 32];
    result.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
    result
}
