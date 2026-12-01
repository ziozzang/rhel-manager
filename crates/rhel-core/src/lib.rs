#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
pub mod json;
pub mod model;
#[cfg(feature = "quick-xml")]
pub mod repodata_text;
pub mod rpmver;
pub mod sha256;
