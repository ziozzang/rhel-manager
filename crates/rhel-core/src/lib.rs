#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
pub mod json;
pub mod model;
pub mod rpmver;
pub mod sha256;
pub mod storage_path;
