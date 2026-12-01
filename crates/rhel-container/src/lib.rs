//! Read-only inventory of immutable Linux images. Paths in the result are physical
//! image paths relative to the image root. No runtime, subprocess or mount is used.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod archive;
mod layer;
mod native;
mod records;
mod zstd;
pub use archive::{
    scan_archive, scan_archive_ids, scan_identified_archive, scan_image_inventory, ArchiveFormat,
};
pub use native::{scan_containers_storage, scan_diff_dirs, scan_overlay2, OverlayNamespace};
use std::{collections::BTreeMap, fs::File, io, path::PathBuf};

/// Seekable, unlinked temporary files positioned at byte zero. An empty map
/// means none of the supported database files is visible.
pub type Databases = BTreeMap<PathBuf, File>;
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("invalid image metadata: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid image: {0}")]
    Invalid(&'static str),
    #[error("unsupported image feature: {0}")]
    Unsupported(&'static str),
    #[error("resource limit: {0}")]
    Limit(&'static str),
    #[error("content digest mismatch")]
    Digest,
}
impl From<rustix::io::Errno> for Error {
    fn from(e: rustix::io::Errno) -> Self {
        Self::Io(e.into())
    }
}
/// Bounds apply per scan. Metadata documents are additionally capped at 4 MiB.
#[derive(Debug, Clone, Copy)]
pub struct Limits<'a> {
    /// Optional filesystem for anonymous seekable database snapshots.
    pub temporary_directory: Option<&'a std::path::Path>,
    pub archive_bytes: u64,
    /// Total decoded layer bytes, including padding and irrelevant file data.
    pub decoded_bytes: u64,
    pub database_bytes: u64,
    /// Total size of all captured database files across layers.
    pub database_total_bytes: u64,
    pub layers: usize,
    pub entries: usize,
}
impl Default for Limits<'_> {
    fn default() -> Self {
        Self {
            temporary_directory: None,
            archive_bytes: 16 << 30,
            decoded_bytes: 16 << 30,
            database_bytes: 512 << 20,
            database_total_bytes: 1 << 30,
            layers: 128,
            entries: 1_000_000,
        }
    }
}
const META: u64 = 4 << 20;
fn check_hex(id: &str) -> Result<&str> {
    if id.len() == 64
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        Ok(id)
    } else {
        Err(Error::Invalid("expected lowercase SHA-256"))
    }
}
fn sha_id(digest: &str) -> Result<&str> {
    check_hex(
        digest
            .strip_prefix("sha256:")
            .ok_or(Error::Unsupported("digest algorithm"))?,
    )
}
