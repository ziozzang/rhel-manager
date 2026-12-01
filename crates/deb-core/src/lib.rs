//! Read-only parsers for Debian version, package, archive and advisory metadata.
#![forbid(unsafe_code)]

pub mod apt;
mod control;
pub mod package;
pub mod security;
pub mod version;

pub use control::{Error, Fields};
