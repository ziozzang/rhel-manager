//! External-network collectors. Each successful run publishes one immutable bundle input.
#![forbid(unsafe_code)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

mod advisory;
mod archive;
mod csaf;
mod fetch;
use rhel_secdb_core::maven;
mod projection;
mod ranges;
mod resume;
mod stage;

pub use fetch::{collect, collect_with_budget, Feed};
use stage::Stage;
pub use stage::{Document, Source};

use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::io::Read;

/// Categories callers can act on without parsing diagnostics.
#[derive(Debug)]
pub enum SourceError {
    Transport(anyhow::Error),
    Input(anyhow::Error),
    Output(anyhow::Error),
}
impl SourceError {
    fn classify(err: anyhow::Error) -> Self {
        match err.downcast::<Self>() {
            Ok(typed) => typed,
            Err(e) if e.is::<std::io::Error>() => Self::Output(e),
            Err(e) => Self::Input(e),
        }
    }
}
impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "feed request: {e}"),
            Self::Input(e) => write!(f, "feed data: {e}"),
            Self::Output(e) => write!(f, "bundle staging: {e}"),
        }
    }
}
impl std::error::Error for SourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) | Self::Input(e) | Self::Output(e) => Some(e.as_ref()),
        }
    }
}

pub fn parse_osv(publisher: Source, bytes: &[u8]) -> std::result::Result<Document, SourceError> {
    advisory::parse_osv(publisher, bytes).map_err(SourceError::Input)
}
pub fn parse_ghsa(bytes: &[u8]) -> std::result::Result<Document, SourceError> {
    advisory::parse_ghsa(bytes).map_err(SourceError::Input)
}
pub fn parse_nvd(bytes: &[u8]) -> std::result::Result<Document, SourceError> {
    advisory::parse_nvd(bytes).map_err(SourceError::Input)
}
pub fn parse_csaf(bytes: &[u8]) -> std::result::Result<Document, SourceError> {
    csaf::parse_csaf(bytes).map_err(SourceError::Input)
}
/// A callback receives provisional records. Publish the enclosing stage only after success.
pub fn read_osv_zip(
    source: Source,
    bytes: &[u8],
    mut emit: impl FnMut(Document) -> Result<()>,
) -> std::result::Result<(), SourceError> {
    archive::read_osv_zip(source, bytes, |d| {
        emit(d).map_err(|e| SourceError::Output(e).into())
    })
    .map_err(|e| {
        e.downcast::<SourceError>()
            .unwrap_or_else(SourceError::Input)
    })
}

const MIB: usize = 1024 * 1024;
const DOCUMENT: usize = 16 * MIB;
const RESPONSE: usize = 64 * MIB;

fn push_fact(rows: &mut Vec<Value>, remaining: &mut usize, row: Value) -> Result<()> {
    let len = serde_json::to_vec(&row)?.len();
    *remaining = remaining
        .checked_sub(len)
        .context("expanded document facts exceed budget")?;
    rows.push(row);
    Ok(())
}

fn bounded(mut reader: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input exceeds byte budget");
    Ok(bytes)
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .with_context(|| format!("missing or empty {key}"))
}

fn list<'a>(v: &'a Value, key: &str) -> Result<&'a [Value]> {
    match v.get(key) {
        None => Ok(&[]),
        Some(x) => x
            .as_array()
            .map(Vec::as_slice)
            .with_context(|| format!("invalid {key} array")),
    }
}

fn instant(s: &str) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(s)?.to_utc())
}

fn decode(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() <= DOCUMENT, "document exceeds byte budget");
    Ok(serde_json::from_slice(bytes)?)
}

/// Parser dispatch for the in-crate libFuzzer harness. No network is used.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn exercise_parser(data: &[u8]) {
    let Some((&tag, bytes)) = data.split_first() else {
        return;
    };
    match tag % 8 {
        0 => {
            let _ = parse_csaf(bytes);
        }
        1 => {
            let _ = parse_osv(Source::Osv, bytes);
        }
        2 => {
            let _ = parse_ghsa(bytes);
        }
        3 => {
            let _ = parse_nvd(bytes);
        }
        4 => {
            let _ = read_osv_zip(Source::Osv, bytes, |_| Ok(()));
        }
        t => fetch::exercise(t, bytes),
    }
}
