//! Single-file Sec-DB transfer: canonical signed JSON, LF, then the exact database bytes.
//! Only the transport framing is decoded here. Admission requires separate trust verification.
use anyhow::{ensure, Context, Result};
use std::io::Write;

pub const MAX_DATABASE: usize = 128 << 20;
pub const MAX_PACKAGE: usize = rhel_crypto::MAX_WIRE_BYTES + 1 + MAX_DATABASE;

pub fn write(mut out: impl Write, manifest: &[u8], database: &[u8]) -> Result<()> {
    ensure!(
        !manifest.is_empty()
            && manifest.len() <= rhel_crypto::MAX_WIRE_BYTES
            && !manifest.contains(&b'\n'),
        "invalid manifest framing"
    );
    ensure!(
        !database.is_empty() && database.len() <= MAX_DATABASE,
        "invalid database size"
    );
    out.write_all(manifest)?;
    out.write_all(b"\n")?;
    out.write_all(database)?;
    Ok(())
}

pub fn split(package: &[u8]) -> Result<(&str, &[u8])> {
    let end = package
        .iter()
        .take(rhel_crypto::MAX_WIRE_BYTES + 1)
        .position(|&b| b == b'\n')
        .context("missing signed manifest")?;
    let database = &package[end + 1..];
    ensure!(
        end != 0 && !database.is_empty() && database.len() <= MAX_DATABASE,
        "invalid package size"
    );
    Ok((std::str::from_utf8(&package[..end])?, database))
}
