//! Read-only Linux process and listener inventory. Paths refer to the target's
//! filesystem; consumers must select the corresponding package database.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod attribution;
mod budget;
mod collect;
mod net;
mod parse;
mod redact;

pub use attribution::PortBinding;
pub use collect::*;
pub use net::*;
pub use parse::*;
pub use redact::Redactor;

use std::io;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

// PROC-13: procfs emits one mapping/socket at a time. Bound malformed lines
// and reuse the buffer. Preserve every pathname byte except the line delimiter.
fn lines<R: io::BufRead>(
    reader: R,
    mut visit: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    lines_until(reader, |line| visit(line).map(|()| false))
}

// Bound both parser work and the number/size of records retained by callers.
fn lines_until<R: io::BufRead>(
    mut reader: R,
    mut finished: impl FnMut(&[u8]) -> io::Result<bool>,
) -> io::Result<()> {
    use io::Read;
    let mut remaining = 16 * 1024 * 1024usize;
    let mut rows = 131_072usize;
    const MAX: u64 = 128 * 1024;
    let mut line = Vec::new();
    loop {
        line.clear();
        if io::BufRead::read_until(&mut reader.by_ref().take(MAX + 1), b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if line.len() as u64 > MAX {
            return Err(invalid("oversized procfs line"));
        }
        remaining = remaining
            .checked_sub(line.len())
            .ok_or_else(|| invalid("oversized procfs table"))?;
        rows = rows
            .checked_sub(1)
            .ok_or_else(|| invalid("too many procfs rows"))?;
        if finished(line.strip_suffix(b"\n").unwrap_or(&line))? {
            return Ok(());
        }
    }
}
