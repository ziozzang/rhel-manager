// Standalone development driver, compiled against the production module.
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rhel-core/src/rpmver.rs"]
mod rpmver;
use std::io::{self, BufRead, Write};
fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (a, b) = line.split_once('\t').ok_or(io::ErrorKind::InvalidData)?;
        writeln!(out, "{}", rpmver::rpmvercmp(a, b) as i8)?;
    }
    out.flush()
}
