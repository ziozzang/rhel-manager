#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod bdb;
mod error;
mod history;
mod live;
pub use live::{parse_rpmdb_sqlite_file, read_live_sqlite, read_live_with};
pub mod header;
mod signature;
pub mod sqlite;
mod wal;
pub use error::Error;

use rhel_core::model::InstalledPackage;
use std::{
    io::{Cursor, Read, Seek},
    path::Path,
};

/// Read all intact packages and count unreadable RPM headers.
pub fn parse_rpmdb_file_report(path: impl AsRef<Path>) -> Result<PackageReport, Error> {
    live::with_stable_pair(path.as_ref(), live::open_regular, |db, wal| {
        let mut packages = Vec::new();
        let mut bad_blobs = 0;
        visit_snapshot(db, wal, |row| match row {
            Ok(p) => packages.push(p.into_installed()),
            Err(_) => bad_blobs += 1,
        })?;
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(PackageReport {
            packages,
            bad_blobs,
        })
    })
}

#[derive(Debug)]
pub struct PackageReport {
    pub packages: Vec<InstalledPackage>,
    pub bad_blobs: usize,
}

/// RPMDB-08. A damaged RPM header is local to its row. SQLite structure errors abort the traversal.
pub fn parse_rpmdb_report(bytes: &[u8]) -> Result<PackageReport, Error> {
    parse_rpmdb_reader(Cursor::new(bytes))
}

pub fn parse_rpmdb_reader(reader: impl Read + Seek) -> Result<PackageReport, Error> {
    let mut report = PackageReport {
        packages: Vec::new(),
        bad_blobs: 0,
    };
    sqlite::packages(reader, |blob| match header::parse_rpm_header_blob(blob) {
        Ok(pkg) => report.packages.push(pkg),
        Err(_) => report.bad_blobs += 1,
    })?;
    report.packages.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(report)
}

pub fn parse_rpmdb_sqlite_bytes(bytes: &[u8]) -> Result<Vec<InstalledPackage>, Error> {
    parse_rpmdb_report(bytes)?.complete()
}
impl PackageReport {
    fn complete(self) -> Result<Vec<InstalledPackage>, Error> {
        if self.bad_blobs > 0 {
            Err(Error::BadHeaders(self.bad_blobs))
        } else {
            Ok(self.packages)
        }
    }
}

pub use header::{parse_header, Dependency, FileEntry, Files, Package};
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek + ?Sized> ReadSeek for T {}

const MAX_BLOB: usize = 0x0fff_ffff + 16 * 0xffff + 16;
fn page_limit(n: u64) -> Result<(), Error> {
    if n > 1 << 20 {
        Err(Error::Limit {
            field: "database pages or WAL frames",
            value: n,
        })
    } else {
        Ok(())
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Backend {
    Sqlite,
    BerkeleyDb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub backend: Backend,
    pub both_present: bool,
}

/// Select using observed modification times. Equal times select SQLite.
pub fn select_backend<T: Ord>(sqlite: Option<T>, bdb: Option<T>) -> Option<Selection> {
    let both_present = sqlite.is_some() && bdb.is_some();
    let backend = match (sqlite, bdb) {
        (None, None) => return None,
        (None, Some(_)) => Backend::BerkeleyDb,
        (Some(a), Some(b)) if b > a => Backend::BerkeleyDb,
        _ => Backend::Sqlite,
    };
    Some(Selection {
        backend,
        both_present,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub backend: Backend,
    pub packages: Vec<Package>,
    pub bad_blobs: usize,
}

/// Visit one package at a time in an immutable snapshot. Header errors are local to a row.
/// Discard all visited rows if traversal returns an error.
pub fn visit_snapshot(
    mut db: impl Read + Seek,
    wal: Option<&mut dyn ReadSeek>,
    mut visit: impl FnMut(Result<Package, Error>),
) -> Result<Backend, Error> {
    let mut magic = [0; 16];
    error::read_at(&mut db, 0, &mut magic)?;
    let mut row = |blob: &[u8]| visit(parse_header(blob));
    if &magic == b"SQLite format 3\0" {
        sqlite::packages_with_wal(db, wal, &mut row)?;
        Ok(Backend::Sqlite)
    } else {
        if wal.is_some() {
            return Err(error::invalid("WAL with non-SQLite database"));
        }
        bdb::packages(db, &mut row)?;
        Ok(Backend::BerkeleyDb)
    }
}

/// Read package metadata from a stable database and its matching WAL, when present.
pub fn read_snapshot(
    db: impl Read + Seek,
    wal: Option<&mut dyn ReadSeek>,
) -> Result<Snapshot, Error> {
    let mut packages = Vec::new();
    let mut bad_blobs = 0;
    let backend = visit_snapshot(db, wal, |row| match row {
        Ok(p) => packages.push(p),
        Err(_) => bad_blobs += 1,
    })?;
    Ok(Snapshot {
        backend,
        packages,
        bad_blobs,
    })
}
