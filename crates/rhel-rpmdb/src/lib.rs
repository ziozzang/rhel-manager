#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
#[cfg(feature = "file-api")]
use std::path::Path;
mod bdb;
mod error;
mod history;
#[cfg(feature = "file-api")]
mod live;
#[cfg(feature = "file-api")]
pub use live::{
    open_regular, parse_rpmdb_sqlite_file, read_live_sqlite, read_live_with, read_origins_file,
};
pub mod header;
mod signature;
pub mod sqlite;
mod wal;
pub use error::Error;

use rhel_core::model::InstalledPackage;
use std::io::{Cursor, Read, Seek};

/// Read all intact packages and count unreadable RPM headers.
#[cfg(feature = "file-api")]
pub fn parse_rpmdb_file_report(path: impl AsRef<Path>) -> Result<PackageReport, Error> {
    live::with_stable_pair(path.as_ref(), live::open_regular, |db, wal| {
        collect_installed(db, wal, false)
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
    collect_installed(reader, None, true)
}

fn collect_installed(
    reader: impl Read + Seek,
    wal: Option<&mut dyn ReadSeek>,
    require_sqlite: bool,
) -> Result<PackageReport, Error> {
    let mut report = PackageReport {
        packages: Vec::new(),
        bad_blobs: 0,
    };
    let mut retained = 0usize;
    let backend = visit_snapshot(reader, wal, |row| match row {
        Ok(p) if retained <= MAX_RETAINED => {
            let p = p.into_installed();
            retained += 2 * std::mem::size_of::<InstalledPackage>()
                + p.name.capacity()
                + p.epoch.capacity()
                + p.version.capacity()
                + p.release.capacity()
                + p.arch.capacity()
                + p.install_time.capacity()
                + p.source_rpm.as_ref().map_or(0, String::capacity)
                + (p.provides.capacity() + p.requires.capacity()) * std::mem::size_of::<String>()
                + p.provides
                    .iter()
                    .chain(&p.requires)
                    .map(String::capacity)
                    .sum::<usize>();
            if retained <= MAX_RETAINED {
                report.packages.push(p);
            }
        }
        Ok(_) => (),
        Err(_) => report.bad_blobs += 1,
    })?;
    if require_sqlite && backend != Backend::Sqlite {
        return Err(error::invalid("SQLite magic"));
    }
    retained_limit(retained)?;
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

// Leave space for decoded tags and indexes within the 80 MiB deep-scan budget.
const MAX_BLOB: usize = 16 << 20;
const MAX_RETAINED: usize = 32 << 20;
fn retained_limit(n: usize) -> Result<(), Error> {
    if n > MAX_RETAINED {
        Err(Error::Limit {
            field: "retained package data",
            value: n as u64,
        })
    } else {
        Ok(())
    }
}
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
    let mut retained = 0usize;
    let backend = visit_snapshot(db, wal, |row| match row {
        Ok(p) if retained <= MAX_RETAINED => {
            retained += p.retained_bytes();
            if retained <= MAX_RETAINED {
                packages.push(p);
            }
        }
        Ok(_) => (),
        Err(_) => bad_blobs += 1,
    })?;
    retained_limit(retained)?;
    Ok(Snapshot {
        backend,
        packages,
        bad_blobs,
    })
}
