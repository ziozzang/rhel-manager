#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod error;
pub mod header;
pub mod sqlite;
pub use error::Error;

use rhel_core::model::InstalledPackage;
use std::{
    fs::File,
    io::{Cursor, Read, Seek},
    path::Path,
};

pub fn parse_rpmdb_sqlite_file(path: impl AsRef<Path>) -> Result<Vec<InstalledPackage>, Error> {
    parse_rpmdb_file_report(path)?.complete()
}

/// Read all intact packages and count unreadable RPM headers.
pub fn parse_rpmdb_file_report(path: impl AsRef<Path>) -> Result<PackageReport, Error> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    parse_rpmdb_reader(file)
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
