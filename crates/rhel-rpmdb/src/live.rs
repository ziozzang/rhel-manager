//! File adapter for the pre-existing path-based API. The parsers only receive readers.
use crate::{error::read_at, header, sqlite, Backend, Error, PackageReport, ReadSeek, Snapshot};
use rhel_core::model::InstalledPackage;
use std::{
    ffi::OsStr,
    fs::{self, File, Metadata},
    io,
    path::{Path, PathBuf},
    time::SystemTime,
};

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(OsStr::new(suffix));
    name.into()
}
fn io_err(path: &Path, source: io::Error) -> Error {
    Error::Io {
        path: path.to_owned(),
        source,
    }
}

#[derive(PartialEq, Eq)]
struct Stamp {
    len: u64,
    mtime: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}
fn stamp(path: &Path, m: Metadata) -> Result<Stamp, Error> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    if !m.is_file() {
        return Err(crate::error::invalid("rpmdb file type"));
    }
    Ok(Stamp {
        len: m.len(),
        mtime: m.modified().map_err(|e| io_err(path, e))?,
        #[cfg(unix)]
        identity: (m.dev(), m.ino(), m.ctime(), m.ctime_nsec()),
    })
}
fn observed(path: &Path) -> Result<Option<Stamp>, Error> {
    match fs::metadata(path) {
        Ok(m) => Ok(Some(stamp(path, m)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(path, e)),
    }
}
/// Observe an open file and its generation header. SALTs distinguish a recycled WAL
/// even when the new file has exactly the same length.
fn generation<const N: usize>(path: &Path, file: &mut File) -> Result<(Stamp, [u8; N]), Error> {
    let meta = stamp(path, file.metadata().map_err(|e| io_err(path, e))?)?;
    let mut buf = [0; N];
    let take = meta.len.min(N as u64) as usize;
    read_at(
        file,
        0,
        buf.get_mut(..take)
            .ok_or_else(|| crate::error::invalid("generation header"))?,
    )?;
    Ok((meta, buf))
}

fn guarded<T>(
    path: &Path,
    scan: impl FnOnce(&mut File, Option<&mut dyn ReadSeek>) -> Result<T, Error>,
) -> Result<T, Error> {
    let log = sidecar(path, "-wal");
    let journal = sidecar(path, "-journal");
    let hot = || observed(&journal).map(|m| m.is_some_and(|s| s.len != 0));
    if hot()? {
        return Err(Error::SnapshotChanged);
    }
    let mut db = File::open(path).map_err(|e| io_err(path, e))?;
    let before = generation::<100>(path, &mut db)?;
    let mut wal = match File::open(&log) {
        Ok(f) => Some(f),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io_err(&log, e)),
    };
    let before_wal = wal
        .as_mut()
        .map(|f| generation::<32>(&log, f))
        .transpose()?;
    // Defer publishing both the rows and parse errors until the generation is checked.
    let result = scan(&mut db, wal.as_mut().map(|f| f as &mut dyn ReadSeek));
    if wal
        .as_mut()
        .map(|f| generation::<32>(&log, f))
        .transpose()?
        != before_wal
        || observed(&log)?.as_ref() != before_wal.as_ref().map(|(s, _)| s)
        || generation::<100>(path, &mut db)? != before
        || observed(path)?.as_ref() != Some(&before.0)
        || hot()?
    {
        return Err(Error::SnapshotChanged);
    }
    result
}

/// Read the SQLite database and its sibling WAL without opening SQLite or taking locks.
/// A concurrent change, replacement or active rollback journal returns a retryable error.
pub fn read_live_sqlite(path: impl AsRef<Path>) -> Result<Snapshot, Error> {
    guarded(path.as_ref(), |db, wal| {
        let mut packages = Vec::new();
        let mut bad_blobs = 0;
        sqlite::packages_with_wal(db, wal, |b| match header::parse_header(b) {
            Ok(p) => packages.push(p),
            Err(_) => bad_blobs += 1,
        })?;
        Ok(Snapshot {
            backend: Backend::Sqlite,
            packages,
            bad_blobs,
        })
    })
}

/// Compatibility projection for existing scanner and executor callers.
pub fn parse_rpmdb_sqlite_file(path: impl AsRef<Path>) -> Result<Vec<InstalledPackage>, Error> {
    guarded(path.as_ref(), |db, wal| {
        let mut report = PackageReport {
            packages: vec![],
            bad_blobs: 0,
        };
        sqlite::packages_with_wal(db, wal, |b| match header::parse_rpm_header_blob(b) {
            Ok(p) => report.packages.push(p),
            Err(_) => report.bad_blobs += 1,
        })?;
        report.packages.sort_by(|a, b| a.name.cmp(&b.name));
        report.complete()
    })
}
