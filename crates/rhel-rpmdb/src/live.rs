//! Compatibility entry points. Filesystem operations live in the optional file adapter.
use super::{Error, ReadSeek, Snapshot};
use rhel_core::model::InstalledPackage;
pub use rhel_rpmdb_files::open_regular;
use rhel_rpmdb_files::File;
use std::{io, path::Path};
impl From<rhel_rpmdb_files::Error> for Error {
    fn from(e: rhel_rpmdb_files::Error) -> Self {
        match e {
            rhel_rpmdb_files::Error::Io { path, source } => Self::Io { path, source },
            rhel_rpmdb_files::Error::Invalid => crate::error::invalid("rpmdb file type"),
            rhel_rpmdb_files::Error::SnapshotChanged => Self::SnapshotChanged,
        }
    }
}
pub(crate) fn with_stable_pair<T>(
    path: &Path,
    open: impl Fn(&Path) -> io::Result<File>,
    read: impl FnOnce(&mut File, Option<&mut dyn ReadSeek>) -> Result<T, Error>,
) -> Result<T, Error> {
    rhel_rpmdb_files::with_stable_pair(path, open, |db, wal| {
        read(db, wal.map(|f| f as &mut dyn ReadSeek))
    })?
}
/// Read through the caller's file opener, which can confine every lookup to a pinned root.
pub fn read_live_with(
    path: &Path,
    open: impl Fn(&Path) -> io::Result<File>,
) -> Result<Snapshot, Error> {
    with_stable_pair(path, open, |db, wal| crate::read_snapshot(db, wal))
}

/// Read the SQLite database and its sibling WAL without opening SQLite or taking locks.
/// A concurrent change, replacement or active rollback journal returns a retryable error.
pub fn read_live_sqlite(path: impl AsRef<Path>) -> Result<Snapshot, Error> {
    let snapshot = read_live_with(path.as_ref(), open_regular)?;
    if snapshot.backend != crate::Backend::Sqlite {
        return Err(crate::error::invalid("SQLite magic"));
    }
    Ok(snapshot)
}

/// Compatibility projection for callers requiring every header to be intact.
pub fn parse_rpmdb_sqlite_file(path: impl AsRef<Path>) -> Result<Vec<InstalledPackage>, Error> {
    crate::parse_rpmdb_file_report(path)?.complete()
}

pub fn read_origins_file(snapshot: &mut Snapshot, path: &Path) -> Result<usize, Error> {
    // Publish enrichment only after the DB and WAL generation both remain stable.
    let origins = with_stable_pair(path, open_regular, |db, wal| snapshot.origins(db, wal))?;
    Ok(snapshot.assign_origins(origins))
}
