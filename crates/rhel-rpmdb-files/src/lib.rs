//! File adapter for the pre-existing path-based API. The parsers only receive readers.
#![forbid(unsafe_code)]
pub use std::fs::File;
use std::io::{Read, Seek};
pub enum Error {
    Io { path: PathBuf, source: io::Error },
    Invalid,
    SnapshotChanged,
}
use std::{
    ffi::OsStr,
    fs::Metadata,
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
        return Err(Error::Invalid);
    }
    Ok(Stamp {
        len: m.len(),
        mtime: m.modified().map_err(|e| io_err(path, e))?,
        #[cfg(unix)]
        identity: (m.dev(), m.ino(), m.ctime(), m.ctime_nsec()),
    })
}
pub fn open_regular(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, Mode, OFlags};
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

/// Observe an open file and its generation header. SALTs distinguish a recycled WAL
/// even when the new file has exactly the same length.
fn generation<const N: usize>(path: &Path, file: &mut File) -> Result<(Stamp, [u8; N]), Error> {
    let meta = stamp(path, file.metadata().map_err(|e| io_err(path, e))?)?;
    let mut buf = [0; N];
    let take = meta.len.min(N as u64) as usize;
    file.rewind().map_err(|e| io_err(path, e))?;
    read_generation(path, file, &mut buf[..take])?;
    Ok((meta, buf))
}

pub fn with_stable_pair<T>(
    path: &Path,
    open: impl Fn(&Path) -> io::Result<File>,
    read: impl FnOnce(&mut File, Option<&mut File>) -> T,
) -> Result<T, Error> {
    let observed = |path: &Path| match open(path) {
        Ok(file) => Ok(Some(stamp(
            path,
            file.metadata().map_err(|e| io_err(path, e))?,
        )?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(path, e)),
    };
    let log = sidecar(path, "-wal");
    let journal = sidecar(path, "-journal");
    let hot = || observed(&journal).map(|m| m.is_some_and(|s| s.len != 0));
    if hot()? {
        return Err(Error::SnapshotChanged);
    }
    let mut db = open(path).map_err(|e| io_err(path, e))?;
    let before = generation::<100>(path, &mut db)?;
    let mut wal = match open(&log) {
        Ok(f) => Some(f),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io_err(&log, e)),
    };
    let before_wal = wal
        .as_mut()
        .map(|f| generation::<32>(&log, f))
        .transpose()?;
    // Defer publishing both the rows and parse errors until the generation is checked.
    let result = read(&mut db, wal.as_mut());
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
    Ok(result)
}

fn read_generation(path: &Path, reader: &mut impl Read, header: &mut [u8]) -> Result<(), Error> {
    reader.read_exact(header).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Error::SnapshotChanged,
        _ => io_err(path, e),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_wal_generation_is_retryable() {
        assert!(matches!(
            read_generation(Path::new("test-wal"), &mut &[0u8; 3][..], &mut [0; 32]),
            Err(Error::SnapshotChanged)
        ));
    }
}
