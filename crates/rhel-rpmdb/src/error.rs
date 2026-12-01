use std::{fmt, io, path::PathBuf};

#[derive(Debug)]
pub enum Error {
    Read { offset: u64, source: io::Error },
    Io { path: PathBuf, source: io::Error },
    Truncated { field: &'static str, offset: usize },
    Invalid { field: &'static str, offset: usize },
    Limit { field: &'static str, value: u64 },
    Page(u32),
    RepeatedPage(u32),
    MissingPackages,
    SnapshotChanged,
    BadHeaders(usize),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { offset, source } => {
                write!(f, "read database at byte {offset}: {source}")
            }
            Self::Io { path, source } => write!(f, "read rpmdb {}: {source}", path.display()),
            Self::Truncated { field, offset } => write!(f, "truncated {field} at byte {offset}"),
            Self::Invalid { field, offset } => write!(f, "invalid {field} at byte {offset}"),
            Self::Limit { field, value } => write!(f, "{field} exceeds the parser limit ({value})"),
            Self::Page(n) => write!(f, "database page {n} is outside the database"),
            Self::RepeatedPage(n) => write!(f, "database page {n} was referenced twice"),
            Self::SnapshotChanged => f.write_str("rpmdb changed during capture; retry"),
            Self::MissingPackages => f.write_str("no Packages table in sqlite_schema"),
            Self::BadHeaders(n) => write!(f, "Packages contains {n} damaged RPM headers"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::Read { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub(crate) fn bytes<'a>(
    input: &'a [u8],
    at: usize,
    len: usize,
    field: &'static str,
) -> Result<&'a [u8], Error> {
    input
        .get(at..)
        .and_then(|s| s.get(..len))
        .ok_or(Error::Truncated { field, offset: at })
}

pub(crate) fn word<const N: usize>(
    input: &[u8],
    at: usize,
    field: &'static str,
) -> Result<[u8; N], Error> {
    bytes(input, at, N, field)?
        .try_into()
        .map_err(|_| Error::Truncated { field, offset: at })
}

pub(crate) fn invalid(field: &'static str) -> Error {
    Error::Invalid { field, offset: 0 }
}

pub(crate) fn read_at(
    reader: &mut (impl io::Read + io::Seek + ?Sized),
    offset: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    reader
        .seek(io::SeekFrom::Start(offset))
        .and_then(|_| reader.read_exact(out))
        .map_err(|source| Error::Read { offset, source })
}

pub(crate) fn length(reader: &mut (impl io::Seek + ?Sized)) -> Result<u64, Error> {
    reader
        .seek(io::SeekFrom::End(0))
        .map_err(|source| Error::Read { offset: 0, source })
}
