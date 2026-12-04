//! Zstandard (.sqlite.zst) archive helpers for atomic compressed DB output
//! and transparent read/update workflows.

use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};
use tempfile::{NamedTempFile, TempDir};

/// Default Zstd compression level (good balance of speed and compression ratio for SQLite).
pub const DEFAULT_ZSTD_LEVEL: i32 = 6;

/// Returns true if the path ends with `.zst`.
pub fn is_zst_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("zst"))
        .unwrap_or(false)
}

/// Compress `sqlite_path` to `output_zst_path` atomically (via temp file in same dir),
/// then remove the original uncompressed `sqlite_path` (and any `-wal`/`-shm` sidecars).
pub fn compress_to_zst_and_remove(
    sqlite_path: &Path,
    output_zst_path: &Path,
    level: i32,
) -> Result<u64> {
    if let Some(parent) = output_zst_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
    }

    let parent_dir = output_zst_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut tmp_out = NamedTempFile::new_in(parent_dir)
        .with_context(|| format!("failed to create temp output in {}", parent_dir.display()))?;

    {
        let src = File::open(sqlite_path)
            .with_context(|| format!("failed to open sqlite file {}", sqlite_path.display()))?;
        let mut reader = BufReader::with_capacity(256 * 1024, src);
        let mut encoder = zstd::stream::Encoder::new(
            BufWriter::with_capacity(256 * 1024, tmp_out.as_file_mut()),
            level,
        )
        .context("failed to initialize zstd encoder")?;
        io::copy(&mut reader, &mut encoder).context("failed to compress sqlite database")?;
        encoder.finish().context("failed to finalize zstd stream")?;
    }

    tmp_out.persist(output_zst_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to persist {}: {}",
            output_zst_path.display(),
            e.error
        )
    })?;

    // Remove uncompressed sqlite and WAL/SHM sidecars
    let _ = fs::remove_file(sqlite_path);
    let wal = PathBuf::from(format!("{}-wal", sqlite_path.display()));
    let shm = PathBuf::from(format!("{}-shm", sqlite_path.display()));
    let _ = fs::remove_file(wal);
    let _ = fs::remove_file(shm);

    let size = fs::metadata(output_zst_path)?.len();
    Ok(size)
}

/// Decompress a `.sqlite.zst` file into a temporary directory, returning the TempDir guard
/// (which auto-cleans on drop) and the extracted `.sqlite` file path.
pub fn decompress_to_temp(zst_path: &Path) -> Result<(TempDir, PathBuf)> {
    let tmp_dir = tempfile::tempdir().context("failed to create temp directory")?;
    let sqlite_path = tmp_dir.path().join("secdb.sqlite");

    let src =
        File::open(zst_path).with_context(|| format!("failed to open {}", zst_path.display()))?;
    let mut decoder = zstd::stream::Decoder::new(BufReader::with_capacity(256 * 1024, src))
        .context("failed to initialize zstd decoder")?;
    let dst = File::create(&sqlite_path)
        .with_context(|| format!("failed to create temp sqlite {}", sqlite_path.display()))?;
    let mut writer = BufWriter::with_capacity(256 * 1024, dst);

    io::copy(&mut decoder, &mut writer).context("failed to decompress .sqlite.zst")?;
    Ok((tmp_dir, sqlite_path))
}

/// Prepare a readable SQLite path: if `input_path` is `.sqlite.zst`, decompresses into a
/// temporary directory whose guard is returned; otherwise returns `input_path` directly.
pub fn resolve_readable_db(input_path: &Path) -> Result<(Option<TempDir>, PathBuf)> {
    if is_zst_path(input_path) {
        let (dir, path) = decompress_to_temp(input_path)?;
        Ok((Some(dir), path))
    } else {
        Ok((None, input_path.to_path_buf()))
    }
}

/// SHA-256 of a regular local archive, without buffering the distribution in memory.
pub fn archive_digest(file: &mut File) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular Sec-DB archive"));
    }
    let mut digest = Sha256::new();
    io::copy(file, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

fn open_read_only(path: &Path) -> Result<rusqlite::Connection> {
    Ok(rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}

/// Hash compressed bytes as zstd consumes them, so a failed or changing input
/// can never publish a partial database under a previously computed digest.
struct DigestReader<'a> {
    file: &'a mut File,
    hash: sha2::Sha256,
}

impl io::Read for DigestReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use sha2::Digest;
        let count = self.file.read(buf)?;
        self.hash.update(&buf[..count]);
        Ok(count)
    }
}

fn extract_verified(input: &mut File, path: &Path, digest: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    let mut reader = DigestReader {
        file: input,
        hash: Sha256::new(),
    };
    let mut decoder = zstd::stream::Decoder::new(&mut reader)?;
    let mut output = BufWriter::with_capacity(256 * 1024, File::create(path)?);
    io::copy(&mut decoder, &mut output)?;
    output.flush()?;
    anyhow::ensure!(
        format!("{:x}", reader.hash.finalize()) == digest,
        "Sec-DB changed during extraction"
    );
    open_read_only(path)?.query_row("PRAGMA schema_version", [], |_| Ok(()))?;
    output.get_ref().sync_all()?;
    Ok(())
}

fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The CLI has no publication checkpoint. Reuse its last verified digest only
/// while the open local archive has the same inode and nanosecond change time.
fn cli_digest(input: &mut File, cache: &Path) -> Result<String> {
    use std::io::Seek;
    use std::os::unix::fs::MetadataExt;
    let meta = input.metadata()?;
    let key = format!(
        "{}:{}:{}:{}:{} ",
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.ctime(),
        meta.ctime_nsec()
    );
    let marker = cache.join("source.digest");
    if let Ok(record) = fs::read_to_string(&marker) {
        if let Some(digest) = record.strip_prefix(&key).filter(|s| is_digest(s)) {
            return Ok(digest.to_owned());
        }
    }
    let digest = archive_digest(input)?;
    input.rewind()?;
    // All marker readers hold the lock. A truncated marker simply misses.
    fs::write(marker, format!("{key}{digest}"))?;
    Ok(digest)
}

/// Open the active edition while holding the cache lock. Existing connections on Linux
/// retain their inode when a newer edition replaces the cache directory entry.
pub fn open_cached_db(
    source: &Path,
    cache: &Path,
    expected: Option<&str>,
) -> Result<rusqlite::Connection> {
    use std::os::unix::fs::DirBuilderExt;
    if !is_zst_path(source) {
        return open_read_only(source);
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(cache)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(cache.join("active.lock"))?;
    lock.lock()?;
    let mut input = File::open(source)?;
    let digest = match expected {
        Some(value) => {
            anyhow::ensure!(is_digest(value), "invalid Sec-DB digest");
            value.to_owned()
        }
        None => cli_digest(&mut input, cache)?,
    };
    let active = cache.join(format!("{digest}.sqlite"));
    let partial = cache.join("extracting.part");
    if !active.exists() {
        let result = extract_verified(&mut input, &partial, &digest)
            .and_then(|()| Ok(fs::rename(&partial, &active)?));
        if let Err(error) = result {
            let _ = fs::remove_file(&partial);
            return Err(error);
        }
    }
    let conn = open_read_only(&active)?;
    for entry in fs::read_dir(cache)? {
        let path = entry?.path();
        let edition = path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(is_digest);
        if path == partial
            || (path != active && edition && path.extension().is_some_and(|s| s == "sqlite"))
        {
            fs::remove_file(path)?;
        }
    }
    Ok(conn)
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn edition(dir: &Path, value: u32) -> PathBuf {
        let db = dir.join("source.sqlite");
        let source = dir.join("source.sqlite.zst");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.pragma_update(None, "user_version", value).unwrap();
        drop(conn);
        compress_to_zst_and_remove(&db, &source, 1).unwrap();
        source
    }

    #[test]
    fn reuses_same_inode_and_replaces_edition_without_disrupting_readers() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let source = edition(dir.path(), 1);
        let first = open_cached_db(&source, &cache, None).unwrap();
        let digest = archive_digest(&mut File::open(&source).unwrap()).unwrap();
        let extracted = cache.join(format!("{digest}.sqlite"));
        let inode = fs::metadata(&extracted).unwrap().ino();
        drop(open_cached_db(&source, &cache, None).unwrap());
        assert_eq!(fs::metadata(&extracted).unwrap().ino(), inode);
        edition(dir.path(), 2);
        let second = open_cached_db(&source, &cache, None).unwrap();
        assert!(!extracted.exists());
        for (conn, value) in [(first, 1), (second, 2)] {
            assert_eq!(
                conn.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                    .unwrap(),
                value
            );
        }
    }

    #[test]
    fn failed_extraction_keeps_previous_cache_and_removes_partial() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let source = edition(dir.path(), 1);
        let digest = archive_digest(&mut File::open(&source).unwrap()).unwrap();
        drop(open_cached_db(&source, &cache, None).unwrap());
        fs::write(&source, b"broken archive").unwrap();
        assert!(open_cached_db(&source, &cache, None).is_err());
        assert!(cache.join(format!("{digest}.sqlite")).exists());
        assert!(!cache.join("extracting.part").exists());
    }
}
