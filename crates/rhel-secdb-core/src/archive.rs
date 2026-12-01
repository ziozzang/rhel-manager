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
