use crate::sources::{bounded, parse_osv, Document, Source, DOCUMENT, MIB};
use anyhow::{ensure, Context, Result};
use std::io::Cursor;
use zip::ZipArchive;

pub(crate) const ARCHIVE: usize = 256 * MIB;
const EXPANDED: usize = 2 * 1024 * MIB;

// Bound central-directory allocations before passing the bytes to the ZIP library.
// OSV and Go bulk files are single-disk archives with an uncommented end record.
fn directory_entries(bytes: &[u8]) -> Result<usize> {
    fn word<const N: usize>(record: &[u8], offset: usize) -> Result<[u8; N]> {
        record
            .get(offset..offset + N)
            .and_then(|v| v.try_into().ok())
            .context("short ZIP directory record")
    }
    let end = bytes
        .len()
        .checked_sub(22)
        .context("missing ZIP directory")?;
    let trailer = bytes.get(end..).context("short ZIP trailer")?;
    ensure!(
        word::<4>(trailer, 0)? == *b"PK\x05\x06"
            && word::<4>(trailer, 4)? == [0; 4]
            && word::<2>(trailer, 20)? == [0; 2],
        "invalid ZIP trailer"
    );
    let n = u16::from_le_bytes(word(trailer, 10)?);
    let locator = end
        .checked_sub(20)
        .and_then(|at| bytes.get(at..end))
        .filter(|v| v.starts_with(b"PK\x06\x07"));
    let (count, size, offset, footer) = if let Some(locator) = locator {
        ensure!(
            u32::from_le_bytes(word(locator, 16)?) == 1,
            "multi-disk ZIP64"
        );
        let at = usize::try_from(u64::from_le_bytes(word(locator, 8)?))?;
        let rec = bytes.get(at..end - 20).context("invalid ZIP64 offset")?;
        ensure!(
            word::<4>(rec, 0)? == *b"PK\x06\x06"
                && rec.len() == 56
                && u64::from_le_bytes(word(rec, 4)?) == 44,
            "invalid ZIP64 directory"
        );
        (
            u64::from_le_bytes(word(rec, 32)?),
            u64::from_le_bytes(word(rec, 40)?),
            u64::from_le_bytes(word(rec, 48)?),
            at,
        )
    } else {
        (
            u64::from(n),
            u64::from(u32::from_le_bytes(word(trailer, 12)?)),
            u64::from(u32::from_le_bytes(word(trailer, 16)?)),
            end,
        )
    };
    ensure!(
        count <= 250_000
            && size <= 32 * MIB as u64
            && size >= count * 46
            && offset.checked_add(size) == Some(footer as u64),
        "ZIP directory exceeds budget or is incomplete"
    );
    Ok(usize::try_from(count)?)
}

/// ZIP members are read in memory, never extracted to a filesystem.
/// A failed archive invalidates the enclosing stage including earlier callbacks.
pub fn read_osv_zip(
    source: Source,
    bytes: &[u8],
    mut emit: impl FnMut(Document) -> Result<()>,
) -> Result<()> {
    ensure!(
        matches!(source, Source::Osv | Source::RustSec | Source::GoVulnDb),
        "invalid ZIP source"
    );
    ensure!(bytes.len() <= ARCHIVE, "compressed byte limit");
    let count = directory_entries(bytes)?;
    let mut zip = ZipArchive::new(Cursor::new(bytes))?;
    ensure!(zip.len() == count, "duplicate ZIP members");
    ensure!(
        zip.len() <= 250_000
            && zip
                .decompressed_size()
                .is_none_or(|n| n <= EXPANDED as u128),
        "archive exceeds limits"
    );
    let mut remaining = EXPANDED;
    let mut count = 0;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        let name = entry.name()?.into_owned();
        ensure!(
            entry.enclosed_name().is_some() && !entry.is_symlink(),
            "invalid archive member"
        );
        if entry.is_dir() {
            continue;
        }
        ensure!(entry.is_file(), "invalid archive member type");
        let is_go_index = source == Source::GoVulnDb && name.starts_with("index/");
        let limit = if is_go_index { 64 * MIB } else { DOCUMENT };
        ensure!(
            entry.size() <= remaining.min(limit) as u64,
            "member exceeds limits"
        );
        let expected = entry.size();
        let body = bounded(&mut entry, remaining.min(limit))?;
        ensure!(body.len() as u64 == expected, "short archive member");
        remaining -= body.len();
        if is_go_index {
            continue;
        }
        let basename = name.rsplit('/').next().context("missing member name")?;
        let id = basename
            .strip_suffix(".json")
            .context("unexpected OSV archive member")?;
        if source == Source::RustSec && !id.starts_with("RUSTSEC-") {
            continue;
        }
        if source == Source::GoVulnDb {
            ensure!(
                name.starts_with("ID/") && id.starts_with("GO-"),
                "unexpected Go archive member"
            )
        }
        let doc = parse_osv(source, &body)?;
        ensure!(doc.advisory == id, "archive identity mismatch");
        emit(doc)?;
        count += 1;
    }
    ensure!(count > 0, "no source documents in archive");
    Ok(())
}
