//! Index committed WAL pages by file offset. Check both salts and the rolling checksum
//! before staging each frame. A broken or short tail is a normal end-of-log marker.
use crate::{
    error::{bytes, invalid, length, read_at, word, Error},
    page_limit, ReadSeek,
};
use std::collections::BTreeMap;

type Sum = (u32, u32);
fn sum(data: &[u8], big: bool, (mut a, mut b): Sum) -> Result<Sum, Error> {
    for pair in data.as_chunks::<8>().0 {
        let parse = |at| {
            word(pair, at, "checksum word").map(if big {
                u32::from_be_bytes
            } else {
                u32::from_le_bytes
            })
        };
        a = a.wrapping_add(parse(0)?).wrapping_add(b);
        b = b.wrapping_add(parse(4)?).wrapping_add(a);
    }
    Ok((a, b))
}
fn uint(data: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(word(data, at, "WAL integer")?))
}
fn stored(data: &[u8], at: usize) -> Result<Sum, Error> {
    Ok((uint(data, at)?, uint(data, at + 4)?))
}

pub(crate) struct Wal<'a> {
    input: &'a mut dyn ReadSeek,
    offsets: BTreeMap<u32, u64>,
    boundary: Option<(u64, Vec<u8>)>,
    pub(crate) pages: Option<u32>,
}
impl<'a> Wal<'a> {
    pub(crate) fn open(input: &'a mut dyn ReadSeek, size: usize) -> Result<Self, Error> {
        let mut wal = Self {
            input,
            offsets: BTreeMap::new(),
            pages: None,
            boundary: None,
        };
        let len = length(wal.input)?;
        if len == 0 {
            return Ok(wal);
        }
        if len < 32 {
            return Err(Error::Truncated {
                field: "WAL header",
                offset: len as usize,
            });
        }
        let mut header = [0; 32];
        read_at(wal.input, 0, &mut header)?;
        let big = match uint(&header, 0)? {
            0x377f0682 => false,
            0x377f0683 => true,
            _ => return Err(invalid("WAL magic")),
        };
        if uint(&header, 4)? != 3007000 || uint(&header, 8)? as usize != size {
            return Err(invalid("WAL version or page size"));
        }
        let mut rolling = sum(bytes(&header, 0, 24, "WAL header")?, big, (0, 0))?;
        if rolling != stored(&header, 24)? {
            return Err(invalid("WAL header checksum"));
        }
        let stride = (24 + size) as u64;
        let frames = (len - 32) / stride;
        page_limit(frames)?;
        let salt = bytes(&header, 16, 8, "WAL salt")?;
        let mut stage = Vec::new();
        let mut frame = vec![0; 24 + size];
        for i in 0..frames {
            let at = 32 + i * stride;
            read_at(wal.input, at, &mut frame)?;
            let number = uint(&frame, 0)?;
            if number == 0 || bytes(&frame, 8, 8, "frame salt")? != salt {
                wal.boundary = Some((at, frame));
                break;
            }
            let prefix = sum(bytes(&frame, 0, 8, "WAL frame")?, big, rolling)?;
            rolling = sum(bytes(&frame, 24, size, "WAL page")?, big, prefix)?;
            if rolling != stored(&frame, 16)? {
                wal.boundary = Some((at, frame));
                break;
            }
            page_limit(u64::from(number))?;
            stage.push((number, at + 24));
            let pages = uint(&frame, 4)?;
            if pages != 0 {
                page_limit(u64::from(pages))?;
                apply_commit(&mut wal.offsets, &mut stage, pages);
                wal.pages = Some(pages);
            }
        }
        Ok(wal)
    }
    // A recycled WAL can grow into an existing frame slot without changing file
    // length, salt, or observable timestamps. Check the first rejected slot again.
    pub(crate) fn check_boundary(&mut self) -> Result<(), Error> {
        if let Some((at, before)) = self.boundary.as_ref() {
            let mut after = vec![0; before.len()];
            read_at(self.input, *at, &mut after)?;
            if &after != before {
                return Err(Error::SnapshotChanged);
            }
        }
        Ok(())
    }

    pub(crate) fn read(&mut self, n: u32, out: &mut [u8]) -> Result<bool, Error> {
        if let Some(at) = self.offsets.get(&n) {
            read_at(self.input, *at, out)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

fn apply_commit(offsets: &mut BTreeMap<u32, u64>, stage: &mut Vec<(u32, u64)>, pages: u32) {
    for (number, offset) in stage.drain(..) {
        if number <= pages {
            offsets.insert(number, offset);
        }
    }
    // Each removed page corresponds to a previous insertion. Shrinks never walk
    // the surviving prefix, even after a large transaction.
    while offsets.last_key_value().is_some_and(|(&n, _)| n > pages) {
        offsets.pop_last();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn first_commit_discards_pages_outside_its_size() {
        let mut offsets = BTreeMap::new();
        let mut stage = vec![(3, 100), (1, 200)];
        apply_commit(&mut offsets, &mut stage, 2);
        stage.push((2, 300));
        apply_commit(&mut offsets, &mut stage, 3);
        assert_eq!(offsets, BTreeMap::from([(1, 200), (2, 300)]));
    }

    #[test]
    fn repeated_small_commits_have_bounded_indexing_time() {
        let mut offsets = BTreeMap::new();
        let mut stage: Vec<_> = (1..=65536).map(|page| (page, u64::from(page))).collect();
        let start = Instant::now();
        apply_commit(&mut offsets, &mut stage, 65536);
        for _ in 0..32768 {
            for pages in [65535, 65536] {
                stage.push((pages, 42));
                apply_commit(&mut offsets, &mut stage, pages);
            }
        }
        let elapsed = start.elapsed();
        eprintln!("65536 shrink/grow commits: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        assert_eq!(offsets.len(), 65536);
    }
}
