//! Index committed WAL pages by file offset. Check both salts and the rolling checksum
//! before staging each frame. A broken or short tail is a normal end-of-log marker.
use crate::{
    error::{bytes, invalid, length, read_at, word, Error},
    page_limit, ReadSeek,
};
use std::collections::HashMap;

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
    offsets: HashMap<u32, u64>,
    pub(crate) pages: Option<u32>,
}
impl<'a> Wal<'a> {
    pub(crate) fn open(input: &'a mut dyn ReadSeek, size: usize) -> Result<Self, Error> {
        let mut wal = Self {
            input,
            offsets: HashMap::new(),
            pages: None,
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
        let mut stage = HashMap::new();
        let mut frame = vec![0; 24 + size];
        for i in 0..frames {
            let at = 32 + i * stride;
            read_at(wal.input, at, &mut frame)?;
            let number = uint(&frame, 0)?;
            if number == 0 || bytes(&frame, 8, 8, "frame salt")? != salt {
                break;
            }
            let prefix = sum(bytes(&frame, 0, 8, "WAL frame")?, big, rolling)?;
            rolling = sum(bytes(&frame, 24, size, "WAL page")?, big, prefix)?;
            if rolling != stored(&frame, 16)? {
                break;
            }
            page_limit(u64::from(number))?;
            stage.insert(number, at + 24);
            let pages = uint(&frame, 4)?;
            if pages != 0 {
                page_limit(u64::from(pages))?;
                wal.offsets.extend(stage.drain());
                if wal.pages.is_some_and(|old| old > pages) {
                    wal.offsets.retain(|n, _| *n <= pages);
                }
                wal.pages = Some(pages);
            }
        }
        Ok(wal)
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
