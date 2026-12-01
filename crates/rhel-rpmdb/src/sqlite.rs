//! Read-only SQLite table and overflow page traversal.
use crate::error::{bytes, word, Error};
use std::collections::{BTreeSet, HashSet};
use std::io::{Cursor, Read, Seek, SeekFrom};

const MAGIC: &[u8; 16] = b"SQLite format 3\0";
// RPMDB-08. Maximum RPM header plus SQLite record and index overhead.
const MAX_PAYLOAD: u64 = 0x0fff_ffff + 16 * 0xffff + 128;

struct Database<R> {
    reader: R,
    length: u64,
    size: usize,
    usable: usize,
    visited: HashSet<u32>,
}

impl<R: Read + Seek> Database<R> {
    fn open(mut reader: R) -> Result<Self, Error> {
        let io_error = |source| Error::Read { offset: 0, source };
        let length = reader.seek(SeekFrom::End(0)).map_err(io_error)?;
        reader.rewind().map_err(io_error)?;
        let mut header = [0; 100];
        reader.read_exact(&mut header).map_err(io_error)?;
        let data = header.as_slice();
        if data.get(..16) != Some(MAGIC) {
            return Err(Error::Invalid {
                field: "SQLite magic",
                offset: 0,
            });
        }
        let size = match u16::from_be_bytes(word(data, 16, "page size")?) {
            1 => 65536,
            n if n >= 512 && n.is_power_of_two() => usize::from(n),
            _ => {
                return Err(Error::Invalid {
                    field: "page size",
                    offset: 16,
                })
            }
        };
        let [reserved] = word(data, 20, "reserved space")?;
        let usable = size - usize::from(reserved);
        if usable < 480 {
            return Err(Error::Invalid {
                field: "usable page size",
                offset: 20,
            });
        }
        if !length.is_multiple_of(size as u64) {
            return Err(Error::Truncated {
                field: "database page",
                offset: usize::try_from(length).unwrap_or(usize::MAX),
            });
        }
        Ok(Self {
            reader,
            length,
            size,
            usable,
            visited: HashSet::new(),
        })
    }

    fn page(&mut self, number: u32) -> Result<Vec<u8>, Error> {
        let index = number.checked_sub(1).ok_or(Error::Page(number))?;
        let offset = u64::from(index) * self.size as u64;
        if offset >= self.length {
            return Err(Error::Page(number));
        }
        if !self.visited.insert(number) {
            return Err(Error::RepeatedPage(number));
        }
        let mut page = vec![0; self.usable];
        self.reader
            .seek(SeekFrom::Start(offset))
            .and_then(|_| self.reader.read_exact(&mut page))
            .map_err(|source| Error::Read { offset, source })?;
        Ok(page)
    }

    fn table(
        &mut self,
        root: u32,
        mut row: impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut stack = vec![root];
        while let Some(number) = stack.pop() {
            let page_buf = self.page(number)?;
            let page = page_buf.as_slice();
            let header = if number == 1 { 100 } else { 0 };
            let [kind] = word(page, header, "table page type")?;
            let count = u16::from_be_bytes(word(page, header + 3, "cell count")?) as usize;
            let interior = match kind {
                5 => true,
                13 => false,
                _ => {
                    return Err(Error::Invalid {
                        field: "table page type",
                        offset: header,
                    })
                }
            };
            let ptr = header + if interior { 12 } else { 8 };
            let pointers = bytes(page, ptr, count * 2, "cell pointer array")?;
            let offsets: Vec<_> = pointers
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| usize::from(u16::from_be_bytes(*pair)))
                .collect();
            let starts: BTreeSet<_> = offsets.iter().copied().collect();
            if starts.len() != count
                || starts.first().is_some_and(|at| *at < ptr + count * 2)
                || starts.last().is_some_and(|at| *at >= page.len())
            {
                return Err(Error::Invalid {
                    field: "cell pointer array",
                    offset: ptr,
                });
            }
            let children_start = stack.len();
            for at in offsets {
                // Bound the cell by its physical neighbor even when rowid order differs.
                let end = starts.range(at + 1..).next().copied().unwrap_or(page.len());
                let cell = bytes(page, at, end - at, "table cell")?;
                if interior {
                    stack.push(u32::from_be_bytes(word(cell, 0, "child page")?));
                } else {
                    let (len, n) = varint(cell, 0)?;
                    if len > MAX_PAYLOAD || len > self.length {
                        return Err(Error::Limit {
                            field: "SQLite payload",
                            value: len,
                        });
                    }
                    let (_, m) = varint(cell, n)?;
                    self.payload(cell, n + m, len as usize, &mut row)?;
                }
            }
            if interior {
                stack.push(u32::from_be_bytes(word(page, header + 8, "right child")?));
                if let Some(children) = stack.get_mut(children_start..) {
                    children.reverse();
                }
            }
        }
        Ok(())
    }

    fn payload(
        &mut self,
        page: &[u8],
        start: usize,
        len: usize,
        row: &mut impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let max = self.usable - 35;
        if len <= max {
            return row(bytes(page, start, len, "local payload")?);
        }
        let min = (self.usable - 12) * 32 / 255 - 23;
        let candidate = min + (len - min) % (self.usable - 4);
        let local = if candidate <= max { candidate } else { min };
        let mut buf = bytes(page, start, local, "local payload")?.to_vec();
        let mut next = u32::from_be_bytes(word(page, start + local, "overflow pointer")?);
        while buf.len() < len {
            let overflow = self.page(next)?;
            next = u32::from_be_bytes(word(&overflow, 0, "overflow link")?);
            let take = (len - buf.len()).min(self.usable - 4);
            buf.extend_from_slice(bytes(&overflow, 4, take, "overflow data")?);
        }
        if next != 0 {
            return Err(Error::Invalid {
                field: "overflow chain terminator",
                offset: 0,
            });
        }
        row(&buf)
    }
}

fn varint(input: &[u8], at: usize) -> Result<(u64, usize), Error> {
    let mut value = 0;
    for (i, &b) in input
        .get(at..)
        .unwrap_or_default()
        .iter()
        .take(9)
        .enumerate()
    {
        if i == 8 {
            return Ok(((value << 8) | u64::from(b), 9));
        }
        value = (value << 7) | u64::from(b & 127);
        if b < 128 {
            return Ok((value, i + 1));
        }
    }
    Err(Error::Truncated {
        field: "SQLite varint",
        offset: at,
    })
}

struct Column<'a> {
    kind: u64,
    data: &'a [u8],
}

fn columns<'a>(payload: &'a [u8], mut visit: impl FnMut(usize, Column<'a>)) -> Result<(), Error> {
    let (len, mut at) = varint(payload, 0)?;
    let mut pos = usize::try_from(len).map_err(|_| Error::Limit {
        field: "record header",
        value: len,
    })?;
    let header = bytes(payload, 0, pos, "record header")?;
    if pos < at {
        return Err(Error::Invalid {
            field: "record header length",
            offset: 0,
        });
    }
    let mut i = 0;
    while at < header.len() {
        let (kind, n) = varint(header, at)?;
        let length = match kind {
            0 | 8 | 9 => 0,
            1..=4 => kind,
            5 => 6,
            6 | 7 => 8,
            12..=u64::MAX => (kind - 12) / 2,
            _ => {
                return Err(Error::Invalid {
                    field: "serial type",
                    offset: at,
                })
            }
        };
        let length = usize::try_from(length).map_err(|_| Error::Limit {
            field: "column length",
            value: length,
        })?;
        let data = bytes(payload, pos, length, "column")?;
        visit(i, Column { kind, data });
        pos += length;
        at += n;
        i += 1;
    }
    if pos != payload.len() {
        return Err(Error::Invalid {
            field: "record length",
            offset: pos,
        });
    }
    Ok(())
}

fn root_page(data: &[u8]) -> Option<u32> {
    let first = *data.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let n = data.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b));
    u32::try_from(n).ok().filter(|&page| page != 0)
}

#[test]
fn positive_root_page_fits_u32() {
    assert_eq!(root_page(&[0xff]), None);
    assert_eq!(root_page(&[0, 0xff]), Some(255));
    assert_eq!(root_page(&[0]), None);
    assert_eq!(root_page(&[1, 0, 0, 0, 0, 0]), None);
}

pub(crate) fn packages(db: impl Read + Seek, mut visit: impl FnMut(&[u8])) -> Result<(), Error> {
    let mut database = Database::open(db)?;
    let mut root = None;
    database.table(1, |rec| {
        let (mut table, mut packages, mut page) = (false, false, None);
        columns(rec, |i, col| match i {
            0 => table = col.data == b"table",
            1 => packages = col.data == b"Packages",
            3 if (1..=6).contains(&col.kind) => {
                page = root_page(col.data);
            }
            _ => {}
        })?;
        if table && packages {
            root = page;
        }
        Ok(())
    })?;
    database.table(root.ok_or(Error::MissingPackages)?, |rec| {
        let mut blob = None;
        // Parse the complete record before handing its second column to the caller.
        columns(rec, |i, col| {
            if i == 1 && col.kind >= 12 && col.kind % 2 == 0 {
                blob = Some(col.data)
            }
        })?;
        visit(blob.ok_or(Error::Invalid {
            field: "Packages.blob",
            offset: 0,
        })?);
        Ok(())
    })
}

pub fn read_packages_blobs(db: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = Vec::new();
    packages(Cursor::new(db), |blob| out.push(blob.to_vec()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> Vec<u8> {
        let mut page = vec![0; 512];
        if let Some(header) = page.get_mut(..16) {
            header.copy_from_slice(MAGIC);
        }
        if let Some(size) = page.get_mut(16..18) {
            size.copy_from_slice(&512u16.to_be_bytes());
        }
        page
    }

    #[test]
    fn page_sizes_and_reserved_space() -> Result<(), Error> {
        // RPMDB-T13. SQLite requires at least 480 usable bytes.
        for size in [0u16, 3, 513, 1] {
            let mut data = database();
            if size == 1 {
                data.resize(65536, 0);
            }
            bytes_mut(&mut data, 16, &size.to_be_bytes())?;
            if size == 1 {
                bytes_mut(&mut data, 20, &[255])?;
                assert_eq!(Database::open(Cursor::new(&data))?.usable, 65536 - 255);
            } else {
                assert!(matches!(
                    Database::open(Cursor::new(&data)),
                    Err(Error::Invalid { .. })
                ))
            }
        }
        Ok(())
    }

    fn bytes_mut(data: &mut [u8], at: usize, value: &[u8]) -> Result<(), Error> {
        data.get_mut(at..at + value.len())
            .ok_or(Error::Truncated {
                field: "fixture",
                offset: at,
            })?
            .copy_from_slice(value);
        Ok(())
    }

    #[test]
    fn table_rejects_an_ancestor_and_oversized_payload() -> Result<(), Error> {
        // RPMDB-T11 / RPMDB-T12.
        let mut data = database();
        bytes_mut(&mut data, 100, &[5])?;
        bytes_mut(&mut data, 108, &1u32.to_be_bytes())?;
        assert!(matches!(
            Database::open(Cursor::new(&data))?.table(1, |_| Ok(())),
            Err(Error::RepeatedPage(1))
        ));
        bytes_mut(&mut data, 100, &[13])?;
        bytes_mut(&mut data, 103, &1u16.to_be_bytes())?;
        bytes_mut(&mut data, 108, &500u16.to_be_bytes())?;
        bytes_mut(&mut data, 500, &[0xa0, 0x80, 0x80, 0x80, 0x80, 0])?;
        assert!(
            matches!(Database::open(Cursor::new(&data))?.table(1,|_|Ok(())),Err(Error::Limit{value,..}) if value==1<<40)
        );
        Ok(())
    }

    #[test]
    fn overflow_pages_may_only_be_visited_once() -> Result<(), Error> {
        // RPMDB-T12. Exercise both a self-reference and a back edge.
        for chain in [[2u32, 2], [3, 2]] {
            let mut data = database();
            data.resize(4096, 0);
            for (index, link) in chain.into_iter().enumerate() {
                bytes_mut(&mut data, (index + 1) * 512, &link.to_be_bytes())?;
            }
            let mut database = Database::open(Cursor::new(&data))?;
            let len = 2048;
            let min = (512 - 12) * 32 / 255 - 23;
            let k = min + (len - min) % (512 - 4);
            let local = if k <= 512 - 35 { k } else { min };
            let mut cell = vec![0; 512];
            bytes_mut(&mut cell, local, &2u32.to_be_bytes())?;
            assert!(matches!(
                database.payload(&cell, 0, len, &mut |_| Ok(())),
                Err(Error::RepeatedPage(2))
            ));
        }
        Ok(())
    }
}
