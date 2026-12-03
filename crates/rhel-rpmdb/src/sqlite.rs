//! Read-only SQLite table and overflow page traversal.
use crate::error::{bytes, word, Error};
use std::collections::{BTreeSet, HashSet};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};

const MAGIC: &[u8; 16] = b"SQLite format 3\0";
// RPMDB-08. Maximum RPM header plus SQLite record and index overhead.
const MAX_PAYLOAD: u64 = crate::MAX_BLOB as u64 + 128;

pub(super) struct Database<'a, R> {
    wal: Option<crate::wal::Wal<'a>>,
    reader: BufReader<R>,
    next_offset: u64,
    length: u64,
    size: usize,
    usable: usize,
    visited: HashSet<u32>,
    payload_buf: Vec<u8>,
}

impl<'a, R: Read + Seek> Database<'a, R> {
    pub(super) fn check_boundary(&mut self) -> Result<(), Error> {
        if let Some(log) = &mut self.wal {
            log.check_boundary()?;
        }
        Ok(())
    }
    fn open(reader: R) -> Result<Self, Error> {
        Self::with_wal(reader, None)
    }

    pub(super) fn with_wal(
        mut reader: R,
        wal: Option<&'a mut dyn crate::ReadSeek>,
    ) -> Result<Self, Error> {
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
        if !length.is_multiple_of(size as u64) {
            return Err(Error::Truncated {
                field: "database page",
                offset: usize::try_from(length).unwrap_or(usize::MAX),
            });
        }
        crate::page_limit(length / size as u64)?;
        let mut wal = wal.map(|r| crate::wal::Wal::open(r, size)).transpose()?;
        let dimensions = (|| {
            let length = if let Some(log) = wal.as_mut() {
                log.read(1, &mut header)?;
                if header.get(..16) != Some(MAGIC)
                    || word::<2>(&header, 16, "WAL page size")?
                        != (if size == 65536 { 1 } else { size as u16 }).to_be_bytes()
                {
                    return Err(crate::error::invalid("WAL database header"));
                }
                log.pages
                    .map(|n| u64::from(n) * size as u64)
                    .unwrap_or(length)
            } else {
                length
            };
            let data = header.as_slice();
            let declared = u32::from_be_bytes(word(data, 28, "database page count")?);
            if word::<4>(data, 24, "change counter")? == word::<4>(data, 92, "version-valid-for")?
                && u64::from(declared) > length / size as u64
            {
                return Err(crate::error::invalid("truncated SQLite database"));
            }
            let [reserved] = word(data, 20, "reserved space")?;
            let usable = size - usize::from(reserved);
            if usable < 480 {
                return Err(Error::Invalid {
                    field: "usable page size",
                    offset: 20,
                });
            }
            Ok((length, usable))
        })();
        let (length, usable) = match dimensions {
            Ok(values) => values,
            Err(error) => {
                if let Some(log) = wal.as_mut() {
                    log.check_boundary()?;
                }
                return Err(error);
            }
        };
        Ok(Self {
            wal,
            reader: BufReader::with_capacity(64 * 1024, reader),
            next_offset: header.len() as u64,
            length,
            size,
            usable,
            visited: HashSet::new(),
            payload_buf: Vec::new(),
        })
    }

    fn page(&mut self, number: u32) -> Result<Vec<u8>, Error> {
        let mut page = vec![0; self.usable];
        self.read_page(number, &mut page)?;
        Ok(page)
    }

    fn read_page(&mut self, number: u32, page: &mut [u8]) -> Result<(), Error> {
        let index = number.checked_sub(1).ok_or(Error::Page(number))?;
        let offset = u64::from(index) * self.size as u64;
        if offset >= self.length {
            return Err(Error::Page(number));
        }
        if !self.visited.insert(number) {
            return Err(Error::RepeatedPage(number));
        }
        if let Some(log) = self.wal.as_mut() {
            if log.read(number, page)? {
                return Ok(());
            }
        }
        // Read ahead on contiguous pages (typical RPM overflow chains). For an
        // isolated page, discard the old buffer and read only the requested bytes.
        if offset == self.next_offset {
            self.reader.read_exact(page)
        } else {
            self.reader
                .seek(SeekFrom::Start(offset))
                .and_then(|_| self.reader.get_mut().read_exact(page))
        }
        .map_err(|source| Error::Read { offset, source })?;
        self.next_offset = offset + page.len() as u64;
        Ok(())
    }

    pub(super) fn roots<const N: usize>(
        &mut self,
        names: &[&[u8]; N],
    ) -> Result<[Option<u32>; N], Error> {
        let mut roots = [None; N];
        self.table(1, |_, record| {
            let (mut table, mut name, mut root) = (false, None, None);
            columns(record, |i, col| match i {
                0 => table = col.data == b"table",
                1 => name = names.iter().position(|n| *n == col.data),
                3 if (1..=6).contains(&col.kind)
                    && col.data.first().is_some_and(|b| b & 0x80 == 0) =>
                {
                    root =
                        u32::try_from(col.data.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b)))
                            .ok()
                }
                _ => {}
            })?;
            if let Some(slot) = name.and_then(|n| roots.get_mut(n)).filter(|_| table) {
                if slot.is_some() {
                    return Err(crate::error::invalid("duplicate SQLite table"));
                }
                *slot = root;
            }
            Ok(())
        })?;
        Ok(roots)
    }

    pub(super) fn table(
        &mut self,
        root: u32,
        mut row: impl FnMut(u64, &[u8]) -> Result<(), Error>,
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
                    let (rowid, m) = varint(cell, n)?;
                    self.payload(cell, n + m, len as usize, &mut |data| row(rowid, data))?;
                }
            }
            if interior {
                stack.push(u32::from_be_bytes(word(page, header + 8, "right child")?));
                if stack.len() as u64 > self.length / self.size as u64 {
                    return Err(crate::error::invalid("SQLite child count"));
                }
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
        let mut buf = std::mem::take(&mut self.payload_buf);
        buf.clear();
        buf.extend_from_slice(bytes(page, start, local, "local payload")?);
        let mut overflow = vec![0; self.usable];
        let mut next = u32::from_be_bytes(word(page, start + local, "overflow pointer")?);
        while buf.len() < len {
            self.read_page(next, &mut overflow)?;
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
        let result = row(&buf);
        self.payload_buf = buf;
        result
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

#[derive(Clone, Copy)]
pub(super) struct Column<'a> {
    pub(super) kind: u64,
    pub(super) data: &'a [u8],
}

pub(super) fn columns<'a>(
    payload: &'a [u8],
    mut visit: impl FnMut(usize, Column<'a>),
) -> Result<(), Error> {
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

pub(crate) fn packages(db: impl Read + Seek, mut visit: impl FnMut(&[u8])) -> Result<(), Error> {
    packages_with_wal(db, None, &mut visit)
}

pub(crate) fn packages_with_wal(
    db: impl Read + Seek,
    wal: Option<&mut dyn crate::ReadSeek>,
    mut visit: impl FnMut(&[u8]),
) -> Result<(), Error> {
    let mut database = match wal {
        None => Database::open(db)?,
        Some(log) => Database::with_wal(db, Some(log))?,
    };
    let result = package_rows(&mut database, &mut visit);
    if let Some(log) = database.wal.as_mut() {
        log.check_boundary()?;
    }
    result
}

fn package_rows<R: Read + Seek>(
    database: &mut Database<'_, R>,
    mut visit: impl FnMut(&[u8]),
) -> Result<(), Error> {
    let roots = database.roots(&[b"Packages"])?;
    let root = *roots
        .first()
        .and_then(Option::as_ref)
        .ok_or(Error::MissingPackages)?;
    database.table(root, |_, rec| {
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
    let mut retained = 0usize;
    packages(Cursor::new(db), |blob| {
        retained = retained.saturating_add(blob.len() + 2 * std::mem::size_of::<Vec<u8>>());
        if retained <= crate::MAX_RETAINED {
            out.push(blob.to_vec());
        }
    })?;
    crate::retained_limit(retained)?;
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
            Database::open(Cursor::new(&data))?.table(1, |_, _| Ok(())),
            Err(Error::RepeatedPage(1))
        ));
        bytes_mut(&mut data, 100, &[13])?;
        bytes_mut(&mut data, 103, &1u16.to_be_bytes())?;
        bytes_mut(&mut data, 108, &500u16.to_be_bytes())?;
        bytes_mut(&mut data, 500, &[0xa0, 0x80, 0x80, 0x80, 0x80, 0])?;
        assert!(
            matches!(Database::open(Cursor::new(&data))?.table(1,|_,_|Ok(())),Err(Error::Limit{value,..}) if value==1<<40)
        );
        Ok(())
    }

    #[test]
    fn reads_the_requested_pages_across_buffered_runs_and_jumps() -> Result<(), Error> {
        let mut data = database();
        for number in 2u8..=12 {
            data.extend_from_slice(&[number; 512]);
        }
        let mut db = Database::open(Cursor::new(data))?;
        // Each jump can discard unread prefetched bytes in either direction.
        for number in [2u8, 3, 4, 9, 10, 5, 6, 12] {
            let mut page = [0; 512];
            db.read_page(u32::from(number), &mut page)?;
            assert_eq!(page, [number; 512]);
        }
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
