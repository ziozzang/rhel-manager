//! Berkeley DB Hash v8–10 Packages primary database.
use crate::error::{bytes, invalid, length, read_at, word, Error};
use std::{
    collections::HashSet,
    io::{Read, Seek},
};

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}
impl Order {
    fn short(self, page: &[u8], at: usize) -> Result<usize, Error> {
        let n = word(page, at, "BDB uint16")?;
        Ok(usize::from(match self {
            Self::Little => u16::from_le_bytes(n),
            Self::Big => u16::from_be_bytes(n),
        }))
    }
    fn int(self, page: &[u8], at: usize) -> Result<u32, Error> {
        let n = word(page, at, "BDB uint32")?;
        Ok(match self {
            Self::Little => u32::from_le_bytes(n),
            Self::Big => u32::from_be_bytes(n),
        })
    }
}

struct HashDb<R> {
    reader: R,
    order: Order,
    size: usize,
    last: u32,
    visited: HashSet<u32>,
}

impl<R: Read + Seek> HashDb<R> {
    fn page(&mut self, n: u32) -> Result<Vec<u8>, Error> {
        if n == 0 || n > self.last {
            return Err(Error::Page(n));
        }
        if !self.visited.insert(n) {
            return Err(Error::RepeatedPage(n));
        }
        let mut page = vec![0; self.size];
        read_at(&mut self.reader, u64::from(n) * self.size as u64, &mut page)?;
        if self.order.int(&page, 8)? != n {
            return Err(invalid("BDB page number"));
        }
        Ok(page)
    }

    fn overflow(&mut self, item: &[u8]) -> Result<Vec<u8>, Error> {
        if item.len() != 12 {
            return Err(invalid("BDB overflow descriptor"));
        }
        let mut page_no = self.order.int(item, 4)?;
        let target = self.order.int(item, 8)? as usize;
        if target == 0 || target > crate::MAX_BLOB {
            return Err(Error::Limit {
                field: "BDB overflow length",
                value: target as u64,
            });
        }
        let mut data = Vec::new();
        while data.len() < target {
            let page = self.page(page_no)?;
            if page.get(25) != Some(&7) {
                return Err(invalid("BDB overflow page type"));
            }
            let len = self.order.short(&page, 22)?;
            if len == 0 || len > target - data.len() {
                return Err(invalid("BDB overflow bytes"));
            }
            data.extend_from_slice(bytes(&page, 26, len, "BDB overflow data")?);
            page_no = self.order.int(&page, 16)?;
        }
        if page_no != 0 {
            return Err(invalid("BDB overflow terminator"));
        }
        Ok(data)
    }

    fn bucket(&mut self, mut number: u32, visit: &mut impl FnMut(&[u8])) -> Result<(), Error> {
        loop {
            let page = self.page(number)?;
            if !matches!(page.get(25), Some(2 | 13)) {
                return Err(invalid("BDB bucket type"));
            }
            let count = self.order.short(&page, 20)?;
            let pointers = bytes(&page, 26, count * 2, "BDB slot directory")?;
            if count % 2 != 0 {
                return Err(invalid("BDB unpaired hash entry"));
            }
            let mut end = page.len();
            for pair in pointers.as_chunks::<4>().0 {
                let key_at = self.order.short(pair, 0)?;
                let value_at = self.order.short(pair, 2)?;
                if value_at < 26 + pointers.len() {
                    return Err(invalid("BDB slot offset"));
                }
                let key = page
                    .get(key_at..end)
                    .ok_or_else(|| invalid("BDB key range"))?;
                let value = page
                    .get(value_at..key_at)
                    .ok_or_else(|| invalid("BDB value range"))?;
                end = value_at;
                let [1, instance @ ..] = key else {
                    return Err(invalid("BDB Packages key type"));
                };
                if instance.len() != 4 {
                    return Err(invalid("BDB Packages key length"));
                }
                if instance == [0; 4] {
                    continue;
                } // Last allocated instance, not a package.
                match value {
                    [1, blob @ ..] => visit(blob),
                    [3, ..] => visit(&self.overflow(value)?),
                    _ => return Err(invalid("BDB Packages value type")),
                }
            }
            number = self.order.int(&page, 16)?;
            if number == 0 {
                return Ok(());
            }
        }
    }
}

pub(crate) fn packages(
    mut reader: impl Read + Seek,
    mut visit: impl FnMut(&[u8]),
) -> Result<(), Error> {
    let len = length(&mut reader)?;
    let mut meta = [0; 512];
    read_at(&mut reader, 0, &mut meta)?;
    let magic = word(&meta, 12, "BDB magic")?;
    let order = if u32::from_le_bytes(magic) == 0x061561 {
        Order::Little
    } else if u32::from_be_bytes(magic) == 0x061561 {
        Order::Big
    } else {
        return Err(invalid("BDB hash magic"));
    };
    if !(8..=10).contains(&order.int(&meta, 16)?)
        || meta.get(25) != Some(&8)
        || meta.get(24) != Some(&0)
    {
        return Err(invalid("BDB hash metadata version, type or encryption"));
    }
    let size = order.int(&meta, 20)? as usize;
    let last = order.int(&meta, 32)?;
    let max = order.int(&meta, 72)?;
    if !(512..=65536).contains(&size)
        || !size.is_power_of_two()
        || max >= last
        || len != (u64::from(last) + 1) * size as u64
    {
        return Err(invalid("BDB page geometry"));
    }
    crate::page_limit(u64::from(last) + 1)?;
    let mut db = HashDb {
        reader,
        order,
        size,
        last,
        visited: HashSet::new(),
    };
    for bucket in 0..=max {
        let split = u32::BITS - bucket.leading_zeros();
        let spare = order.int(&meta, 96 + split as usize * 4)?;
        let page = bucket
            .checked_add(spare)
            .ok_or_else(|| invalid("BDB bucket mapping"))?;
        db.bucket(page, &mut visit)?;
    }
    Ok(())
}
