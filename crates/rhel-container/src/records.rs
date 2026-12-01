//! Bounded tar framing. Never unpack a member. Extension records must pass
//! the metadata cap before allocation, including GNU long names and PAX paths.
use super::*;
use std::{
    ffi::OsStr,
    io::Read,
    os::unix::ffi::OsStrExt,
    path::{Component, Path},
};
use tar::{EntryType, Header};

pub(crate) fn clean(raw: &[u8]) -> Result<PathBuf> {
    if raw.len() > 4096 || raw.contains(&0) {
        return Err(Error::Invalid("tar path length or NUL"));
    }
    let mut out = PathBuf::new();
    for part in Path::new(OsStr::from_bytes(raw)).components() {
        match part {
            Component::Normal(s) => out.push(s),
            Component::CurDir => (),
            _ => return Err(Error::Invalid("tar member escapes image")),
        }
    }
    Ok(out)
}
pub(crate) struct Member {
    pub path: PathBuf,
    pub kind: EntryType,
    pub link: PathBuf,
    pub size: u64,
    pub mtime: u64,
    pub offset: u64,
}
#[derive(Default)]
struct Extra {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    pending: bool,
}
fn field<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    if slot.replace(value).is_some() {
        return Err(Error::Invalid("duplicate tar extension field"));
    }
    Ok(())
}
fn extensions(h: &Header, bytes: &[u8], e: &mut Extra) -> Result<()> {
    e.pending = true;
    let ty = h.entry_type();
    if ty.is_gnu_longname() || ty.is_gnu_longlink() {
        let v = bytes.strip_suffix(&[0]).unwrap_or(bytes).to_vec();
        return field(
            if ty.is_gnu_longname() {
                &mut e.path
            } else {
                &mut e.link
            },
            v,
        );
    }
    // PAX length includes the length field and final newline; binary xattrs
    // can contain embedded newlines. Consume exactly the declared records.
    let mut rest = bytes;
    while !rest.is_empty() {
        let space = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or(Error::Invalid("PAX record"))?;
        let len = rest
            .get(..space)
            .and_then(|n| std::str::from_utf8(n).ok())
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or(Error::Invalid("PAX length"))?;
        let (record, next) = rest
            .split_at_checked(len)
            .ok_or(Error::Invalid("PAX length"))?;
        let kv = record
            .get(space + 1..)
            .and_then(|v| v.strip_suffix(b"\n"))
            .ok_or(Error::Invalid("PAX record"))?;
        let eq = kv
            .iter()
            .position(|&b| b == b'=')
            .ok_or(Error::Invalid("PAX key"))?;
        let key = kv.get(..eq).ok_or(Error::Invalid("PAX key"))?;
        let value = kv.get(eq + 1..).ok_or(Error::Invalid("PAX value"))?;
        rest = next;
        match key {
            b"path" => field(&mut e.path, value.to_vec())?,
            b"linkpath" => field(&mut e.link, value.to_vec())?,
            b"size" => field(
                &mut e.size,
                std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .ok_or(Error::Invalid("PAX size"))?,
            )?,
            k if k.starts_with(b"GNU.sparse")
                || k.starts_with(b"SCHILY.realsize")
                || k.windows(8).any(|v| v == b"overlay.") =>
            {
                return Err(Error::Unsupported("sparse or native overlay archive"))
            }
            _ => (),
        }
    }
    Ok(())
}
pub(crate) fn walk<R: Read>(
    input: &mut R,
    budget: u64,
    entries: &mut usize,
    mut skip: impl FnMut(&mut R, u64) -> Result<()>,
    mut visit: impl FnMut(Member, &mut io::Take<&mut dyn Read>) -> Result<()>,
) -> Result<u64> {
    let mut consumed = 0u64;
    let mut block = [0; 512];
    let mut extra = Extra::default();
    loop {
        consumed = consumed
            .checked_add(512)
            .filter(|n| *n <= budget)
            .ok_or(Error::Limit("tar bytes"))?;
        input.read_exact(&mut block)?;
        if block == [0; 512] {
            if extra.pending {
                return Err(Error::Invalid("orphan tar extension"));
            }
            input.read_exact(&mut block)?;
            if block != [0; 512] {
                return Err(Error::Invalid("missing tar end marker"));
            }
            consumed = consumed
                .checked_add(512)
                .filter(|n| *n <= budget)
                .ok_or(Error::Limit("tar bytes"))?;
            let mut buf = [0; 8192];
            loop {
                let n = input.read(&mut buf)?;
                if n == 0 {
                    return Ok(consumed);
                }
                consumed = consumed
                    .checked_add(n as u64)
                    .filter(|n| *n <= budget)
                    .ok_or(Error::Limit("tar padding"))?;
                if buf
                    .get(..n)
                    .ok_or(Error::Invalid("read length"))?
                    .iter()
                    .any(|&b| b != 0)
                {
                    return Err(Error::Invalid("data after tar end"));
                }
            }
        }
        *entries = entries.checked_sub(1).ok_or(Error::Limit("tar entries"))?;
        let h = Header::from_byte_slice(&block);
        let sum = block
            .iter()
            .enumerate()
            .map(|(i, &b)| u32::from(if (148..156).contains(&i) { b' ' } else { b }))
            .sum::<u32>();
        if sum != h.cksum()? {
            return Err(Error::Invalid("tar checksum"));
        }
        let ty = h.entry_type();
        let ext = ty.is_gnu_longname() || ty.is_gnu_longlink() || ty.is_pax_local_extensions();
        if ty.is_gnu_sparse() || ty.is_pax_global_extensions() {
            return Err(Error::Unsupported("sparse or global PAX tar"));
        }
        let size = if ext {
            h.entry_size()?
        } else {
            extra.size.take().unwrap_or(h.entry_size()?)
        };
        let pad = (512 - size % 512) % 512;
        let offset = consumed;
        consumed = consumed
            .checked_add(size)
            .and_then(|n| n.checked_add(pad))
            .filter(|n| *n <= budget)
            .ok_or(Error::Limit("tar member"))?;
        let mut data = (input as &mut dyn Read).take(size);
        if ext {
            if size > 65536 {
                return Err(Error::Limit("tar extension"));
            }
            let mut bytes = Vec::new();
            data.read_to_end(&mut bytes)?;
            extensions(h, &bytes, &mut extra)?;
        } else {
            let path = clean(extra.path.as_deref().unwrap_or(&h.path_bytes()))?;
            let link = extra
                .link
                .take()
                .unwrap_or_else(|| h.link_name_bytes().unwrap_or_default().into_owned());
            if link.len() > 4096 || link.contains(&0) {
                return Err(Error::Invalid("tar link length or NUL"));
            }
            if ty.is_hard_link() {
                clean(&link)?;
            }
            visit(
                Member {
                    path,
                    kind: ty,
                    mtime: h.mtime().unwrap_or(0),
                    link: PathBuf::from(OsStr::from_bytes(&link)),
                    size,
                    offset,
                },
                &mut data,
            )?;
            extra = Extra::default();
        }
        let rest = data.limit();
        if rest > 0 {
            skip(input, rest)?;
        }
        input.read_exact(
            block
                .get_mut(..pad as usize)
                .ok_or(Error::Invalid("padding"))?,
        )?;
    }
}
