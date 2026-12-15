// Independent implementation of Go .go.buildinfo ELF reader (ART-05).
use std::io::{Read, Seek};

use object::elf;
use object::read::elf::{FileHeader, ProgramHeader, SectionHeader};
use object::read::{ReadCache, ReadRef};
use object::Endianness;
use serde::Serialize;

use crate::ArtifactError;

const GO_MAGIC: &[u8] = b"\xff Go buildinf:";
const MAX_SECTIONS: usize = 65_536;
const MAX_NAMES: u64 = 1024 * 1024;
const MAX_BUILDINFO: u64 = 4 << 20;
const MAX_SEGMENT_SCAN: u64 = 64 << 20;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GoModule {
    pub path: String,
    pub version: Option<String>,
    pub sum: Option<String>,
    pub main_program: bool,
    pub replaced_from: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GoBuildInfo {
    pub go_version: String,
    pub main_path: Option<String>,
    pub modules: Vec<GoModule>,
}

/// Read Go module build metadata from an ELF executable or shared library.
pub fn go_buildinfo(input: impl Read + Seek) -> Result<Option<GoBuildInfo>, ArtifactError> {
    let cache = ReadCache::new(input);
    let prefix = (&cache)
        .read_bytes_at(0, 5)
        .map_err(|_| ArtifactError::Elf {
            offset: 0,
            reason: "truncated identification",
        })?;
    match prefix {
        b"\x7fELF\x01" => inspect::<elf::FileHeader32<Endianness>, _>(&cache),
        b"\x7fELF\x02" => inspect::<elf::FileHeader64<Endianness>, _>(&cache),
        _ => Err(ArtifactError::Elf {
            offset: 0,
            reason: "unsupported signature or class",
        }),
    }
}

fn inspect<'a, H: FileHeader<Endian = Endianness>, R: ReadRef<'a>>(
    input: R,
) -> Result<Option<GoBuildInfo>, ArtifactError> {
    let header = H::parse(input).map_err(|_| ArtifactError::Elf {
        offset: 0,
        reason: "invalid header",
    })?;
    let order = if header.is_big_endian() {
        Endianness::Big
    } else {
        Endianness::Little
    };
    let mut buildinfo_bytes: Option<(u64, Vec<u8>)> = None;

    let shoff: u64 = header.e_shoff(order).into();
    if shoff != 0 {
        if let Ok(count) = header.shnum(order, input) {
            if count > MAX_SECTIONS {
                return Err(ArtifactError::Limit {
                    offset: shoff,
                    resource: "section count",
                });
            }
            if let Ok(headers) = header.section_headers(order, input) {
                if let Ok(names_idx) = header.shstrndx(order, input) {
                    if let Some(nh) = headers
                        .get(names_idx as usize)
                        .filter(|s| s.sh_type(order) == elf::SHT_STRTAB)
                    {
                        let noff: u64 = nh.sh_offset(order).into();
                        let nlen: u64 = nh.sh_size(order).into();
                        if nlen <= MAX_NAMES {
                            if let Ok(names) = input.read_bytes_at(noff, nlen) {
                                for h in headers {
                                    if let Some(name) = names.get(h.sh_name(order) as usize..) {
                                        if name.starts_with(b".go.buildinfo\0")
                                            && h.sh_type(order) == elf::SHT_PROGBITS
                                        {
                                            let off: u64 = h.sh_offset(order).into();
                                            let sz: u64 = h.sh_size(order).into();
                                            if sz > MAX_BUILDINFO {
                                                return Err(ArtifactError::Limit {
                                                    offset: off,
                                                    resource: ".go.buildinfo",
                                                });
                                            }
                                            if let Ok(b) = input.read_bytes_at(off, sz) {
                                                buildinfo_bytes = Some((off, b.to_vec()));
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let segments = header.program_headers(order, input).ok();

    if let Some((_, bytes)) = &buildinfo_bytes {
        if let Some(parsed) = decode_buildinfo::<H, _>(bytes, segments, order, input) {
            return Ok(Some(parsed));
        }
    }

    // Fallback for stripped binaries with no section table: scan PT_LOAD segments at 16-byte boundaries.
    if let Some(segs) = segments {
        for seg in segs {
            if seg.p_type(order) != elf::PT_LOAD {
                continue;
            }
            let off: u64 = seg.p_offset(order).into();
            let fsz: u64 = seg.p_filesz(order).into();
            if !(32..=MAX_SEGMENT_SCAN).contains(&fsz) {
                continue;
            }
            let Ok(data) = input.read_bytes_at(off, fsz) else {
                continue;
            };
            let mut pos = 0usize;
            while pos + 32 <= data.len() {
                if data.get(pos..pos + GO_MAGIC.len()) == Some(GO_MAGIC) {
                    if let Some(slice) = data.get(pos..) {
                        if let Some(parsed) =
                            decode_buildinfo::<H, _>(slice, segments, order, input)
                        {
                            return Ok(Some(parsed));
                        }
                    }
                }
                pos += 16;
            }
        }
    }

    Ok(None)
}

fn read_uvarint(mut b: &[u8]) -> Option<(usize, &[u8])> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for _ in 0..10 {
        let (&byte, rest) = b.split_first()?;
        b = rest;
        val |= ((byte & 0x7f) as usize).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((val, b));
        }
        shift += 7;
    }
    None
}

fn read_go_inline_str(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = read_uvarint(b)?;
    if len > 4 << 20 || rest.len() < len {
        return None;
    }
    Some((rest.get(..len)?, rest.get(len..)?))
}

fn decode_ptr(b: &[u8], off: usize, ptr_size: usize, order: Endianness) -> Option<u64> {
    match ptr_size {
        4 => {
            let s = b.get(off..off + 4)?;
            let arr: [u8; 4] = s.try_into().ok()?;
            Some(u64::from(match order {
                Endianness::Little => u32::from_le_bytes(arr),
                Endianness::Big => u32::from_be_bytes(arr),
            }))
        }
        8 => {
            let s = b.get(off..off + 8)?;
            let arr: [u8; 8] = s.try_into().ok()?;
            Some(match order {
                Endianness::Little => u64::from_le_bytes(arr),
                Endianness::Big => u64::from_be_bytes(arr),
            })
        }
        _ => None,
    }
}

fn va_to_offset<H: FileHeader<Endian = Endianness>>(
    segs: &[H::ProgramHeader],
    order: Endianness,
    va: u64,
) -> Option<u64> {
    for seg in segs {
        if seg.p_type(order) != elf::PT_LOAD {
            continue;
        }
        let vaddr: u64 = seg.p_vaddr(order).into();
        let memsz: u64 = seg.p_memsz(order).into();
        let filesz: u64 = seg.p_filesz(order).into();
        if va >= vaddr && va < vaddr.saturating_add(memsz) {
            let delta = va - vaddr;
            if delta < filesz {
                let off: u64 = seg.p_offset(order).into();
                return off.checked_add(delta);
            }
        }
    }
    None
}

fn read_va_string<'a, H: FileHeader<Endian = Endianness>, R: ReadRef<'a>>(
    segs: &[H::ProgramHeader],
    order: Endianness,
    input: R,
    ptr_size: usize,
    va: u64,
) -> Option<Vec<u8>> {
    let hdr_off = va_to_offset::<H>(segs, order, va)?;
    let hdr = input.read_bytes_at(hdr_off, (ptr_size * 2) as u64).ok()?;
    let data_va = decode_ptr(hdr, 0, ptr_size, order)?;
    let len = decode_ptr(hdr, ptr_size, ptr_size, order)?;
    if len > 4 << 20 {
        return None;
    }
    let data_off = va_to_offset::<H>(segs, order, data_va)?;
    let bytes = input.read_bytes_at(data_off, len).ok()?;
    Some(bytes.to_vec())
}

fn decode_buildinfo<'a, H: FileHeader<Endian = Endianness>, R: ReadRef<'a>>(
    b: &[u8],
    segments: Option<&[H::ProgramHeader]>,
    order: Endianness,
    input: R,
) -> Option<GoBuildInfo> {
    if b.len() < 32 || !b.starts_with(GO_MAGIC) {
        return None;
    }
    let ptr_size = usize::from(*b.get(14)?);
    let flags = *b.get(15)?;
    let go_order = if flags & 1 != 0 {
        Endianness::Big
    } else {
        Endianness::Little
    };
    let (ver_bytes, mod_bytes) = if flags & 2 != 0 {
        let body = b.get(32..)?;
        let (v, rest) = read_go_inline_str(body)?;
        let (m, _) = read_go_inline_str(rest)?;
        (v.to_vec(), m.to_vec())
    } else {
        let segs = segments?;
        let vp = decode_ptr(b, 16, ptr_size, go_order)?;
        let mp = decode_ptr(b, 16 + ptr_size, ptr_size, go_order)?;
        let v = read_va_string::<H, R>(segs, order, input, ptr_size, vp)?;
        let m = read_va_string::<H, R>(segs, order, input, ptr_size, mp).unwrap_or_default();
        (v, m)
    };

    let go_version = String::from_utf8_lossy(&ver_bytes).into_owned();
    if !go_version.starts_with("go") {
        return None;
    }
    let trimmed_mod = if mod_bytes.len() >= 32 {
        mod_bytes
            .get(16..mod_bytes.len() - 16)
            .unwrap_or(&mod_bytes)
    } else {
        &mod_bytes
    };
    let text = String::from_utf8_lossy(trimmed_mod);
    Some(parse_modinfo(&go_version, &text))
}

fn parse_modinfo(go_version: &str, text: &str) -> GoBuildInfo {
    let mut main_path = None;
    let mut modules: Vec<GoModule> = Vec::new();
    let mut last_dep_idx: Option<usize> = None;

    for line in text.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.first().copied() {
            Some("path") => {
                if let Some(&p) = parts.get(1) {
                    if !p.is_empty() {
                        main_path = Some(p.to_owned());
                    }
                }
            }
            Some("mod") => {
                if let Some(&path) = parts.get(1) {
                    let version = parts
                        .get(2)
                        .copied()
                        .filter(|v| !v.is_empty() && *v != "(devel)")
                        .map(str::to_owned);
                    let sum = parts
                        .get(3)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    modules.push(GoModule {
                        path: path.to_owned(),
                        version,
                        sum,
                        main_program: true,
                        replaced_from: None,
                    });
                }
            }
            Some("dep") => {
                if let (Some(&path), Some(&raw_ver)) = (parts.get(1), parts.get(2)) {
                    let version =
                        (!raw_ver.is_empty() && raw_ver != "(devel)").then(|| raw_ver.to_owned());
                    let sum = parts
                        .get(3)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    last_dep_idx = Some(modules.len());
                    modules.push(GoModule {
                        path: path.to_owned(),
                        version,
                        sum,
                        main_program: false,
                        replaced_from: None,
                    });
                }
            }
            Some("=>") => {
                if let (Some(idx), Some(&new_path), Some(&new_ver)) =
                    (last_dep_idx, parts.get(1), parts.get(2))
                {
                    if let Some(m) = modules.get_mut(idx) {
                        let orig = format!("{}@{}", m.path, m.version.as_deref().unwrap_or(""));
                        m.replaced_from = Some(orig);
                        if !new_path.starts_with('.') && !new_path.starts_with('/') {
                            m.path = new_path.to_owned();
                            m.version = (!new_ver.is_empty() && new_ver != "(devel)")
                                .then(|| new_ver.to_owned());
                            m.sum = parts
                                .get(3)
                                .copied()
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned);
                        } else {
                            m.version = None;
                            m.sum = None;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    GoBuildInfo {
        go_version: go_version.to_owned(),
        main_path,
        modules,
    }
}
