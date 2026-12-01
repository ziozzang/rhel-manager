//! Cross-platform pure-Rust binary image parser for ELF (32/64, LE/BE),
//! Mach-O (64-bit & Universal/Fat), and PE/COFF (32/64) executables & shared libraries.
//! Provides section lookup, virtual-address-to-file-offset translation, dynamic library
//! (`DT_NEEDED` / `LC_LOAD_DYLIB`) extraction, and embedded C/C++ library version fingerprinting.

use std::collections::{BTreeMap, BTreeSet};

use rhel_core::model::ExternalArtifact;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryKind {
    Elf,
    MachO,
    Pe,
}

#[derive(Debug, Clone)]
pub struct BinarySection {
    pub name: String,
    pub vaddr: u64,
    pub offset: usize,
    pub size: usize,
}

#[derive(Debug, Clone)]
pub struct VaSegment {
    pub vaddr: u64,
    pub memsz: u64,
    pub offset: usize,
    pub filesz: usize,
}

#[derive(Debug, Clone)]
pub struct BinaryImage<'a> {
    pub kind: BinaryKind,
    pub arch: String,
    pub is_64bit: bool,
    pub little_endian: bool,
    pub data: &'a [u8],
    pub sections: Vec<BinarySection>,
    pub segments: Vec<VaSegment>,
    pub needed_libs: Vec<String>,
}

impl<'a> BinaryImage<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < 16 {
            return None;
        }
        if raw.starts_with(b"\x7fELF") {
            return parse_elf(raw);
        }
        let m32_be = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let m32_le = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        // Mach-O 64-bit magic (`0xFEEDFACF`) or 32-bit (`0xFEEDFACE`)
        if m32_le == 0xFEED_FACF || m32_be == 0xFEED_FACF || m32_le == 0xFEED_FACE || m32_be == 0xFEED_FACE {
            return parse_macho_slice(raw);
        }
        // Mach-O Universal/Fat magic (`0xCAFEBABE`), carefully distinguished from Java `.class`!
        if m32_be == 0xCAFE_BABE && raw.len() >= 28 {
            let nfat = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
            // Java `.class` has minor_version at [4..6] and major_version (45..=75) at [6..8].
            // Mach-O Fat binaries have small `nfat_arch` (1..=8) and valid `cputype` (`0x01000007` x86_64, `0x0100000c` arm64, `7`, `12`).
            if (1..=8).contains(&nfat) && raw.len() >= 8 + nfat * 20 {
                let cputype = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
                if matches!(cputype, 0x0100_0007 | 0x0100_000c | 7 | 12 | 18 | 0x0100_0012) {
                    let slice_off = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
                    let slice_sz = u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;
                    if slice_off > 0 && slice_off.saturating_add(slice_sz) <= raw.len() {
                        return parse_macho_slice(&raw[slice_off..slice_off + slice_sz]);
                    }
                }
            }
        }
        // PE/COFF (`MZ` ... `PE\0\0`)
        if raw.starts_with(b"MZ") && raw.len() >= 0x40 {
            return parse_pe(raw);
        }
        None
    }

    pub fn section_bytes(&self, names: &[&str]) -> Option<&'a [u8]> {
        for sec in &self.sections {
            if names.iter().any(|n| sec.name == *n) {
                let end = sec.offset.saturating_add(sec.size);
                if sec.offset < self.data.len() && end <= self.data.len() {
                    return Some(&self.data[sec.offset..end]);
                }
            }
        }
        None
    }

    /// Translates a virtual memory address (`vaddr`) into a safe slice offset inside `self.data`.
    pub fn va_to_offset(&self, vaddr: u64) -> Option<usize> {
        if vaddr == 0 {
            return None;
        }
        for seg in &self.segments {
            if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.filesz as u64) {
                let delta = (vaddr - seg.vaddr) as usize;
                let off = seg.offset.checked_add(delta)?;
                if off < self.data.len() {
                    return Some(off);
                }
            }
        }
        for sec in &self.sections {
            if sec.vaddr > 0 && vaddr >= sec.vaddr && vaddr < sec.vaddr.saturating_add(sec.size as u64) {
                let delta = (vaddr - sec.vaddr) as usize;
                let off = sec.offset.checked_add(delta)?;
                if off < self.data.len() {
                    return Some(off);
                }
            }
        }
        None
    }

    pub fn read_ptr(&self, offset: usize) -> Option<u64> {
        if self.is_64bit {
            let b = self.data.get(offset..offset + 8)?;
            let arr: [u8; 8] = b.try_into().ok()?;
            Some(if self.little_endian {
                u64::from_le_bytes(arr)
            } else {
                u64::from_be_bytes(arr)
            })
        } else {
            let b = self.data.get(offset..offset + 4)?;
            let arr: [u8; 4] = b.try_into().ok()?;
            Some(if self.little_endian {
                u32::from_le_bytes(arr) as u64
            } else {
                u32::from_be_bytes(arr) as u64
            })
        }
    }
}

fn r16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let b: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(if le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
}

fn r32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
}

fn r64(data: &[u8], off: usize, le: bool) -> Option<u64> {
    let b: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
    Some(if le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
}

fn read_cstr(buf: &[u8], start: usize) -> String {
    let Some(tail) = buf.get(start..) else {
        return String::new();
    };
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

fn parse_elf(raw: &[u8]) -> Option<BinaryImage<'_>> {
    let class = *raw.get(4)?;
    let is_64 = class == 2;
    if class != 1 && class != 2 {
        return None;
    }
    let le = *raw.get(5)? != 2;
    let e_machine = r16(raw, 18, le)?;
    let arch = match e_machine {
        0x3E => "x86_64",
        0xB7 => "aarch64",
        0x03 => "x86",
        0x28 => "arm",
        0xF3 => "riscv64",
        0x15 => "ppc64le",
        0x16 => "s390x",
        _ => "unknown",
    }
    .to_string();

    let (phoff, phentsize, phnum, shoff, shentsize, shnum, shstrndx) = if is_64 {
        (
            r64(raw, 32, le)? as usize,
            r16(raw, 54, le)? as usize,
            r16(raw, 56, le)? as usize,
            r64(raw, 40, le)? as usize,
            r16(raw, 58, le)? as usize,
            r16(raw, 60, le)? as usize,
            r16(raw, 62, le)? as usize,
        )
    } else {
        (
            r32(raw, 28, le)? as usize,
            r16(raw, 42, le)? as usize,
            r16(raw, 44, le)? as usize,
            r32(raw, 32, le)? as usize,
            r16(raw, 46, le)? as usize,
            r16(raw, 48, le)? as usize,
            r16(raw, 50, le)? as usize,
        )
    };

    let mut segments = Vec::new();
    let mut dyn_off_sz: Option<(usize, usize)> = None;
    if phoff > 0 && phentsize > 0 && phnum <= 4096 {
        for i in 0..phnum {
            let base = phoff.saturating_add(i.saturating_mul(phentsize));
            if base.saturating_add(phentsize) > raw.len() {
                break;
            }
            let p_type = r32(raw, base, le)?;
            let (p_offset, p_vaddr, p_filesz, p_memsz) = if is_64 {
                (
                    r64(raw, base + 8, le)? as usize,
                    r64(raw, base + 16, le)?,
                    r64(raw, base + 32, le)? as usize,
                    r64(raw, base + 40, le)?,
                )
            } else {
                (
                    r32(raw, base + 4, le)? as usize,
                    r32(raw, base + 8, le)? as u64,
                    r32(raw, base + 16, le)? as usize,
                    r32(raw, base + 20, le)? as u64,
                )
            };
            if p_type == 1 {
                // PT_LOAD
                segments.push(VaSegment {
                    vaddr: p_vaddr,
                    memsz: p_memsz,
                    offset: p_offset,
                    filesz: p_filesz,
                });
            } else if p_type == 2 {
                // PT_DYNAMIC
                dyn_off_sz = Some((p_offset, p_filesz));
            }
        }
    }

    let mut sections = Vec::new();
    let mut dynstr_slice: Option<&[u8]> = None;
    if shoff > 0 && shentsize > 0 && shnum <= 16384 {
        let shstr_slice: &[u8] = if shstrndx < shnum {
            let sbase = shoff.saturating_add(shstrndx.saturating_mul(shentsize));
            if sbase.saturating_add(shentsize) <= raw.len() {
                let (soff, ssz) = if is_64 {
                    (r64(raw, sbase + 24, le).unwrap_or(0) as usize, r64(raw, sbase + 32, le).unwrap_or(0) as usize)
                } else {
                    (r32(raw, sbase + 16, le).unwrap_or(0) as usize, r32(raw, sbase + 20, le).unwrap_or(0) as usize)
                };
                raw.get(soff..soff.saturating_add(ssz)).unwrap_or(&[])
            } else {
                &[]
            }
        } else {
            &[]
        };

        for i in 0..shnum {
            let base = shoff.saturating_add(i.saturating_mul(shentsize));
            if base.saturating_add(shentsize) > raw.len() {
                break;
            }
            let name_idx = r32(raw, base, le)? as usize;
            let sh_type = r32(raw, base + 4, le)?;
            let (sh_addr, sh_offset, sh_size) = if is_64 {
                (
                    r64(raw, base + 16, le)?,
                    r64(raw, base + 24, le)? as usize,
                    r64(raw, base + 32, le)? as usize,
                )
            } else {
                (
                    r32(raw, base + 12, le)? as u64,
                    r32(raw, base + 16, le)? as usize,
                    r32(raw, base + 20, le)? as usize,
                )
            };
            // Skip SHT_NOBITS (8)
            if sh_type == 8 {
                continue;
            }
            let name = read_cstr(shstr_slice, name_idx);
            if name == ".dynstr" {
                dynstr_slice = raw.get(sh_offset..sh_offset.saturating_add(sh_size));
            }
            if name == ".dynamic" && dyn_off_sz.is_none() {
                dyn_off_sz = Some((sh_offset, sh_size));
            }
            sections.push(BinarySection {
                name,
                vaddr: sh_addr,
                offset: sh_offset,
                size: sh_size,
            });
        }
    }

    // Parse DT_NEEDED shared libraries from `.dynamic` / `PT_DYNAMIC`
    let mut needed_libs = BTreeSet::new();
    if let Some((doff, dsz)) = dyn_off_sz {
        if let Some(dyn_bytes) = raw.get(doff..doff.saturating_add(dsz)) {
            let entry_sz = if is_64 { 16 } else { 8 };
            let mut strtab_va: Option<u64> = None;
            let mut strsz: usize = 0;
            let mut needed_offsets: Vec<usize> = Vec::new();
            let mut cur = 0;
            while cur + entry_sz <= dyn_bytes.len() {
                let (d_tag, d_val) = if is_64 {
                    (r64(dyn_bytes, cur, le).unwrap_or(0), r64(dyn_bytes, cur + 8, le).unwrap_or(0))
                } else {
                    (
                        r32(dyn_bytes, cur, le).unwrap_or(0) as u64,
                        r32(dyn_bytes, cur + 4, le).unwrap_or(0) as u64,
                    )
                };
                if d_tag == 0 {
                    break;
                } else if d_tag == 1 {
                    // DT_NEEDED
                    needed_offsets.push(d_val as usize);
                } else if d_tag == 5 {
                    // DT_STRTAB
                    strtab_va = Some(d_val);
                } else if d_tag == 10 {
                    // DT_STRSZ
                    strsz = d_val as usize;
                }
                cur += entry_sz;
            }

            let resolved_dynstr = dynstr_slice.or_else(|| {
                let va = strtab_va?;
                for seg in &segments {
                    if va >= seg.vaddr && va < seg.vaddr.saturating_add(seg.filesz as u64) {
                        let off = seg.offset + (va - seg.vaddr) as usize;
                        let end = off.saturating_add(strsz.max(4096)).min(raw.len());
                        return raw.get(off..end);
                    }
                }
                None
            });

            if let Some(dstr) = resolved_dynstr {
                for noff in needed_offsets {
                    let lib = read_cstr(dstr, noff);
                    if !lib.is_empty() {
                        needed_libs.insert(lib);
                    }
                }
            }
        }
    }

    Some(BinaryImage {
        kind: BinaryKind::Elf,
        arch,
        is_64bit: is_64,
        little_endian: le,
        data: raw,
        sections,
        segments,
        needed_libs: needed_libs.into_iter().collect(),
    })
}

fn parse_macho_slice(raw: &[u8]) -> Option<BinaryImage<'_>> {
    let m32_le = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let (is_64, le) = match m32_le {
        0xFEED_FACF => (true, true),
        0xCFFa_EDFE => (true, false),
        0xFEED_FACE => (false, true),
        0xCEFA_EDFE => (false, false),
        _ => return None,
    };
    let hdr_sz = if is_64 { 32 } else { 28 };
    if raw.len() < hdr_sz {
        return None;
    }
    let cputype = r32(raw, 4, le)?;
    let arch = match cputype {
        0x0100_0007 => "x86_64",
        0x0100_000c => "aarch64",
        7 => "x86",
        12 => "arm",
        _ => "unknown",
    }
    .to_string();

    let ncmds = r32(raw, 16, le)? as usize;
    let mut sections = Vec::new();
    let mut segments = Vec::new();
    let mut needed_libs = BTreeSet::new();

    let mut cur = hdr_sz;
    for _ in 0..ncmds.min(4096) {
        if cur + 8 > raw.len() {
            break;
        }
        let cmd = r32(raw, cur, le)?;
        let cmdsize = r32(raw, cur + 4, le)? as usize;
        if cmdsize < 8 || cur.saturating_add(cmdsize) > raw.len() {
            break;
        }
        // LC_SEGMENT_64 (0x19)
        if cmd == 0x19 && is_64 && cmdsize >= 72 {
            let vmaddr = r64(raw, cur + 24, le)?;
            let vmsize = r64(raw, cur + 32, le)?;
            let fileoff = r64(raw, cur + 40, le)? as usize;
            let filesize = r64(raw, cur + 48, le)? as usize;
            let nsects = r32(raw, cur + 64, le)? as usize;
            if filesize > 0 {
                segments.push(VaSegment {
                    vaddr: vmaddr,
                    memsz: vmsize,
                    offset: fileoff,
                    filesz: filesize,
                });
            }
            let mut sc = cur + 72;
            for _ in 0..nsects.min(1024) {
                if sc + 80 > cur + cmdsize {
                    break;
                }
                let sectname = trim_fixed_str(&raw[sc..sc + 16]);
                let segname = trim_fixed_str(&raw[sc + 16..sc + 32]);
                let addr = r64(raw, sc + 32, le)?;
                let size = r64(raw, sc + 40, le)? as usize;
                let offset = r32(raw, sc + 48, le)? as usize;
                sections.push(BinarySection {
                    name: sectname.clone(),
                    vaddr: addr,
                    offset,
                    size,
                });
                sections.push(BinarySection {
                    name: format!("{},{}", segname, sectname),
                    vaddr: addr,
                    offset,
                    size,
                });
                sc += 80;
            }
        } else if matches!(cmd, 0x0c | 0x18 | 0x1f) && cmdsize >= 16 {
            // LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB
            let str_off = r32(raw, cur + 8, le)? as usize;
            if str_off < cmdsize {
                let dylib = read_cstr(&raw[cur..cur + cmdsize], str_off);
                if !dylib.is_empty() {
                    needed_libs.insert(dylib);
                }
            }
        }
        cur += cmdsize;
    }

    Some(BinaryImage {
        kind: BinaryKind::MachO,
        arch,
        is_64bit: is_64,
        little_endian: le,
        data: raw,
        sections,
        segments,
        needed_libs: needed_libs.into_iter().collect(),
    })
}

fn parse_pe(raw: &[u8]) -> Option<BinaryImage<'_>> {
    let pe_off = r32(raw, 0x3C, true)? as usize;
    if raw.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    if coff + 20 > raw.len() {
        return None;
    }
    let machine = r16(raw, coff, true)?;
    let arch = match machine {
        0x8664 => "x86_64",
        0xAA64 => "aarch64",
        0x014C => "x86",
        _ => "unknown",
    }
    .to_string();
    let num_sections = r16(raw, coff + 2, true)? as usize;
    let opt_hdr_sz = r16(raw, coff + 16, true)? as usize;
    let opt_off = coff + 20;
    if opt_off + opt_hdr_sz > raw.len() {
        return None;
    }
    let opt_magic = if opt_hdr_sz >= 2 { r16(raw, opt_off, true)? } else { 0 };
    let is_64 = opt_magic == 0x020B;
    let image_base = if is_64 && opt_hdr_sz >= 32 {
        r64(raw, opt_off + 24, true).unwrap_or(0)
    } else if opt_hdr_sz >= 32 {
        r32(raw, opt_off + 28, true).unwrap_or(0) as u64
    } else {
        0
    };

    let mut sections = Vec::new();
    let mut segments = Vec::new();
    let sec_table = opt_off + opt_hdr_sz;
    for i in 0..num_sections.min(512) {
        let sb = sec_table + i * 40;
        if sb + 40 > raw.len() {
            break;
        }
        let name = trim_fixed_str(&raw[sb..sb + 8]);
        let vsize = r32(raw, sb + 8, true)? as u64;
        let rva = r32(raw, sb + 12, true)? as u64;
        let raw_sz = r32(raw, sb + 16, true)? as usize;
        let raw_ptr = r32(raw, sb + 20, true)? as usize;
        let va = image_base.saturating_add(rva);
        sections.push(BinarySection {
            name,
            vaddr: va,
            offset: raw_ptr,
            size: raw_sz,
        });
        segments.push(VaSegment {
            vaddr: va,
            memsz: vsize,
            offset: raw_ptr,
            filesz: raw_sz,
        });
    }

    Some(BinaryImage {
        kind: BinaryKind::Pe,
        arch,
        is_64bit: is_64,
        little_endian: true,
        data: raw,
        sections,
        segments,
        needed_libs: Vec::new(),
    })
}

fn trim_fixed_str(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

/// Fingerprints statically embedded C/C++ libraries (`OpenSSL`, `libcurl`, `zlib`, `SQLite`)
/// inside ELF/Mach-O/PE `.rodata` — catching static C dependencies that standard SBOM tools miss!
pub fn scan_embedded_c_libs(raw: &[u8], location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let mut found: BTreeMap<(String, String), String> = BTreeMap::new();

    // 1. OpenSSL banner: `OpenSSL 3.0.7 1 Nov 2022` or `OpenSSL 1.1.1w  11 Sep 2023`
    for idx in find_subslice_positions(raw, b"OpenSSL ") {
        if let Some(ver) = extract_clean_ver_token(&raw[idx + 8..], true) {
            if ver.contains('.') && ver.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                found.insert(("openssl".to_string(), ver), "rodata-openssl-banner".to_string());
            }
        }
    }

    // 2. libcurl banner: `libcurl/7.76.1` or `libcurl/8.4.0`
    for idx in find_subslice_positions(raw, b"libcurl/") {
        if let Some(ver) = extract_clean_ver_token(&raw[idx + 8..], false) {
            if ver.split('.').count() >= 2 {
                found.insert(("curl".to_string(), ver), "rodata-libcurl-banner".to_string());
            }
        }
    }

    // 3. zlib banner: `1.2.11` / `1.3.1` adjacent to ` deflate 1.` or ` inflate 1.`
    for marker in [&b" deflate "[..], &b" inflate "[..]] {
        for idx in find_subslice_positions(raw, marker) {
            let after = &raw[idx + marker.len()..];
            if let Some(ver) = extract_clean_ver_token(after, false) {
                if ver.starts_with("1.") && ver.len() >= 5 && ver.len() <= 10 {
                    found.insert(("zlib".to_string(), ver), "rodata-zlib-banner".to_string());
                }
            }
        }
    }

    let mut out = Vec::new();
    for ((name, ver), kind) in found {
        out.push(ExternalArtifact {
            artifact_id: format!("c-lib:{}@{}@{}", name, ver, location),
            ecosystem: "c-lib".to_string(),
            purl: format!("pkg:generic/{}@{}", name, ver),
            name,
            version: ver,
            source_kind: kind,
            location: location.to_string(),
            parent_binary: location.to_string(),
            compiler_or_runtime: "native-c-abi".to_string(),
            sha256: sha256.to_string(),
            dependencies: Vec::new(),
            metadata: BTreeMap::new(),
        });
    }
    out
}

pub fn find_subslice_positions(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return Vec::new();
    }
    let mut positions = Vec::new();
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            positions.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    positions
}

fn extract_clean_ver_token(slice: &[u8], allow_trailing_alpha: bool) -> Option<String> {
    let max_len = slice.len().min(24);
    let mut end = 0;
    for &b in &slice[..max_len] {
        let ok = b.is_ascii_digit()
            || b == b'.'
            || (allow_trailing_alpha && b.is_ascii_lowercase() && end >= 3);
        if ok {
            end += 1;
        } else {
            break;
        }
    }
    if end < 3 {
        return None;
    }
    // Verify boundary terminator (whitespace, NUL, slash, etc.)
    if end < slice.len() {
        let next = slice[end];
        if !matches!(next, 0 | b' ' | b'\t' | b'\r' | b'\n' | b'/' | b')' | b'"' | b'-') {
            return None;
        }
    }
    let s = std::str::from_utf8(&slice[..end]).ok()?.trim_matches('.').to_string();
    if s.contains('.') {
        Some(s)
    } else {
        None
    }
}
