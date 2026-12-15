// Bounded pure-Rust JAR/WAR central-directory reader (ART-02/03/04).
use std::io::{Read, Seek, SeekFrom};

use miniz_oxide::inflate::decompress_to_vec_with_limit;
use serde::Serialize;

use crate::ArtifactError;

const MAX_TAIL: u64 = 65_557;
const MAX_CD_BYTES: usize = 64 << 20;
const MAX_ENTRIES: usize = 100_000;
const MAX_ENTRY_BYTES: u64 = 16 << 20;
const MAX_TOTAL_DECOMPRESSED: u64 = 128 << 20;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MavenCoord {
    pub group_id: Option<String>,
    pub artifact_id: String,
    pub version: String,
    pub archive_path: String,
    pub evidence: String,
    pub parent_index: Option<usize>,
}

#[derive(Debug, Default)]
pub struct JavaArchive {
    pub coords: Vec<MavenCoord>,
    pub depth_truncated: bool,
}

trait ZipSource {
    fn len(&self) -> u64;
    fn read_at(&mut self, offset: u64, size: usize) -> Result<Vec<u8>, ArtifactError>;
    fn borrow_slice(&self, _offset: u64, _size: usize) -> Option<&[u8]> {
        None
    }
}

struct ReaderSource<R> {
    reader: R,
    len: u64,
}

impl<R: Read + Seek> ZipSource for ReaderSource<R> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, size: usize) -> Result<Vec<u8>, ArtifactError> {
        self.reader
            .seek(SeekFrom::Start(offset))
            .map_err(|_| ArtifactError::Metadata {
                offset,
                reason: "unable to seek archive",
            })?;
        let mut buf = vec![0u8; size];
        self.reader
            .read_exact(&mut buf)
            .map_err(|_| ArtifactError::Metadata {
                offset,
                reason: "truncated archive entry",
            })?;
        Ok(buf)
    }
}

impl ZipSource for &[u8] {
    fn len(&self) -> u64 {
        <[u8]>::len(self) as u64
    }

    fn read_at(&mut self, offset: u64, size: usize) -> Result<Vec<u8>, ArtifactError> {
        let start = usize::try_from(offset).map_err(|_| ArtifactError::Limit {
            offset,
            resource: "archive offset",
        })?;
        let end = start.checked_add(size).ok_or(ArtifactError::Limit {
            offset,
            resource: "archive slice",
        })?;
        self.get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or(ArtifactError::Metadata {
                offset,
                reason: "truncated archive slice",
            })
    }

    fn borrow_slice(&self, offset: u64, size: usize) -> Option<&[u8]> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(size)?;
        self.get(start..end)
    }
}

fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    let arr: [u8; 2] = b.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    let arr: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

struct ZipEntry {
    name: String,
    method: u16,
    csize: u64,
    usize_: u64,
    local_header_offset: u64,
}

fn parse_central_directory(src: &mut dyn ZipSource) -> Result<Vec<ZipEntry>, ArtifactError> {
    let total_len = src.len();
    if total_len < 22 {
        return Err(ArtifactError::Metadata {
            offset: 0,
            reason: "not a zip archive",
        });
    }
    let tail_len = total_len.min(MAX_TAIL) as usize;
    let tail_off = total_len - tail_len as u64;
    let tail = src.read_at(tail_off, tail_len)?;

    let mut eocd = None;
    let mut i = tail.len().saturating_sub(22);
    loop {
        if u32_le(&tail, i) == Some(0x0605_4b50) {
            eocd = Some(i);
            break;
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    let eocd = eocd.ok_or(ArtifactError::Metadata {
        offset: tail_off,
        reason: "missing zip EOCD",
    })?;

    let count = usize::from(u16_le(&tail, eocd + 10).unwrap_or(0));
    let cd_size = usize::try_from(u32_le(&tail, eocd + 12).unwrap_or(0)).unwrap_or(usize::MAX);
    let cd_off = u64::from(u32_le(&tail, eocd + 16).unwrap_or(0));
    if count > MAX_ENTRIES || cd_size > MAX_CD_BYTES {
        return Err(ArtifactError::Limit {
            offset: cd_off,
            resource: "zip central directory",
        });
    }

    let cd = src.read_at(cd_off, cd_size)?;
    let mut out = Vec::with_capacity(count);
    let mut off = 0usize;
    while off + 46 <= cd.len() && u32_le(&cd, off) == Some(0x0201_4b50) {
        let method = u16_le(&cd, off + 10).unwrap_or(0);
        let csize = u64::from(u32_le(&cd, off + 20).unwrap_or(0));
        let usize_ = u64::from(u32_le(&cd, off + 24).unwrap_or(0));
        let nlen = usize::from(u16_le(&cd, off + 28).unwrap_or(0));
        let xlen = usize::from(u16_le(&cd, off + 30).unwrap_or(0));
        let clen = usize::from(u16_le(&cd, off + 32).unwrap_or(0));
        let local = u64::from(u32_le(&cd, off + 42).unwrap_or(0));
        let name_slice = cd
            .get(off + 46..off + 46 + nlen)
            .ok_or(ArtifactError::Metadata {
                offset: cd_off + off as u64,
                reason: "truncated zip entry name",
            })?;
        let name = String::from_utf8_lossy(name_slice).into_owned();
        if !name.contains("..") {
            out.push(ZipEntry {
                name,
                method,
                csize,
                usize_,
                local_header_offset: local,
            });
        }
        off = off
            .saturating_add(46)
            .saturating_add(nlen)
            .saturating_add(xlen)
            .saturating_add(clen);
    }
    Ok(out)
}

fn read_zip_entry(
    src: &mut dyn ZipSource,
    e: &ZipEntry,
    budget: &mut u64,
) -> Result<Option<Vec<u8>>, ArtifactError> {
    if e.usize_ > MAX_ENTRY_BYTES || e.csize > MAX_ENTRY_BYTES {
        return Ok(None);
    }
    let Some(next_budget) = budget.checked_sub(e.usize_.max(1)) else {
        return Err(ArtifactError::Limit {
            offset: e.local_header_offset,
            resource: "cumulative archive decompression",
        });
    };
    *budget = next_budget;

    let lh = src.read_at(e.local_header_offset, 30)?;
    if u32_le(&lh, 0) != Some(0x0403_4b50) {
        return Err(ArtifactError::Metadata {
            offset: e.local_header_offset,
            reason: "invalid local zip header",
        });
    }
    let fn_len = u64::from(u16_le(&lh, 26).unwrap_or(0));
    let ex_len = u64::from(u16_le(&lh, 28).unwrap_or(0));
    let data_off = e.local_header_offset + 30 + fn_len + ex_len;
    let csize = usize::try_from(e.csize).map_err(|_| ArtifactError::Limit {
        offset: data_off,
        resource: "compressed entry size",
    })?;
    match e.method {
        0 => {
            if let Some(s) = src.borrow_slice(data_off, csize) {
                Ok(Some(s.to_vec()))
            } else {
                Ok(Some(src.read_at(data_off, csize)?))
            }
        }
        8 => {
            let max_out = usize::try_from(MAX_ENTRY_BYTES).unwrap_or(16 << 20);
            let out = if let Some(s) = src.borrow_slice(data_off, csize) {
                decompress_to_vec_with_limit(s, max_out)
            } else {
                let raw = src.read_at(data_off, csize)?;
                decompress_to_vec_with_limit(&raw, max_out)
            };
            match out {
                Ok(v) => Ok(Some(v)),
                Err(_) => Ok(None),
            }
        }
        _ => Ok(None),
    }
}

fn parse_pom_properties(bytes: &[u8]) -> Option<(String, String, String)> {
    let text = String::from_utf8_lossy(bytes);
    let (mut group, mut artifact, mut version) = (None, None, None);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "groupId" => group = Some(v.trim().to_owned()),
                "artifactId" => artifact = Some(v.trim().to_owned()),
                "version" => version = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }
    Some((group?, artifact?, version?))
}

fn parse_manifest(bytes: &[u8]) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(bytes);
    let (mut title, mut version) = (None, None);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.trim() {
                "Implementation-Title" | "Bundle-SymbolicName" | "Automatic-Module-Name"
                    if title.is_none() =>
                {
                    title = Some(val.split(';').next().unwrap_or(val).trim().to_owned());
                }
                "Implementation-Version" | "Bundle-Version" if version.is_none() => {
                    version = Some(val.to_owned());
                }
                _ => {}
            }
        }
    }
    Some((title?, version?))
}

/// Inspect a JAR/WAR/EAR archive and nested archives up to `max_depth` (typically 3).
pub fn java_archive(
    mut input: impl Read + Seek,
    display_path: &str,
    max_depth: usize,
) -> Result<JavaArchive, ArtifactError> {
    let len = input
        .seek(SeekFrom::End(0))
        .map_err(|_| ArtifactError::Metadata {
            offset: 0,
            reason: "unable to determine archive size",
        })?;
    let mut src = ReaderSource { reader: input, len };
    let mut out = JavaArchive::default();
    let mut budget = MAX_TOTAL_DECOMPRESSED;
    scan_level(
        &mut src,
        display_path,
        None,
        1,
        max_depth,
        &mut budget,
        &mut out,
    )?;
    Ok(out)
}

fn scan_level(
    src: &mut dyn ZipSource,
    display_path: &str,
    parent_index: Option<usize>,
    depth: usize,
    max_depth: usize,
    budget: &mut u64,
    out: &mut JavaArchive,
) -> Result<(), ArtifactError> {
    let entries = parse_central_directory(src)?;
    let mut level_coords: Vec<usize> = Vec::new();
    let mut manifest_bytes = None;
    let mut nested_entries: Vec<ZipEntry> = Vec::new();

    for e in entries {
        if e.name.ends_with("/pom.properties") && e.name.starts_with("META-INF/maven/") {
            if let Some(data) = read_zip_entry(src, &e, budget)? {
                if let Some((group, artifact, version)) = parse_pom_properties(&data) {
                    let idx = out.coords.len();
                    out.coords.push(MavenCoord {
                        group_id: Some(group),
                        artifact_id: artifact,
                        version,
                        archive_path: display_path.to_owned(),
                        evidence: format!("{display_path}!/{}", e.name),
                        parent_index,
                    });
                    level_coords.push(idx);
                }
            }
        } else if e.name == "META-INF/MANIFEST.MF" {
            manifest_bytes = read_zip_entry(src, &e, budget)?;
        } else if e.name.ends_with(".jar") || e.name.ends_with(".war") {
            nested_entries.push(e);
        }
    }

    if level_coords.is_empty() {
        if let Some(mb) = manifest_bytes {
            if let Some((title, version)) = parse_manifest(&mb) {
                let idx = out.coords.len();
                out.coords.push(MavenCoord {
                    group_id: None,
                    artifact_id: title,
                    version,
                    archive_path: display_path.to_owned(),
                    evidence: format!("{display_path}!/META-INF/MANIFEST.MF"),
                    parent_index,
                });
                level_coords.push(idx);
            }
        }
    }

    let this_parent = level_coords.first().copied().or(parent_index);
    for ne in nested_entries {
        if depth >= max_depth {
            out.depth_truncated = true;
            continue;
        }
        if let Some(nested_bytes) = read_zip_entry(src, &ne, budget)? {
            let nested_path = format!("{display_path}!/{}", ne.name);
            let mut slice = nested_bytes.as_slice();
            let _ = scan_level(
                &mut slice,
                &nested_path,
                this_parent,
                depth + 1,
                max_depth,
                budget,
                out,
            );
        }
    }

    Ok(())
}
