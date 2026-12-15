// Design source: bongsu2/crates/bongsu-node-mini/src/{elf.rs,lang/binary.rs}
// at f6f9e6aa88d14c5b3fbbe4659a1d458e0d25fedd. Independent implementation.
#![forbid(unsafe_code)]
// Q-01: keep unchecked access and panic paths out of the file parser.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Read cargo-auditable metadata, Go buildinfo, and Java archives safely.
pub mod golang;
pub mod java;

use std::io::{Read, Seek};

pub use auditable_serde::DependencyKind;
use auditable_serde::Package;
use miniz_oxide::inflate::{decompress_to_vec_zlib_with_limit, TINFLStatus};
use object::elf;
use object::read::elf::{FileHeader, SectionHeader};
use object::read::{ReadCache, ReadRef};
use object::Endianness;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_SECTIONS: usize = 65_536;
const MAX_NAMES: u64 = 1024 * 1024;
const MAX_JSON: usize = 8 << 20;
// Allow zlib overhead even if the JSON does not compress at all.
const MAX_COMPRESSED: u64 = MAX_JSON as u64 + (64 << 10);
const DEP_NAME: &[u8] = b".dep-v0\0";

#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error("invalid ELF at byte {offset}: {reason}")]
    Elf { offset: u64, reason: &'static str },
    #[error("{resource} at byte {offset} exceeds the inspection limit")]
    Limit { offset: u64, resource: &'static str },
    #[error("invalid .dep-v0 at byte {offset}: {reason}")]
    Metadata { offset: u64, reason: &'static str },
}

/// Package indexes in dependency edges refer to this original array order.
#[derive(Debug, Deserialize, Serialize)]
pub struct RustMetadata {
    #[serde(default)]
    pub format: u32,
    pub packages: Vec<Package>,
}

/// ART-06. A valid ELF with no named audit section has unknown components.
/// Both build and runtime packages remain in the declared dependency graph.
pub fn rust_metadata(input: impl Read + Seek) -> Result<Option<RustMetadata>, ArtifactError> {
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
) -> Result<Option<RustMetadata>, ArtifactError> {
    let at_header = |reason| ArtifactError::Elf { offset: 0, reason };
    let header = H::parse(input).map_err(|_| at_header("invalid header"))?;
    // FileHeader::parse has already verified the ELF identification bytes.
    let order = if header.is_big_endian() {
        Endianness::Big
    } else {
        Endianness::Little
    };
    if header.e_version(order) != u32::from(elf::EV_CURRENT)
        || usize::from(header.e_ehsize(order)) != size_of::<H>()
    {
        return Err(at_header("invalid ELF version or header size"));
    }
    let offset = header.e_shoff(order).into();
    let at_table = |reason| ArtifactError::Elf { offset, reason };
    if offset == 0 {
        return if header.e_shnum(order) == 0 && header.e_shstrndx(order) == elf::SHN_UNDEF {
            Ok(None)
        } else {
            Err(at_header("missing section table"))
        };
    }
    let count = header
        .shnum(order, input)
        .map_err(|_| at_table("invalid section count"))?;
    if count > MAX_SECTIONS {
        return Err(ArtifactError::Limit {
            offset,
            resource: "section count",
        });
    }
    if count == 0 {
        return Err(at_table("empty section table"));
    }
    let headers = header
        .section_headers(order, input)
        .map_err(|_| at_table("invalid section table"))?;
    if header.e_shstrndx(order) == elf::SHN_UNDEF {
        return Ok(None);
    }
    let names_index = header
        .shstrndx(order, input)
        .map_err(|_| at_table("invalid name table index"))?;
    let names_header = headers
        .get(names_index as usize)
        .filter(|s| s.sh_type(order) == elf::SHT_STRTAB)
        .ok_or_else(|| at_table("missing section name table"))?;
    let names_offset = names_header.sh_offset(order).into();
    let names_len = names_header.sh_size(order).into();
    if names_len > MAX_NAMES {
        return Err(ArtifactError::Limit {
            offset: names_offset,
            resource: "section name table",
        });
    }
    let names = input
        .read_bytes_at(names_offset, names_len)
        .map_err(|_| ArtifactError::Elf {
            offset: names_offset,
            reason: "truncated section name table",
        })?;
    if names.first() != Some(&0) || names.last() != Some(&0) {
        return Err(ArtifactError::Elf {
            offset: names_offset,
            reason: "unterminated section name table",
        });
    }

    let mut section = None;
    for h in headers {
        let name = names
            .get(h.sh_name(order) as usize..)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| at_table("section name outside string table"))?;
        if name.starts_with(DEP_NAME) {
            if section.is_some() || h.sh_type(order) != elf::SHT_PROGBITS {
                return Err(at_table("ambiguous or invalid .dep-v0 section"));
            }
            section = Some(h);
        }
    }
    let Some(section) = section else {
        return Ok(None);
    };
    let offset = section.sh_offset(order).into();
    let size = section.sh_size(order).into();
    if size > MAX_COMPRESSED {
        return Err(ArtifactError::Limit {
            offset,
            resource: "compressed .dep-v0",
        });
    }
    let bytes = input
        .read_bytes_at(offset, size)
        .map_err(|_| ArtifactError::Elf {
            offset,
            reason: "truncated .dep-v0 section",
        })?;
    decode(bytes, offset).map(Some)
}

fn decode(bytes: &[u8], offset: u64) -> Result<RustMetadata, ArtifactError> {
    let invalid = |reason| ArtifactError::Metadata { offset, reason };
    let json = decompress_to_vec_zlib_with_limit(bytes, MAX_JSON).map_err(|e| {
        if e.status == TINFLStatus::HasMoreOutput {
            ArtifactError::Limit {
                offset,
                resource: "inflated .dep-v0",
            }
        } else {
            invalid("damaged zlib stream")
        }
    })?;
    let metadata: RustMetadata = serde_json::from_slice(&json)
        .map_err(|_| invalid("invalid audit JSON or package fields"))?;
    drop(json);
    validate(&metadata, offset)?;
    Ok(metadata)
}

// Validate edges before using them. Iterative removal of nodes with no incoming
// edges takes linear time and stack space independent of dependency depth.
fn validate(metadata: &RustMetadata, offset: u64) -> Result<(), ArtifactError> {
    let invalid = |reason| ArtifactError::Metadata { offset, reason };
    if metadata.format != 0 {
        return Err(invalid("unsupported audit format"));
    }
    let packages = &metadata.packages;
    if packages.is_empty() || packages.iter().filter(|p| p.root).count() > 1 {
        return Err(invalid("empty inventory or multiple roots"));
    }
    let mut nodes: Vec<_> = packages.iter().map(|p| (0usize, p)).collect();
    let bad_edge = || invalid("dependency index out of range");
    for pkg in packages {
        if pkg.name.is_empty() {
            return Err(invalid("empty package name"));
        }
        for dep in &pkg.dependencies {
            nodes.get_mut(*dep).ok_or_else(bad_edge)?.0 += 1;
        }
    }
    let mut ready: Vec<_> = nodes
        .iter()
        .filter_map(|&(n, p)| (n == 0).then_some(p))
        .collect();
    let mut visited = 0;
    while let Some(package) = ready.pop() {
        visited += 1;
        for dep in &package.dependencies {
            let (incoming, dependency) = nodes.get_mut(*dep).ok_or_else(bad_edge)?;
            *incoming -= 1;
            if *incoming == 0 {
                ready.push(*dependency);
            }
        }
    }
    if visited != packages.len() {
        return Err(invalid("cyclic dependencies"));
    }
    Ok(())
}
