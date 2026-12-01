// Reference case: bongsu2/crates/bongsu-node-mini/src/bench_tests.rs
// (cargo_auditable_in_shared_library_is_read), f6f9e6aa88d14c5b3fbbe4659a1d458e0d25fedd.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use miniz_oxide::deflate::compress_to_vec_zlib;
use object::write::Object;
use object::{Architecture, BinaryFormat, Endianness, SectionKind};
use rhel_artifact::{rust_metadata, ArtifactError};
use std::error::Error;
use std::io::{Cursor, Read, Seek};

const JSON: &[u8] = br#"{"packages":[{"name":"app","source":"local","version":"1.0.0","dependencies":[1],"root":true},{"name":"tool","source":"registry","version":"0.1.2","kind":"build"}]}"#;

fn elf(
    arch: Architecture,
    endian: Endianness,
    sections: &[(&[u8], &[u8])],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut file = Object::new(BinaryFormat::Elf, arch, endian);
    for &(name, data) in sections {
        let section = file.add_section(Vec::new(), name.to_vec(), SectionKind::ReadOnlyData);
        file.append_section_data(section, data, 1);
    }
    Ok(file.write()?)
}

fn with_payload(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    elf(
        Architecture::X86_64,
        Endianness::Little,
        &[(b".dep-v0", bytes)],
    )
}

// ART-06: compare both classes and byte orders, preserving build-only packages and edges.
#[test]
fn package_identity_build_scope_and_graph() -> Result<(), Box<dyn Error>> {
    let compressed = compress_to_vec_zlib(JSON, 1);
    for (arch, order) in [
        (Architecture::X86_64, Endianness::Little),
        (Architecture::I386, Endianness::Little),
        (Architecture::PowerPc, Endianness::Big),
        (Architecture::PowerPc64, Endianness::Big),
    ] {
        let bytes = elf(arch, order, &[(b".dep-v0", &compressed)])?;
        let data = rust_metadata(Cursor::new(bytes))?.ok_or("missing metadata")?;
        let [root, tool] = data.packages.as_slice() else {
            return Err("expected two packages".into());
        };
        assert!(root.root);
        assert_eq!(root.dependencies, [1]);
        assert_eq!(
            (&*tool.name, tool.version.to_string()),
            ("tool", "0.1.2".to_string())
        );
        assert_eq!(tool.kind, auditable_serde::DependencyKind::Build);
    }
    Ok(())
}

// ART-06: crate names in strings are not evidence of embedded audit metadata.
#[test]
fn absent_metadata_is_unknown() -> Result<(), Box<dyn Error>> {
    let bytes = elf(
        Architecture::X86_64,
        Endianness::Little,
        &[(b".rodata", JSON)],
    )?;
    assert!(rust_metadata(Cursor::new(bytes))?.is_none());
    Ok(())
}

// ART-06, Q-02: invalid input is distinct from absent metadata.
#[test]
fn truncated_ambiguous_or_damaged_metadata_is_an_error() -> Result<(), Box<dyn Error>> {
    let good = compress_to_vec_zlib(JSON, 1);
    let bytes = with_payload(&good)?;
    for n in 0..bytes.len() {
        assert!(rust_metadata(Cursor::new(bytes.get(..n).ok_or("bad test prefix")?)).is_err());
    }
    let duplicate = elf(
        Architecture::X86_64,
        Endianness::Little,
        &[(b".dep-v0", &good), (b".dep-v0", &good)],
    )?;
    assert!(matches!(
        rust_metadata(Cursor::new(duplicate)),
        Err(ArtifactError::Elf { .. })
    ));
    for broken in [
        vec![1, 2, 3],
        good.get(..good.len() - 1).ok_or("empty stream")?.to_vec(),
        compress_to_vec_zlib(b"{}", 1),
    ] {
        assert!(matches!(
            rust_metadata(Cursor::new(with_payload(&broken)?)),
            Err(ArtifactError::Metadata { .. })
        ));
    }
    Ok(())
}

#[test]
fn rejects_invalid_dependency_graphs() -> Result<(), Box<dyn Error>> {
    // ART-06: no partial package list when an index or a graph is corrupt.
    let text = std::str::from_utf8(JSON)?;
    for bad in [
        text.replace("[1]", "[8]"),
        text.replace(r#""app""#, r#""""#),
        text.replace("[1]", "[0]"),
        text.replace("\"tool\"", "\"tool\",\"root\":true"),
    ] {
        let file = with_payload(&compress_to_vec_zlib(bad.as_bytes(), 1))?;
        assert!(matches!(
            rust_metadata(Cursor::new(file)),
            Err(ArtifactError::Metadata { .. })
        ));
    }
    Ok(())
}

#[test]
fn expansion_stops_at_the_json_budget() -> Result<(), Box<dyn Error>> {
    // ART-06, TEST_BASIS section 7: valid zlib with oversized decompressed content.
    let data = compress_to_vec_zlib(&vec![b' '; (8 << 20) + 1], 1);
    assert!(matches!(
        rust_metadata(Cursor::new(with_payload(&data)?)),
        Err(ArtifactError::Limit { .. })
    ));
    Ok(())
}

struct Meter {
    inner: Cursor<Vec<u8>>,
    read: usize,
}

impl Read for Meter {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(bytes)?;
        self.read += n;
        Ok(n)
    }
}
impl Seek for Meter {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

#[test]
fn skips_unrelated_executable_sections() -> Result<(), Box<dyn Error>> {
    // ART-06, ART-08: the caller supplies a read-only seekable input.
    let bytes = elf(
        Architecture::X86_64,
        Endianness::Little,
        &[
            (b".rodata", &vec![42; 4 << 20]),
            (b".dep-v0", &compress_to_vec_zlib(JSON, 1)),
        ],
    )?;
    let mut meter = Meter {
        inner: Cursor::new(bytes),
        read: 0,
    };
    assert!(rust_metadata(&mut meter)?.is_some());
    assert!(meter.read < 4096, "inspection read {} bytes", meter.read);
    Ok(())
}

type File64 = object::elf::FileHeader64<object::LittleEndian>;
type Section64 = object::elf::SectionHeader64<object::LittleEndian>;

// Edit actual ELF fields so malformed fixtures still exercise the section parser.
fn file_header(bytes: &mut [u8]) -> Result<&mut File64, Box<dyn Error>> {
    Ok(object::pod::from_bytes_mut(bytes)
        .map_err(|_| "bad fixture header")?
        .0)
}

fn section_header(bytes: &mut [u8], index: usize) -> Result<&mut Section64, Box<dyn Error>> {
    let file = file_header(bytes)?;
    let offset = usize::try_from(file.e_shoff.get(object::LittleEndian))?
        + index * usize::from(file.e_shentsize.get(object::LittleEndian));
    Ok(
        object::pod::from_bytes_mut(bytes.get_mut(offset..).ok_or("bad fixture offset")?)
            .map_err(|_| "short fixture section")?
            .0,
    )
}

#[test]
fn sectionless_elf_and_inconsistent_counts() -> Result<(), Box<dyn Error>> {
    // ART-06, Q-02: missing metadata is distinct from a damaged or oversized table.
    use object::LittleEndian as LE;
    let mut bytes = with_payload(&compress_to_vec_zlib(JSON, 1))?;
    file_header(&mut bytes)?.e_shstrndx.set(LE, 0);
    assert!(rust_metadata(Cursor::new(&bytes))?.is_none());
    file_header(&mut bytes)?.e_shnum.set(LE, 0); // Extended count is in section zero.
    assert!(matches!(
        rust_metadata(Cursor::new(&bytes)),
        Err(ArtifactError::Elf { .. })
    ));
    section_header(&mut bytes, 0)?.sh_size.set(LE, 65537);
    assert!(matches!(
        rust_metadata(Cursor::new(&bytes)),
        Err(ArtifactError::Limit { .. })
    ));
    file_header(&mut bytes)?.e_shoff.set(LE, 0);
    assert!(rust_metadata(Cursor::new(&bytes))?.is_none());
    file_header(&mut bytes)?.e_shnum.set(LE, 1);
    assert!(matches!(
        rust_metadata(Cursor::new(&bytes)),
        Err(ArtifactError::Elf { offset: 0, .. })
    ));
    assert!(rust_metadata(Cursor::new(b"not an ELF")).is_err());
    Ok(())
}

#[test]
fn rejects_bad_name_tables_and_out_of_range_payloads() -> Result<(), Box<dyn Error>> {
    // ART-06, Q-02: bound sizes before allocating or reading their declared range.
    use object::LittleEndian as LE;
    let bytes = with_payload(&compress_to_vec_zlib(JSON, 1))?;
    let mut copy = bytes.clone();
    let names = usize::from(file_header(&mut copy)?.e_shstrndx.get(LE));
    let original_count = file_header(&mut copy)?.e_shnum.get(LE);
    file_header(&mut copy)?.e_shnum.set(LE, 0);
    file_header(&mut copy)?
        .e_shstrndx
        .set(LE, object::elf::SHN_XINDEX);
    section_header(&mut copy, 0)?
        .sh_size
        .set(LE, u64::from(original_count));
    section_header(&mut copy, 0)?
        .sh_link
        .set(LE, u32::try_from(names)?);
    assert!(rust_metadata(Cursor::new(&copy))?.is_some());
    section_header(&mut copy, 0)?.sh_link.set(LE, 0);
    assert!(rust_metadata(Cursor::new(&copy)).is_err());
    file_header(&mut copy)?.e_shentsize.set(LE, 1);
    assert!(rust_metadata(Cursor::new(&copy)).is_err());
    let mut copy = bytes.clone();
    file_header(&mut copy)?.e_ehsize.set(LE, 0);
    assert!(matches!(
        rust_metadata(Cursor::new(&copy)),
        Err(ArtifactError::Elf { offset: 0, .. })
    ));
    let mut copy = bytes.clone();
    let names_offset = section_header(&mut copy, names)?.sh_offset.get(LE);
    section_header(&mut copy, names)?.sh_size.set(LE, u64::MAX);
    assert!(
        matches!(rust_metadata(Cursor::new(copy)), Err(ArtifactError::Limit{offset,..}) if offset == names_offset)
    );
    let mut copy = bytes.clone();
    section_header(&mut copy, names)?
        .sh_offset
        .set(LE, u64::MAX);
    assert!(matches!(
        rust_metadata(Cursor::new(copy)),
        Err(ArtifactError::Elf {
            offset: u64::MAX,
            ..
        })
    ));
    let mut copy = bytes.clone();
    *copy
        .get_mut(usize::try_from(names_offset)?)
        .ok_or("missing string table")? = b'X';
    assert!(
        matches!(rust_metadata(Cursor::new(copy)), Err(ArtifactError::Elf{offset,..}) if offset == names_offset)
    );
    let mut copy = bytes.clone();
    file_header(&mut copy)?.e_shstrndx.set(LE, 32000);
    assert!(rust_metadata(Cursor::new(copy)).is_err());
    let mut copy = bytes.clone();
    section_header(&mut copy, 1)?.sh_name.set(LE, u32::MAX);
    assert!(rust_metadata(Cursor::new(copy)).is_err());
    let mut copy = bytes.clone();
    section_header(&mut copy, 1)?.sh_size.set(LE, u64::MAX);
    assert!(matches!(
        rust_metadata(Cursor::new(copy)),
        Err(ArtifactError::Limit { .. })
    ));
    let mut copy = bytes;
    section_header(&mut copy, 1)?.sh_offset.set(LE, u64::MAX);
    assert!(matches!(
        rust_metadata(Cursor::new(copy)),
        Err(ArtifactError::Elf {
            offset: u64::MAX,
            ..
        })
    ));
    Ok(())
}

#[test]
fn diagnostics_identify_the_structure_and_offset() -> Result<(), Box<dyn Error>> {
    // Q-02: pin operator-visible messages as well as error variants.
    let prefix = rust_metadata(Cursor::new(b"ELF!".as_slice()))
        .err()
        .ok_or("expected a rejected fixture")?;
    assert_eq!(
        prefix.to_string(),
        "invalid ELF at byte 0: truncated identification"
    );
    let bad = with_payload(b"bad")?;
    let err = rust_metadata(Cursor::new(bad))
        .err()
        .ok_or("expected a rejected fixture")?;
    let ArtifactError::Metadata { offset, .. } = err else {
        return Err("expected a metadata error".into());
    };
    assert!(offset > 0);
    assert_eq!(
        err.to_string(),
        format!("invalid .dep-v0 at byte {offset}: damaged zlib stream")
    );
    let mut file = with_payload(&compress_to_vec_zlib(JSON, 1))?;
    section_header(&mut file, 1)?
        .sh_size
        .set(object::LittleEndian, u64::MAX);
    let limit = rust_metadata(Cursor::new(file))
        .err()
        .ok_or("expected a rejected fixture")?;
    assert_eq!(
        limit.to_string(),
        format!("compressed .dep-v0 at byte {offset} exceeds the inspection limit")
    );
    Ok(())
}

#[test]
fn big_endian_elf32_rejects_truncated_and_oversized_tables() -> Result<(), Box<dyn Error>> {
    // ART-06, Q-03. ELF32 stores offsets and extended counts in different fields.
    use object::elf::{FileHeader32, SectionHeader32};
    use object::BigEndian as BE;
    let mut bytes = elf(
        Architecture::PowerPc,
        Endianness::Big,
        &[(b".dep-v0", &compress_to_vec_zlib(JSON, 1))],
    )?;
    for n in 0..bytes.len() {
        assert!(rust_metadata(Cursor::new(bytes.get(..n).ok_or("invalid prefix")?)).is_err());
    }
    let (hdr, _) = object::pod::from_bytes_mut::<FileHeader32<BE>>(&mut bytes)
        .map_err(|_| "short ELF32 header")?;
    let table = hdr.e_shoff.get(BE) as usize;
    hdr.e_shnum.set(BE, 0);
    let (null, _) = object::pod::from_bytes_mut::<SectionHeader32<BE>>(
        bytes.get_mut(table..).ok_or("missing table")?,
    )
    .map_err(|_| "short ELF32 table")?;
    null.sh_size.set(BE, u32::MAX);
    assert!(matches!(
        rust_metadata(Cursor::new(&bytes)),
        Err(ArtifactError::Limit { .. })
    ));
    Ok(())
}

#[test]
fn shared_dependencies_are_visited_once() -> Result<(), Box<dyn Error>> {
    // ART-06: two packages can legitimately reference the same dependency.
    let json = br#"{"packages":[
        {"name":"a","source":"local","version":"1.0.0","dependencies":[1,2]},
        {"name":"b","source":"local","version":"1.0.0","dependencies":[2]},
        {"name":"common","source":"registry","version":"2.0.0"}]}"#;
    let file = with_payload(&compress_to_vec_zlib(json, 1))?;
    let data = rust_metadata(Cursor::new(file))?.ok_or("missing graph")?;
    assert_eq!(data.packages.len(), 3);
    Ok(())
}

#[test]
fn rejects_newer_audit_schemas() -> Result<(), Box<dyn Error>> {
    let mut doc: serde_json::Value = serde_json::from_slice(JSON)?;
    doc.as_object_mut()
        .ok_or("invalid fixture")?
        .insert("format".into(), 1.into());
    let elf = with_payload(&compress_to_vec_zlib(&serde_json::to_vec(&doc)?, 1))?;
    assert!(matches!(
        rust_metadata(Cursor::new(elf)),
        Err(ArtifactError::Metadata {
            reason: "unsupported audit format",
            ..
        })
    ));
    Ok(())
}
