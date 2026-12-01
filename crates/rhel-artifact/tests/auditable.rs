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
