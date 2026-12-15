#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use object::write::Object;
use object::{Architecture, BinaryFormat, Endianness, SectionKind};
use rhel_artifact::golang::go_buildinfo;
use rhel_artifact::java::java_archive;
use std::error::Error;
use std::io::Cursor;

fn push_uvarint(out: &mut Vec<u8>, mut v: usize) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn push_go_str(out: &mut Vec<u8>, data: &[u8]) {
    push_uvarint(out, data.len());
    out.extend_from_slice(data);
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut cd = Vec::new();
    for (name, data) in entries {
        let local_off = body.len() as u32;
        let nb = name.as_bytes();
        let len = data.len() as u32;
        // Local file header
        body.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        body.extend_from_slice(&20u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // stored
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(nb);
        body.extend_from_slice(data);

        // Central directory header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = body.len() as u32;
    let cd_len = cd.len() as u32;
    let count = entries.len() as u16;
    body.extend_from_slice(&cd);
    // EOCD
    body.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&count.to_le_bytes());
    body.extend_from_slice(&count.to_le_bytes());
    body.extend_from_slice(&cd_len.to_le_bytes());
    body.extend_from_slice(&cd_off.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body
}

#[test]
fn go_buildinfo_decodes_inline_modules_and_replacements() -> Result<(), Box<dyn Error>> {
    let modinfo_body = b"path\texample.com/srv\n\
mod\texample.com/srv\tv1.2.3\t\n\
dep\tgithub.com/orig/pkg\tv0.9.0\th1:aaaa\n\
=>\tgithub.com/fork/pkg\tv0.9.1\th1:bbbb\n";
    let mut modinfo = Vec::new();
    modinfo.extend_from_slice(&[0u8; 16]);
    modinfo.extend_from_slice(modinfo_body);
    modinfo.extend_from_slice(&[0u8; 16]);

    let mut payload = Vec::new();
    payload.extend_from_slice(b"\xff Go buildinf:");
    payload.push(8); // ptr size
    payload.push(2); // inline flag
    payload.extend_from_slice(&[0u8; 16]);
    push_go_str(&mut payload, b"go1.24.4");
    push_go_str(&mut payload, &modinfo);

    let mut obj = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let sec = obj.add_section(
        Vec::new(),
        b".go.buildinfo".to_vec(),
        SectionKind::ReadOnlyData,
    );
    obj.append_section_data(sec, &payload, 16);
    let elf_bytes = obj.write()?;

    let info = go_buildinfo(Cursor::new(elf_bytes))?.ok_or("missing go buildinfo")?;
    assert_eq!(info.go_version, "go1.24.4");
    assert_eq!(info.main_path.as_deref(), Some("example.com/srv"));
    assert_eq!(info.modules.len(), 2);
    let Some(dep) = info.modules.get(1) else {
        return Err("missing dep".into());
    };
    assert_eq!(dep.path, "github.com/fork/pkg");
    assert_eq!(dep.version.as_deref(), Some("v0.9.1"));
    assert_eq!(
        dep.replaced_from.as_deref(),
        Some("github.com/orig/pkg@v0.9.0")
    );
    Ok(())
}

#[test]
fn java_archive_extracts_pom_manifest_and_enforces_depth_limit() -> Result<(), Box<dyn Error>> {
    let depth4 = build_stored_zip(&[(
        "META-INF/maven/com.example/d4/pom.properties",
        b"groupId=com.example\nartifactId=d4\nversion=4.0.0\n",
    )]);
    let depth3 = build_stored_zip(&[
        (
            "META-INF/MANIFEST.MF",
            b"Manifest-Version: 1.0\nImplementation-Title: d3\nImplementation-Version: 3.0.0\n",
        ),
        ("BOOT-INF/lib/d4.jar", &depth4),
    ]);
    let depth2 = build_stored_zip(&[
        (
            "META-INF/maven/com.example/d2/pom.properties",
            b"groupId=com.example\nartifactId=d2\nversion=2.0.0\n",
        ),
        ("BOOT-INF/lib/d3.jar", &depth3),
    ]);
    let depth1 = build_stored_zip(&[
        (
            "META-INF/maven/com.example/d1/pom.properties",
            b"groupId=com.example\nartifactId=d1\nversion=1.0.0\n",
        ),
        ("BOOT-INF/lib/d2.jar", &depth2),
    ]);

    let res = java_archive(Cursor::new(depth1), "/opt/app.jar", 3)?;
    assert!(res.depth_truncated);
    let ids: Vec<(&str, &str)> = res
        .coords
        .iter()
        .map(|c| (c.artifact_id.as_str(), c.version.as_str()))
        .collect();
    assert_eq!(ids, [("d1", "1.0.0"), ("d2", "2.0.0"), ("d3", "3.0.0")]);
    Ok(())
}
