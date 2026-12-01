use rhel_secdb_builder::archive::{compress_to_zst_and_remove, resolve_readable_db};
use rhel_secdb_builder::db::{finalize_for_archive, init_schema, open_connection, open_in_memory};
use rhel_secdb_builder::ingest_repodata::{
    ingest_primary_xml, parse_modules_yaml, resolve_dependencies,
};
use rhel_secdb_builder::query::{blast_radius_by_pkg_ids, find_pkg_ids_by_name_or_nevra};
use std::io::Cursor;

const CYCLIC_PRIMARY_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="4">
  <package type="rpm">
    <name>pkgA</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="1.0" rel="1.el9"/>
    <format>
      <rpm:sourcerpm>pkgA-1.0-1.el9.src.rpm</rpm:sourcerpm>
      <rpm:provides>
        <rpm:entry name="capA" flags="EQ" epoch="0" ver="1.0" rel="1.el9"/>
      </rpm:provides>
      <rpm:requires>
        <rpm:entry name="capC" flags="GE" epoch="0" ver="1.0"/>
      </rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>pkgB</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="1.0" rel="1.el9"/>
    <format>
      <rpm:sourcerpm>pkgB-1.0-1.el9.src.rpm</rpm:sourcerpm>
      <rpm:provides>
        <rpm:entry name="capB" flags="EQ" epoch="0" ver="1.0" rel="1.el9"/>
      </rpm:provides>
      <rpm:requires>
        <rpm:entry name="capA" flags="GE" epoch="0" ver="1.0"/>
      </rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>pkgC</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="1.0" rel="1.el9"/>
    <format>
      <rpm:sourcerpm>pkgC-1.0-1.el9.src.rpm</rpm:sourcerpm>
      <rpm:provides>
        <rpm:entry name="capC" flags="EQ" epoch="0" ver="1.0" rel="1.el9"/>
      </rpm:provides>
      <rpm:requires>
        <rpm:entry name="capB" flags="GE" epoch="0" ver="1.0"/>
      </rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>nodejs</name>
    <arch>x86_64</arch>
    <version epoch="1" ver="20.11.0" rel="1.module+el9.4.0"/>
    <format>
      <rpm:sourcerpm>nodejs-20.11.0-1.module+el9.4.0.src.rpm</rpm:sourcerpm>
      <rpm:provides>
        <rpm:entry name="nodejs" flags="EQ" epoch="1" ver="20.11.0" rel="1.module+el9.4.0"/>
      </rpm:provides>
      <rpm:requires>
        <rpm:entry name="capC" flags="GE" epoch="0" ver="1.0"/>
      </rpm:requires>
    </format>
  </package>
</metadata>
"#;

const SAMPLE_MODULES_YAML: &str = r#"---
document: modulemd
version: 2
data:
  name: nodejs
  stream: "20"
  artifacts:
    rpms:
      - nodejs-1:20.11.0-1.module+el9.4.0.x86_64
...
"#;

#[test]
fn test_cyclic_dependency_blast_radius_terminates() {
    let mut conn = open_in_memory().unwrap();
    let mod_map = parse_modules_yaml(Cursor::new(SAMPLE_MODULES_YAML)).unwrap();
    assert_eq!(
        mod_map
            .get("nodejs-1:20.11.0-1.module+el9.4.0.x86_64")
            .map(String::as_str),
        Some("nodejs:20")
    );

    let stats = ingest_primary_xml(
        &mut conn,
        Cursor::new(CYCLIC_PRIMARY_XML),
        "ubi-9-appstream-rpms",
        &mod_map,
    )
    .unwrap();
    assert_eq!(stats.packages, 4);

    let edges = resolve_dependencies(&mut conn).unwrap();
    assert_eq!(edges, 4);

    let seeds = find_pkg_ids_by_name_or_nevra(&conn, "pkgA").unwrap();
    assert_eq!(seeds.len(), 1);

    let res = blast_radius_by_pkg_ids(&conn, &seeds, None).unwrap();
    assert_eq!(res.total_impacted, 3);
    assert!(res.elapsed_ms < 100.0);

    let names: Vec<&str> = res.impacted.iter().map(|n| n.name.as_str()).collect();
    assert!(names.contains(&"pkgB"));
    assert!(names.contains(&"pkgC"));
    assert!(names.contains(&"nodejs"));
}

#[test]
fn test_sqlite_zst_roundtrip_and_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let raw_sqlite = tmp.path().join("test.sqlite");
    let zst_out = tmp.path().join("test.sqlite.zst");

    {
        let mut conn = open_connection(&raw_sqlite, true).unwrap();
        init_schema(&conn).unwrap();
        let mod_map = parse_modules_yaml(Cursor::new(SAMPLE_MODULES_YAML)).unwrap();
        ingest_primary_xml(
            &mut conn,
            Cursor::new(CYCLIC_PRIMARY_XML),
            "ubi-9-baseos-rpms",
            &mod_map,
        )
        .unwrap();
        resolve_dependencies(&mut conn).unwrap();
        finalize_for_archive(&conn).unwrap();
    }

    let zst_size = compress_to_zst_and_remove(&raw_sqlite, &zst_out, 3).unwrap();
    assert!(zst_size > 0);
    assert!(!raw_sqlite.exists());
    assert!(zst_out.exists());

    let (_guard, extracted) = resolve_readable_db(&zst_out).unwrap();
    let conn = open_connection(&extracted, false).unwrap();
    let seeds = find_pkg_ids_by_name_or_nevra(&conn, "pkgC").unwrap();
    let res = blast_radius_by_pkg_ids(&conn, &seeds, None).unwrap();
    assert_eq!(res.total_impacted, 3);
}
