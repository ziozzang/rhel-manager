use rhel_bundler::airgap::{import, Clock, Error, Limits, Manifest, RpmTrust, Validity, Verifier};
use rhel_cas::{hash, Store};
use std::{collections::BTreeMap, io::Write};
use tar::{Builder, EntryType, Header};

struct Fixed;
impl Clock for Fixed {
    fn now(&self) -> Result<u64, Error> {
        Ok(25)
    }
}
impl Verifier for Fixed {
    fn authenticate(&self, buf: &[u8], _: u64, _: rhel_cas::Checkpoint) -> Result<Manifest, Error> {
        if buf != b"fixture" {
            return Err(Error::Signature("test envelope".into()));
        }
        Ok(Manifest {
            snapshot_id: "0".repeat(64),
            sequence_number: 1,
            validity: Validity {
                created_at: 20,
                expires_at: 30,
            },
            blobs: BTreeMap::from([(hash(&b"module"[..]).unwrap(), 6)]),
        })
    }
}
fn entry(t: &mut Builder<Vec<u8>>, name: &str, kind: EntryType, bytes: &[u8]) {
    let mut h = Header::new_ustar();
    h.set_path(name).unwrap();
    h.set_entry_type(kind);
    h.set_size(bytes.len() as u64);
    h.set_cksum();
    t.append(&h, bytes).unwrap();
}
fn raw(items: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
    let mut t = Builder::new(Vec::new());
    for (name, kind, b) in items {
        entry(&mut t, name, *kind, b);
    }
    t.into_inner().unwrap()
}
fn zstd(bytes: &[u8]) -> Vec<u8> {
    let mut z = zstd::Encoder::new(Vec::new(), 1).unwrap();
    z.write_all(bytes).unwrap();
    z.finish().unwrap()
}
fn rejects(tar: &[u8], limits: Limits) -> Error {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    let e = import(
        zstd(tar).as_slice(),
        &store,
        &Fixed,
        &RpmTrust::new(tmp.path()).unwrap(),
        &Fixed,
        limits,
    )
    .err()
    .unwrap();
    assert_eq!(store.checkpoint().unwrap().sequence_number, 0);
    assert!(!store.channels().exists());
    e
}
const REG: EntryType = EntryType::Regular;
const FIRST: (&str, EntryType, &[u8]) = ("manifest.json", REG, b"fixture");
const MODULE: (&str, EntryType, &[u8]) = ("repo/modules.yaml", REG, b"module");

#[test]
fn accepts_only_regular_ustar_members_and_signed_inventory() {
    for kind in [
        EntryType::Symlink,
        EntryType::Link,
        EntryType::Directory,
        EntryType::XHeader,
        EntryType::GNULongName,
    ] {
        assert!(matches!(
            rejects(
                &raw(&[FIRST, ("repo/modules.yaml", kind, b"")]),
                Limits::default()
            ),
            Error::Archive(_)
        ));
    }
    assert!(matches!(
        rejects(&raw(&[FIRST, MODULE, MODULE]), Limits::default()),
        Error::Store(_)
    ));
    assert!(matches!(
        rejects(&raw(&[MODULE, FIRST]), Limits::default()),
        Error::Archive(_)
    ));
    assert!(matches!(
        rejects(
            &raw(&[FIRST, ("repo/modules.yaml", REG, b"other!")]),
            Limits::default()
        ),
        Error::Archive("unlisted blob")
    ));
    assert!(matches!(
        rejects(&raw(&[FIRST, MODULE]), Limits::default()),
        Error::Archive("repository differs from signed inventory")
    ));
}
#[test]
fn limits_and_unexpected_end_never_publish() {
    let bytes = raw(&[FIRST, MODULE]);
    for limits in [
        Limits {
            entries: 0,
            ..Limits::default()
        },
        Limits {
            file_bytes: 1,
            ..Limits::default()
        },
        Limits {
            total_bytes: 1,
            ..Limits::default()
        },
    ] {
        assert!(matches!(
            rejects(&bytes, limits),
            Error::Archive("repository exceeds limit")
        ));
    }
    for n in [1, 511, 512, 1024, bytes.len() - 512, bytes.len() - 1] {
        rejects(&bytes[..n], Limits::default());
    }
    let len = zstd(&bytes).len() as u64;
    assert!(matches!(
        rejects(
            &bytes,
            Limits {
                compressed_bytes: len - 1,
                ..Limits::default()
            }
        ),
        Error::Archive("compressed media exceeds limit")
    ));
    assert!(matches!(
        rejects(
            &bytes,
            Limits {
                compressed_bytes: len,
                ..Limits::default()
            }
        ),
        Error::Archive("repository differs from signed inventory")
    ));
    let mut extra = bytes;
    extra.push(0);
    assert!(matches!(
        rejects(&extra, Limits::default()),
        Error::Archive("invalid end of archive")
    ));
}

#[test]
fn legacy_bundle_has_only_an_inert_installer() {
    use rhel_core::model::BundlePlan;
    let plan = BundlePlan {
        scan_id: "untrusted-scan".into(),
        hostname: "untrusted-name".into(),
        requested_packages: vec![],
        resolved_items: vec![],
        missing_deps: vec![],
        total_size_bytes: 0,
        install_command: String::new(),
        dry_run_command: String::new(),
    };
    let bytes = rhel_bundler::build_tar_gz_from_plan(&plan).unwrap();
    let mut t = tar::Archive::new(flate2::read::GzDecoder::new(bytes.as_slice()));
    for e in t.entries().unwrap() {
        let mut e = e.unwrap();
        if e.path().unwrap().ends_with("install.sh") {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut e, &mut text).unwrap();
            assert_eq!(text,"#!/bin/sh\necho 'Installation requires a verified host-specific PatchPlan.' >&2\nexit 1\n");
            return;
        }
    }
    panic!("missing legacy compatibility notice");
}

#[test]
fn modular_rpm_name_survives_extended_tar_header() {
    use rhel_core::model::{BundlePackageItem, BundlePlan};
    let name = format!(
        "long-component-1:2-{}.module_el9.noarch.rpm",
        "0123456789".repeat(12)
    );
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join(&name);
    std::fs::write(&path, b"fixture").unwrap();
    let plan = BundlePlan {
        scan_id: "scan".into(),
        hostname: "host".into(),
        requested_packages: vec![],
        missing_deps: vec![],
        install_command: String::new(),
        dry_run_command: String::new(),
        total_size_bytes: 7,
        resolved_items: vec![BundlePackageItem {
            name: "long-component".into(),
            repo_name: "lab".into(),
            action: "upgrade".into(),
            installed_evr: "1".into(),
            target_evr: "2".into(),
            reason: "test".into(),
            filename: name.clone(),
            size_bytes: 7,
            sha256: String::new(),
            full_path: path.display().to_string(),
        }],
    };
    let bytes = rhel_bundler::build_tar_gz_from_plan(&plan).unwrap();
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(bytes.as_slice()));
    assert!(tar
        .entries()
        .unwrap()
        .any(|entry| entry.unwrap().path().unwrap().ends_with(&name)));
}
