use rhel_rpmdb::{parse_rpmdb_report, Error};
use std::{fs, path::Path};

fn fixture(major: &str, file: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/rpmdb")
        .join(major)
        .join(file)
}

// RPMDB-13 / RPMDB-15. Compare every installed package, preserving explicit zero epochs.
#[test]
fn sqlite_images_match_their_rpm_query() -> Result<(), Box<dyn std::error::Error>> {
    for image in ["ubi9", "ubi10"] {
        let report = parse_rpmdb_report(&fs::read(fixture(image, "rpmdb.sqlite"))?)?;
        assert_eq!(report.bad_blobs, 0, "{image}");
        let mut rows = Vec::new();
        for p in report.packages {
            let epoch = if p.has_explicit_epoch() {
                &p.epoch
            } else {
                "(none)"
            };
            let arch = if p.arch.is_empty() { "(none)" } else { &p.arch };
            rows.push(format!(
                "{}|{}|{}|{}|{}|{}",
                p.name,
                epoch,
                p.version,
                p.release,
                arch,
                p.source_rpm.as_deref().unwrap_or("(none)")
            ));
        }
        rows.sort();
        assert_eq!(
            rows.join("\n") + "\n",
            fs::read_to_string(fixture(image, "packages-raw-epoch.txt"))?,
            "{image}"
        );
    }
    Ok(())
}

// RPMDB-13. Preserve the original BDB input for the Step 2 backend.
#[test]
fn ubi8_has_a_hash_database_and_its_oracle() -> Result<(), Box<dyn std::error::Error>> {
    let data = fs::read(fixture("ubi8", "Packages"))?;
    assert_eq!(data.get(12..16), Some(0x061561u32.to_le_bytes().as_slice()));
    assert!(
        fs::read_to_string(fixture("ubi8", "packages-raw-epoch.txt"))?
            .lines()
            .any(|s| s.starts_with("rpm|"))
    );
    Ok(())
}

// RPMDB-T09. Detect the upstream header limits before reading the index or allocating.
#[test]
fn rpm_header_limits() {
    use rhel_rpmdb::header::parse_rpm_header_blob;
    for (il, dl) in [(0x1_0000u32, 0u32), (0, 0x1000_0000), (0, u32::MAX)] {
        assert!(matches!(
            parse_rpm_header_blob(&[il.to_be_bytes(), dl.to_be_bytes()].concat()),
            Err(Error::Limit { .. })
        ));
    }
    assert!(matches!(
        parse_rpm_header_blob(&[0xffffu32.to_be_bytes(), 0x0fff_ffffu32.to_be_bytes()].concat()),
        Err(Error::Truncated { .. })
    ));
}

// RPMDB-T07. Exercise the wire representation, including the header builder round trip.
#[test]
fn epoch_presence_roundtrip() -> Result<(), Error> {
    use rhel_core::model::InstalledPackage;
    use rhel_rpmdb::header::{build_rpm_header_blob, parse_rpm_header_blob};
    for epoch in ["", "0", "1"] {
        let pkg = InstalledPackage {
            source_rpm: None,
            name: "test".into(),
            epoch: epoch.into(),
            version: "1".into(),
            release: "1".into(),
            arch: "noarch".into(),
            install_time: String::new(),
            provides: vec![],
            requires: vec![],
        };
        let decoded = parse_rpm_header_blob(&build_rpm_header_blob(&pkg))?;
        assert_eq!(decoded.epoch, epoch);
        assert_eq!(decoded.has_explicit_epoch(), !epoch.is_empty());
    }
    Ok(())
}

#[test]
fn malformed_tags_return_typed_errors() {
    // RPMDB-T10. Vary one tag property at a time.
    use rhel_rpmdb::header::parse_rpm_header_blob;
    for (kind, offset, count, data) in [
        (6u32, 5u32, 1u32, vec![0]),
        (4, 1, 1, vec![0; 8]),
        (10, 0, 1, vec![0]),
        (15, 0, 1, vec![0]),
        (6, 0, 1, vec![b'a']),
        (4, 0, u32::MAX, vec![0; 4]),
    ] {
        let mut blob = Vec::new();
        for n in [1, data.len() as u32, 1000, kind, offset, count] {
            blob.extend(n.to_be_bytes());
        }
        blob.extend(data);
        assert!(matches!(
            parse_rpm_header_blob(&blob),
            Err(Error::Invalid { .. })
        ));
    }
}

#[test]
fn one_damaged_header_preserves_other_rows() -> Result<(), Box<dyn std::error::Error>> {
    // RPMDB-08. Use the first header whose index prefix uniquely identifies its row.
    let mut data = fs::read(fixture("ubi9", "rpmdb.sqlite"))?;
    let original = parse_rpmdb_report(&data)?;
    let blobs = rhel_rpmdb::sqlite::read_packages_blobs(&data)?;
    let prefix = blobs
        .first()
        .and_then(|blob| blob.get(..48))
        .ok_or("missing fixture header")?;
    assert_eq!(
        blobs.iter().filter(|blob| blob.starts_with(prefix)).count(),
        1
    );
    // SQLite can retain an earlier copy of the same row on a free page.
    let offsets: Vec<_> = data
        .windows(prefix.len())
        .enumerate()
        .filter_map(|(at, w)| (w == prefix).then_some(at))
        .collect();
    assert!(!offsets.is_empty());
    for at in offsets {
        data.get_mut(at..at + 4)
            .ok_or("missing index count")?
            .copy_from_slice(&u32::MAX.to_be_bytes());
    }
    let report = parse_rpmdb_report(&data)?;
    assert_eq!(report.bad_blobs, 1);
    assert_eq!(report.packages.len() + 1, original.packages.len());
    Ok(())
}

// All six dependency arrays copied from Rocky Linux 8 kernel-core-4.18.0-553.el8_10.x86_64.
#[test]
fn largest_measured_kernel_dependencies_fit() -> Result<(), Error> {
    let pkg =
        rhel_rpmdb::header::parse_rpm_header_blob(include_bytes!("fixtures/kernel-core-el8.deps"))?;
    assert_eq!(pkg.name, "kernel-core");
    assert_eq!(pkg.provides.len(), 23111);
    assert!(!pkg.requires.is_empty());
    Ok(())
}

#[test]
fn scanner_reads_committed_wal_and_preserves_partial_rows() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempfile::tempdir()?;
    let db = tmp.path().join("rpmdb.sqlite");
    std::fs::write(&db, include_bytes!("data/tiny-main"))?;
    std::fs::write(
        tmp.path().join("rpmdb.sqlite-wal"),
        include_bytes!("data/tiny-wal"),
    )?;
    let report = rhel_rpmdb::parse_rpmdb_file_report(&db)?;
    assert_eq!(
        report
            .packages
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["added", "base"]
    );
    assert_eq!(report.bad_blobs, 0);
    std::fs::remove_file(tmp.path().join("rpmdb.sqlite-wal"))?;
    std::fs::write(&db, include_bytes!("fixtures/partial.sqlite"))?;
    let partial = rhel_rpmdb::parse_rpmdb_file_report(db)?;
    assert_eq!(partial.bad_blobs, 1);
    assert!(!partial.packages.is_empty());
    Ok(())
}
