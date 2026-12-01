use rhel_core::{json, sha256::sha256_hex};
use rhel_rpmdb::{read_snapshot, visit_snapshot, Dependency, Package};
use std::{
    collections::BTreeMap,
    fmt::Write,
    fs::{self, File},
    path::{Path, PathBuf},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn data() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data")
}
fn common() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/rpmdb")
}

fn coords(p: &Package, numeric: bool) -> String {
    let epoch = p.epoch.map(|e| e.to_string()).unwrap_or_else(|| {
        if numeric {
            "0".into()
        } else {
            "(none)".into()
        }
    });
    format!(
        "{}|{}|{}|{}|{}|{}",
        p.name,
        epoch,
        p.version,
        p.release,
        p.arch.as_deref().unwrap_or("(none)"),
        p.source_rpm.as_deref().unwrap_or("(none)")
    )
}
fn deps(items: &[Dependency]) -> Result<String> {
    let mut s = String::new();
    for d in items {
        writeln!(s, "{}\x1f{}\x1f{}", d.name, d.flags, d.version)?;
    }
    Ok(sha256_hex(s.as_bytes()))
}
#[test]
fn complete_rpm_query_matrix() -> Result<()> {
    for label in [
        "ubi8",
        "ubi9",
        "ubi10",
        "centos7",
        "almalinux9",
        "rockylinux8",
        "rockylinux9",
    ] {
        let dir = if label == "centos7" { data() } else { common() }.join(label);
        let db = if dir.join("Packages").is_file() {
            "Packages"
        } else {
            "rpmdb.sqlite"
        };
        let mut packages = vec![];
        visit_snapshot(File::open(dir.join(db))?, None, |p| packages.push(p))?;
        let mut rows = Vec::new();
        let mut owners: BTreeMap<Vec<u8>, Vec<String>> = BTreeMap::new();
        let mut by_id = BTreeMap::new();
        let mut count = 0;
        for p in packages {
            let p = p?;
            let key = coords(&p, true);
            let mut files = Vec::new();
            for file in p.files.iter() {
                let path = file.path();
                files.extend_from_slice(&path);
                files.push(31);
                files.extend_from_slice(file.digest.unwrap_or("").as_bytes());
                files.push(b'\n');
                if file.is_installed() {
                    owners.entry(path).or_default().push(key.clone());
                }
            }
            rows.push(format!(
                "{}|{}|{}|{}|{}",
                coords(&p, false),
                p.files.len(),
                sha256_hex(&files),
                deps(&p.provides)?,
                deps(&p.requires)?
            ));
            count += p.files.len();
            by_id.insert(key, p);
        }
        rows.sort();
        let expected = fs::read_to_string(data().join(format!("{label}.txt")))?;
        assert_eq!(rows.len(), expected.lines().count(), "{label}");
        for (actual, expected) in rows.iter().zip(expected.lines()) {
            assert_eq!(actual, expected, "{label}");
        }
        if label != "centos7" {
            for line in fs::read_to_string(dir.join("tags.txt"))?.lines() {
                let fields: Vec<_> = line.split('|').collect();
                let p = by_id.get(&fields[..6].join("|")).ok_or("unknown package")?;
                assert_eq!(fields[7], p.license.as_deref().unwrap_or("(none)"));
                assert_eq!(fields[8], p.vendor.as_deref().unwrap_or("(none)"));
                assert_eq!(
                    fields[9],
                    p.install_time
                        .map(|n| n.to_string())
                        .unwrap_or("(none)".into())
                );
                let key = fields[10..12]
                    .iter()
                    .find_map(|s| s.rsplit_once("Key ID ").map(|(_, id)| id));
                assert_eq!(
                    key,
                    p.signing_key_id.map(|n| format!("{n:016x}")).as_deref()
                );
                assert_eq!(
                    fields[12],
                    p.modularity_label.as_deref().unwrap_or("(none)")
                );
            }
            for line in fs::read_to_string(dir.join("owners.jsonl"))?.lines() {
                let record = json::parse(line)?;
                let values = record.as_array().ok_or("owner row")?;
                let path = values[0].as_str().ok_or("owner path")?;
                let expected: Vec<_> = values[1]
                    .as_array()
                    .ok_or("owner list")?
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect();
                let mut actual = owners.get(path.as_bytes()).cloned().unwrap_or_default();
                actual.sort();
                assert_eq!(actual, expected, "{label} {path}");
            }
        }
        eprintln!("{label}: {} packages, {count} files", rows.len());
    }
    Ok(())
}

#[test]
fn committed_wal_matrix() -> Result<()> {
    let dir = common().join("ubi9/wal");
    for (case, oracle) in [
        ("T02", "after"),
        ("T03", "after"),
        ("T04", "before"),
        ("T05", "before"),
        ("T06", "before"),
    ] {
        let start = std::time::Instant::now();
        let result = read_snapshot(
            File::open(dir.join("rpmdb.sqlite"))?,
            Some(&mut File::open(dir.join(format!("{case}.wal")))?),
        )?;
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "{case}: {elapsed:?}"
        );
        assert_eq!(result.bad_blobs, 0);
        let mut rows: Vec<_> = result.packages.iter().map(|p| coords(p, true)).collect();
        rows.sort();
        assert_eq!(
            rows.join("\n") + "\n",
            fs::read_to_string(dir.join(format!("{oracle}.txt")))?,
            "{case}"
        );
    }
    Ok(())
}

#[test]
fn installed_origins_match_dnf() -> Result<()> {
    let mut result = read_snapshot(File::open(common().join("ubi9/rpmdb.sqlite"))?, None)?;
    let matched = result.load_origins(File::open(data().join("ubi9-history"))?, None)?;
    let mut rows: Vec<_> = result
        .packages
        .iter()
        .filter_map(|p| {
            Some(format!(
                "{}|{}|{}|{}|{}|{}",
                p.name,
                p.epoch.unwrap_or(0),
                p.version,
                p.release,
                p.arch.as_deref()?,
                p.repo_id.as_deref()?
            ))
        })
        .collect();
    rows.sort();
    assert_eq!(
        rows.join("\n") + "\n",
        fs::read_to_string(data().join("ubi9-origins.txt"))?
    );
    assert_eq!(matched, 186);
    let mut preserved = read_snapshot(File::open(common().join("ubi9/rpmdb.sqlite"))?, None)?;
    preserved.load_origins(File::open(data().join("ubi9-history"))?, None)?;
    let mut history = fs::read(data().join("ubi9-history"))?;
    // trans_item is rooted at page 10 in this captured history.
    history[9 * 4096] = 0;
    assert!(result
        .load_origins(std::io::Cursor::new(history), None)
        .is_err());
    assert_eq!(result, preserved);
    assert!(result
        .load_origins(
            File::open(data().join("ubi9-history"))?,
            Some(&mut std::io::Cursor::new(b"bad WAL"))
        )
        .is_err());
    assert_eq!(result, preserved);
    Ok(())
}

#[test]
fn uploaded_bytes_and_local_readers_return_identical_records() -> Result<()> {
    use std::io::Cursor;
    let dir = common().join("ubi9/wal");
    let db = dir.join("rpmdb.sqlite");
    let wal = dir.join("T02.wal");
    let local = read_snapshot(File::open(&db)?, Some(&mut File::open(&wal)?))?;
    let uploaded = read_snapshot(
        Cursor::new(fs::read(db)?),
        Some(&mut Cursor::new(fs::read(wal)?)),
    )?;
    assert_eq!(local, uploaded);
    Ok(())
}
