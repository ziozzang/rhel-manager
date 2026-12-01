#![cfg(unix)]
//! Ignored cases are run by live.sh inside its disposable, offline container.
use rhel_rpmdb::{read_live_sqlite, Error, Package};
use std::{
    collections::BTreeMap, fs, os::unix::fs::MetadataExt, path::Path, thread, time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn names(packages: &[Package]) -> String {
    let mut rows: Vec<_> = packages
        .iter()
        .map(|p| {
            format!(
                "{}|{}|{}|{}|{}|{}",
                p.name,
                p.epoch.unwrap_or(0),
                p.version,
                p.release,
                p.arch.as_deref().unwrap_or("(none)"),
                p.source_rpm.as_deref().unwrap_or("(none)")
            )
        })
        .collect();
    rows.sort();
    rows.join("\n") + "\n"
}
fn metadata(dir: &Path) -> Result<BTreeMap<std::ffi::OsString, (u64, u64, i64, i64)>> {
    fs::read_dir(dir)?
        .map(|entry| {
            let e = entry?;
            let m = e.metadata()?;
            Ok((
                e.file_name(),
                (m.ino(), m.size(), m.mtime(), m.mtime_nsec()),
            ))
        })
        .collect()
}
#[test]
#[ignore = "container-only, run tests/live.sh"]
fn read_only_capture() -> Result<()> {
    let dir = Path::new("/oracle");
    let before = metadata(dir)?;
    let snap = read_live_sqlite(dir.join("rpmdb.sqlite"))?;
    assert_eq!(snap.bad_blobs, 0);
    assert_eq!(
        names(&snap.packages),
        fs::read_to_string(dir.join("before.txt"))?
    );
    assert_eq!(before, metadata(dir)?);
    Ok(())
}
#[test]
#[ignore = "container-only, run tests/live.sh"]
fn concurrent_capture() -> Result<()> {
    let before = fs::read_to_string("/oracle/before.txt")?;
    let after = fs::read_to_string("/oracle/after.txt")?;
    let (mut old, mut new, mut retry) = (0, 0, 0);
    for _ in 0..100 {
        match read_live_sqlite("/var/lib/rpm/rpmdb.sqlite") {
            Ok(s) => {
                assert_eq!(s.bad_blobs, 0);
                let rows = names(&s.packages);
                if rows == before {
                    old += 1;
                } else {
                    assert_eq!(rows, after);
                    new += 1;
                }
            }
            Err(Error::SnapshotChanged) => retry += 1,
            Err(e) => return Err(e.into()),
        }
        thread::sleep(Duration::from_millis(20));
    }
    eprintln!("100 captures: before={old}, after={new}, retry={retry}");
    assert!(old > 0 && new > 0);
    Ok(())
}

#[test]
#[ignore = "requires UBI 8 Berkeley DB utilities"]
fn large_hash_buckets() -> Result<()> {
    let path = std::path::PathBuf::from(std::env::var("RPMDB_BDB_DIR")?);
    let snap = rhel_rpmdb::read_snapshot(fs::File::open(path.join("Packages"))?, None)?;
    assert_eq!(snap.bad_blobs, 0);
    assert_eq!(
        names(&snap.packages),
        fs::read_to_string(path.join("expected"))?
    );
    eprintln!("{} BDB packages matched rpm", snap.packages.len());
    Ok(())
}
