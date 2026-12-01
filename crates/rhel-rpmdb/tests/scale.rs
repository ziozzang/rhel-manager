//! Generate inputs with scale.py, then run a single case in a fresh release process.
use std::{fs::File, io, path::PathBuf, time::Instant};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn budget(start: Instant, millis: Option<u128>, mib: u64) -> Result<()> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let peak: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next())
        .ok_or("missing peak RSS")?
        .parse()?;
    let elapsed = start.elapsed().as_millis();
    eprintln!("elapsed={elapsed} ms peak={peak} KiB");
    assert!(peak <= mib * 1024, "peak RSS exceeded {mib} MiB");
    if let Some(max) = millis {
        assert!(elapsed <= max, "exceeded {max} ms");
    }
    Ok(())
}
fn input(name: &str) -> Result<File> {
    Ok(File::open(
        PathBuf::from(std::env::var_os("RPMDB_SCALE_DIR").ok_or("missing RPMDB_SCALE_DIR")?)
            .join(name),
    )?)
}
#[test]
#[ignore = "requires generated scale fixture"]
fn inventory_1000() -> Result<()> {
    let start = Instant::now();
    let p = rhel_rpmdb::parse_rpmdb_reader(input("1000")?)?;
    assert_eq!((p.packages.len(), p.bad_blobs), (1000, 0));
    budget(start, Some(150), 30)?;
    Ok(())
}
fn scan(file: &str, expected: usize) -> Result<()> {
    let start = Instant::now();
    let (mut packages, mut files, mut bad) = (0, 0, 0);
    let mut bytes = 0;
    let input = input(file)?;
    let size = input.metadata()?.len();
    rhel_rpmdb::visit_snapshot(input, None, |row| match row {
        Ok(p) => {
            packages += 1;
            for f in p.files.iter() {
                files += 1;
                bytes += f.basename.len() + f.directory.len() + f.digest.map_or(0, str::len);
            }
        }
        Err(_) => bad += 1,
    })?;
    assert_eq!((packages, bad), (expected, 0));
    if expected == 5000 && files != 1_000_000 {
        return Err(io::Error::other("wrong file count").into());
    }
    budget(start, None, 80)?;
    eprintln!("{packages} packages, {files} files, {size} DB bytes, {bytes} bytes of names and digests: {:?}",start.elapsed());
    Ok(())
}
#[test]
#[ignore = "requires generated scale fixture"]
fn files_1000() -> Result<()> {
    let start = Instant::now();
    let mut owners = std::collections::HashMap::<Vec<u8>, Vec<usize>>::new();
    let (mut n, mut entries, mut bad) = (0, 0, 0);
    rhel_rpmdb::visit_snapshot(input("1000")?, None, |row| match row {
        Ok(p) => {
            for f in p.files.iter().filter(|f| f.is_installed()) {
                owners.entry(f.path()).or_default().push(n);
                entries += 1;
            }
            n += 1;
        }
        Err(_) => bad += 1,
    })?;
    assert_eq!((n, bad), (1000, 0));
    assert!(!owners.is_empty());
    budget(start, Some(600), 30)?;
    eprintln!(
        "1000 packages, {} owned paths, {} relationships: {:?}",
        owners.len(),
        entries,
        start.elapsed()
    );
    Ok(())
}
#[test]
#[ignore = "requires generated scale fixture"]
fn files_5000() -> Result<()> {
    scan("5000", 5000)
}

#[test]
#[ignore = "requires generated scale fixture"]
fn streamed_inventory_1000() -> Result<()> {
    let start = Instant::now();
    let mut names = Vec::new();
    let mut bad = 0;
    rhel_rpmdb::visit_snapshot(input("1000")?, None, |row| match row {
        Ok(p) => names.push((p.name, p.epoch, p.version, p.release, p.arch)),
        Err(_) => bad += 1,
    })?;
    assert_eq!((names.len(), bad), (1000, 0));
    budget(start, Some(150), 30)?;
    Ok(())
}
