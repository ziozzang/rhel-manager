//! Container differential test driver. See tests/differential.py.
use deb_core::{apt, package, version::Version};
use std::{
    cmp::Ordering,
    env,
    error::Error,
    fs,
    io::{self, BufRead},
    process::Command,
};

fn main() -> Result<(), Box<dyn Error>> {
    match env::args().nth(1).as_deref() {
        Some("status") => {
            for record in package::parse_status(&fs::read("/var/lib/dpkg/status")?) {
                let r = record?;
                let field = |key: &str| r.fields.get(key).map(String::as_str).unwrap_or("");
                let p = r.package.as_ref();
                println!(
                    "{}\t{}\t{}\t{} {} {}\t{}\t{}\t{}\t{}",
                    field("package"),
                    field("architecture"),
                    p.map_or("", |p| &p.version),
                    r.status.want,
                    r.status.error_flag,
                    r.status.state,
                    field("source"),
                    p.map_or(field("package"), |p| &p.source_name),
                    p.map_or("", |p| &p.source_version),
                    r.multi_arch()
                );
            }
        }
        Some("versions") => {
            let mut counts = [0; 3];
            for line in io::stdin().lock().lines() {
                let line = line?;
                let (a, b) = line.split_once('\t').ok_or("expected tab-delimited pair")?;
                let (op, index) = match Version::parse(a)?.cmp(&Version::parse(b)?) {
                    Ordering::Less => ("lt", 0),
                    Ordering::Equal => ("eq", 1),
                    Ordering::Greater => ("gt", 2),
                };
                for relation in ["lt", "eq", "gt"] {
                    let status = Command::new("dpkg")
                        .args(["--compare-versions", a, relation, b])
                        .status()?;
                    let expected = if relation == op { 0 } else { 1 };
                    if status.code() != Some(expected) {
                        return Err(format!(
                            "dpkg {a} {relation} {b}: {status}, expected {expected}"
                        )
                        .into());
                    }
                }
                counts[index] += 1;
            }
            println!(
                "dpkg agreed: lt={} eq={} gt={}",
                counts[0], counts[1], counts[2]
            );
        }
        Some("tracker") => {
            let tracker: deb_core::security::Tracker = serde_json::from_reader(io::stdin().lock())?;
            let issues: usize = tracker.values().map(|source| source.len()).sum();
            let releases: usize = tracker
                .values()
                .flat_map(|source| source.values())
                .map(|issue| issue.releases.len())
                .sum();
            println!(
                "{} sources, {issues} source/CVE pairs, {releases} release records",
                tracker.len()
            );
        }
        Some("archive") => {
            let dir =
                std::path::PathBuf::from(env::args().nth(2).ok_or("expected index directory")?);
            let release = apt::parse_release(&fs::read(dir.join("Release"))?)?;
            let bytes = fs::read(dir.join("Packages"))?;
            let hash = release
                .indexes
                .get("main/binary-amd64/Packages")
                .ok_or("missing index hash")?;
            if hash.size != bytes.len() as u64 {
                return Err("Packages size mismatch".into());
            }
            let count =
                apt::parse_packages(&bytes).try_fold(0usize, |n, record| record.map(|_| n + 1))?;
            println!(
                "{}: {} package stanzas, {} bytes, SHA256 {}",
                release.codename.unwrap_or_default(),
                count,
                hash.size,
                hash.sha256
            );
        }
        _ => return Err("expected status, versions, tracker or archive".into()),
    }
    Ok(())
}
