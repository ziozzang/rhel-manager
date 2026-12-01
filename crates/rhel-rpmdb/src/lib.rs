pub mod header;
pub mod sqlite;

use std::fs;
use std::path::Path;

use rhel_core::model::InstalledPackage;

/// Parses a RHEL 9+ `/var/lib/rpm/rpmdb.sqlite` file directly from disk without `rpm` or `libsqlite3`.
pub fn parse_rpmdb_sqlite_file(path: impl AsRef<Path>) -> Result<Vec<InstalledPackage>, String> {
    let bytes = fs::read(path.as_ref())
        .map_err(|e| format!("read rpmdb {}: {}", path.as_ref().display(), e))?;
    parse_rpmdb_sqlite_bytes(&bytes)
}

/// Parses raw bytes of a RHEL 9+ `rpmdb.sqlite` database (extracting `Packages.blob` binary RPM headers).
pub fn parse_rpmdb_sqlite_bytes(bytes: &[u8]) -> Result<Vec<InstalledPackage>, String> {
    let blobs = sqlite::read_packages_blobs(bytes)?;
    let mut pkgs = Vec::with_capacity(blobs.len());
    for blob in blobs {
        if let Ok(pkg) = header::parse_rpm_header_blob(&blob) {
            if !pkg.name.is_empty() && pkg.name != "gpg-pubkey" {
                pkgs.push(pkg);
            }
        }
    }
    pkgs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(pkgs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn test_real_sqlite3_rpmdb_parse() {
        let sample_pkgs = vec![
            InstalledPackage {
                name: "openssh-server".to_string(),
                epoch: "0".to_string(),
                version: "8.7p1".to_string(),
                release: "34.el9".to_string(),
                arch: "x86_64".to_string(),
                install_time: String::new(),
                provides: vec!["openssh-server".to_string()],
                requires: vec!["openssh".to_string(), "libcrypto.so.3()(64bit)".to_string()],
            },
            InstalledPackage {
                name: "openssl-libs".to_string(),
                epoch: "1".to_string(),
                version: "3.0.7".to_string(),
                release: "17.el9_2".to_string(),
                arch: "x86_64".to_string(),
                install_time: String::new(),
                provides: vec![
                    "libcrypto.so.3()(64bit)".to_string(),
                    "openssl-libs".to_string(),
                ],
                requires: vec!["libc.so.6()(64bit)".to_string()],
            },
        ];

        let tmp_db = std::env::temp_dir().join(format!("test-rpmdb-{}.sqlite", std::process::id()));
        let _ = fs::remove_file(&tmp_db);

        let mut sql =
            String::from("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL);\n");
        for (idx, p) in sample_pkgs.iter().enumerate() {
            let blob = header::build_rpm_header_blob(p);
            let hex: String = blob.iter().map(|b| format!("{:02x}", b)).collect();
            sql.push_str(&format!(
                "INSERT INTO Packages (hnum, blob) VALUES ({}, X'{}');\n",
                idx + 1,
                hex
            ));
        }

        let status = Command::new("sqlite3")
            .arg(&tmp_db)
            .arg(&sql)
            .status()
            .expect("sqlite3 CLI must be available on macOS/Linux");
        assert!(status.success(), "sqlite3 creation failed");

        let parsed = parse_rpmdb_sqlite_file(&tmp_db).expect("pure-Rust rpmdb.sqlite parse");
        let _ = fs::remove_file(&tmp_db);

        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "openssh-server");
        assert_eq!(parsed[0].evr(), "0:8.7p1-34.el9");
        assert_eq!(parsed[1].name, "openssl-libs");
        assert_eq!(parsed[1].evr(), "1:3.0.7-17.el9_2");
        assert!(parsed[1]
            .provides
            .contains(&"libcrypto.so.3()(64bit)".to_string()));
    }
}
