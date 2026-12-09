//! `rhel-repocache`: Configurable external/local RPM repository metadata mirror cache (`raw/<repo_id>/repodata/`)
//! and on-demand RPM payload cache (`packages/<repo_id>/`) backed by an optimized, capability-normalized
//! SQLite 3 catalog (`repocache.sqlite`).

pub mod config;
pub mod query;
pub mod richdep;
pub mod schema;
pub mod sync;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rhel_core::json::{obj, JsonValue};
use rhel_core::model::{BundlePlan, HostScan};
use rhel_core::storage_path::{safe_join, StorageName};
use rusqlite::{params, Connection};

use crate::config::RepoConnectionSettings;
use crate::query::RepoCatalogStats;
use crate::schema::open_repocache_db;
use crate::sync::{
    probe_repo_source, rebuild_cross_repo_graph, sync_repo_source_with_settings, RepoSourceSpec,
};

pub struct RepoCacheStore {
    cache_dir: PathBuf,
    conn: Mutex<Connection>,
}

impl RepoCacheStore {
    pub fn open(cache_dir: impl AsRef<Path>) -> Result<Self, String> {
        let cache_dir = cache_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        for name in ["raw", "packages"] {
            let directory = safe_join(&cache_dir, [name]).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
        }
        let db_path = safe_join(&cache_dir, ["repocache.sqlite"]).map_err(|e| e.to_string())?;
        let conn = open_repocache_db(&db_path).map_err(|e| format!("open repocache db: {}", e))?;
        Ok(Self {
            cache_dir,
            conn: Mutex::new(conn),
        })
    }

    pub fn db_path(&self) -> PathBuf {
        self.cache_dir.join("repocache.sqlite")
    }

    pub fn raw_dir(&self) -> PathBuf {
        self.cache_dir.join("raw")
    }

    pub fn packages_dir(&self) -> PathBuf {
        self.cache_dir.join("packages")
    }

    /// Probes an external or local repository server (`repodata/repomd.xml`) using `settings`.
    pub fn probe(
        &self,
        resolved_url: &str,
        settings: &RepoConnectionSettings,
    ) -> Result<JsonValue, String> {
        probe_repo_source(resolved_url, settings).map_err(|e| format!("{:#}", e))
    }

    pub fn sync_sources(&self, specs: &[RepoSourceSpec], force: bool) -> Result<JsonValue, String> {
        self.sync_sources_with_settings(specs, &RepoConnectionSettings::default(), force)
    }

    /// Synchronizes one or more local/remote repositories incrementally (skipping unchanged SHA-256)
    /// using explicit `RepoConnectionSettings` (`timeout_secs`, `verify_tls`, `proxy_url`)
    /// and rebuilds the unified cross-repository dependency & missing-provider tables if any repo changed.
    pub fn sync_sources_with_settings(
        &self,
        specs: &[RepoSourceSpec],
        settings: &RepoConnectionSettings,
        force: bool,
    ) -> Result<JsonValue, String> {
        let mut guard = self.conn.lock().unwrap();
        let raw_root = self.cache_dir.join("raw");

        for spec in specs {
            StorageName::new(&spec.repo_id).map_err(|e| e.to_string())?;
        }
        let mut outcomes = Vec::new();
        let mut any_updated = force;

        for spec in specs {
            let out = sync_repo_source_with_settings(&mut guard, &raw_root, spec, settings, force)
                .map_err(|e| format!("sync {}: {:#}", spec.repo_id, e))?;
            if !out.cache_hit {
                any_updated = true;
            }
            outcomes.push(obj(vec![
                ("repo_id", JsonValue::String(out.repo_id)),
                ("cache_hit", JsonValue::Bool(out.cache_hit)),
                ("primary_sha256", JsonValue::String(out.primary_sha256)),
                ("pkg_count", JsonValue::Number(out.pkg_count as f64)),
            ]));
        }

        let (resolved_edges, missing_deps) = if any_updated {
            rebuild_cross_repo_graph(&mut guard)
                .map_err(|e| format!("rebuild cross-repo graph: {}", e))?
        } else {
            let r: i64 = guard
                .query_row("SELECT COUNT(*) FROM repo_resolved_deps", [], |row| {
                    row.get(0)
                })
                .unwrap_or(0);
            let m: i64 = guard
                .query_row("SELECT COUNT(*) FROM repo_missing_deps", [], |row| {
                    row.get(0)
                })
                .unwrap_or(0);
            (r as usize, m as usize)
        };

        let cap_cnt: i64 = guard
            .query_row("SELECT COUNT(*) FROM repo_capabilities", [], |r| r.get(0))
            .unwrap_or(0);

        Ok(obj(vec![
            ("synced_repos", JsonValue::Array(outcomes)),
            (
                "capability_dictionary_size",
                JsonValue::Number(cap_cnt as f64),
            ),
            (
                "resolved_dependency_edges",
                JsonValue::Number(resolved_edges as f64),
            ),
            (
                "missing_dependency_entries",
                JsonValue::Number(missing_deps as f64),
            ),
        ]))
    }

    pub fn set_source_enabled(&self, repo_id: &str, enabled: bool) -> Result<(), String> {
        StorageName::new(repo_id).map_err(|e| e.to_string())?;
        let mut guard = self.conn.lock().unwrap();
        guard
            .execute(
                "UPDATE repo_sources SET enabled = ?1 WHERE repo_id = ?2",
                params![i32::from(enabled), repo_id],
            )
            .map_err(|e| e.to_string())?;
        let _ = rebuild_cross_repo_graph(&mut guard);
        Ok(())
    }

    pub fn remove_source(&self, repo_id: &str) -> Result<bool, String> {
        let name = StorageName::new(repo_id).map_err(|e| e.to_string())?;
        let mut guard = self.conn.lock().unwrap();
        let exists: bool = guard
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM repo_sources WHERE repo_id=?1)",
                [repo_id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !exists {
            return Ok(false);
        }
        let raw = name
            .under(&self.raw_dir(), &[])
            .map_err(|e| e.to_string())?;
        let packages = name
            .under(&self.packages_dir(), &[])
            .map_err(|e| e.to_string())?;
        for dir in [raw, packages] {
            match std::fs::remove_dir_all(dir) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
        }
        let affected = guard
            .execute("DELETE FROM repo_sources WHERE repo_id = ?1", [repo_id])
            .map_err(|e| e.to_string())?;
        if affected > 0 {
            let _ = rebuild_cross_repo_graph(&mut guard);
        }
        Ok(affected > 0)
    }

    /// Returns `(repo_id, raw/<repo_id>)` for all enabled repositories that have cached `repodata` on disk.
    pub fn enabled_cached_repo_dirs(&self) -> Vec<(String, PathBuf)> {
        let guard = self.conn.lock().unwrap();
        let Ok(mut stmt) = guard
            .prepare("SELECT repo_id FROM repo_sources WHERE enabled = 1 ORDER BY priority ASC")
        else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for id in rows.flatten() {
            let Ok(name) = StorageName::new(&id) else {
                continue;
            };
            let Ok(metadata) = name.under(&self.raw_dir(), &["repodata"]) else {
                continue;
            };
            if let Some(dir) = metadata.parent().filter(|_| metadata.is_dir()) {
                out.push((id, dir.to_owned()));
            }
        }
        out
    }

    pub fn catalog_stats(&self) -> Result<RepoCatalogStats, String> {
        let guard = self.conn.lock().unwrap();
        query::query_catalog_stats(&guard, &self.db_path()).map_err(|e| e.to_string())
    }

    pub fn repos_overview(&self, root_dir: &str, limit: usize) -> Result<JsonValue, String> {
        let guard = self.conn.lock().unwrap();
        query::query_repos_overview(&guard, root_dir, &self.db_path(), limit)
            .map_err(|e| e.to_string())
    }

    pub fn list_sources(&self) -> Result<JsonValue, String> {
        let guard = self.conn.lock().unwrap();
        query::query_sources(&guard).map_err(|e| e.to_string())
    }

    pub fn search_packages(
        &self,
        q: &str,
        repo_id: Option<&str>,
        arch: Option<&str>,
        limit: usize,
    ) -> Result<JsonValue, String> {
        self.search_packages_for_os(q, repo_id, arch, None, limit)
    }

    pub fn search_packages_for_os(
        &self,
        q: &str,
        repo_id: Option<&str>,
        arch: Option<&str>,
        os_version: Option<&str>,
        limit: usize,
    ) -> Result<JsonValue, String> {
        let guard = self.conn.lock().unwrap();
        query::search_packages_with_os(&guard, q, repo_id, arch, os_version, limit)
            .map_err(|e| e.to_string())
    }

    pub fn plan(&self, packages: &[String], arch: &str) -> Result<JsonValue, String> {
        self.plan_for_os(packages, arch, None)
    }

    pub fn plan_for_os(
        &self,
        packages: &[String],
        arch: &str,
        os_version: Option<&str>,
    ) -> Result<JsonValue, String> {
        let guard = self.conn.lock().unwrap();
        query::query_dependency_plan_for_os(&guard, packages, arch, os_version)
            .map_err(|e| e.to_string())
    }

    pub fn package_detail(
        &self,
        name_or_nevra: &str,
        arch: &str,
        os_version: Option<&str>,
    ) -> Result<Option<JsonValue>, String> {
        let guard = self.conn.lock().unwrap();
        query::query_package_detail(&guard, name_or_nevra, arch, os_version)
            .map_err(|e| e.to_string())
    }

    pub fn systemd_units_for_packages(
        &self,
        pkg_names: &[String],
    ) -> std::collections::BTreeMap<String, Vec<String>> {
        let guard = self.conn.lock().unwrap();
        query::query_systemd_units_for_packages(&guard, pkg_names).unwrap_or_default()
    }

    pub fn direct_dep_names(
        &self,
        names: &[String],
        arch: &str,
    ) -> std::collections::HashMap<String, Vec<String>> {
        let guard = self.conn.lock().unwrap();
        query::query_direct_dep_names(&guard, names, arch).unwrap_or_default()
    }

    pub fn plan_host_bundle(
        &self,
        scan: &HostScan,
        target_pkgs: &[String],
        materialize_rpms: bool,
        settings: &RepoConnectionSettings,
    ) -> Result<BundlePlan, String> {
        let guard = self.conn.lock().unwrap();
        query::plan_host_bundle(
            &guard,
            &self.cache_dir,
            scan,
            target_pkgs,
            materialize_rpms,
            settings,
        )
        .map_err(|e| format!("{:#}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RepoEntryConfig, RepoServerConfig};
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use rhel_core::model::{InstalledPackage, TargetMeta};
    use rhel_core::sha256::sha256_hex;
    use std::fs;
    use std::io::Write;

    fn write_test_repo(dir: &Path, packages_xml: &str) {
        let repodata = dir.join("repodata");
        fs::create_dir_all(&repodata).unwrap();
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">{}</metadata>",
            packages_xml
        );
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(xml.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();
        let sha = sha256_hex(&gz);
        let fname = format!("{}-primary.xml.gz", &sha[..12]);
        fs::write(repodata.join(&fname), &gz).unwrap();
        let repomd = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd xmlns=\"http://linux.duke.edu/metadata/repo\"><revision>1700000123</revision><data type=\"primary\"><checksum type=\"sha256\">{}</checksum><size>{}</size><open-size>{}</open-size><location href=\"repodata/{}\"/></data></repomd>",
            sha,
            gz.len(),
            xml.len(),
            fname
        );
        fs::write(repodata.join("repomd.xml"), repomd).unwrap();
    }

    /// Writes a one-package repository whose package list is compressed the way
    /// `kind` says, so a sync can be run against each real-world format.
    fn write_repo_compressed(dir: &Path, kind: &str) -> String {
        let repodata = dir.join("repodata");
        fs::create_dir_all(&repodata).unwrap();
        let xml = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" ",
            "xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"1\">",
            "<package type=\"rpm\"><name>epel-sample</name><arch>x86_64</arch>",
            "<version epoch=\"0\" ver=\"2.1.0\" rel=\"1.el9\"/>",
            "<checksum type=\"sha256\">dddd4444</checksum><size package=\"12345\"/>",
            "<location href=\"Packages/epel-sample-2.1.0-1.el9.x86_64.rpm\"/>",
            "<format><rpm:provides><rpm:entry name=\"epel-sample\"/></rpm:provides></format>",
            "</package></metadata>"
        )
        .to_string();

        let (body, suffix) = match kind {
            "xz" => {
                let mut enc = liblzma::write::XzEncoder::new(Vec::new(), 1);
                enc.write_all(xml.as_bytes()).unwrap();
                (enc.finish().unwrap(), "xml.xz")
            }
            "bz2" => {
                let mut enc =
                    bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
                enc.write_all(xml.as_bytes()).unwrap();
                (enc.finish().unwrap(), "xml.bz2")
            }
            // A name that claims gzip while holding bytes no reader of ours knows.
            "broken" => (b"NOT-A-KNOWN-COMPRESSION".to_vec(), "xml.gz"),
            other => panic!("unknown compression {other}"),
        };

        let sha = sha256_hex(&body);
        let fname = format!("{}-primary.{}", &sha[..12], suffix);
        fs::write(repodata.join(&fname), &body).unwrap();
        let repomd = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd xmlns=\"http://linux.duke.edu/metadata/repo\"><revision>1700000456</revision><data type=\"primary\"><checksum type=\"sha256\">{}</checksum><size>{}</size><open-size>{}</open-size><location href=\"repodata/{}\"/><timestamp>1700000456</timestamp></data></repomd>",
            sha,
            body.len(),
            xml.len(),
            fname
        );
        fs::write(repodata.join("repomd.xml"), repomd).unwrap();
        fname
    }

    fn sync_one(cache_dir: &Path, repo_id: &str, repo_dir: &Path) -> Result<JsonValue, String> {
        let store = RepoCacheStore::open(cache_dir).unwrap();
        store.sync_sources(
            &[RepoSourceSpec {
                repo_id: repo_id.to_string(),
                source_url: repo_dir.to_string_lossy().to_string(),
                priority: 50,
                enabled: true,
            }],
            true,
        )
    }

    #[test]
    fn test_sync_reads_xz_and_bzip2_package_lists() {
        for (kind, repo_id) in [("xz", "EPELXZ"), ("bz2", "EPELBZ2")] {
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join(repo_id);
            write_repo_compressed(&repo, kind);

            let res = sync_one(&tmp.path().join("repocache"), repo_id, &repo)
                .unwrap_or_else(|e| panic!("{kind} sync failed: {e}"));
            let synced = res
                .get("synced_repos")
                .and_then(|v| v.as_array())
                .expect("synced_repos");
            assert_eq!(synced.len(), 1, "{kind}");
            let pkgs = synced[0].get("pkg_count").and_then(|v| v.as_f64());
            assert_eq!(pkgs, Some(1.0), "{kind} package not ingested");

            let probe = RepoCacheStore::open(tmp.path().join("repocache2"))
                .unwrap()
                .probe(
                    &repo.to_string_lossy(),
                    &crate::config::RepoConnectionSettings::default(),
                )
                .unwrap_or_else(|e| panic!("{kind} probe failed: {e}"));
            assert_eq!(
                probe.get("primary_compression").and_then(|v| v.as_str()),
                Some(if kind == "xz" { "xz" } else { "bzip2" }),
                "{kind} probe compression"
            );
        }
    }

    #[test]
    fn test_sync_names_unsupported_compression_instead_of_parsing_it() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("BROKEN");
        write_repo_compressed(&repo, "broken");

        let err = sync_one(&tmp.path().join("repocache"), "BROKEN", &repo)
            .expect_err("unsupported compression must fail");
        assert!(
            err.contains("unsupported metadata compression"),
            "error should name the cause, got: {err}"
        );
    }

    #[test]
    fn test_compression_detected_from_leading_bytes_not_file_name() {
        use crate::sync::{
            detect_metadata_compression, is_primary_metadata_name, MetadataCompression,
        };

        assert_eq!(
            detect_metadata_compression(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]),
            Some(MetadataCompression::Xz)
        );
        assert_eq!(
            detect_metadata_compression(b"BZh9"),
            Some(MetadataCompression::Bzip2)
        );
        assert_eq!(
            detect_metadata_compression(&[0x1f, 0x8b, 0x08]),
            Some(MetadataCompression::Gzip)
        );
        assert_eq!(
            detect_metadata_compression(&[0x28, 0xb5, 0x2f, 0xfd]),
            Some(MetadataCompression::Zstd)
        );
        assert_eq!(
            detect_metadata_compression(b"<?xml version"),
            Some(MetadataCompression::None)
        );
        assert_eq!(detect_metadata_compression(b"RANDOM-BYTES"), None);

        assert!(is_primary_metadata_name("abc-primary.xml.xz"));
        assert!(is_primary_metadata_name("abc-primary.xml.bz2"));
        assert!(is_primary_metadata_name("abc-primary.xml.gz"));
        assert!(!is_primary_metadata_name("abc-filelists.xml.gz"));
    }

    #[test]
    fn test_normalized_sqlite_catalog_dedup_and_host_bundle_planning() {
        let tmp = tempfile::tempdir().unwrap();
        let baseos = tmp.path().join("BaseOS");
        let appstream = tmp.path().join("AppStream");
        let epel = tmp.path().join("EPEL");

        fs::create_dir_all(baseos.join("Packages")).unwrap();
        fs::create_dir_all(appstream.join("Packages")).unwrap();
        let ossl_rpm = b"MOCK-RPM-OPENSSL-LIBS-3.0.7-27";
        let nginx_rpm = b"MOCK-RPM-NGINX-1.22.1-5";
        let ossl_sha = sha256_hex(ossl_rpm);
        let nginx_sha = sha256_hex(nginx_rpm);
        fs::write(
            baseos.join("Packages/openssl-libs-3.0.7-27.el9_4.x86_64.rpm"),
            ossl_rpm,
        )
        .unwrap();
        fs::write(
            appstream.join("Packages/nginx-1.22.1-5.el9_4.x86_64.rpm"),
            nginx_rpm,
        )
        .unwrap();

        write_test_repo(
            &baseos,
            &format!(
                r#"<package type="rpm">
                <name>openssl-libs</name><arch>x86_64</arch>
                <version epoch="1" ver="3.0.7" rel="27.el9_4"/>
                <checksum type="sha256">{}</checksum>
                <size package="{}"/>
                <location href="Packages/openssl-libs-3.0.7-27.el9_4.x86_64.rpm"/>
                <format>
                  <rpm:sourcerpm>openssl-3.0.7-27.el9_4.src.rpm</rpm:sourcerpm>
                  <rpm:provides><rpm:entry name="libssl.so.3()(64bit)"/></rpm:provides>
                  <rpm:requires/>
                </format>
              </package>"#,
                ossl_sha,
                ossl_rpm.len()
            ),
        );
        write_test_repo(
            &appstream,
            &format!(
                r#"<package type="rpm">
                <name>nginx</name><arch>x86_64</arch>
                <version epoch="1" ver="1.22.1" rel="5.el9_4"/>
                <checksum type="sha256">{}</checksum>
                <size package="{}"/>
                <location href="Packages/nginx-1.22.1-5.el9_4.x86_64.rpm"/>
                <format>
                  <rpm:sourcerpm>nginx-1.22.1-5.el9_4.src.rpm</rpm:sourcerpm>
                  <rpm:provides><rpm:entry name="nginx"/></rpm:provides>
                  <rpm:requires>
                    <rpm:entry name="libssl.so.3()(64bit)"/>
                  </rpm:requires>
                </format>
              </package>"#,
                nginx_sha,
                nginx_rpm.len()
            ),
        );
        write_test_repo(
            &epel,
            r#"<package type="rpm">
                <name>prom-exporter</name><arch>x86_64</arch>
                <version epoch="0" ver="1.8.0" rel="1.el9"/>
                <checksum type="sha256">cccc3333</checksum>
                <size package="510000"/>
                <location href="Packages/prom-exporter-1.8.0-1.el9.x86_64.rpm"/>
                <format>
                  <rpm:provides><rpm:entry name="prom-exporter"/></rpm:provides>
                  <rpm:requires>
                    <rpm:entry name="libssl.so.3()(64bit)"/>
                    <rpm:entry name="libcrb-unmirrored.so.2()(64bit)"/>
                  </rpm:requires>
                </format>
              </package>"#,
        );

        let store = RepoCacheStore::open(tmp.path().join("repocache")).unwrap();

        let cfg_path = tmp.path().join("config/repos.json");
        let mut cfg = RepoServerConfig::load_or_init(&cfg_path, None).unwrap();
        cfg.settings.default_base_url = "https://mirror.internal/rhel9".to_string();
        cfg.upsert_repo(RepoEntryConfig {
            repo_id: "internal-baseos".to_string(),
            name: "Internal BaseOS".to_string(),
            source_url: "{default_base_url}/baseos/os".to_string(),
            priority: 15,
            enabled: true,
        });
        cfg.save(&cfg_path).unwrap();
        let reloaded_cfg = RepoServerConfig::load_or_init(&cfg_path, None).unwrap();
        assert_eq!(
            reloaded_cfg.resolve_url("{default_base_url}/baseos/os"),
            "https://mirror.internal/rhel9/baseos/os"
        );

        let probe_res = store
            .probe(&baseos.to_string_lossy(), &reloaded_cfg.settings)
            .unwrap();
        assert!(probe_res.get_bool("reachable"));
        assert_eq!(probe_res.get_str("revision"), "1700000123");

        let specs = vec![
            RepoSourceSpec {
                repo_id: "BaseOS".to_string(),
                source_url: baseos.to_string_lossy().to_string(),
                priority: 10,
                enabled: true,
            },
            RepoSourceSpec {
                repo_id: "AppStream".to_string(),
                source_url: appstream.to_string_lossy().to_string(),
                priority: 20,
                enabled: true,
            },
            RepoSourceSpec {
                repo_id: "EPEL".to_string(),
                source_url: epel.to_string_lossy().to_string(),
                priority: 50,
                enabled: true,
            },
        ];

        let res1 = store.sync_sources(&specs, false).unwrap();
        let synced1 = res1.get("synced_repos").unwrap().as_array().unwrap();
        assert!(synced1.iter().all(|r| !r.get_bool("cache_hit")));
        assert_eq!(res1.get_f64("resolved_dependency_edges") as usize, 2);
        assert_eq!(res1.get_f64("missing_dependency_entries") as usize, 1);

        let stats = store.catalog_stats().unwrap();
        assert_eq!(stats.total_packages, 3);
        assert!(stats.capability_count <= 8);

        let res2 = store.sync_sources(&specs, false).unwrap();
        let synced2 = res2.get("synced_repos").unwrap().as_array().unwrap();
        assert!(synced2.iter().all(|r| r.get_bool("cache_hit")));

        let mock_scan = HostScan {
            scan_id: "scan-host1".to_string(),
            hostname: "host1.internal".to_string(),
            os_name: "Red Hat Enterprise Linux".to_string(),
            os_version: "9.4".to_string(),
            arch: "x86_64".to_string(),
            kernel: String::new(),
            scanned_at: "1700000000".to_string(),
            scanner_version: "test".to_string(),
            meta: TargetMeta::default(),
            packages: vec![
                InstalledPackage {
                    source_rpm: None,
                    name: "openssl-libs".to_string(),
                    epoch: "1".to_string(),
                    version: "3.0.7".to_string(),
                    release: "24.el9".to_string(),
                    arch: "x86_64".to_string(),
                    install_time: String::new(),
                    provides: vec!["libssl.so.3()(64bit)".to_string()],
                    requires: Vec::new(),
                },
                InstalledPackage {
                    source_rpm: None,
                    name: "nginx".to_string(),
                    epoch: "1".to_string(),
                    version: "1.22.1".to_string(),
                    release: "2.el9".to_string(),
                    arch: "x86_64".to_string(),
                    install_time: String::new(),
                    provides: vec!["nginx".to_string()],
                    requires: vec!["libssl.so.3()(64bit)".to_string()],
                },
            ],
            services: Vec::new(),
        };

        let host_plan = store
            .plan_host_bundle(
                &mock_scan,
                &["nginx".to_string()],
                true,
                &reloaded_cfg.settings,
            )
            .unwrap();
        assert_eq!(host_plan.resolved_items.len(), 2);
        assert_eq!(host_plan.resolved_items[0].name, "openssl-libs");
        assert_eq!(host_plan.resolved_items[0].reason, "dependency");
        assert_eq!(host_plan.resolved_items[1].name, "nginx");
        assert_eq!(host_plan.resolved_items[1].reason, "target");

        store.set_source_enabled("EPEL", false).unwrap();
        assert_eq!(store.enabled_cached_repo_dirs().len(), 2);
        assert!(store.remove_source("EPEL").unwrap());
    }

    #[test]
    fn test_v1_table_schema_migrates_cleanly_to_v2_views() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("repocache");
        fs::create_dir_all(&cache_dir).unwrap();
        let db_path = cache_dir.join("repocache.sqlite");

        // Simulate legacy v1 repocache.sqlite (user_version = 0, repo_provides / repo_requires as TABLEs)
        {
            let legacy = Connection::open(&db_path).unwrap();
            legacy
                .execute_batch(
                    "CREATE TABLE repo_sources (repo_id TEXT PRIMARY KEY, source_url TEXT NOT NULL);
                     CREATE TABLE repo_packages (pkg_id INTEGER PRIMARY KEY AUTOINCREMENT, repo_id TEXT NOT NULL, nevra TEXT NOT NULL);
                     CREATE TABLE repo_provides (pkg_id INTEGER NOT NULL, cap_name TEXT NOT NULL, flag TEXT, evr TEXT);
                     CREATE TABLE repo_requires (pkg_id INTEGER NOT NULL, cap_name TEXT NOT NULL, flag TEXT, evr TEXT);
                     INSERT INTO repo_sources VALUES ('legacy-repo', 'https://old.example/rhel9');
                     INSERT INTO repo_packages (repo_id, nevra) VALUES ('legacy-repo', 'bash-0:5.1.8-9.el9.x86_64');
                     INSERT INTO repo_provides VALUES (1, 'bash', 'EQ', '0:5.1.8-9.el9');
                     INSERT INTO repo_requires VALUES (1, 'glibc', 'GE', '0:2.34');
                     PRAGMA user_version = 0;",
                )
                .unwrap();
        }

        // Opening via RepoCacheStore must upgrade cleanly without `use DROP TABLE to delete table repo_provides`
        let store = RepoCacheStore::open(&cache_dir).expect("legacy v1 db must migrate cleanly");
        let stats = store.catalog_stats().unwrap();
        assert_eq!(stats.total_packages, 0);

        let check_conn = Connection::open(&db_path).unwrap();
        let user_ver: i32 = check_conn
            .query_row("PRAGMA user_version;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_ver, crate::schema::REPOCACHE_SCHEMA_VERSION);
        let obj_type: String = check_conn
            .query_row(
                "SELECT type FROM sqlite_master WHERE name = 'repo_provides'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(obj_type, "view");
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn repo_paths_refuse_invalid_names_unknown_folders_and_links() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RepoCacheStore::open(tmp.path().join("cache")).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let marker = outside.join("keep");
        fs::write(&marker, "unchanged").unwrap();
        for invalid in [
            "",
            ".",
            "..",
            "../outside",
            "/absolute",
            "a/b",
            ".hidden",
            "a b",
            "a\\b",
        ] {
            assert!(store.remove_source(invalid).is_err());
            assert!(StorageName::new(invalid).is_err());
        }
        assert!(StorageName::new(&"a".repeat(241)).is_err());
        let raw = store.raw_dir().join("example");
        fs::create_dir(&raw).unwrap();
        assert!(!store.remove_source("example").unwrap());
        assert!(raw.is_dir());
        fs::remove_dir(raw).unwrap();
        symlink(&outside, store.raw_dir().join("example")).unwrap();
        let spec = RepoSourceSpec {
            repo_id: "example".into(),
            source_url: outside.to_string_lossy().into(),
            priority: 1,
            enabled: true,
        };
        assert!(store.sync_sources(&[spec], false).is_err());
        assert!(!outside.join("repodata").exists());
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO repo_sources(repo_id, source_url, kind) VALUES ('example','local','local')",
                [],
            )
            .unwrap();
        assert!(store.remove_source("example").is_err());
        assert_eq!(fs::read_to_string(marker).unwrap(), "unchanged");
    }

    #[test]
    fn resolves_file_provides_rich_deps_and_avoids_i686_leakage_for_x86_64() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("mock-ubi9");
        let repodata_dir = repo_dir.join("repodata");
        fs::create_dir_all(&repodata_dir).unwrap();

        let primary_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="7">
  <package type="rpm">
    <name>bash</name><arch>x86_64</arch><version epoch="0" ver="5.1.8" rel="9.el9"/>
    <location href="Packages/bash.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>bash-5.1.8-9.el9.src.rpm</rpm:sourcerpm>
      <rpm:provides><rpm:entry name="bash" flags="EQ" epoch="0" ver="5.1.8" rel="9.el9"/></rpm:provides>
      <file>/usr/bin/bash</file><file>/usr/bin/sh</file>
    </format>
  </package>
  <package type="rpm">
    <name>perl-interpreter</name><arch>x86_64</arch><version epoch="4" ver="5.32.1" rel="484.el9_8"/>
    <location href="Packages/perl-interpreter.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>perl-5.32.1-484.el9_8.src.rpm</rpm:sourcerpm>
      <rpm:provides><rpm:entry name="perl-interpreter" flags="EQ" epoch="4" ver="5.32.1" rel="484.el9_8"/></rpm:provides>
      <file>/usr/bin/perl</file>
    </format>
  </package>
  <package type="rpm">
    <name>glibc-gconv-extra</name><arch>x86_64</arch><version epoch="0" ver="2.34" rel="290.el9_9"/>
    <location href="Packages/glibc-gconv-extra.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>glibc-2.34-290.el9_9.src.rpm</rpm:sourcerpm>
      <rpm:provides><rpm:entry name="glibc-gconv-extra(x86-64)" flags="EQ" epoch="0" ver="2.34" rel="290.el9_9"/></rpm:provides>
    </format>
  </package>
  <package type="rpm">
    <name>redhat-rpm-config</name><arch>noarch</arch><version epoch="0" ver="207" rel="1.el9"/>
    <location href="Packages/redhat-rpm-config.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>redhat-rpm-config-207-1.el9.src.rpm</rpm:sourcerpm>
      <rpm:provides><rpm:entry name="redhat-rpm-config" flags="EQ" epoch="0" ver="207" rel="1.el9"/></rpm:provides>
    </format>
  </package>
  <package type="rpm">
    <name>glibc</name><arch>i686</arch><version epoch="0" ver="2.34" rel="290.el9_9"/>
    <location href="Packages/glibc.i686.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>glibc-2.34-290.el9_9.src.rpm</rpm:sourcerpm>
      <rpm:provides><rpm:entry name="libc-core" flags="EQ" epoch="0" ver="2.34" rel="290.el9_9"/></rpm:provides>
      <rpm:requires><rpm:entry name="only-x86-64-common"/></rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>glibc</name><arch>x86_64</arch><version epoch="0" ver="2.34" rel="290.el9_9"/>
    <location href="Packages/glibc.x86_64.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>glibc-2.34-290.el9_9.src.rpm</rpm:sourcerpm>
      <rpm:provides><rpm:entry name="libc-core" flags="EQ" epoch="0" ver="2.34" rel="290.el9_9"/></rpm:provides>
      <rpm:requires>
        <rpm:entry name="(glibc-gconv-extra(x86-64) = 2.34-290.el9_9 if redhat-rpm-config)"/>
        <rpm:entry name="(/usr/bin/bash or /bin/bash)"/>
        <rpm:entry name="/bin/sh"/>
      </rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>perl-helper</name><arch>noarch</arch><version epoch="0" ver="1.0" rel="1.el9"/>
    <location href="Packages/perl-helper.noarch.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>perl-helper-1.0-1.el9.src.rpm</rpm:sourcerpm>
      <rpm:requires>
        <rpm:entry name="/usr/bin/perl"/>
        <rpm:entry name="libc-core"/>
      </rpm:requires>
    </format>
  </package>
</metadata>"#;
        fs::write(repodata_dir.join("primary.xml"), primary_xml).unwrap();

        let store = RepoCacheStore::open(tmp.path().join("cache")).unwrap();
        let spec = RepoSourceSpec {
            repo_id: "ubi9-test".into(),
            source_url: repo_dir.to_string_lossy().into(),
            priority: 10,
            enabled: true,
        };
        store.sync_sources(&[spec], true).unwrap();

        let plan = store.plan(&["perl-helper".to_string()], "x86_64").unwrap();
        let missing = plan
            .get("missing_dependencies")
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(
            missing.is_empty(),
            "expected zero missing deps, got: {missing:?}"
        );
        let manifest = plan
            .get("download_manifest")
            .and_then(|v| v.as_array())
            .unwrap();
        let nevras: Vec<String> = manifest.iter().map(|m| m.get_str("nevra")).collect();
        assert!(
            nevras.iter().all(|n| !n.ends_with(".i686")),
            "x86_64 plan must not pull i686 packages: {nevras:?}"
        );
        assert!(nevras.iter().any(|n| n.starts_with("bash-")));
        assert!(nevras.iter().any(|n| n.starts_with("perl-interpreter-")));
        assert!(nevras
            .iter()
            .any(|n| n.starts_with("glibc-0:2.34-290.el9_9.x86_64")));
    }

    #[test]
    fn sorts_by_latest_evr_and_prioritizes_target_rhel_release_backports() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("mock-multi-release");
        let repodata_dir = repo_dir.join("repodata");
        fs::create_dir_all(&repodata_dir).unwrap();

        let primary_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="7">
  <package type="rpm">
    <name>docker-ce</name><arch>x86_64</arch><version epoch="3" ver="20.10.15" rel="3.el9"/>
    <location href="Packages/docker-old.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>docker-ce.src.rpm</rpm:sourcerpm></format>
  </package>
  <package type="rpm">
    <name>docker-ce</name><arch>x86_64</arch><version epoch="3" ver="28.1.1" rel="1.el9"/>
    <location href="Packages/docker-new.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>docker-ce.src.rpm</rpm:sourcerpm></format>
  </package>
  <package type="rpm">
    <name>openssl</name><arch>x86_64</arch><version epoch="1" ver="3.0.7" rel="27.el9_4"/>
    <location href="Packages/openssl-94-old.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>openssl.src.rpm</rpm:sourcerpm></format>
  </package>
  <package type="rpm">
    <name>openssl</name><arch>x86_64</arch><version epoch="1" ver="3.0.7" rel="28.el9_4"/>
    <location href="Packages/openssl-94-new.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>openssl.src.rpm</rpm:sourcerpm></format>
  </package>
  <package type="rpm">
    <name>openssl</name><arch>x86_64</arch><version epoch="1" ver="3.5.9" rel="1.el9_9"/>
    <location href="Packages/openssl-99.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>openssl.src.rpm</rpm:sourcerpm></format>
  </package>
  <package type="rpm">
    <name>maven</name><arch>noarch</arch><version epoch="1" ver="3.8.5" rel="6.module+el9.4.0+21292+f76c4bf2"/>
    <location href="Packages/maven-94.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>maven.src.rpm</rpm:sourcerpm></format>
  </package>
  <package type="rpm">
    <name>maven</name><arch>noarch</arch><version epoch="1" ver="3.9.9" rel="13.module+el9.8.0+24092+eb9f67d0"/>
    <location href="Packages/maven-98.rpm"/><size package="100"/>
    <format><rpm:sourcerpm>maven.src.rpm</rpm:sourcerpm></format>
  </package>
</metadata>"#;
        fs::write(repodata_dir.join("primary.xml"), primary_xml).unwrap();

        let store = RepoCacheStore::open(tmp.path().join("cache")).unwrap();
        let spec = RepoSourceSpec {
            repo_id: "multi-rel".into(),
            source_url: repo_dir.to_string_lossy().into(),
            priority: 10,
            enabled: true,
        };
        store.sync_sources(&[spec], true).unwrap();

        // Without OS version: latest EVR always wins (docker-ce 28.1.1, openssl 3.5.9).
        let docker = store
            .search_packages_for_os("docker-ce", None, Some("x86_64"), None, 5)
            .unwrap();
        assert_eq!(docker.as_array().unwrap()[0].get_str("version"), "28.1.1");

        let openssl_latest = store
            .search_packages_for_os("openssl", None, Some("x86_64"), None, 5)
            .unwrap();
        assert_eq!(
            openssl_latest.as_array().unwrap()[0].get_str("release"),
            "1.el9_9"
        );

        // With RHEL 9.4 selected: latest el9_4 backport (28.el9_4) beats both 27.el9_4 and 1.el9_9!
        let openssl_94 = store
            .search_packages_for_os("openssl", None, Some("x86_64"), Some("9.4"), 5)
            .unwrap();
        let first = &openssl_94.as_array().unwrap()[0];
        assert_eq!(first.get_str("release"), "28.el9_4");
        assert_eq!(first.get_str("release_match"), "exact");

        // Modular el9.4.0 backport beats modular el9.8.0 when RHEL 9.4 is selected!
        let maven_94 = store
            .search_packages_for_os("maven", None, Some("x86_64"), Some("9.4"), 5)
            .unwrap();
        assert_eq!(maven_94.as_array().unwrap()[0].get_str("version"), "3.8.5");
        assert_eq!(
            maven_94.as_array().unwrap()[0].get_str("release_match"),
            "exact"
        );

        // Dependency planning for RHEL 9.4 also selects the RHEL 9.4 backport package!
        let plan_94 = store
            .plan_for_os(&["openssl".to_string()], "x86_64", Some("9.4"))
            .unwrap();
        let nevra_94 = plan_94
            .get("download_manifest")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get_str("nevra");
        assert_eq!(nevra_94, "openssl-1:3.0.7-28.el9_4.x86_64");
    }

    #[test]
    fn package_detail_returns_description_url_license_and_versions() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("mock-detail");
        let repodata_dir = repo_dir.join("repodata");
        fs::create_dir_all(&repodata_dir).unwrap();

        let primary_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="2">
  <package type="rpm">
    <name>libfoo</name><arch>x86_64</arch><version epoch="0" ver="1.2.3" rel="1.el9_4"/>
    <summary>Fast Foo library</summary>
    <description>Libfoo implements high-speed Foo processing for enterprise workloads.</description>
    <url>https://example.org/libfoo</url>
    <location href="Packages/libfoo.rpm"/><size package="2048"/>
    <format>
      <rpm:license>MIT</rpm:license>
      <rpm:sourcerpm>libfoo-1.2.3-1.el9_4.src.rpm</rpm:sourcerpm>
      <rpm:provides><rpm:entry name="libfoo.so.1()(64bit)"/></rpm:provides>
    </format>
  </package>
  <package type="rpm">
    <name>foo-cli</name><arch>x86_64</arch><version epoch="0" ver="1.2.3" rel="1.el9_4"/>
    <summary>Foo command line tool</summary>
    <description>Command-line frontend for libfoo.</description>
    <url>https://example.org/foo-cli</url>
    <location href="Packages/foo-cli.rpm"/><size package="1024"/>
    <format>
      <rpm:license>Apache-2.0</rpm:license>
      <rpm:sourcerpm>libfoo-1.2.3-1.el9_4.src.rpm</rpm:sourcerpm>
      <rpm:requires><rpm:entry name="libfoo.so.1()(64bit)"/></rpm:requires>
    </format>
  </package>
</metadata>"#;
        fs::write(repodata_dir.join("primary.xml"), primary_xml).unwrap();

        let store = RepoCacheStore::open(tmp.path().join("cache")).unwrap();
        let spec = RepoSourceSpec {
            repo_id: "detail-repo".into(),
            source_url: repo_dir.to_string_lossy().into(),
            priority: 10,
            enabled: true,
        };
        store.sync_sources(&[spec], true).unwrap();

        let detail = store
            .package_detail("libfoo", "x86_64", Some("9.4"))
            .unwrap()
            .expect("libfoo detail");
        assert_eq!(detail.get_str("summary"), "Fast Foo library");
        assert_eq!(
            detail.get_str("description"),
            "Libfoo implements high-speed Foo processing for enterprise workloads."
        );
        assert_eq!(detail.get_str("url"), "https://example.org/libfoo");
        assert_eq!(detail.get_str("license"), "MIT");
        assert_eq!(detail.get_str("release_match"), "exact");
        let revs = detail
            .get("reverse_dependents")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(revs.len(), 1);
        assert_eq!(revs[0].get_str("name"), "foo-cli");
    }
}
