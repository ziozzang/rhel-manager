//! `rhel-repocache`: Configurable external/local RPM repository metadata mirror cache (`raw/<repo_id>/repodata/`)
//! and on-demand RPM payload cache (`packages/<repo_id>/`) backed by an optimized, capability-normalized
//! SQLite 3 catalog (`repocache.sqlite`).

pub mod config;
pub mod mirror;
pub mod query;
pub mod schema;
pub mod sync;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rhel_core::json::{obj, JsonValue};
use rhel_core::model::{BundlePlan, HostScan};
use rusqlite::{params, Connection};

use crate::config::RepoConnectionSettings;
use crate::mirror::{MirrorOptions, MirrorProgress, MirrorSummary};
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
        std::fs::create_dir_all(cache_dir.join("raw"))
            .map_err(|e| format!("create repocache raw dir: {}", e))?;
        std::fs::create_dir_all(cache_dir.join("packages"))
            .map_err(|e| format!("create repocache packages dir: {}", e))?;
        let db_path = cache_dir.join("repocache.sqlite");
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

        let mut outcomes = Vec::new();
        let mut failed_repos = Vec::new();
        let mut any_updated = force;

        for spec in specs {
            match sync_repo_source_with_settings(&mut guard, &raw_root, spec, settings, force) {
                Ok(out) => {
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
                Err(e) => {
                    let msg = format!("{:#}", e);
                    if specs.len() == 1 {
                        return Err(format!("sync {}: {}", spec.repo_id, msg));
                    }
                    failed_repos.push(obj(vec![
                        ("repo_id", JsonValue::String(spec.repo_id.clone())),
                        ("source_url", JsonValue::String(spec.source_url.clone())),
                        ("error", JsonValue::String(msg)),
                    ]));
                }
            }
        }

        if outcomes.is_empty() && !failed_repos.is_empty() {
            let first_err = failed_repos[0].get_str("error");
            let first_id = failed_repos[0].get_str("repo_id");
            return Err(format!("sync {}: {}", first_id, first_err));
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
            ("failed_repos", JsonValue::Array(failed_repos)),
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
        let mut guard = self.conn.lock().unwrap();
        let affected = guard
            .execute("DELETE FROM repo_sources WHERE repo_id = ?1", params![repo_id])
            .map_err(|e| e.to_string())?;
        let raw_dir = self.cache_dir.join("raw").join(repo_id);
        if raw_dir.is_dir() {
            let _ = std::fs::remove_dir_all(raw_dir);
        }
        let pkg_dir = self.cache_dir.join("packages").join(repo_id);
        if pkg_dir.is_dir() {
            let _ = std::fs::remove_dir_all(pkg_dir);
        }
        if affected > 0 {
            let _ = rebuild_cross_repo_graph(&mut guard);
        }
        Ok(affected > 0)
    }

    /// Returns `(repo_id, raw/<repo_id>)` for all enabled repositories that have cached `repodata` on disk.
    pub fn enabled_cached_repo_dirs(&self) -> Vec<(String, PathBuf)> {
        let guard = self.conn.lock().unwrap();
        let Ok(mut stmt) =
            guard.prepare("SELECT repo_id FROM repo_sources WHERE enabled = 1 ORDER BY priority ASC")
        else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for id in rows.flatten() {
            let dir = self.cache_dir.join("raw").join(&id);
            if dir.join("repodata").is_dir() {
                out.push((id, dir));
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
        let guard = self.conn.lock().unwrap();
        query::search_packages(&guard, q, repo_id, arch, limit).map_err(|e| e.to_string())
    }

    pub fn plan(&self, packages: &[String], arch: &str) -> Result<JsonValue, String> {
        let guard = self.conn.lock().unwrap();
        query::query_dependency_plan(&guard, packages, arch).map_err(|e| e.to_string())
    }

    pub fn repo_graph(
        &self,
        packages: &[String],
        arch: &str,
        baseline_scan: Option<&HostScan>,
        include_base_os: bool,
        max_depth: usize,
    ) -> Result<JsonValue, String> {
        let guard = self.conn.lock().unwrap();
        query::query_repo_dependency_graph(
            &guard,
            packages,
            arch,
            baseline_scan,
            include_base_os,
            max_depth,
        )
        .map_err(|e| e.to_string())
    }

    pub fn plan_host_bundle(
        &self,
        scan: &HostScan,
        target_pkgs: &[String],
        materialize_rpms: bool,
        settings: &RepoConnectionSettings,
    ) -> Result<BundlePlan, String> {
        let (mut plan, cands) = {
            let guard = self.conn.lock().unwrap();
            query::resolve_host_bundle_plan(&guard, &self.cache_dir, scan, target_pkgs)
                .map_err(|e| format!("{:#}", e))?
        };
        if materialize_rpms {
            query::materialize_bundle_items_parallel(&self.cache_dir, &mut plan, &cands, settings)
                .map_err(|e| format!("{:#}", e))?;
        }
        Ok(plan)
    }

    /// Resolves arbitrary packages (including uninstalled `foo`) + transitive dependencies
    /// across enabled repos, releasing the SQLite mutex BEFORE parallel HTTP RPM downloads.
    pub fn plan_auto_bundle(
        &self,
        target_pkgs: &[String],
        arch: &str,
        baseline_scan: Option<&HostScan>,
        materialize_rpms: bool,
        settings: &RepoConnectionSettings,
    ) -> Result<(BundlePlan, JsonValue), String> {
        self.plan_auto_bundle_with_mode(
            target_pkgs,
            arch,
            baseline_scan,
            None,
            materialize_rpms,
            settings,
        )
    }

    pub fn plan_auto_bundle_with_mode(
        &self,
        target_pkgs: &[String],
        arch: &str,
        baseline_scan: Option<&HostScan>,
        mode_override: Option<&str>,
        materialize_rpms: bool,
        settings: &RepoConnectionSettings,
    ) -> Result<(BundlePlan, JsonValue), String> {
        let prep = {
            let guard = self.conn.lock().unwrap();
            query::resolve_auto_bundle_plan(
                &guard,
                &self.cache_dir,
                target_pkgs,
                arch,
                baseline_scan,
                mode_override,
            )
            .map_err(|e| format!("{:#}", e))?
        };
        query::finish_auto_bundle_plan(&self.cache_dir, prep, materialize_rpms, settings)
            .map_err(|e| format!("{:#}", e))
    }

    /// Mirrors an upstream repository (`opts.repo_id` / `opts.source_url`) into a local directory
    /// (`opts.dest_dir`), ensuring metadata is synced in `repocache.sqlite` first.
    pub fn mirror_to_directory<F>(
        &self,
        opts: &MirrorOptions,
        priority: i32,
        settings: &RepoConnectionSettings,
        on_progress: F,
    ) -> Result<MirrorSummary, String>
    where
        F: FnMut(MirrorProgress),
    {
        let spec = RepoSourceSpec {
            repo_id: opts.repo_id.clone(),
            source_url: opts.source_url.clone(),
            priority,
            enabled: true,
        };
        self.sync_sources_with_settings(&[spec], settings, false)?;
        let guard = self.conn.lock().unwrap();
        mirror::mirror_repo_to_directory(&guard, &self.cache_dir, opts, settings, on_progress)
            .map_err(|e| format!("{:#}", e))
    }

    /// Runs a read query closure with locked access to `&Connection` and `cache_dir`.
    pub fn with_conn<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&Connection, &Path) -> Result<T, String>,
    {
        let guard = self.conn.lock().unwrap();
        f(&guard, &self.cache_dir)
    }

    /// Materializes and SHA-256 verifies a specific `(repo_id, rpm_filename)` without holding the SQLite lock during HTTP download.
    pub fn materialize_rpm_for_serving(
        &self,
        repo_id: &str,
        rpm_filename: &str,
        settings: &RepoConnectionSettings,
    ) -> Result<(PathBuf, String, u64), String> {
        let cand = {
            let guard = self.conn.lock().unwrap();
            query::lookup_rpm_candidate_by_repo_and_file(&guard, repo_id, rpm_filename)
                .map_err(|e| format!("{:#}", e))?
        };
        query::ensure_cached_rpm_payload(&self.cache_dir, &cand, rpm_filename, settings)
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
        cfg.upsert_repo(RepoEntryConfig::new(
            "internal-baseos",
            "Internal BaseOS",
            "{default_base_url}/baseos/os",
            15,
            true,
        ));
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
            ..Default::default()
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

    #[test]
    fn test_docker_ce_and_nvidia_cuda_cross_repo_bundle_resolution() {
        let tmp = tempfile::tempdir().unwrap();
        let baseos = tmp.path().join("BaseOS");
        let docker_repo = tmp.path().join("docker-ce-stable");
        let cuda_repo = tmp.path().join("nvidia-cuda");

        fs::create_dir_all(baseos.join("Packages")).unwrap();
        fs::create_dir_all(docker_repo.join("Packages")).unwrap();
        fs::create_dir_all(&cuda_repo).unwrap();

        let seccomp_rpm = b"MOCK-RPM-LIBSECCOMP-2.5.2";
        let containerd_rpm = b"MOCK-RPM-CONTAINERD-1.7.27";
        let docker_rpm = b"MOCK-RPM-DOCKER-CE-29.10.1";
        let cuda_drv_rpm = b"MOCK-RPM-KMOD-NVIDIA-570.86";

        let seccomp_sha = sha256_hex(seccomp_rpm);
        let containerd_sha = sha256_hex(containerd_rpm);
        let docker_sha = sha256_hex(docker_rpm);
        let cuda_drv_sha = sha256_hex(cuda_drv_rpm);

        fs::write(baseos.join("Packages/libseccomp-2.5.2-2.el9.x86_64.rpm"), seccomp_rpm).unwrap();
        fs::write(docker_repo.join("Packages/containerd.io-1.7.27-3.1.el9.x86_64.rpm"), containerd_rpm).unwrap();
        fs::write(docker_repo.join("Packages/docker-ce-29.10.1-1.el9.x86_64.rpm"), docker_rpm).unwrap();
        fs::write(cuda_repo.join("kmod-nvidia-570.86.15-1.el9.x86_64.rpm"), cuda_drv_rpm).unwrap();

        write_test_repo(
            &baseos,
            &format!(
                r#"<package type="rpm">
                    <name>libseccomp</name><arch>x86_64</arch>
                    <version epoch="0" ver="2.5.2" rel="2.el9"/>
                    <checksum type="sha256">{}</checksum>
                    <size package="{}"/>
                    <location href="Packages/libseccomp-2.5.2-2.el9.x86_64.rpm"/>
                    <format><rpm:provides><rpm:entry name="libseccomp" flags="EQ" epoch="0" ver="2.5.2" rel="2.el9"/></rpm:provides><rpm:requires/></format>
                </package>"#,
                seccomp_sha,
                seccomp_rpm.len()
            ),
        );
        write_test_repo(
            &docker_repo,
            &format!(
                r#"<package type="rpm">
                    <name>containerd.io</name><arch>x86_64</arch>
                    <version epoch="0" ver="1.7.27" rel="3.1.el9"/>
                    <checksum type="sha256">{}</checksum>
                    <size package="{}"/>
                    <location href="Packages/containerd.io-1.7.27-3.1.el9.x86_64.rpm"/>
                    <format>
                      <rpm:provides><rpm:entry name="containerd.io" flags="EQ" epoch="0" ver="1.7.27" rel="3.1.el9"/></rpm:provides>
                      <rpm:requires><rpm:entry name="libseccomp" flags="GE" epoch="0" ver="2.5"/></rpm:requires>
                    </format>
                </package>
                <package type="rpm">
                    <name>docker-ce</name><arch>x86_64</arch>
                    <version epoch="3" ver="29.10.1" rel="1.el9"/>
                    <checksum type="sha256">{}</checksum>
                    <size package="{}"/>
                    <location href="Packages/docker-ce-29.10.1-1.el9.x86_64.rpm"/>
                    <format>
                      <rpm:provides><rpm:entry name="docker-ce"/></rpm:provides>
                      <rpm:requires><rpm:entry name="containerd.io" flags="GE" epoch="0" ver="1.6.24"/></rpm:requires>
                    </format>
                </package>"#,
                containerd_sha,
                containerd_rpm.len(),
                docker_sha,
                docker_rpm.len()
            ),
        );
        write_test_repo(
            &cuda_repo,
            &format!(
                r#"<package type="rpm">
                    <name>kmod-nvidia</name><arch>x86_64</arch>
                    <version epoch="3" ver="570.86.15" rel="1.el9"/>
                    <checksum type="sha256">{}</checksum>
                    <size package="{}"/>
                    <location href="./kmod-nvidia-570.86.15-1.el9.x86_64.rpm"/>
                    <format><rpm:provides><rpm:entry name="kmod-nvidia"/></rpm:provides><rpm:requires/></format>
                </package>"#,
                cuda_drv_sha,
                cuda_drv_rpm.len()
            ),
        );

        let store = RepoCacheStore::open(tmp.path().join("repocache")).unwrap();
        let specs = vec![
            RepoSourceSpec { repo_id: "BaseOS".into(), source_url: baseos.to_string_lossy().into(), priority: 10, enabled: true },
            RepoSourceSpec { repo_id: "docker-ce-stable".into(), source_url: docker_repo.to_string_lossy().into(), priority: 55, enabled: true },
            RepoSourceSpec { repo_id: "nvidia-cuda".into(), source_url: cuda_repo.to_string_lossy().into(), priority: 60, enabled: true },
        ];
        store.sync_sources(&specs, false).unwrap();

        let cuda_hits = store.search_packages("kmod-nvidia", Some("nvidia-cuda"), None, 10).unwrap();
        let first_hit = &cuda_hits.as_array().unwrap()[0];
        assert!(!first_hit.get_str("download_url").contains("/./"));

        let gpu_host = HostScan {
            scan_id: "scan-gpu01".into(),
            hostname: "gpu-node01".into(),
            os_name: "Red Hat Enterprise Linux".into(),
            os_version: "9.4".into(),
            arch: "x86_64".into(),
            kernel: String::new(),
            scanned_at: "1700000000".into(),
            scanner_version: "test".into(),
            meta: TargetMeta::default(),
            packages: Vec::new(),
            services: Vec::new(),
            ..Default::default()
        };
        let bundle = store
            .plan_host_bundle(
                &gpu_host,
                &["docker-ce".into(), "kmod-nvidia".into()],
                true,
                &RepoConnectionSettings::default(),
            )
            .unwrap();
        assert_eq!(bundle.resolved_items.len(), 4);
        let names: Vec<_> = bundle.resolved_items.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"libseccomp"));
        assert!(names.contains(&"containerd.io"));
        assert!(names.contains(&"docker-ce"));
        assert!(names.contains(&"kmod-nvidia"));
    }
}
