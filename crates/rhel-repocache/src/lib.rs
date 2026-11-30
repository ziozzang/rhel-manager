//! `rhel-repocache`: Configurable external/local RPM repository metadata mirror cache (`raw/<repo_id>/repodata/`)
//! backed by a structured relational SQLite catalog (`repocache.sqlite`).

pub mod config;
pub mod query;
pub mod schema;
pub mod sync;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rhel_core::json::{obj, JsonValue};
use rusqlite::{params, Connection};

use crate::config::RepoConnectionSettings;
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
            .map_err(|e| format!("create repocache dir: {}", e))?;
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
                .query_row("SELECT COUNT(*) FROM repo_resolved_deps", [], |row| row.get(0))
                .unwrap_or(0);
            let m: i64 = guard
                .query_row("SELECT COUNT(*) FROM repo_missing_deps", [], |row| row.get(0))
                .unwrap_or(0);
            (r as usize, m as usize)
        };

        Ok(obj(vec![
            ("synced_repos", JsonValue::Array(outcomes)),
            ("resolved_dependency_edges", JsonValue::Number(resolved_edges as f64)),
            ("missing_dependency_entries", JsonValue::Number(missing_deps as f64)),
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
        if affected > 0 {
            let _ = rebuild_cross_repo_graph(&mut guard);
        }
        Ok(affected > 0)
    }

    /// Returns `(repo_id, raw/<repo_id>)` for all enabled repositories that have cached `repodata` on disk.
    pub fn enabled_cached_repo_dirs(&self) -> Vec<(String, PathBuf)> {
        let guard = self.conn.lock().unwrap();
        let Ok(mut stmt) = guard.prepare(
            "SELECT repo_id FROM repo_sources WHERE enabled = 1 ORDER BY priority ASC",
        ) else {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RepoEntryConfig, RepoServerConfig};
    use flate2::write::GzEncoder;
    use flate2::Compression;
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
    fn test_incremental_sha256_cache_probe_config_and_sqlite_cross_repo_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let baseos = tmp.path().join("BaseOS");
        let appstream = tmp.path().join("AppStream");
        let epel = tmp.path().join("EPEL");

        write_test_repo(
            &baseos,
            r#"<package type="rpm">
                <name>openssl-libs</name><arch>x86_64</arch>
                <version epoch="1" ver="3.0.7" rel="27.el9_4"/>
                <checksum type="sha256">aaaa1111</checksum>
                <size package="2200000"/>
                <location href="Packages/openssl-libs-3.0.7-27.el9_4.x86_64.rpm"/>
                <format>
                  <rpm:sourcerpm>openssl-3.0.7-27.el9_4.src.rpm</rpm:sourcerpm>
                  <rpm:provides><rpm:entry name="libssl.so.3()(64bit)"/></rpm:provides>
                  <rpm:requires/>
                </format>
              </package>"#,
        );
        write_test_repo(
            &appstream,
            r#"<package type="rpm">
                <name>nginx</name><arch>x86_64</arch>
                <version epoch="1" ver="1.22.1" rel="5.el9_4"/>
                <checksum type="sha256">bbbb2222</checksum>
                <size package="980000"/>
                <location href="Packages/nginx-1.22.1-5.el9_4.x86_64.rpm"/>
                <format>
                  <rpm:sourcerpm>nginx-1.22.1-5.el9_4.src.rpm</rpm:sourcerpm>
                  <rpm:provides><rpm:entry name="nginx"/></rpm:provides>
                  <rpm:requires>
                    <rpm:entry name="openssl-libs" flags="GE" epoch="1" ver="3.0.7" rel="27.el9_4"/>
                  </rpm:requires>
                </format>
              </package>"#,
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

        // Test live repomd.xml probe + config `{default_base_url}` substitution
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

        let res2 = store.sync_sources(&specs, false).unwrap();
        let synced2 = res2.get("synced_repos").unwrap().as_array().unwrap();
        assert!(synced2.iter().all(|r| r.get_bool("cache_hit")));

        let found = store.search_packages("openssl", None, Some("x86_64"), 10).unwrap();
        assert_eq!(found.as_array().unwrap().len(), 1);

        let plan = store.plan(&["prom-exporter".to_string()], "x86_64").unwrap();
        assert_eq!(plan.get("download_manifest").unwrap().as_array().unwrap().len(), 2);

        // Toggle & remove source test
        store.set_source_enabled("EPEL", false).unwrap();
        assert_eq!(store.enabled_cached_repo_dirs().len(), 2);
        assert!(store.remove_source("EPEL").unwrap());
    }
}
