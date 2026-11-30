//! `rhel-repocache`: Local repository metadata mirror cache (`raw/<repo_id>/repodata/`)
//! backed by a structured relational SQLite catalog (`repocache.sqlite`).

pub mod query;
pub mod schema;
pub mod sync;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rhel_core::json::{obj, JsonValue};
use rusqlite::Connection;

use crate::schema::open_repocache_db;
use crate::sync::{rebuild_cross_repo_graph, sync_repo_source, RepoSourceSpec};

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

    /// Synchronizes one or more local/remote repositories incrementally (skipping unchanged SHA-256)
    /// and rebuilds the unified cross-repository dependency & missing-provider tables if any repo changed.
    pub fn sync_sources(&self, specs: &[RepoSourceSpec], force: bool) -> Result<JsonValue, String> {
        let mut guard = self.conn.lock().unwrap();
        let raw_root = self.cache_dir.join("raw");

        let mut outcomes = Vec::new();
        let mut any_updated = force;

        for spec in specs {
            let out = sync_repo_source(&mut guard, &raw_root, spec, force)
                .map_err(|e| format!("sync {}: {}", spec.repo_id, e))?;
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
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd xmlns=\"http://linux.duke.edu/metadata/repo\"><data type=\"primary\"><checksum type=\"sha256\">{}</checksum><location href=\"repodata/{}\"/></data></repomd>",
            sha, fname
        );
        fs::write(repodata.join("repomd.xml"), repomd).unwrap();
    }

    #[test]
    fn test_incremental_sha256_cache_and_sqlite_cross_repo_plan() {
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

        // 1st sync: cache_hit must be false for all 3 repos
        let res1 = store.sync_sources(&specs, false).unwrap();
        let synced1 = res1.get("synced_repos").unwrap().as_array().unwrap();
        assert!(synced1.iter().all(|r| !r.get_bool("cache_hit")));
        assert_eq!(res1.get_f64("resolved_dependency_edges") as usize, 2);
        assert_eq!(res1.get_f64("missing_dependency_entries") as usize, 1);

        // 2nd sync without upstream changes: O(1) incremental SHA-256 cache_hit = true!
        let res2 = store.sync_sources(&specs, false).unwrap();
        let synced2 = res2.get("synced_repos").unwrap().as_array().unwrap();
        assert!(synced2.iter().all(|r| r.get_bool("cache_hit")));

        // Verify raw repomd.xml & primary.xml.gz were cached locally under raw/<repo_id>/repodata/
        assert!(tmp.path().join("repocache/raw/BaseOS/repodata/repomd.xml").is_file());

        // Search by srpm_name (`openssl` -> finds `openssl-libs`)
        let found = store.search_packages("openssl", None, Some("x86_64"), 10).unwrap();
        let arr = found.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0].get_str("srpm_name"), "openssl");
        assert_eq!(arr[0].get_str("pkg_sha256"), "aaaa1111");

        // Cross-repo plan for `prom-exporter`: resolves BaseOS `openssl-libs`, flags missing CRB lib
        let plan = store.plan(&["prom-exporter".to_string()], "x86_64").unwrap();
        assert_eq!(plan.get("download_manifest").unwrap().as_array().unwrap().len(), 2);
        assert_eq!(plan.get("missing_dependencies").unwrap().as_array().unwrap().len(), 1);

        // Reverse blast radius for `openssl-libs`: hits both `nginx` (AppStream) and `prom-exporter` (EPEL)
        let blast = store.plan(&["openssl-libs".to_string()], "x86_64").unwrap();
        assert_eq!(blast.get("reverse_blast_radius").unwrap().as_array().unwrap().len(), 2);
    }
}
