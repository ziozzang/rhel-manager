use rhel_repocache::schema::open_repocache_db;

// SRV-10: upgrading an existing v2 catalog adds the index without replacing rows.
#[test]
fn reopening_a_v2_catalog_preserves_packages_and_indexes_exact_nevra() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("catalog.sqlite");
    {
        let db = open_repocache_db(&path)?;
        db.execute_batch(
            "DROP INDEX idx_rp_nevra;
             INSERT INTO repo_sources(repo_id, source_url, kind) VALUES ('base', 'fixture', 'local');
             INSERT INTO repo_packages(pkg_id, repo_id, nevra, name, version, release, arch)
             VALUES (42, 'base', 'demo-0:1-1.noarch', 'demo', '1', '1', 'noarch');",
        )?;
    }
    for _ in 0..2 {
        let db = open_repocache_db(&path)?;
        let nevra = "demo-0:1-1.noarch";
        let id: i64 = db.query_row(
            "SELECT pkg_id FROM repo_packages WHERE nevra = ?1",
            [nevra],
            |row| row.get(0),
        )?;
        assert_eq!(id, 42);
        let plan: String = db.query_row(
            "EXPLAIN QUERY PLAN SELECT pkg_id FROM repo_packages WHERE nevra = ?1",
            [nevra],
            |row| row.get(3),
        )?;
        assert!(plan.contains("idx_rp_nevra"), "{plan}");
    }
    Ok(())
}

#[test]
fn reopening_v2_catalog_migrates_to_v3_and_preserves_packages() -> anyhow::Result<()> {
    use rhel_repocache::RepoCacheStore;

    let dir = tempfile::tempdir()?;
    let cache_dir = dir.path().join("repocache");
    std::fs::create_dir_all(&cache_dir)?;
    let db_path = cache_dir.join("repocache.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute_batch(
            "CREATE TABLE repo_sources (
               repo_id TEXT PRIMARY KEY,
               source_url TEXT NOT NULL,
               kind TEXT NOT NULL DEFAULT 'http',
               priority INTEGER NOT NULL DEFAULT 100,
               enabled INTEGER NOT NULL DEFAULT 1,
               primary_sha256 TEXT NOT NULL DEFAULT '',
               pkg_count INTEGER NOT NULL DEFAULT 0,
               synced_at TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE repo_packages (
               pkg_id INTEGER PRIMARY KEY AUTOINCREMENT,
               repo_id TEXT NOT NULL,
               nevra TEXT NOT NULL UNIQUE,
               name TEXT NOT NULL,
               epoch TEXT NOT NULL DEFAULT '0',
               version TEXT NOT NULL,
               release TEXT NOT NULL,
               arch TEXT NOT NULL,
               srpm_name TEXT NOT NULL DEFAULT '',
               location_href TEXT NOT NULL DEFAULT '',
               pkg_sha256 TEXT NOT NULL DEFAULT '',
               size_bytes INTEGER NOT NULL DEFAULT 0,
               summary TEXT NOT NULL DEFAULT '',
               description TEXT NOT NULL DEFAULT '',
               url TEXT NOT NULL DEFAULT '',
               license TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE repo_capabilities (
               cap_id INTEGER PRIMARY KEY AUTOINCREMENT,
               name TEXT NOT NULL,
               flag TEXT NOT NULL DEFAULT '',
               evr TEXT NOT NULL DEFAULT '',
               UNIQUE(name, flag, evr)
             );
             CREATE TABLE repo_pkg_provides (
               pkg_id INTEGER NOT NULL,
               cap_id INTEGER NOT NULL,
               PRIMARY KEY (pkg_id, cap_id)
             );
             CREATE TABLE repo_pkg_requires (
               pkg_id INTEGER NOT NULL,
               cap_id INTEGER NOT NULL,
               PRIMARY KEY (pkg_id, cap_id)
             );
             INSERT INTO repo_sources(repo_id, source_url, kind, priority, enabled, primary_sha256, pkg_count)
             VALUES ('legacy-v2', '/tmp/legacy-v2', 'local', 10, 1, 'abc123', 1);
             INSERT INTO repo_packages(pkg_id, repo_id, nevra, name, epoch, version, release, arch, summary)
             VALUES (7, 'legacy-v2', 'bash-0:5.1.8-9.el9.x86_64', 'bash', '0', '5.1.8', '9.el9', 'x86_64', 'Bourne shell');
             PRAGMA user_version = 2;",
        )?;
    }

    let store = RepoCacheStore::open(&cache_dir).map_err(anyhow::Error::msg)?;
    let detail = store
        .package_detail("bash", "x86_64", None)
        .map_err(anyhow::Error::msg)?
        .expect("v2 package must be preserved across v2->v3 migration");
    assert_eq!(detail.get_str("nevra"), "bash-0:5.1.8-9.el9.x86_64");
    assert_eq!(detail.get_f64("build_time") as i64, 0);
    assert_eq!(detail.get_str("build_time_iso"), "");

    let stats = store.catalog_stats().map_err(anyhow::Error::msg)?;
    assert_eq!(stats.total_packages, 1);
    assert_eq!(stats.module_streams_count, 0);
    assert_eq!(stats.advisories_count, 0);
    assert!(store
        .list_module_streams(None)
        .map_err(anyhow::Error::msg)?
        .as_array()
        .unwrap()
        .is_empty());
    assert!(store
        .list_advisories(None, None, 10)
        .map_err(anyhow::Error::msg)?
        .as_array()
        .unwrap()
        .is_empty());

    let conn = rusqlite::Connection::open(&db_path)?;
    let ver: i32 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
    assert_eq!(ver, 3);
    Ok(())
}
