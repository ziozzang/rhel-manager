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
