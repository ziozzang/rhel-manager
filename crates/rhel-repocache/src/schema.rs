//! Optimized SQLite 3 relational schema (v3) for the local Repository Metadata Cache (`repocache.sqlite`).
//!
//! Key optimizations over naive XML/unnormalized storage:
//! - Deduplicated capability dictionary (`repo_capabilities`) eliminating millions of repeated
//!   `(name, flag, evr)` strings across RHEL `BaseOS` + `AppStream` + `CRB` + `EPEL`.
//! - Clustered `WITHOUT ROWID` junction & graph tables (`repo_pkg_provides`, `repo_pkg_requires`,
//!   `repo_resolved_deps`, `repo_missing_deps`) for compact B-Tree locality and zero rowid indirection.
//! - Modulemd streams/artifacts and updateinfo advisory/CVE/package tables for rich local mirror metadata.
//! - WAL concurrency, 256 MiB `mmap_size`, 64 MiB page cache, and `ANALYZE` / `PRAGMA optimize` statistics.

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::path::Path;

pub const REPOCACHE_SCHEMA_VERSION: i32 = 3;

pub const REPOCACHE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS repo_sources (
    repo_id           TEXT PRIMARY KEY,
    source_url        TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('http', 'local')),
    priority          INTEGER NOT NULL DEFAULT 50,
    enabled           INTEGER NOT NULL DEFAULT 1,
    primary_sha256    TEXT NOT NULL DEFAULT '',
    modules_sha256    TEXT NOT NULL DEFAULT '',
    updateinfo_sha256 TEXT NOT NULL DEFAULT '',
    pkg_count         INTEGER NOT NULL DEFAULT 0,
    synced_at         TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_packages (
    pkg_id        INTEGER PRIMARY KEY,
    repo_id       TEXT NOT NULL,
    nevra         TEXT NOT NULL,
    name          TEXT NOT NULL,
    epoch         TEXT NOT NULL DEFAULT '0',
    version       TEXT NOT NULL,
    release       TEXT NOT NULL,
    arch          TEXT NOT NULL,
    srpm_name     TEXT NOT NULL DEFAULT '',
    location_href TEXT NOT NULL DEFAULT '',
    pkg_sha256    TEXT NOT NULL DEFAULT '',
    size_bytes    INTEGER NOT NULL DEFAULT 0,
    build_time    INTEGER NOT NULL DEFAULT 0,
    file_time     INTEGER NOT NULL DEFAULT 0,
    summary       TEXT NOT NULL DEFAULT '',
    description   TEXT NOT NULL DEFAULT '',
    url           TEXT NOT NULL DEFAULT '',
    license       TEXT NOT NULL DEFAULT '',
    UNIQUE (repo_id, nevra),
    FOREIGN KEY (repo_id) REFERENCES repo_sources (repo_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS repo_capabilities (
    cap_id INTEGER PRIMARY KEY,
    name   TEXT NOT NULL,
    flag   TEXT NOT NULL DEFAULT '',
    evr    TEXT NOT NULL DEFAULT '',
    UNIQUE (name, flag, evr)
);

CREATE TABLE IF NOT EXISTS repo_pkg_provides (
    pkg_id INTEGER NOT NULL,
    cap_id INTEGER NOT NULL,
    PRIMARY KEY (pkg_id, cap_id),
    FOREIGN KEY (pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE,
    FOREIGN KEY (cap_id) REFERENCES repo_capabilities (cap_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_pkg_requires (
    pkg_id INTEGER NOT NULL,
    cap_id INTEGER NOT NULL,
    PRIMARY KEY (pkg_id, cap_id),
    FOREIGN KEY (pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE,
    FOREIGN KEY (cap_id) REFERENCES repo_capabilities (cap_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_resolved_deps (
    src_pkg_id INTEGER NOT NULL,
    dst_pkg_id INTEGER NOT NULL,
    via_cap    TEXT NOT NULL,
    PRIMARY KEY (src_pkg_id, dst_pkg_id, via_cap),
    FOREIGN KEY (src_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE,
    FOREIGN KEY (dst_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_missing_deps (
    src_pkg_id  INTEGER NOT NULL,
    missing_cap TEXT NOT NULL,
    req_flag    TEXT NOT NULL DEFAULT '',
    req_evr     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (src_pkg_id, missing_cap, req_flag, req_evr),
    FOREIGN KEY (src_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_module_streams (
    repo_id     TEXT NOT NULL,
    module_name TEXT NOT NULL,
    stream      TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '0',
    context     TEXT NOT NULL DEFAULT '',
    arch        TEXT NOT NULL DEFAULT '',
    is_default  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (repo_id, module_name, stream, version, context, arch),
    FOREIGN KEY (repo_id) REFERENCES repo_sources (repo_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_module_artifacts (
    repo_id     TEXT NOT NULL,
    module_name TEXT NOT NULL,
    stream      TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '0',
    context     TEXT NOT NULL DEFAULT '',
    arch        TEXT NOT NULL DEFAULT '',
    nevra       TEXT NOT NULL,
    PRIMARY KEY (repo_id, module_name, stream, version, context, arch, nevra),
    FOREIGN KEY (repo_id) REFERENCES repo_sources (repo_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_advisories (
    repo_id     TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    adv_type    TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT '',
    title       TEXT NOT NULL DEFAULT '',
    issued_at   TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (repo_id, advisory_id),
    FOREIGN KEY (repo_id) REFERENCES repo_sources (repo_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_advisory_cves (
    repo_id     TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    cve_id      TEXT NOT NULL,
    PRIMARY KEY (repo_id, advisory_id, cve_id),
    FOREIGN KEY (repo_id, advisory_id) REFERENCES repo_advisories (repo_id, advisory_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS repo_advisory_packages (
    repo_id     TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    pkg_name    TEXT NOT NULL,
    epoch       TEXT NOT NULL DEFAULT '0',
    version     TEXT NOT NULL DEFAULT '',
    release     TEXT NOT NULL DEFAULT '',
    arch        TEXT NOT NULL DEFAULT '',
    filename    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (repo_id, advisory_id, pkg_name, epoch, version, release, arch, filename),
    FOREIGN KEY (repo_id, advisory_id) REFERENCES repo_advisories (repo_id, advisory_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_rp_name_arch_repo ON repo_packages (name, arch, repo_id);
CREATE INDEX IF NOT EXISTS idx_rp_nevra          ON repo_packages (nevra);
CREATE INDEX IF NOT EXISTS idx_rp_repo_id        ON repo_packages (repo_id);
CREATE INDEX IF NOT EXISTS idx_rp_srpm           ON repo_packages (srpm_name);
CREATE INDEX IF NOT EXISTS idx_rcap_name         ON repo_capabilities (name);
CREATE INDEX IF NOT EXISTS idx_rpp_cap_pkg       ON repo_pkg_provides (cap_id, pkg_id);
CREATE INDEX IF NOT EXISTS idx_rpr_cap_pkg       ON repo_pkg_requires (cap_id, pkg_id);
CREATE INDEX IF NOT EXISTS idx_rdep_dst_src      ON repo_resolved_deps (dst_pkg_id, src_pkg_id);
CREATE INDEX IF NOT EXISTS idx_rms_name_stream   ON repo_module_streams (module_name, stream);
CREATE INDEX IF NOT EXISTS idx_rma_nevra         ON repo_module_artifacts (nevra);
CREATE INDEX IF NOT EXISTS idx_ra_type_sev       ON repo_advisories (adv_type, severity);
CREATE INDEX IF NOT EXISTS idx_rac_cve           ON repo_advisory_cves (cve_id);
CREATE INDEX IF NOT EXISTS idx_rap_pkg           ON repo_advisory_packages (pkg_name, arch);

CREATE VIEW IF NOT EXISTS repo_provides AS
SELECT pp.pkg_id,
       c.name AS cap_name,
       CASE WHEN c.flag = '' THEN NULL ELSE c.flag END AS flag,
       c.evr
FROM repo_pkg_provides pp
JOIN repo_capabilities c ON c.cap_id = pp.cap_id;

CREATE VIEW IF NOT EXISTS repo_requires AS
SELECT pr.pkg_id,
       c.name AS cap_name,
       CASE WHEN c.flag = '' THEN NULL ELSE c.flag END AS flag,
       c.evr
FROM repo_pkg_requires pr
JOIN repo_capabilities c ON c.cap_id = pr.cap_id;
"#;

pub fn open_repocache_db(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let conn = Connection::open(path)
        .with_context(|| format!("failed to open repocache sqlite at {}", path.display()))?;

    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA mmap_size = 268435456;
         PRAGMA cache_size = -64000;
         PRAGMA temp_store = MEMORY;",
    )?;

    let cur_ver: i32 = conn
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap_or(0);

    if cur_ver < 2 {
        // Cleanly upgrade pre-v2 unnormalized cache databases where repo_provides / repo_requires
        // were TABLEs rather than VIEWs (SQLite errors if DROP VIEW is run against a TABLE or vice versa).
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        let existing_objects: Vec<(String, String)> = {
            let mut stmt = conn.prepare(
                "SELECT type, name FROM sqlite_master
                 WHERE type IN ('view', 'table') AND name NOT LIKE 'sqlite_%'
                 ORDER BY CASE WHEN type = 'view' THEN 0 ELSE 1 END",
            )?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (obj_type, obj_name) in existing_objects {
            let escaped = obj_name.replace('"', "\"\"");
            let drop_sql = if obj_type == "view" {
                format!("DROP VIEW IF EXISTS \"{}\";", escaped)
            } else {
                format!("DROP TABLE IF EXISTS \"{}\";", escaped)
            };
            conn.execute_batch(&drop_sql)?;
        }
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    }

    conn.execute_batch(REPOCACHE_DDL)
        .context("failed to initialize optimized repocache v3 schema")?;
    ensure_repo_sources_columns(&conn)?;
    ensure_package_metadata_columns(&conn)?;
    conn.execute_batch(&format!(
        "PRAGMA user_version = {};",
        REPOCACHE_SCHEMA_VERSION
    ))?;
    Ok(conn)
}

fn ensure_missing_columns(conn: &Connection, table: &str, columns: &[(&str, &str)]) -> Result<()> {
    let mut existing = std::collections::HashSet::new();
    {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for r in rows {
            existing.insert(r?);
        }
    }
    for (col, ddl_type) in columns {
        if !existing.contains(*col) {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {ddl_type};"))?;
        }
    }
    Ok(())
}

/// Adds optional SHA-256 tracking columns in-place to existing v2 `repo_sources` tables.
fn ensure_repo_sources_columns(conn: &Connection) -> Result<()> {
    ensure_missing_columns(
        conn,
        "repo_sources",
        &[
            ("modules_sha256", "TEXT NOT NULL DEFAULT ''"),
            ("updateinfo_sha256", "TEXT NOT NULL DEFAULT ''"),
        ],
    )
}

/// Adds `description`, `url`, `license`, `build_time`, and `file_time` columns in-place
/// to existing v2 catalogs without dropping cached tables.
fn ensure_package_metadata_columns(conn: &Connection) -> Result<()> {
    ensure_missing_columns(
        conn,
        "repo_packages",
        &[
            ("description", "TEXT NOT NULL DEFAULT ''"),
            ("url", "TEXT NOT NULL DEFAULT ''"),
            ("license", "TEXT NOT NULL DEFAULT ''"),
            ("build_time", "INTEGER NOT NULL DEFAULT 0"),
            ("file_time", "INTEGER NOT NULL DEFAULT 0"),
        ],
    )
}

/// Refreshes SQLite query planner statistics (`sqlite_stat1`) after bulk repository ingestion.
pub fn optimize_repocache_db(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DELETE FROM repo_capabilities
         WHERE cap_id NOT IN (SELECT cap_id FROM repo_pkg_provides)
           AND cap_id NOT IN (SELECT cap_id FROM repo_pkg_requires);
         ANALYZE;
         PRAGMA optimize;",
    )?;
    Ok(())
}
