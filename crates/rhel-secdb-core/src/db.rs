//! SQLite 3 schema DDL, connection setup, index creation, and optimization.
//! Standard SQL types/constraints are preserved for future PostgreSQL portability.

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::path::Path;

pub const SCHEMA_SQL: &str = r#"
-- Layer 1: Package & Dependency Graph (repodata)
CREATE TABLE IF NOT EXISTS packages (
    pkg_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    nevra         TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    epoch         TEXT NOT NULL DEFAULT '0',
    version       TEXT NOT NULL,
    release       TEXT NOT NULL,
    arch          TEXT NOT NULL,
    srpm_name     TEXT NOT NULL DEFAULT '',
    repo_id       TEXT NOT NULL DEFAULT '',
    module_stream TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS capabilities (
    cap_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name   TEXT NOT NULL,
    flag   TEXT,
    evr    TEXT NOT NULL DEFAULT '',
    UNIQUE (name, flag, evr)
);

CREATE TABLE IF NOT EXISTS pkg_provides (
    pkg_id INTEGER NOT NULL,
    cap_id INTEGER NOT NULL,
    PRIMARY KEY (pkg_id, cap_id),
    FOREIGN KEY (pkg_id) REFERENCES packages (pkg_id) ON DELETE CASCADE,
    FOREIGN KEY (cap_id) REFERENCES capabilities (cap_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS pkg_requires (
    pkg_id INTEGER NOT NULL,
    cap_id INTEGER NOT NULL,
    PRIMARY KEY (pkg_id, cap_id),
    FOREIGN KEY (pkg_id) REFERENCES packages (pkg_id) ON DELETE CASCADE,
    FOREIGN KEY (cap_id) REFERENCES capabilities (cap_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS pkg_dependencies (
    src_pkg_id   INTEGER NOT NULL,
    dst_pkg_id   INTEGER NOT NULL,
    via_cap_name TEXT NOT NULL,
    PRIMARY KEY (src_pkg_id, dst_pkg_id, via_cap_name),
    FOREIGN KEY (src_pkg_id) REFERENCES packages (pkg_id) ON DELETE CASCADE,
    FOREIGN KEY (dst_pkg_id) REFERENCES packages (pkg_id) ON DELETE CASCADE
);

-- Layer 2: Security Intelligence (CSAF VEX + Advisories)
CREATE TABLE IF NOT EXISTS cves (
    cve_id         TEXT PRIMARY KEY,
    cvss_v3_score  REAL,
    cvss_v3_vector TEXT NOT NULL DEFAULT '',
    cwe            TEXT NOT NULL DEFAULT '',
    severity       TEXT NOT NULL DEFAULT '',
    published_date TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vuln_status (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id        TEXT NOT NULL,
    cpe           TEXT NOT NULL,
    pkg_name      TEXT NOT NULL,
    module_stream TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL CHECK (
                      status IN (
                          'fixed',
                          'known_affected',
                          'known_not_affected',
                          'under_investigation'
                      )
                  ),
    fixed_nevra   TEXT NOT NULL DEFAULT '',
    rhsa_id       TEXT NOT NULL DEFAULT '',
    UNIQUE (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id),
    FOREIGN KEY (cve_id) REFERENCES cves (cve_id) ON DELETE CASCADE
);

-- Layer 3: Bridge (repository-to-cpe.json)
CREATE TABLE IF NOT EXISTS repo_cpe (
    repo_id TEXT NOT NULL,
    cpe     TEXT NOT NULL,
    PRIMARY KEY (repo_id, cpe)
);

-- Incremental Sync Metadata
CREATE TABLE IF NOT EXISTS sync_meta (
    source_name         TEXT PRIMARY KEY,
    last_sync_timestamp TEXT NOT NULL,
    last_file           TEXT NOT NULL DEFAULT '',
    updated_at          TEXT NOT NULL
);

-- Layer 4: Multi-Source Vulnerability Intelligence & Vendor Dispute Audit
-- (Google OSV, GitHub GHSA, CISA KEV, FIRST EPSS, Go VulnDB, RustSec, NVD/Upstream)
CREATE TABLE IF NOT EXISTS cve_enrichments (
    cve_id                  TEXT PRIMARY KEY,
    kev                     INTEGER NOT NULL DEFAULT 0,
    kev_date_added          TEXT NOT NULL DEFAULT '',
    kev_due_date            TEXT NOT NULL DEFAULT '',
    kev_ransomware          TEXT NOT NULL DEFAULT '',
    epss_score              REAL NOT NULL DEFAULT 0.0,
    epss_percentile         REAL NOT NULL DEFAULT 0.0,
    ext_cvss_score          REAL,
    ext_cvss_vector         TEXT NOT NULL DEFAULT '',
    ext_severity            TEXT NOT NULL DEFAULT '',
    cwe_ids                 TEXT NOT NULL DEFAULT '',
    has_public_poc          INTEGER NOT NULL DEFAULT 0,
    ai_exploitability_score REAL NOT NULL DEFAULT 0.0,
    ai_reasons              TEXT NOT NULL DEFAULT '',
    sources_csv             TEXT NOT NULL DEFAULT '',
    summary                 TEXT NOT NULL DEFAULT '',
    references_json         TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS external_advisories (
    advisory_id       TEXT PRIMARY KEY,
    source_db         TEXT NOT NULL,
    cve_id            TEXT NOT NULL DEFAULT '',
    aliases_csv       TEXT NOT NULL DEFAULT '',
    severity          TEXT NOT NULL DEFAULT '',
    cvss_score        REAL,
    cvss_vector       TEXT NOT NULL DEFAULT '',
    cwe_ids           TEXT NOT NULL DEFAULT '',
    has_poc           INTEGER NOT NULL DEFAULT 0,
    ai_exploitability REAL NOT NULL DEFAULT 0.0,
    published_date    TEXT NOT NULL DEFAULT '',
    modified_date     TEXT NOT NULL DEFAULT '',
    title             TEXT NOT NULL DEFAULT '',
    url               TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS external_affected_ranges (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id       TEXT NOT NULL,
    ecosystem         TEXT NOT NULL,
    pkg_name          TEXT NOT NULL,
    introduced_ver    TEXT NOT NULL DEFAULT '',
    fixed_ver         TEXT NOT NULL DEFAULT '',
    last_affected_ver TEXT NOT NULL DEFAULT '',
    branch_prefix     TEXT NOT NULL DEFAULT '',
    UNIQUE (advisory_id, ecosystem, pkg_name, introduced_ver, fixed_ver, last_affected_ver),
    FOREIGN KEY (advisory_id) REFERENCES external_advisories (advisory_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rhel_vendor_stances (
    cve_id        TEXT NOT NULL,
    cpe           TEXT NOT NULL DEFAULT '',
    pkg_name      TEXT NOT NULL,
    disposition   TEXT NOT NULL,
    rh_severity   TEXT NOT NULL DEFAULT '',
    rh_cvss_score REAL,
    statement     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, cpe, pkg_name, disposition)
);
"#;

pub const INDEX_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_packages_name_arch
    ON packages (name, arch);

CREATE INDEX IF NOT EXISTS idx_packages_repo_id
    ON packages (repo_id);

CREATE INDEX IF NOT EXISTS idx_capabilities_name
    ON capabilities (name);

CREATE INDEX IF NOT EXISTS idx_pkg_provides_cap_id
    ON pkg_provides (cap_id);

CREATE INDEX IF NOT EXISTS idx_pkg_requires_cap_id
    ON pkg_requires (cap_id);

CREATE INDEX IF NOT EXISTS idx_pkg_dependencies_dst
    ON pkg_dependencies (dst_pkg_id);

CREATE INDEX IF NOT EXISTS idx_pkg_dependencies_src
    ON pkg_dependencies (src_pkg_id);

CREATE INDEX IF NOT EXISTS idx_vuln_status_cve_cpe_pkg
    ON vuln_status (cve_id, cpe, pkg_name);

CREATE INDEX IF NOT EXISTS idx_vuln_status_pkg_cpe
    ON vuln_status (pkg_name, cpe);

CREATE INDEX IF NOT EXISTS idx_vuln_status_rhsa_id
    ON vuln_status (rhsa_id)
    WHERE rhsa_id != '';

CREATE INDEX IF NOT EXISTS idx_repo_cpe_cpe
    ON repo_cpe (cpe);

CREATE INDEX IF NOT EXISTS idx_ext_adv_cve_id
    ON external_advisories (cve_id)
    WHERE cve_id != '';

CREATE INDEX IF NOT EXISTS idx_ext_ranges_eco_pkg
    ON external_affected_ranges (ecosystem, pkg_name);

CREATE INDEX IF NOT EXISTS idx_ext_ranges_adv
    ON external_affected_ranges (advisory_id);

CREATE INDEX IF NOT EXISTS idx_rhel_stances_pkg
    ON rhel_vendor_stances (pkg_name, cve_id);

CREATE INDEX IF NOT EXISTS idx_cve_enrich_kev_ai
    ON cve_enrichments (kev, ai_exploitability_score);
"#;

/// Open and configure a SQLite connection.
pub fn open_connection(path: &Path, bulk_mode: bool) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let conn = Connection::open(path)
        .with_context(|| format!("failed to open sqlite db at {}", path.display()))?;
    configure_connection(&conn, bulk_mode)?;
    Ok(conn)
}

/// Open an in-memory SQLite database initialized with schema and indexes.
pub fn open_in_memory() -> Result<Connection> {
    let conn = Connection::open_in_memory().context("failed to open in-memory sqlite")?;
    configure_connection(&conn, false)?;
    init_schema(&conn)?;
    Ok(conn)
}

pub fn configure_connection(conn: &Connection, bulk_mode: bool) -> Result<()> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -64000;
         PRAGMA temp_store = MEMORY;",
    )?;
    if bulk_mode {
        conn.execute_batch(
            "PRAGMA journal_mode = MEMORY;
             PRAGMA synchronous = OFF;",
        )?;
    } else {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )?;
    }
    Ok(())
}

/// Create all tables and indexes (idempotent; also upgrades existing DBs with new indexes).
pub fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA_SQL)
        .context("failed to initialize schema DDL")?;
    conn.execute_batch(INDEX_SQL)
        .context("failed to initialize indexes")?;
    Ok(())
}

/// Finalize database after a full build: run ANALYZE, switch to DELETE journal mode, and VACUUM.
pub fn finalize_for_archive(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "ANALYZE;
         PRAGMA journal_mode = DELETE;
         VACUUM;",
    )
    .context("failed to optimize and vacuum sqlite database")?;
    Ok(())
}

/// Fast finalization after an incremental sync: flush WAL and run lightweight `PRAGMA optimize`
/// without rewriting the entire database file via `VACUUM`.
pub fn finalize_incremental(conn: &Connection, full_vacuum: bool) -> Result<()> {
    if full_vacuum {
        return finalize_for_archive(conn);
    }
    conn.execute_batch(
        "PRAGMA optimize;
         PRAGMA wal_checkpoint(TRUNCATE);
         PRAGMA journal_mode = DELETE;",
    )
    .context("failed to finalize incremental sqlite update")?;
    Ok(())
}

/// Read `sync_meta` map (`source_name -> last_sync_timestamp`).
pub fn get_sync_timestamps(conn: &Connection) -> Result<BTreeMap<String, String>> {
    let mut stmt = conn.prepare("SELECT source_name, last_sync_timestamp FROM sync_meta")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = BTreeMap::new();
    for r in rows {
        let (k, v) = r?;
        out.insert(k, v);
    }
    Ok(out)
}

/// Return row counts for all core + multi-source intelligence tables.
pub fn get_table_counts(conn: &Connection) -> Result<BTreeMap<String, i64>> {
    let core_tables = [
        "packages",
        "capabilities",
        "pkg_provides",
        "pkg_requires",
        "pkg_dependencies",
        "cves",
        "vuln_status",
        "repo_cpe",
        "sync_meta",
    ];
    let optional_tables = [
        "cve_enrichments",
        "external_advisories",
        "external_affected_ranges",
        "rhel_vendor_stances",
    ];
    let mut counts = BTreeMap::new();
    for table in core_tables {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        let cnt: i64 = conn.query_row(&sql, [], |r| r.get(0))?;
        counts.insert(table.to_string(), cnt);
    }
    for table in optional_tables {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        if let Ok(cnt) = conn.query_row(&sql, [], |r| r.get::<_, i64>(0)) {
            counts.insert(table.to_string(), cnt);
        }
    }
    Ok(counts)
}

/// Checks whether a table exists in the given SQLite connection (for legacy v1 DB compatibility).
pub fn table_exists(conn: &Connection, table_name: &str) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        rusqlite::params![table_name],
        |r| r.get::<_, i64>(0),
    )
    .map(|c| c > 0)
    .unwrap_or(false)
}
