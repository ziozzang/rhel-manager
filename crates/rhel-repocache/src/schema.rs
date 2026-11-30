//! SQLite 3 relational schema for the local Repository Metadata Cache (`repocache.sqlite`).

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::path::Path;

pub const REPOCACHE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS repo_sources (
    repo_id        TEXT PRIMARY KEY,
    source_url     TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('http', 'local')),
    priority       INTEGER NOT NULL DEFAULT 50,
    enabled        INTEGER NOT NULL DEFAULT 1,
    primary_sha256 TEXT NOT NULL DEFAULT '',
    pkg_count      INTEGER NOT NULL DEFAULT 0,
    synced_at      TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS repo_packages (
    pkg_id        INTEGER PRIMARY KEY AUTOINCREMENT,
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
    summary       TEXT NOT NULL DEFAULT '',
    UNIQUE (repo_id, nevra),
    FOREIGN KEY (repo_id) REFERENCES repo_sources (repo_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS repo_provides (
    pkg_id   INTEGER NOT NULL,
    cap_name TEXT NOT NULL,
    flag     TEXT,
    evr      TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS repo_requires (
    pkg_id   INTEGER NOT NULL,
    cap_name TEXT NOT NULL,
    flag     TEXT,
    evr      TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS repo_resolved_deps (
    src_pkg_id INTEGER NOT NULL,
    dst_pkg_id INTEGER NOT NULL,
    via_cap    TEXT NOT NULL,
    PRIMARY KEY (src_pkg_id, dst_pkg_id, via_cap),
    FOREIGN KEY (src_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE,
    FOREIGN KEY (dst_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS repo_missing_deps (
    src_pkg_id  INTEGER NOT NULL,
    missing_cap TEXT NOT NULL,
    req_flag    TEXT NOT NULL DEFAULT '',
    req_evr     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (src_pkg_id, missing_cap, req_flag, req_evr),
    FOREIGN KEY (src_pkg_id) REFERENCES repo_packages (pkg_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_rp_name_arch ON repo_packages (name, arch);
CREATE INDEX IF NOT EXISTS idx_rp_repo_id   ON repo_packages (repo_id);
CREATE INDEX IF NOT EXISTS idx_rp_srpm      ON repo_packages (srpm_name);
CREATE INDEX IF NOT EXISTS idx_rprov_cap    ON repo_provides (cap_name);
CREATE INDEX IF NOT EXISTS idx_rprov_pkg    ON repo_provides (pkg_id);
CREATE INDEX IF NOT EXISTS idx_rreq_pkg     ON repo_requires (pkg_id);
CREATE INDEX IF NOT EXISTS idx_rreq_cap     ON repo_requires (cap_name);
CREATE INDEX IF NOT EXISTS idx_rdep_src     ON repo_resolved_deps (src_pkg_id);
CREATE INDEX IF NOT EXISTS idx_rdep_dst     ON repo_resolved_deps (dst_pkg_id);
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
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA cache_size = -32000;
         PRAGMA temp_store = MEMORY;",
    )?;
    conn.execute_batch(REPOCACHE_DDL)
        .context("failed to initialize repocache schema")?;
    Ok(conn)
}
