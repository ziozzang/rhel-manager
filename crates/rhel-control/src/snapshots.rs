//! Persistent storage for enrolled agent snapshots, scan history, and raw rpmdb artifact metadata.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::web_store::open_control_web_connection;

const MAX_SNAPSHOTS_PER_AGENT: usize = 10;

/// Metadata describing the uploaded raw `rpmdb` database artifact stored on disk.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RawRpmdbMeta {
    pub present: bool,
    pub path: String,
    pub sha256: String,
    pub compressed_sha256: String,
    pub bytes: u64,
    pub uncompressed_bytes: u64,
    pub backend: String,
    pub compression: String,
    pub bad_blobs: usize,
    pub wal_present: bool,
    pub wal_bytes: u64,
}

/// Persisted host snapshot collected by an enrolled agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSnapshotRecord {
    pub snapshot_id: String,
    pub agent_id: String,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub kernel: String,
    pub scanned_at: u64,
    pub scanned_at_iso: String,
    pub scanner_version: String,
    pub state_hash: String,
    pub owner: String,
    pub tags: Vec<String>,
    pub service_mode: String,
    pub root_capable: bool,
    pub package_count: usize,
    pub bad_blobs: usize,
    pub process_count: usize,
    pub service_count: usize,
    pub mapped_libs_count: usize,
    pub listener_count: usize,
    pub raw_rpmdb: RawRpmdbMeta,
    /// Full structured payload (os_release, packages, services, proc, dnf, etc.).
    pub payload: serde_json::Value,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
struct CachedSummaryEntry {
    snapshot_id: String,
    secdb_sha256: String,
    intel_sig: String,
    summary_json: String,
}

pub struct AgentSnapshotStore {
    in_memory: Mutex<BTreeMap<String, Vec<AgentSnapshotRecord>>>,
    in_memory_vuln_cache: Mutex<BTreeMap<String, CachedSummaryEntry>>,
    db: Option<Arc<Mutex<Connection>>>,
}

impl Default for AgentSnapshotStore {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl AgentSnapshotStore {
    pub fn new_in_memory() -> Self {
        Self {
            in_memory: Mutex::new(BTreeMap::new()),
            in_memory_vuln_cache: Mutex::new(BTreeMap::new()),
            db: None,
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let db = open_control_web_connection(path)?;
        Self::open_with_connection(db)
    }

    pub fn open_with_connection(db: Arc<Mutex<Connection>>) -> Result<Self, String> {
        Ok(Self {
            in_memory: Mutex::new(BTreeMap::new()),
            in_memory_vuln_cache: Mutex::new(BTreeMap::new()),
            db: Some(db),
        })
    }

    /// Saves a snapshot record and bounds retained history per agent to `MAX_SNAPSHOTS_PER_AGENT`.
    /// Returns any retired snapshot raw rpmdb blob paths that may be pruned from disk.
    pub fn save_snapshot(&self, rec: &AgentSnapshotRecord) -> Result<Vec<String>, String> {
        if let Some(db) = &self.db {
            let mut conn = db.lock().map_err(|_| "snapshot db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin snapshot tx: {e}"))?;
            let raw_meta_json = serde_json::to_string(&rec.raw_rpmdb)
                .map_err(|e| format!("serialize raw_rpmdb: {e}"))?;
            let payload_json = serde_json::to_string(&rec.payload)
                .map_err(|e| format!("serialize payload: {e}"))?;
            tx.execute(
                "INSERT OR REPLACE INTO web_agent_snapshots (
                    snapshot_id, agent_id, hostname, os_name, os_version, arch, kernel,
                    scanned_at, scanned_at_iso, scanner_version, state_hash,
                    package_count, bad_blobs, process_count, service_count,
                    mapped_libs_count, listener_count,
                    raw_rpmdb_path, raw_rpmdb_sha256, raw_rpmdb_bytes,
                    raw_rpmdb_backend, raw_rpmdb_compression,
                    raw_rpmdb_json, payload_json, created_at
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                    ?8, ?9, ?10, ?11,
                    ?12, ?13, ?14, ?15,
                    ?16, ?17,
                    ?18, ?19, ?20,
                    ?21, ?22,
                    ?23, ?24, ?25
                )",
                params![
                    rec.snapshot_id,
                    rec.agent_id,
                    rec.hostname,
                    rec.os_name,
                    rec.os_version,
                    rec.arch,
                    rec.kernel,
                    rec.scanned_at as i64,
                    rec.scanned_at_iso,
                    rec.scanner_version,
                    rec.state_hash,
                    rec.package_count as i64,
                    rec.bad_blobs as i64,
                    rec.process_count as i64,
                    rec.service_count as i64,
                    rec.mapped_libs_count as i64,
                    rec.listener_count as i64,
                    rec.raw_rpmdb.path,
                    rec.raw_rpmdb.sha256,
                    rec.raw_rpmdb.bytes as i64,
                    rec.raw_rpmdb.backend,
                    rec.raw_rpmdb.compression,
                    raw_meta_json,
                    payload_json,
                    rec.created_at as i64,
                ],
            )
            .map_err(|e| format!("insert agent snapshot: {e}"))?;

            let retired = prune_old_snapshots_tx(&tx, &rec.agent_id)?;
            tx.commit()
                .map_err(|e| format!("commit snapshot tx: {e}"))?;
            return Ok(retired);
        }

        let mut map = self.in_memory.lock().unwrap();
        let list = map.entry(rec.agent_id.clone()).or_default();
        list.retain(|existing| existing.snapshot_id != rec.snapshot_id);
        list.push(rec.clone());
        list.sort_by(|a, b| {
            b.scanned_at
                .cmp(&a.scanned_at)
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });
        let mut retired = Vec::new();
        if list.len() > MAX_SNAPSHOTS_PER_AGENT {
            for old in list.drain(MAX_SNAPSHOTS_PER_AGENT..) {
                if !old.raw_rpmdb.path.is_empty() {
                    retired.push(old.raw_rpmdb.path);
                }
            }
        }
        Ok(retired)
    }

    pub fn latest_snapshot_id(&self, agent_id: &str) -> Option<String> {
        if let Some(db) = &self.db {
            let conn = db.lock().ok()?;
            return conn
                .query_row(
                    "SELECT snapshot_id
                     FROM web_agent_snapshots
                     WHERE agent_id = ?1
                     ORDER BY scanned_at DESC, created_at DESC, rowid DESC
                     LIMIT 1",
                    [agent_id],
                    |r| r.get(0),
                )
                .optional()
                .ok()?;
        }
        let map = self.in_memory.lock().ok()?;
        map.get(agent_id)
            .and_then(|v| v.first().map(|s| s.snapshot_id.clone()))
    }

    pub fn get_cached_vuln_summary(
        &self,
        agent_id: &str,
        snapshot_id: &str,
        secdb_sha256: &str,
        intel_sig: &str,
    ) -> Option<String> {
        if let Some(db) = &self.db {
            let conn = db.lock().ok()?;
            return conn
                .query_row(
                    "SELECT summary_json
                     FROM web_agent_vuln_cache
                     WHERE agent_id = ?1 AND snapshot_id = ?2 AND secdb_sha256 = ?3 AND intel_sig = ?4",
                    params![agent_id, snapshot_id, secdb_sha256, intel_sig],
                    |r| r.get(0),
                )
                .optional()
                .ok()?;
        }
        let map = self.in_memory_vuln_cache.lock().ok()?;
        map.get(agent_id)
            .filter(|e| {
                e.snapshot_id == snapshot_id
                    && e.secdb_sha256 == secdb_sha256
                    && e.intel_sig == intel_sig
            })
            .map(|e| e.summary_json.clone())
    }

    pub fn put_cached_vuln_summary(
        &self,
        agent_id: &str,
        snapshot_id: &str,
        secdb_sha256: &str,
        intel_sig: &str,
        summary_json: &str,
    ) -> Result<(), String> {
        let now = Self::unix_now();
        if let Some(db) = &self.db {
            let conn = db
                .lock()
                .map_err(|_| "snapshot vuln cache db poisoned".to_string())?;
            conn.execute(
                "INSERT OR REPLACE INTO web_agent_vuln_cache (
                    agent_id, snapshot_id, secdb_sha256, intel_sig, summary_json, analyzed_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    agent_id,
                    snapshot_id,
                    secdb_sha256,
                    intel_sig,
                    summary_json,
                    now as i64,
                ],
            )
            .map_err(|e| format!("insert web_agent_vuln_cache: {e}"))?;
            return Ok(());
        }
        let mut map = self.in_memory_vuln_cache.lock().unwrap();
        map.insert(
            agent_id.to_string(),
            CachedSummaryEntry {
                snapshot_id: snapshot_id.to_string(),
                secdb_sha256: secdb_sha256.to_string(),
                intel_sig: intel_sig.to_string(),
                summary_json: summary_json.to_string(),
            },
        );
        Ok(())
    }

    pub fn latest_for_agent(&self, agent_id: &str) -> Option<AgentSnapshotRecord> {
        if let Some(db) = &self.db {
            let conn = db.lock().ok()?;
            let mut stmt = conn
                .prepare(
                    "SELECT snapshot_id, agent_id, hostname, os_name, os_version, arch, kernel,
                            scanned_at, scanned_at_iso, scanner_version, state_hash,
                            package_count, bad_blobs, process_count, service_count,
                            mapped_libs_count, listener_count,
                            raw_rpmdb_json, payload_json, created_at
                     FROM web_agent_snapshots
                     WHERE agent_id = ?1
                     ORDER BY scanned_at DESC, created_at DESC, rowid DESC
                     LIMIT 1",
                )
                .ok()?;
            return stmt
                .query_row([agent_id], decode_snapshot_row)
                .optional()
                .ok()?;
        }
        let map = self.in_memory.lock().ok()?;
        map.get(agent_id).and_then(|v| v.first().cloned())
    }

    pub fn list_for_agent(&self, agent_id: &str, limit: usize) -> Vec<AgentSnapshotRecord> {
        let cap = limit.clamp(1, MAX_SNAPSHOTS_PER_AGENT);
        if let Some(db) = &self.db {
            let Ok(conn) = db.lock() else {
                return Vec::new();
            };
            let Ok(mut stmt) = conn.prepare(
                "SELECT snapshot_id, agent_id, hostname, os_name, os_version, arch, kernel,
                        scanned_at, scanned_at_iso, scanner_version, state_hash,
                        package_count, bad_blobs, process_count, service_count,
                        mapped_libs_count, listener_count,
                        raw_rpmdb_json, payload_json, created_at
                 FROM web_agent_snapshots
                 WHERE agent_id = ?1
                 ORDER BY scanned_at DESC, created_at DESC, rowid DESC
                 LIMIT ?2",
            ) else {
                return Vec::new();
            };
            let Ok(rows) = stmt.query_map(params![agent_id, cap as i64], decode_snapshot_row)
            else {
                return Vec::new();
            };
            return rows.filter_map(Result::ok).collect();
        }
        let Ok(map) = self.in_memory.lock() else {
            return Vec::new();
        };
        map.get(agent_id)
            .map(|v| v.iter().take(cap).cloned().collect())
            .unwrap_or_default()
    }

    pub fn remove_for_agent(&self, agent_id: &str) -> Result<Vec<String>, String> {
        if let Some(db) = &self.db {
            let mut conn = db.lock().map_err(|_| "snapshot db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin delete snapshot tx: {e}"))?;
            let paths = {
                let mut stmt = tx
                    .prepare(
                        "SELECT raw_rpmdb_path FROM web_agent_snapshots
                         WHERE agent_id = ?1 AND raw_rpmdb_path != ''",
                    )
                    .map_err(|e| format!("query snapshot paths: {e}"))?;
                let rows = stmt
                    .query_map([agent_id], |r| r.get::<_, String>(0))
                    .map_err(|e| format!("map snapshot paths: {e}"))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|e| format!("collect snapshot paths: {e}"))?
            };
            tx.execute(
                "DELETE FROM web_agent_snapshots WHERE agent_id = ?1",
                [agent_id],
            )
            .map_err(|e| format!("delete snapshots for {agent_id}: {e}"))?;
            tx.execute(
                "DELETE FROM web_agent_vuln_cache WHERE agent_id = ?1",
                [agent_id],
            )
            .map_err(|e| format!("delete vuln cache for {agent_id}: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit delete snapshot tx: {e}"))?;
            return Ok(paths);
        }
        self.in_memory_vuln_cache.lock().unwrap().remove(agent_id);
        let mut map = self.in_memory.lock().unwrap();
        let paths = map
            .remove(agent_id)
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.raw_rpmdb.path)
            .filter(|p| !p.is_empty())
            .collect();
        Ok(paths)
    }

    /// Purges snapshots & vuln_cache belonging to agents no longer in `active_agent_ids`,
    /// and trims every active agent to `MAX_SNAPSHOTS_PER_AGENT`.
    pub fn purge_orphan_data(
        &self,
        active_agent_ids: &[String],
    ) -> Result<(usize, usize, Vec<String>), String> {
        let active: std::collections::HashSet<&str> =
            active_agent_ids.iter().map(String::as_str).collect();
        if let Some(db) = &self.db {
            let mut conn = db.lock().map_err(|_| "snapshot db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin purge orphan tx: {e}"))?;
            let all_agents: Vec<String> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT DISTINCT agent_id FROM web_agent_snapshots
                         UNION
                         SELECT DISTINCT agent_id FROM web_agent_vuln_cache",
                    )
                    .map_err(|e| format!("query distinct snapshot agents: {e}"))?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| format!("map distinct agents: {e}"))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|e| format!("collect distinct agents: {e}"))?
            };
            let mut deleted_snaps = 0usize;
            let mut deleted_caches = 0usize;
            let mut retired_paths = Vec::new();
            for aid in all_agents {
                if !active.contains(aid.as_str()) {
                    let paths: Vec<String> = {
                        let mut stmt = tx
                            .prepare(
                                "SELECT raw_rpmdb_path FROM web_agent_snapshots
                                 WHERE agent_id = ?1 AND raw_rpmdb_path != ''",
                            )
                            .map_err(|e| format!("query orphan paths: {e}"))?;
                        let rows = stmt
                            .query_map([&aid], |r| r.get::<_, String>(0))
                            .map_err(|e| format!("map orphan paths: {e}"))?;
                        rows.collect::<rusqlite::Result<Vec<_>>>()
                            .map_err(|e| format!("collect orphan paths: {e}"))?
                    };
                    retired_paths.extend(paths);
                    deleted_snaps += tx
                        .execute("DELETE FROM web_agent_snapshots WHERE agent_id = ?1", [&aid])
                        .unwrap_or(0);
                    deleted_caches += tx
                        .execute("DELETE FROM web_agent_vuln_cache WHERE agent_id = ?1", [&aid])
                        .unwrap_or(0);
                } else {
                    let trimmed = prune_old_snapshots_tx(&tx, &aid)?;
                    deleted_snaps += trimmed.len();
                    retired_paths.extend(trimmed);
                }
            }
            tx.commit()
                .map_err(|e| format!("commit purge orphan tx: {e}"))?;
            return Ok((deleted_snaps, deleted_caches, retired_paths));
        }
        Ok((0, 0, Vec::new()))
    }

    /// Runs WAL checkpoint and SQLite VACUUM to reclaim freed disk space after bulk pruning.
    pub fn compact_database(&self) -> Result<(), String> {
        if let Some(db) = &self.db {
            let conn = db.lock().map_err(|_| "snapshot db poisoned".to_string())?;
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
                .map_err(|e| format!("compact sqlite db: {e}"))?;
        }
        Ok(())
    }

    /// Creates a consistent online backup of the SQLite database using `VACUUM INTO`.
    pub fn backup_to_path(&self, dest: &Path) -> Result<(), String> {
        if let Some(db) = &self.db {
            let conn = db.lock().map_err(|_| "snapshot db poisoned".to_string())?;
            let dest_str = dest
                .to_str()
                .ok_or_else(|| "invalid backup destination path".to_string())?;
            conn.execute("VACUUM INTO ?1", [dest_str])
                .map_err(|e| format!("sqlite vacuum backup failed: {e}"))?;
        }
        Ok(())
    }

    pub fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

fn prune_old_snapshots_tx(
    tx: &rusqlite::Transaction<'_>,
    agent_id: &str,
) -> Result<Vec<String>, String> {
    let stale: Vec<(String, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT snapshot_id, raw_rpmdb_path FROM web_agent_snapshots
                 WHERE agent_id = ?1
                 ORDER BY scanned_at DESC, created_at DESC, rowid DESC
                 LIMIT -1 OFFSET ?2",
            )
            .map_err(|e| format!("query stale snapshots: {e}"))?;
        let rows = stmt
            .query_map(params![agent_id, MAX_SNAPSHOTS_PER_AGENT as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| format!("map stale snapshots: {e}"))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| format!("collect stale snapshots: {e}"))?
    };
    let mut retired_paths = Vec::new();
    for (sid, path) in stale {
        tx.execute(
            "DELETE FROM web_agent_snapshots WHERE snapshot_id = ?1",
            [&sid],
        )
        .map_err(|e| format!("delete stale snapshot {sid}: {e}"))?;
        if !path.is_empty() {
            retired_paths.push(path);
        }
    }
    Ok(retired_paths)
}

fn decode_snapshot_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentSnapshotRecord> {
    let raw_meta_json: String = row.get(17)?;
    let payload_json: String = row.get(18)?;
    let raw_rpmdb: RawRpmdbMeta = serde_json::from_str(&raw_meta_json).unwrap_or_default();
    let payload: serde_json::Value =
        serde_json::from_str(&payload_json).unwrap_or_else(|_| serde_json::json!({}));
    let owner = payload
        .get("owner")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tags = payload
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let service_mode = payload
        .get("service_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let root_capable = payload
        .get("root_capable")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(AgentSnapshotRecord {
        snapshot_id: row.get(0)?,
        agent_id: row.get(1)?,
        hostname: row.get(2)?,
        os_name: row.get(3)?,
        os_version: row.get(4)?,
        arch: row.get(5)?,
        kernel: row.get(6)?,
        scanned_at: row.get::<_, i64>(7)? as u64,
        scanned_at_iso: row.get(8)?,
        scanner_version: row.get(9)?,
        state_hash: row.get(10)?,
        owner,
        tags,
        service_mode,
        root_capable,
        package_count: row.get::<_, i64>(11)? as usize,
        bad_blobs: row.get::<_, i64>(12)? as usize,
        process_count: row.get::<_, i64>(13)? as usize,
        service_count: row.get::<_, i64>(14)? as usize,
        mapped_libs_count: row.get::<_, i64>(15)? as usize,
        listener_count: row.get::<_, i64>(16)? as usize,
        raw_rpmdb,
        payload,
        created_at: row.get::<_, i64>(19)? as u64,
    })
}
