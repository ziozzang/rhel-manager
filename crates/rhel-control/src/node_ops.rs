//! Persistent signed node operations job queue, execution log store, and audit log integration.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::audit::AuditLog;
use crate::web_store::open_control_web_connection;

pub const VALID_ACTION_KINDS: &[&str] = &[
    "pkg_install",
    "pkg_upgrade",
    "pkg_downgrade",
    "pkg_reinstall",
    "pkg_remove",
    "config_apply",
    "os_minor_upgrade",
    "service_action",
    "agent_self_update",
    "force_refresh",
];

pub const VALID_JOB_STATUSES: &[&str] = &[
    "queued",
    "dispatched",
    "streaming",
    "applying",
    "configuring",
    "verifying",
    "completed",
    "rolled_back",
    "failed",
    "rejected",
];

pub const VALID_LOG_STREAMS: &[&str] = &["stdout", "stderr", "event"];

pub fn is_valid_action_kind(kind: &str) -> bool {
    VALID_ACTION_KINDS.contains(&kind)
}

pub fn is_valid_job_status(status: &str) -> bool {
    VALID_JOB_STATUSES.contains(&status)
}

pub fn is_terminal_status(status: &str) -> bool {
    matches!(status, "completed" | "rolled_back" | "failed" | "rejected")
}

fn normalize_log_stream(stream: &str) -> &str {
    if VALID_LOG_STREAMS.contains(&stream) {
        stream
    } else {
        "event"
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeBatchRecord {
    pub batch_id: String,
    pub title: String,
    pub scenario: String,
    pub rollout_mode: String,
    pub actor: String,
    pub reason: String,
    pub target_count: usize,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct CreateNodeBatchRequest {
    pub batch_id: Option<String>,
    pub title: String,
    pub scenario: String,
    pub rollout_mode: String,
    pub actor: String,
    pub reason: String,
    pub target_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeJobRecord {
    pub job_id: String,
    #[serde(default)]
    pub batch_id: String,
    pub agent_id: String,
    pub action_kind: String,
    pub status: String,
    pub actor: String,
    pub reason: String,
    pub spec_json: serde_json::Value,
    pub signed_envelope_json: serde_json::Value,
    pub plan_sha256: String,
    pub signature_hex: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub before_json: serde_json::Value,
    pub after_json: serde_json::Value,
    pub tx_id: String,
    pub bytes_streamed: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub error_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeJobLogEntry {
    pub id: i64,
    pub job_id: String,
    pub agent_id: String,
    pub phase: String,
    pub seq: u64,
    pub ts: u64,
    pub stream: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewNodeJobLog {
    pub phase: String,
    pub seq: u64,
    #[serde(default)]
    pub ts: Option<u64>,
    pub stream: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct CreateNodeJobRequest {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub agent_id: String,
    pub action_kind: String,
    pub actor: String,
    pub reason: String,
    pub spec_json: serde_json::Value,
    pub signed_envelope_json: String,
    pub plan_sha256: String,
    pub signature_hex: String,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NodeJobStatusUpdate {
    pub status: String,
    pub before_json: Option<serde_json::Value>,
    pub after_json: Option<serde_json::Value>,
    pub tx_id: Option<String>,
    pub bytes_streamed: Option<u64>,
    pub cache_hits: Option<u64>,
    pub cache_misses: Option<u64>,
    pub error_reason: Option<String>,
    pub logs: Vec<NewNodeJobLog>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentBinaryStatus {
    pub agent_id: String,
    pub scanner_version: String,
    pub binary_sha256: String,
    pub reported_at: u64,
    pub last_auto_attempt_sha256: String,
    pub last_auto_attempt_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUpdatePolicy {
    pub auto_update_enabled: bool,
    pub cooldown_secs: u64,
    pub updated_by: String,
    pub updated_at: u64,
}

impl Default for AgentUpdatePolicy {
    fn default() -> Self {
        Self {
            auto_update_enabled: true,
            cooldown_secs: 300,
            updated_by: "system".to_string(),
            updated_at: 0,
        }
    }
}

pub struct NodeOpsStore {
    db: Arc<Mutex<Connection>>,
}

impl NodeOpsStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let db = open_control_web_connection(path)?;
        Self::open_with_connection(db)
    }

    pub fn new_in_memory() -> Result<Self, String> {
        Self::open(":memory:")
    }

    pub fn open_with_connection(db: Arc<Mutex<Connection>>) -> Result<Self, String> {
        Ok(Self { db })
    }

    pub fn get_pinned_repos(&self, agent_id: &str) -> Vec<String> {
        let Ok(conn) = self.db.lock() else {
            return Vec::new();
        };
        let raw: Option<String> = conn
            .query_row(
                "SELECT repos_json FROM web_agent_pinned_repos WHERE agent_id = ?1",
                params![agent_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        raw.and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
    }

    pub fn list_all_pinned_repos(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        let mut out = std::collections::BTreeMap::new();
        let Ok(conn) = self.db.lock() else {
            return out;
        };
        let Ok(mut stmt) = conn.prepare("SELECT agent_id, repos_json FROM web_agent_pinned_repos")
        else {
            return out;
        };
        let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        else {
            return out;
        };
        for row in rows.flatten() {
            if let Ok(repos) = serde_json::from_str::<Vec<String>>(&row.1) {
                if !repos.is_empty() {
                    out.insert(row.0, repos);
                }
            }
        }
        out
    }

    pub fn set_pinned_repos(
        &self,
        agent_id: &str,
        repos: &[String],
        actor: &str,
    ) -> Result<Vec<String>, String> {
        let mut clean = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for r in repos {
            let trimmed = r.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                clean.push(trimmed.to_string());
            }
        }
        let now = unix_now();
        let conn = self.db.lock().map_err(|_| "lock poisoned".to_string())?;
        if clean.is_empty() {
            conn.execute(
                "DELETE FROM web_agent_pinned_repos WHERE agent_id = ?1",
                params![agent_id],
            )
            .map_err(|e| format!("delete pinned repos: {e}"))?;
            return Ok(Vec::new());
        }
        let json_str =
            serde_json::to_string(&clean).map_err(|e| format!("serialize pinned repos: {e}"))?;
        conn.execute(
            "INSERT INTO web_agent_pinned_repos (agent_id, repos_json, updated_by, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(agent_id) DO UPDATE SET
               repos_json = excluded.repos_json,
               updated_by = excluded.updated_by,
               updated_at = excluded.updated_at",
            params![agent_id, json_str, actor, now as i64],
        )
        .map_err(|e| format!("persist pinned repos: {e}"))?;
        Ok(clean)
    }

    /// Merges newly used repos into a host's pinned repo set.
    /// When `replace_rhel_minor` is true (e.g. during OS minor upgrade 9.4 -> 9.6),
    /// existing `rhel-9.X-eus-{baseos,appstream,codeready-builder}-*` entries are swapped
    /// for the new RHEL minor repos while preserving third-party/custom repos (docker, epel, temurin, corp).
    pub fn merge_pinned_repos(
        &self,
        agent_id: &str,
        used_repos: &[String],
        replace_rhel_minor: bool,
        actor: &str,
    ) -> Result<Vec<String>, String> {
        let clean_used: Vec<String> = used_repos
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if clean_used.is_empty() {
            return Ok(self.get_pinned_repos(agent_id));
        }
        let existing = self.get_pinned_repos(agent_id);
        let is_rhel_base = |r: &str| {
            let low = r.to_ascii_lowercase();
            low.starts_with("rhel-9")
                && (low.contains("-baseos-")
                    || low.contains("-appstream-")
                    || low.contains("-codeready-builder-"))
        };
        let used_has_rhel_base = clean_used.iter().any(|r| is_rhel_base(r));
        let mut merged = Vec::new();
        let mut seen = std::collections::HashSet::new();
        if replace_rhel_minor && used_has_rhel_base {
            for r in &clean_used {
                if is_rhel_base(r) && seen.insert(r.clone()) {
                    merged.push(r.clone());
                }
            }
            for r in &existing {
                if !is_rhel_base(r) && seen.insert(r.clone()) {
                    merged.push(r.clone());
                }
            }
            for r in &clean_used {
                if seen.insert(r.clone()) {
                    merged.push(r.clone());
                }
            }
        } else {
            for r in existing.iter().chain(clean_used.iter()) {
                if seen.insert(r.clone()) {
                    merged.push(r.clone());
                }
            }
        }
        self.set_pinned_repos(agent_id, &merged, actor)
    }

    pub fn record_agent_binary_report(
        &self,
        agent_id: &str,
        scanner_version: &str,
        binary_sha256: &str,
    ) {
        let ver = scanner_version.trim();
        let sha = binary_sha256.trim().to_ascii_lowercase();
        if ver.is_empty() && sha.is_empty() {
            return;
        }
        let now = unix_now();
        let Ok(conn) = self.db.lock() else {
            return;
        };
        let _ = conn.execute(
            "INSERT INTO web_agent_binary_status (
                agent_id, scanner_version, binary_sha256, reported_at
             ) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(agent_id) DO UPDATE SET
               scanner_version = CASE WHEN excluded.scanner_version != '' THEN excluded.scanner_version ELSE web_agent_binary_status.scanner_version END,
               binary_sha256 = CASE WHEN excluded.binary_sha256 != '' THEN excluded.binary_sha256 ELSE web_agent_binary_status.binary_sha256 END,
               reported_at = excluded.reported_at",
            params![agent_id, ver, sha, now as i64],
        );
    }

    pub fn record_auto_update_attempt(&self, agent_id: &str, target_sha256: &str) {
        let sha = target_sha256.trim().to_ascii_lowercase();
        let now = unix_now();
        let Ok(conn) = self.db.lock() else {
            return;
        };
        let _ = conn.execute(
            "INSERT INTO web_agent_binary_status (
                agent_id, last_auto_attempt_sha256, last_auto_attempt_at
             ) VALUES (?1, ?2, ?3)
             ON CONFLICT(agent_id) DO UPDATE SET
               last_auto_attempt_sha256 = excluded.last_auto_attempt_sha256,
               last_auto_attempt_at = excluded.last_auto_attempt_at",
            params![agent_id, sha, now as i64],
        );
    }

    pub fn get_agent_binary_status(&self, agent_id: &str) -> Option<AgentBinaryStatus> {
        let conn = self.db.lock().ok()?;
        conn.query_row(
            "SELECT agent_id, scanner_version, binary_sha256, reported_at,
                    last_auto_attempt_sha256, last_auto_attempt_at
             FROM web_agent_binary_status WHERE agent_id = ?1",
            params![agent_id],
            |r| {
                Ok(AgentBinaryStatus {
                    agent_id: r.get(0)?,
                    scanner_version: r.get(1)?,
                    binary_sha256: r.get(2)?,
                    reported_at: r.get::<_, i64>(3)?.max(0) as u64,
                    last_auto_attempt_sha256: r.get(4)?,
                    last_auto_attempt_at: r.get::<_, i64>(5)?.max(0) as u64,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn list_all_agent_binary_status(
        &self,
    ) -> std::collections::BTreeMap<String, AgentBinaryStatus> {
        let mut out = std::collections::BTreeMap::new();
        let Ok(conn) = self.db.lock() else {
            return out;
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT agent_id, scanner_version, binary_sha256, reported_at,
                    last_auto_attempt_sha256, last_auto_attempt_at
             FROM web_agent_binary_status",
        ) else {
            return out;
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok(AgentBinaryStatus {
                agent_id: r.get(0)?,
                scanner_version: r.get(1)?,
                binary_sha256: r.get(2)?,
                reported_at: r.get::<_, i64>(3)?.max(0) as u64,
                last_auto_attempt_sha256: r.get(4)?,
                last_auto_attempt_at: r.get::<_, i64>(5)?.max(0) as u64,
            })
        }) else {
            return out;
        };
        for row in rows.flatten() {
            out.insert(row.agent_id.clone(), row);
        }
        out
    }

    pub fn has_active_job_for_agent(&self, agent_id: &str) -> bool {
        let Ok(conn) = self.db.lock() else {
            return false;
        };
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM web_node_jobs
                 WHERE agent_id = ?1
                   AND status NOT IN ('completed', 'rolled_back', 'failed', 'rejected')",
                params![agent_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        count > 0
    }

    pub fn get_agent_update_policy(&self) -> AgentUpdatePolicy {
        let Ok(conn) = self.db.lock() else {
            return AgentUpdatePolicy::default();
        };
        conn.query_row(
            "SELECT auto_update_enabled, cooldown_secs, updated_by, updated_at
             FROM web_agent_update_policy WHERE scope_key = 'global'",
            [],
            |r| {
                Ok(AgentUpdatePolicy {
                    auto_update_enabled: r.get::<_, i64>(0)? != 0,
                    cooldown_secs: (r.get::<_, i64>(1)?.max(30)) as u64,
                    updated_by: r.get(2)?,
                    updated_at: r.get::<_, i64>(3)?.max(0) as u64,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or_default()
    }

    pub fn set_agent_update_policy(
        &self,
        auto_update_enabled: bool,
        cooldown_secs: u64,
        actor: &str,
    ) -> Result<AgentUpdatePolicy, String> {
        let now = unix_now();
        let cooldown = cooldown_secs.clamp(30, 86_400);
        let conn = self.db.lock().map_err(|_| "lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO web_agent_update_policy (
                scope_key, auto_update_enabled, cooldown_secs, updated_by, updated_at
             ) VALUES ('global', ?1, ?2, ?3, ?4)
             ON CONFLICT(scope_key) DO UPDATE SET
               auto_update_enabled = excluded.auto_update_enabled,
               cooldown_secs = excluded.cooldown_secs,
               updated_by = excluded.updated_by,
               updated_at = excluded.updated_at",
            params![
                if auto_update_enabled { 1i64 } else { 0i64 },
                cooldown as i64,
                actor,
                now as i64
            ],
        )
        .map_err(|e| format!("persist agent update policy: {e}"))?;
        Ok(AgentUpdatePolicy {
            auto_update_enabled,
            cooldown_secs: cooldown,
            updated_by: actor.to_string(),
            updated_at: now,
        })
    }

    /// Allocates the next sequential `njob-XXXXXX` identifier without creating a row yet.
    pub fn allocate_job_id(&self) -> Result<String, String> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| "node_ops db poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin allocate job_id tx: {e}"))?;
        let seq = next_seq_tx(&tx)?;
        tx.commit()
            .map_err(|e| format!("commit allocate job_id tx: {e}"))?;
        Ok(format!("njob-{seq:06}"))
    }

    /// Persists a newly signed node operation job in `queued` state and appends a tamper-evident
    /// `AuditLog` entry.
    pub fn create_job(
        &self,
        audit: &AuditLog,
        req: CreateNodeJobRequest,
    ) -> Result<NodeJobRecord, String> {
        if req.agent_id.trim().is_empty() {
            return Err("agent_id is required".to_string());
        }
        if !is_valid_action_kind(&req.action_kind) {
            return Err(format!("unsupported action_kind: {}", req.action_kind));
        }
        let now = unix_now();
        let spec_str = serde_json::to_string(&req.spec_json)
            .map_err(|e| format!("serialize spec_json: {e}"))?;

        let job_id = {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "node_ops db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin create node job tx: {e}"))?;
            let job_id = match req.job_id.filter(|s| !s.trim().is_empty()) {
                Some(id) => id,
                None => {
                    let seq = next_seq_tx(&tx)?;
                    format!("njob-{seq:06}")
                }
            };
            let batch_id = req.batch_id.as_deref().unwrap_or("").trim().to_string();
            tx.execute(
                "INSERT INTO web_node_jobs (
                    job_id, batch_id, agent_id, action_kind, status, actor, reason,
                    spec_json, signed_envelope_json, plan_sha256, signature_hex,
                    created_at, updated_at, before_json, after_json,
                    tx_id, bytes_streamed, cache_hits, cache_misses, error_reason
                ) VALUES (
                    ?1, ?2, ?3, ?4, 'queued', ?5, ?6,
                    ?7, ?8, ?9, ?10,
                    ?11, ?11, '{}', '{}',
                    '', 0, ?12, ?13, ''
                )",
                params![
                    job_id,
                    batch_id,
                    req.agent_id,
                    req.action_kind,
                    req.actor,
                    req.reason,
                    spec_str,
                    req.signed_envelope_json,
                    req.plan_sha256,
                    req.signature_hex,
                    now as i64,
                    req.cache_hits as i64,
                    req.cache_misses as i64,
                ],
            )
            .map_err(|e| format!("insert web_node_jobs: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit create node job tx: {e}"))?;
            job_id
        };

        let batch_note = req
            .batch_id
            .as_deref()
            .filter(|b| !b.trim().is_empty())
            .map(|b| format!(", batch_id={}", b.trim()))
            .unwrap_or_default();
        audit.record(
            &req.actor,
            &format!("node_ops.{}.create", req.action_kind),
            &req.agent_id,
            "ok",
            &format!(
                "job_id={}{}, plan_sha256={}, reason={}",
                job_id, batch_note, req.plan_sha256, req.reason
            ),
        );

        self.get_job(&job_id)?
            .ok_or_else(|| format!("created job missing: {job_id}"))
    }

    /// Atomically claims the oldest `queued` job for `agent_id` and transitions it to `dispatched`.
    pub fn claim_next_job(&self, agent_id: &str) -> Result<Option<NodeJobRecord>, String> {
        let now = unix_now();
        let claimed_id: Option<String> = {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "node_ops db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin claim job tx: {e}"))?;
            let next_id: Option<String> = tx
                .query_row(
                    "SELECT job_id FROM web_node_jobs
                     WHERE agent_id = ?1 AND status = 'queued'
                     ORDER BY created_at ASC, rowid ASC
                     LIMIT 1",
                    [agent_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("query next queued job: {e}"))?;
            if let Some(ref jid) = next_id {
                tx.execute(
                    "UPDATE web_node_jobs
                     SET status = 'dispatched',
                         started_at = COALESCE(started_at, ?1),
                         updated_at = ?1
                     WHERE job_id = ?2 AND status = 'queued'",
                    params![now as i64, jid],
                )
                .map_err(|e| format!("claim queued job {jid}: {e}"))?;
            }
            tx.commit()
                .map_err(|e| format!("commit claim job tx: {e}"))?;
            next_id
        };

        match claimed_id {
            Some(jid) => self.get_job(&jid),
            None => Ok(None),
        }
    }

    /// Updates job status, metrics, before/after state, and appends log chunks.
    /// Terminal transitions (`completed`, `rolled_back`, `failed`, `rejected`) also record an `AuditLog` entry.
    pub fn update_job_status(
        &self,
        audit: &AuditLog,
        agent_id: &str,
        job_id: &str,
        update: NodeJobStatusUpdate,
    ) -> Result<NodeJobRecord, String> {
        if !is_valid_job_status(&update.status) || update.status == "queued" {
            return Err(format!("invalid status transition: {}", update.status));
        }

        let now = unix_now();
        let terminal = is_terminal_status(&update.status);
        let action_kind: String;

        {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "node_ops db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin status update tx: {e}"))?;

            let existing = tx
                .query_row(
                    "SELECT agent_id, action_kind, status, before_json, after_json, tx_id,
                            bytes_streamed, cache_hits, cache_misses, error_reason
                     FROM web_node_jobs WHERE job_id = ?1",
                    [job_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, String>(9)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| format!("query job {job_id}: {e}"))?
                .ok_or_else(|| format!("job not found: {job_id}"))?;

            if existing.0 != agent_id {
                return Err(format!("job {job_id} does not belong to agent {agent_id}"));
            }
            if is_terminal_status(&existing.2) {
                return Err(format!(
                    "job {job_id} already in terminal state {}",
                    existing.2
                ));
            }
            action_kind = existing.1;

            let before_str = match update.before_json {
                Some(ref v) => {
                    serde_json::to_string(v).map_err(|e| format!("serialize before_json: {e}"))?
                }
                None => existing.3,
            };
            let after_str = match update.after_json {
                Some(ref v) => {
                    serde_json::to_string(v).map_err(|e| format!("serialize after_json: {e}"))?
                }
                None => existing.4,
            };
            let tx_id = update.tx_id.unwrap_or(existing.5);
            let bytes_streamed = (existing.6.max(0) as u64).max(update.bytes_streamed.unwrap_or(0));
            let cache_hits = (existing.7.max(0) as u64).max(update.cache_hits.unwrap_or(0));
            let cache_misses = (existing.8.max(0) as u64).max(update.cache_misses.unwrap_or(0));
            let error_reason = update.error_reason.unwrap_or(existing.9);

            let finished_at: Option<i64> = if terminal { Some(now as i64) } else { None };

            tx.execute(
                "UPDATE web_node_jobs
                 SET status = ?1,
                     updated_at = ?2,
                     started_at = COALESCE(started_at, ?2),
                     finished_at = COALESCE(?3, finished_at),
                     before_json = ?4,
                     after_json = ?5,
                     tx_id = ?6,
                     bytes_streamed = ?7,
                     cache_hits = ?8,
                     cache_misses = ?9,
                     error_reason = ?10
                 WHERE job_id = ?11",
                params![
                    update.status,
                    now as i64,
                    finished_at,
                    before_str,
                    after_str,
                    tx_id,
                    bytes_streamed as i64,
                    cache_hits as i64,
                    cache_misses as i64,
                    error_reason,
                    job_id,
                ],
            )
            .map_err(|e| format!("update web_node_jobs {job_id}: {e}"))?;

            append_logs_tx(&tx, job_id, agent_id, &update.logs, now)?;
            tx.commit()
                .map_err(|e| format!("commit status update tx: {e}"))?;
        }

        let final_record: NodeJobRecord = self
            .get_job(job_id)?
            .ok_or_else(|| format!("updated job missing: {job_id}"))?;

        if terminal {
            audit.record(
                &format!("agent:{agent_id}"),
                &format!("node_ops.{}.{}", action_kind, final_record.status),
                agent_id,
                &final_record.status,
                &format!(
                    "job_id={}, tx_id={}, bytes_streamed={}, error={}",
                    final_record.job_id,
                    final_record.tx_id,
                    final_record.bytes_streamed,
                    final_record.error_reason
                ),
            );
        }

        Ok(final_record)
    }

    pub fn append_logs(
        &self,
        job_id: &str,
        agent_id: &str,
        entries: &[NewNodeJobLog],
    ) -> Result<usize, String> {
        if entries.is_empty() {
            return Ok(0);
        }
        let now = unix_now();
        let mut conn = self
            .db
            .lock()
            .map_err(|_| "node_ops db poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin append logs tx: {e}"))?;
        let count = append_logs_tx(&tx, job_id, agent_id, entries, now)?;
        tx.commit()
            .map_err(|e| format!("commit append logs tx: {e}"))?;
        Ok(count)
    }

    pub fn create_batch(
        &self,
        audit: &AuditLog,
        req: CreateNodeBatchRequest,
    ) -> Result<NodeBatchRecord, String> {
        let now = unix_now();
        let batch_id = {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "node_ops db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin create batch tx: {e}"))?;
            let batch_id = match req.batch_id.filter(|s| !s.trim().is_empty()) {
                Some(id) => id.trim().to_string(),
                None => {
                    let seq = next_named_seq_tx(&tx, "node_batch_seq")?;
                    format!("nbatch-{seq:06}")
                }
            };
            tx.execute(
                "INSERT INTO web_node_batches (
                    batch_id, title, scenario, rollout_mode, actor, reason, target_count, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(batch_id) DO UPDATE SET
                    title = excluded.title,
                    target_count = excluded.target_count",
                params![
                    batch_id,
                    req.title,
                    req.scenario,
                    req.rollout_mode,
                    req.actor,
                    req.reason,
                    req.target_count as i64,
                    now as i64,
                ],
            )
            .map_err(|e| format!("insert web_node_batches: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit create batch tx: {e}"))?;
            batch_id
        };
        audit.record(
            &req.actor,
            "node_ops.batch.create",
            &batch_id,
            "ok",
            &format!(
                "scenario={}, mode={}, targets={}, title={}, reason={}",
                req.scenario, req.rollout_mode, req.target_count, req.title, req.reason
            ),
        );
        self.get_batch(&batch_id)?
            .ok_or_else(|| format!("created batch missing: {batch_id}"))
    }

    pub fn get_batch(&self, batch_id: &str) -> Result<Option<NodeBatchRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "node_ops db poisoned".to_string())?;
        conn.query_row(
            "SELECT batch_id, title, scenario, rollout_mode, actor, reason, target_count, created_at
             FROM web_node_batches WHERE batch_id = ?1",
            [batch_id],
            |r| {
                Ok(NodeBatchRecord {
                    batch_id: r.get(0)?,
                    title: r.get(1)?,
                    scenario: r.get(2)?,
                    rollout_mode: r.get(3)?,
                    actor: r.get(4)?,
                    reason: r.get(5)?,
                    target_count: r.get::<_, i64>(6)?.max(0) as usize,
                    created_at: r.get::<_, i64>(7)?.max(0) as u64,
                })
            },
        )
        .optional()
        .map_err(|e| format!("query get batch: {e}"))
    }

    pub fn list_batches(&self, limit: usize) -> Result<Vec<NodeBatchRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "node_ops db poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT batch_id, title, scenario, rollout_mode, actor, reason, target_count, created_at
                 FROM web_node_batches
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("prepare list batches: {e}"))?;
        let rows = stmt
            .query_map([limit.clamp(1, 500) as i64], |r| {
                Ok(NodeBatchRecord {
                    batch_id: r.get(0)?,
                    title: r.get(1)?,
                    scenario: r.get(2)?,
                    rollout_mode: r.get(3)?,
                    actor: r.get(4)?,
                    reason: r.get(5)?,
                    target_count: r.get::<_, i64>(6)?.max(0) as usize,
                    created_at: r.get::<_, i64>(7)?.max(0) as u64,
                })
            })
            .map_err(|e| format!("query list batches: {e}"))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| format!("collect batches: {e}"))
    }

    pub fn list_jobs_by_batch(&self, batch_id: &str) -> Result<Vec<NodeJobRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "node_ops db poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT job_id, agent_id, action_kind, status, actor, reason,
                        spec_json, signed_envelope_json, plan_sha256, signature_hex,
                        created_at, updated_at, started_at, finished_at,
                        before_json, after_json, tx_id,
                        bytes_streamed, cache_hits, cache_misses, error_reason, batch_id
                 FROM web_node_jobs
                 WHERE batch_id = ?1
                 ORDER BY created_at ASC, rowid ASC",
            )
            .map_err(|e| format!("prepare list batch jobs: {e}"))?;
        let rows = stmt
            .query_map([batch_id], decode_job_row)
            .map_err(|e| format!("query list batch jobs: {e}"))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| format!("collect batch jobs: {e}"))
    }

    pub fn list_jobs(&self, agent_id: Option<&str>) -> Result<Vec<NodeJobRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "node_ops db poisoned".to_string())?;
        let mut out = Vec::new();
        match agent_id {
            Some(aid) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT job_id, agent_id, action_kind, status, actor, reason,
                                spec_json, signed_envelope_json, plan_sha256, signature_hex,
                                created_at, updated_at, started_at, finished_at,
                                before_json, after_json, tx_id,
                                bytes_streamed, cache_hits, cache_misses, error_reason, batch_id
                         FROM web_node_jobs
                         WHERE agent_id = ?1
                         ORDER BY created_at DESC, rowid DESC",
                    )
                    .map_err(|e| format!("prepare list agent jobs: {e}"))?;
                let rows = stmt
                    .query_map([aid], decode_job_row)
                    .map_err(|e| format!("query list agent jobs: {e}"))?;
                for r in rows {
                    out.push(r.map_err(|e| format!("decode job row: {e}"))?);
                }
            }
            None => {
                let mut stmt = conn
                    .prepare(
                        "SELECT job_id, agent_id, action_kind, status, actor, reason,
                                spec_json, signed_envelope_json, plan_sha256, signature_hex,
                                created_at, updated_at, started_at, finished_at,
                                before_json, after_json, tx_id,
                                bytes_streamed, cache_hits, cache_misses, error_reason, batch_id
                         FROM web_node_jobs
                         ORDER BY created_at DESC, rowid DESC",
                    )
                    .map_err(|e| format!("prepare list all jobs: {e}"))?;
                let rows = stmt
                    .query_map([], decode_job_row)
                    .map_err(|e| format!("query list all jobs: {e}"))?;
                for r in rows {
                    out.push(r.map_err(|e| format!("decode job row: {e}"))?);
                }
            }
        }
        Ok(out)
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<NodeJobRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "node_ops db poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT job_id, agent_id, action_kind, status, actor, reason,
                        spec_json, signed_envelope_json, plan_sha256, signature_hex,
                        created_at, updated_at, started_at, finished_at,
                        before_json, after_json, tx_id,
                        bytes_streamed, cache_hits, cache_misses, error_reason, batch_id
                 FROM web_node_jobs WHERE job_id = ?1",
            )
            .map_err(|e| format!("prepare get job: {e}"))?;
        stmt.query_row([job_id], decode_job_row)
            .optional()
            .map_err(|e| format!("query get job: {e}"))
    }

    pub fn get_job_logs(&self, job_id: &str) -> Result<Vec<NodeJobLogEntry>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "node_ops db poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, job_id, agent_id, phase, seq, ts, stream, message
                 FROM web_node_job_logs
                 WHERE job_id = ?1
                 ORDER BY seq ASC, id ASC",
            )
            .map_err(|e| format!("prepare get job logs: {e}"))?;
        let rows = stmt
            .query_map([job_id], |r| {
                Ok(NodeJobLogEntry {
                    id: r.get(0)?,
                    job_id: r.get(1)?,
                    agent_id: r.get(2)?,
                    phase: r.get(3)?,
                    seq: r.get::<_, i64>(4)?.max(0) as u64,
                    ts: r.get::<_, i64>(5)?.max(0) as u64,
                    stream: r.get(6)?,
                    message: r.get(7)?,
                })
            })
            .map_err(|e| format!("query get job logs: {e}"))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| format!("collect job logs: {e}"))
    }
}

fn next_named_seq_tx(tx: &rusqlite::Transaction<'_>, seq_name: &str) -> Result<u64, String> {
    let cur: Option<i64> = tx
        .query_row(
            "SELECT val FROM web_sequences WHERE name = ?1",
            [seq_name],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("query {seq_name}: {e}"))?;
    let seq = cur.unwrap_or(0).max(0) as u64 + 1;
    tx.execute(
        "INSERT INTO web_sequences(name, val) VALUES(?1, ?2)
         ON CONFLICT(name) DO UPDATE SET val = excluded.val",
        params![seq_name, seq as i64],
    )
    .map_err(|e| format!("update {seq_name}: {e}"))?;
    Ok(seq)
}

fn next_seq_tx(tx: &rusqlite::Transaction<'_>) -> Result<u64, String> {
    next_named_seq_tx(tx, "node_job_seq")
}

fn append_logs_tx(
    tx: &rusqlite::Transaction<'_>,
    job_id: &str,
    agent_id: &str,
    entries: &[NewNodeJobLog],
    fallback_ts: u64,
) -> Result<usize, String> {
    if entries.is_empty() {
        return Ok(0);
    }
    let mut stmt = tx
        .prepare(
            "INSERT INTO web_node_job_logs (job_id, agent_id, phase, seq, ts, stream, message)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .map_err(|e| format!("prepare insert node job log: {e}"))?;
    let mut count = 0usize;
    for entry in entries {
        let ts = entry.ts.unwrap_or(fallback_ts);
        let stream = normalize_log_stream(&entry.stream);
        stmt.execute(params![
            job_id,
            agent_id,
            entry.phase,
            entry.seq as i64,
            ts as i64,
            stream,
            entry.message,
        ])
        .map_err(|e| format!("insert node job log: {e}"))?;
        count += 1;
    }
    Ok(count)
}

fn decode_job_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeJobRecord> {
    let spec_raw: String = row.get(6)?;
    let env_raw: String = row.get(7)?;
    let before_raw: String = row.get(14)?;
    let after_raw: String = row.get(15)?;
    let started: Option<i64> = row.get(12)?;
    let finished: Option<i64> = row.get(13)?;

    Ok(NodeJobRecord {
        job_id: row.get(0)?,
        batch_id: row.get::<_, String>(21).unwrap_or_default(),
        agent_id: row.get(1)?,
        action_kind: row.get(2)?,
        status: row.get(3)?,
        actor: row.get(4)?,
        reason: row.get(5)?,
        spec_json: serde_json::from_str(&spec_raw).unwrap_or_else(|_| serde_json::json!({})),
        signed_envelope_json: serde_json::from_str(&env_raw)
            .unwrap_or_else(|_| serde_json::json!({})),
        plan_sha256: row.get(8)?,
        signature_hex: row.get(9)?,
        created_at: row.get::<_, i64>(10)?.max(0) as u64,
        updated_at: row.get::<_, i64>(11)?.max(0) as u64,
        started_at: started.map(|v| v.max(0) as u64),
        finished_at: finished.map(|v| v.max(0) as u64),
        before_json: serde_json::from_str(&before_raw).unwrap_or_else(|_| serde_json::json!({})),
        after_json: serde_json::from_str(&after_raw).unwrap_or_else(|_| serde_json::json!({})),
        tx_id: row.get(16)?,
        bytes_streamed: row.get::<_, i64>(17)?.max(0) as u64,
        cache_hits: row.get::<_, i64>(18)?.max(0) as u64,
        cache_misses: row.get::<_, i64>(19)?.max(0) as u64,
        error_reason: row.get(20)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ops_job_lifecycle_logs_and_audit_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(tmp.path().join("audit.jsonl"));
        let store = NodeOpsStore::open(tmp.path().join("control-web.sqlite")).unwrap();

        let job = store
            .create_job(
                &audit,
                CreateNodeJobRequest {
                    job_id: None,
                    batch_id: None,
                    agent_id: "agt-node-1".into(),
                    action_kind: "pkg_install".into(),
                    actor: "admin:ops".into(),
                    reason: "install jq".into(),
                    spec_json: serde_json::json!({"packages": ["jq"]}),
                    signed_envelope_json: r#"{"plan_id":"njob-000001","plan_json":"{}"}"#.into(),
                    plan_sha256: "abc123".into(),
                    signature_hex: "deadbeef".into(),
                    cache_hits: 0,
                    cache_misses: 0,
                },
            )
            .unwrap();
        assert_eq!(job.job_id, "njob-000001");
        assert_eq!(job.status, "queued");

        let claimed = store.claim_next_job("agt-node-1").unwrap().unwrap();
        assert_eq!(claimed.job_id, job.job_id);
        assert_eq!(claimed.status, "dispatched");
        assert!(store.claim_next_job("agt-node-1").unwrap().is_none());

        let updated = store
            .update_job_status(
                &audit,
                "agt-node-1",
                &job.job_id,
                NodeJobStatusUpdate {
                    status: "completed".into(),
                    before_json: Some(serde_json::json!({"os_version": "9.2"})),
                    after_json: Some(serde_json::json!({"os_version": "9.2", "installed": ["jq"]})),
                    tx_id: Some("7".into()),
                    bytes_streamed: Some(194_443),
                    cache_hits: Some(1),
                    cache_misses: Some(1),
                    error_reason: None,
                    logs: vec![NewNodeJobLog {
                        phase: "execute".into(),
                        seq: 1,
                        ts: Some(100),
                        stream: "stdout".into(),
                        message: "Installed: jq-1.6-14.el9.x86_64".into(),
                    }],
                },
            )
            .unwrap();
        assert_eq!(updated.status, "completed");
        assert_eq!(updated.tx_id, "7");
        assert_eq!(updated.bytes_streamed, 194_443);

        // Terminal status cannot be overwritten.
        assert!(store
            .update_job_status(
                &audit,
                "agt-node-1",
                &job.job_id,
                NodeJobStatusUpdate {
                    status: "failed".into(),
                    ..Default::default()
                }
            )
            .is_err());

        let logs = store.get_job_logs(&job.job_id).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].stream, "stdout");
        assert!(logs[0].message.contains("jq-1.6-14.el9"));

        let listed = store.list_jobs(Some("agt-node-1")).unwrap();
        assert_eq!(listed.len(), 1);

        let (valid, count) = audit.verify_chain();
        assert!(valid);
        assert_eq!(count, 2);
    }
}
