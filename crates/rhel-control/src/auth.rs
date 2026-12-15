//! Agent authentication, enrollment token management, and persistent node registry.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::json;
use rhel_core::model::{AgentRecord, TargetMeta};
use rhel_core::sha256::sha256_hex;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::web_store::open_control_web_connection;

#[derive(Debug, Clone)]
pub struct EnrollmentToken {
    pub token_hash: String,
    pub label: String,
    pub default_admin: String,
    pub default_owner: String,
    pub default_tags: Vec<String>,
    pub expires_at: u64,
    pub remaining_uses: u32,
}

struct AuthInner {
    enroll_tokens: BTreeMap<String, EnrollmentToken>,
    agents: BTreeMap<String, AgentRecord>,
    counter: u64,
}

pub struct AuthStore {
    inner: Mutex<AuthInner>,
    db: Option<Arc<Mutex<Connection>>>,
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AuthInner {
                enroll_tokens: BTreeMap::new(),
                agents: BTreeMap::new(),
                counter: 1,
            }),
            db: None,
        }
    }

    /// Opens an agent & enrollment token store backed by `control-web.sqlite`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let db = open_control_web_connection(path)?;
        Self::open_with_connection(db)
    }

    pub fn open_with_connection(db: Arc<Mutex<Connection>>) -> Result<Self, String> {
        let (enroll_tokens, agents, counter) = {
            let conn = db.lock().map_err(|_| "auth db poisoned".to_string())?;
            let mut enroll_tokens = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT token_hash, label, default_admin, default_owner, default_tags_json, expires_at, remaining_uses
                         FROM web_enrollment_tokens",
                    )
                    .map_err(|e| format!("prepare web_enrollment_tokens query: {e}"))?;
                let rows = stmt
                    .query_map([], |r| {
                        let tags_json: String = r.get(4)?;
                        let default_tags: Vec<String> =
                            serde_json::from_str(&tags_json).unwrap_or_default();
                        Ok(EnrollmentToken {
                            token_hash: r.get(0)?,
                            label: r.get(1)?,
                            default_admin: r.get(2)?,
                            default_owner: r.get(3)?,
                            default_tags,
                            expires_at: r.get::<_, i64>(5)? as u64,
                            remaining_uses: r.get::<_, i64>(6)? as u32,
                        })
                    })
                    .map_err(|e| format!("query web_enrollment_tokens: {e}"))?;
                for row in rows {
                    let tok = row.map_err(|e| format!("decode token row: {e}"))?;
                    enroll_tokens.insert(tok.token_hash.clone(), tok);
                }
            }

            let mut agents = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT agent_id, hostname, token_hash, os_name, os_version, arch, kernel,
                                meta_json, assigned_admin, owner, root_capable, service_mode,
                                reboot_required, pending_services_json, enrolled_at, last_seen,
                                last_scan_at, revoked
                         FROM web_agents",
                    )
                    .map_err(|e| format!("prepare web_agents query: {e}"))?;
                let rows = stmt
                    .query_map([], |r| {
                        let meta_json: String = r.get(7)?;
                        let pending_json: String = r.get(13)?;
                        let meta = json::parse(&meta_json)
                            .map(|v| TargetMeta::from_json(&v))
                            .unwrap_or_default();
                        let pending_services: Vec<String> =
                            serde_json::from_str(&pending_json).unwrap_or_default();
                        let last_scan_at: Option<i64> = r.get(16)?;
                        Ok(AgentRecord {
                            agent_id: r.get(0)?,
                            hostname: r.get(1)?,
                            token_hash: r.get(2)?,
                            os_name: r.get(3)?,
                            os_version: r.get(4)?,
                            arch: r.get(5)?,
                            kernel: r.get(6)?,
                            meta,
                            assigned_admin: r.get(8)?,
                            owner: r.get(9)?,
                            root_capable: r.get::<_, i64>(10)? != 0,
                            service_mode: r.get(11)?,
                            reboot_required: r.get::<_, i64>(12)? != 0,
                            pending_services,
                            enrolled_at: r.get::<_, i64>(14)? as u64,
                            last_seen: r.get::<_, i64>(15)? as u64,
                            last_scan_at: last_scan_at.map(|v| v as u64),
                            revoked: r.get::<_, i64>(17)? != 0,
                        })
                    })
                    .map_err(|e| format!("query web_agents: {e}"))?;
                for row in rows {
                    let agt = row.map_err(|e| format!("decode agent row: {e}"))?;
                    agents.insert(agt.agent_id.clone(), agt);
                }
            }

            let db_seq: Option<i64> = conn
                .query_row(
                    "SELECT val FROM web_sequences WHERE name = 'agent_seq'",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("query agent_seq: {e}"))?;
            let counter = db_seq
                .map(|v| v.max(1) as u64)
                .unwrap_or((agents.len() as u64) + 1);
            (enroll_tokens, agents, counter)
        };

        Ok(Self {
            inner: Mutex::new(AuthInner {
                enroll_tokens,
                agents,
                counter,
            }),
            db: Some(db),
        })
    }

    pub fn create_enrollment_token(
        &self,
        label: &str,
        ttl_secs: u64,
        max_uses: u32,
    ) -> Result<(String, u64), String> {
        self.create_enrollment_token_with_admin(label, ttl_secs, max_uses, "")
    }

    /// Generates a short-lived bootstrap enrollment token with an optional pre-assigned administrator.
    pub fn create_enrollment_token_with_admin(
        &self,
        label: &str,
        ttl_secs: u64,
        max_uses: u32,
        default_admin: &str,
    ) -> Result<(String, u64), String> {
        self.create_enrollment_token_ext(label, ttl_secs, max_uses, default_admin, "", Vec::new())
    }

    /// Generates a bootstrap enrollment token with optional default administrator, owner, and tags.
    pub fn create_enrollment_token_ext(
        &self,
        label: &str,
        ttl_secs: u64,
        max_uses: u32,
        default_admin: &str,
        default_owner: &str,
        default_tags: Vec<String>,
    ) -> Result<(String, u64), String> {
        let now = unix_now();
        let secret = crate::control::Secret::generate().map_err(|e| e.to_string())?;
        let raw = format!("rhel_enroll_{}", secret.expose());
        let hash = sha256_hex(raw.as_bytes());
        let expires_at = now.saturating_add(ttl_secs.max(60));
        let token = EnrollmentToken {
            token_hash: hash.clone(),
            label: label.to_string(),
            default_admin: default_admin.trim().to_string(),
            default_owner: default_owner.trim().to_string(),
            default_tags: dedup_tags(default_tags),
            expires_at,
            remaining_uses: max_uses.max(1),
        };

        if let Some(db) = &self.db {
            let conn = db.lock().map_err(|_| "auth db poisoned".to_string())?;
            let tags_json = serde_json::to_string(&token.default_tags)
                .map_err(|e| format!("serialize tags: {e}"))?;
            conn.execute(
                "INSERT INTO web_enrollment_tokens
                 (token_hash, label, default_admin, default_owner, default_tags_json, expires_at, remaining_uses)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    token.token_hash,
                    token.label,
                    token.default_admin,
                    token.default_owner,
                    tags_json,
                    token.expires_at as i64,
                    token.remaining_uses as i64,
                ],
            )
            .map_err(|e| format!("persist enrollment token: {e}"))?;
        }

        let mut inner = self.inner.lock().unwrap();
        inner.enroll_tokens.insert(hash, token);
        Ok((raw, expires_at))
    }

    pub fn enroll_agent(
        &self,
        enrollment_token: &str,
        hostname: &str,
        os_name: &str,
        os_version: &str,
        arch: &str,
        meta: TargetMeta,
    ) -> Result<(AgentRecord, String), String> {
        self.enroll_agent_ext(
            enrollment_token,
            hostname,
            os_name,
            os_version,
            arch,
            meta,
            false,
        )
    }

    /// Enrolls a host or container agent using a valid bootstrap token, recording root capability
    /// and inheriting any pre-assigned administrator from the enrollment token or metadata.
    #[allow(clippy::too_many_arguments)] // Existing server API.
    pub fn enroll_agent_ext(
        &self,
        enrollment_token: &str,
        hostname: &str,
        os_name: &str,
        os_version: &str,
        arch: &str,
        meta: TargetMeta,
        root_capable: bool,
    ) -> Result<(AgentRecord, String), String> {
        self.enroll_agent_full(
            enrollment_token,
            hostname,
            os_name,
            os_version,
            arch,
            "",
            meta,
            root_capable,
            "",
            "unknown",
        )
    }

    /// Enrolls an agent with full bootstrap metadata (`kernel`, `owner`, `service_mode`, `tags`).
    #[allow(clippy::too_many_arguments)]
    pub fn enroll_agent_full(
        &self,
        enrollment_token: &str,
        hostname: &str,
        os_name: &str,
        os_version: &str,
        arch: &str,
        kernel: &str,
        mut meta: TargetMeta,
        root_capable: bool,
        owner: &str,
        service_mode: &str,
    ) -> Result<(AgentRecord, String), String> {
        let now = unix_now();
        let e_hash = sha256_hex(enrollment_token.as_bytes());
        let secret = crate::control::Secret::generate().map_err(|e| e.to_string())?;

        let mut inner = self.inner.lock().unwrap();
        let (inherited_admin, inherited_owner, inherited_tags, next_uses) = {
            let tok = inner
                .enroll_tokens
                .get(&e_hash)
                .ok_or_else(|| "invalid enrollment token".to_string())?;
            if tok.expires_at < now {
                return Err("enrollment token expired".to_string());
            }
            if tok.remaining_uses == 0 {
                return Err("enrollment token exhausted".to_string());
            }
            (
                tok.default_admin.clone(),
                tok.default_owner.clone(),
                tok.default_tags.clone(),
                tok.remaining_uses - 1,
            )
        };

        for tag in inherited_tags {
            if !meta.tags.contains(&tag) {
                meta.tags.push(tag);
            }
        }
        meta.tags = dedup_tags(meta.tags);

        let assigned_admin = if !meta.assigned_admin.is_empty() {
            meta.assigned_admin.clone()
        } else {
            meta.assigned_admin = inherited_admin.clone();
            inherited_admin
        };

        let resolved_owner = {
            let trimmed = owner.trim();
            if !trimmed.is_empty() {
                trimmed.to_string()
            } else if !inherited_owner.is_empty() {
                inherited_owner
            } else {
                assigned_admin.clone()
            }
        };

        let seq = inner.counter;
        let next_seq = seq.saturating_add(1);
        let agent_id = format!("agt-{}-{}", sanitize(hostname), seq);
        let plain_agent_token = format!("rhel_agt_{}", secret.expose());
        let token_hash = sha256_hex(plain_agent_token.as_bytes());

        let record = AgentRecord {
            agent_id: agent_id.clone(),
            hostname: hostname.to_string(),
            token_hash,
            os_name: os_name.to_string(),
            os_version: os_version.to_string(),
            arch: arch.to_string(),
            kernel: kernel.trim().to_string(),
            meta,
            assigned_admin,
            owner: resolved_owner,
            root_capable,
            service_mode: if service_mode.trim().is_empty() {
                "unknown".to_string()
            } else {
                service_mode.trim().to_string()
            },
            reboot_required: false,
            pending_services: Vec::new(),
            enrolled_at: now,
            last_seen: now,
            last_scan_at: None,
            revoked: false,
        };

        if let Some(db) = &self.db {
            let mut conn = db.lock().map_err(|_| "auth db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin enroll tx: {e}"))?;
            tx.execute(
                "UPDATE web_enrollment_tokens SET remaining_uses = ?1 WHERE token_hash = ?2",
                params![next_uses as i64, e_hash],
            )
            .map_err(|e| format!("update enrollment token usage: {e}"))?;
            upsert_agent_tx(&tx, &record)?;
            tx.execute(
                "INSERT INTO web_sequences(name, val) VALUES('agent_seq', ?1)
                 ON CONFLICT(name) DO UPDATE SET val = excluded.val",
                params![next_seq as i64],
            )
            .map_err(|e| format!("update agent_seq: {e}"))?;
            tx.commit().map_err(|e| format!("commit enroll tx: {e}"))?;
        }

        if let Some(tok) = inner.enroll_tokens.get_mut(&e_hash) {
            tok.remaining_uses = next_uses;
        }
        inner.counter = next_seq;
        inner.agents.insert(agent_id, record.clone());
        Ok((record, plain_agent_token))
    }

    /// Direct admin-initiated host registration without requiring a separate enrollment token step.
    #[allow(clippy::too_many_arguments)] // Existing server API.
    pub fn register_host_direct(
        &self,
        hostname: &str,
        os_name: &str,
        os_version: &str,
        arch: &str,
        mut meta: TargetMeta,
        assigned_admin: &str,
        root_capable: bool,
    ) -> Result<(AgentRecord, String), String> {
        if hostname.trim().is_empty() {
            return Err("hostname is required".to_string());
        }
        let now = unix_now();
        let secret = crate::control::Secret::generate().map_err(|e| e.to_string())?;
        let mut inner = self.inner.lock().unwrap();
        let seq = inner.counter;
        let next_seq = seq.saturating_add(1);
        let agent_id = format!("agt-{}-{}", sanitize(hostname), seq);
        let plain_agent_token = format!("rhel_agt_{}", secret.expose());
        let token_hash = sha256_hex(plain_agent_token.as_bytes());
        meta.assigned_admin = assigned_admin.trim().to_string();

        let record = AgentRecord {
            agent_id: agent_id.clone(),
            hostname: hostname.trim().to_string(),
            token_hash,
            os_name: if os_name.is_empty() {
                "Red Hat Enterprise Linux".to_string()
            } else {
                os_name.to_string()
            },
            os_version: if os_version.is_empty() {
                "9".to_string()
            } else {
                os_version.to_string()
            },
            arch: if arch.is_empty() {
                "x86_64".to_string()
            } else {
                arch.to_string()
            },
            kernel: String::new(),
            meta,
            assigned_admin: assigned_admin.trim().to_string(),
            owner: assigned_admin.trim().to_string(),
            root_capable,
            service_mode: "unknown".to_string(),
            reboot_required: false,
            pending_services: Vec::new(),
            enrolled_at: now,
            last_seen: now,
            last_scan_at: None,
            revoked: false,
        };

        if let Some(db) = &self.db {
            let mut conn = db.lock().map_err(|_| "auth db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin register tx: {e}"))?;
            upsert_agent_tx(&tx, &record)?;
            tx.execute(
                "INSERT INTO web_sequences(name, val) VALUES('agent_seq', ?1)
                 ON CONFLICT(name) DO UPDATE SET val = excluded.val",
                params![next_seq as i64],
            )
            .map_err(|e| format!("update agent_seq: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit register tx: {e}"))?;
        }

        inner.counter = next_seq;
        inner.agents.insert(agent_id, record.clone());
        Ok((record, plain_agent_token))
    }

    pub fn verify_bearer(&self, bearer_token: &str) -> Option<AgentRecord> {
        let hash = sha256_hex(bearer_token.trim().as_bytes());
        let now = unix_now();
        let mut inner = self.inner.lock().unwrap();
        let mut matched_id = None;
        let mut changed_ts = false;
        for rec in inner.agents.values_mut() {
            if !rec.revoked && rec.token_hash == hash {
                if now > rec.last_seen {
                    rec.last_seen = now;
                    changed_ts = true;
                }
                matched_id = Some(rec.agent_id.clone());
                break;
            }
        }
        let agent_id = matched_id?;
        if changed_ts {
            if let Some(db) = &self.db {
                if let Ok(conn) = db.lock() {
                    let _ = conn.execute(
                        "UPDATE web_agents SET last_seen = ?1 WHERE agent_id = ?2",
                        params![now as i64, agent_id],
                    );
                }
            }
        }
        inner.agents.get(&agent_id).cloned()
    }

    pub fn revoke_agent(&self, agent_id: &str) -> Result<AgentRecord, String> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.agents.contains_key(agent_id) {
            return Err(format!("agent not found: {}", agent_id));
        }
        if let Some(db) = &self.db {
            let conn = db.lock().map_err(|_| "auth db poisoned".to_string())?;
            conn.execute(
                "UPDATE web_agents SET revoked = 1 WHERE agent_id = ?1",
                [agent_id],
            )
            .map_err(|e| format!("persist revoke_agent: {e}"))?;
        }
        let rec = inner.agents.get_mut(agent_id).unwrap();
        rec.revoked = true;
        Ok(rec.clone())
    }

    /// Permanently removes (deregisters) a host/agent record from the control plane.
    pub fn remove_agent(&self, agent_id: &str) -> Result<AgentRecord, String> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.agents.contains_key(agent_id) {
            return Err(format!("agent not found: {}", agent_id));
        }
        if let Some(db) = &self.db {
            let conn = db.lock().map_err(|_| "auth db poisoned".to_string())?;
            conn.execute("DELETE FROM web_agents WHERE agent_id = ?1", [agent_id])
                .map_err(|e| format!("persist remove_agent: {e}"))?;
        }
        inner
            .agents
            .remove(agent_id)
            .ok_or_else(|| format!("agent not found: {}", agent_id))
    }

    /// Assigns or updates the responsible administrator for an agent.
    pub fn assign_admin(
        &self,
        agent_id: &str,
        admin_username: &str,
    ) -> Result<AgentRecord, String> {
        let mut inner = self.inner.lock().unwrap();
        let rec = inner
            .agents
            .get(agent_id)
            .cloned()
            .ok_or_else(|| format!("agent not found: {}", agent_id))?;
        let mut updated = rec;
        updated.assigned_admin = admin_username.trim().to_string();
        updated.meta.assigned_admin = updated.assigned_admin.clone();

        if let Some(db) = &self.db {
            let conn = db.lock().map_err(|_| "auth db poisoned".to_string())?;
            let meta_json = updated.meta.to_json().to_json_string();
            conn.execute(
                "UPDATE web_agents SET assigned_admin = ?1, meta_json = ?2 WHERE agent_id = ?3",
                params![updated.assigned_admin, meta_json, agent_id],
            )
            .map_err(|e| format!("persist assign_admin: {e}"))?;
        }

        inner.agents.insert(agent_id.to_string(), updated.clone());
        Ok(updated)
    }

    /// Updates live system handling state reported by the host agent after scans or patches.
    pub fn update_system_state(
        &self,
        agent_id_or_host: &str,
        root_capable: bool,
        reboot_required: bool,
        pending_services: Vec<String>,
    ) -> Option<AgentRecord> {
        let now = unix_now();
        let mut inner = self.inner.lock().unwrap();
        let target_id = inner
            .agents
            .values()
            .find(|r| r.agent_id == agent_id_or_host || r.hostname == agent_id_or_host)
            .map(|r| r.agent_id.clone())?;

        let mut updated = inner.agents.get(&target_id)?.clone();
        updated.root_capable = root_capable;
        updated.reboot_required = reboot_required;
        updated.pending_services = pending_services;
        updated.last_seen = now;

        if let Some(db) = &self.db {
            if let Ok(conn) = db.lock() {
                let pending_json = serde_json::to_string(&updated.pending_services)
                    .unwrap_or_else(|_| "[]".into());
                let _ = conn.execute(
                    "UPDATE web_agents
                     SET root_capable = ?1, reboot_required = ?2, pending_services_json = ?3, last_seen = ?4
                     WHERE agent_id = ?5",
                    params![
                        if updated.root_capable { 1i64 } else { 0i64 },
                        if updated.reboot_required { 1i64 } else { 0i64 },
                        pending_json,
                        updated.last_seen as i64,
                        target_id,
                    ],
                );
            }
        }

        inner.agents.insert(target_id, updated.clone());
        Some(updated)
    }

    /// Updates host metadata and scan timestamps when an agent uploads a snapshot or scan.
    #[allow(clippy::too_many_arguments)]
    pub fn update_agent_snapshot_info(
        &self,
        agent_id: &str,
        os_name: &str,
        os_version: &str,
        arch: &str,
        kernel: &str,
        owner: &str,
        service_mode: &str,
        tags: Option<&[String]>,
        root_capable: Option<bool>,
        reboot_required: Option<bool>,
        pending_services: Option<Vec<String>>,
        scanned_at: u64,
    ) -> Option<AgentRecord> {
        let now = unix_now().max(scanned_at);
        let mut inner = self.inner.lock().unwrap();
        let mut updated = inner.agents.get(agent_id)?.clone();
        if !os_name.trim().is_empty() {
            updated.os_name = os_name.trim().to_string();
        }
        if !os_version.trim().is_empty() {
            updated.os_version = os_version.trim().to_string();
        }
        if !arch.trim().is_empty() {
            updated.arch = arch.trim().to_string();
        }
        if !kernel.trim().is_empty() {
            updated.kernel = kernel.trim().to_string();
        }
        if !owner.trim().is_empty() {
            updated.owner = owner.trim().to_string();
        }
        if !service_mode.trim().is_empty() && service_mode != "unknown" {
            updated.service_mode = service_mode.trim().to_string();
        }
        if let Some(tag_list) = tags {
            if !tag_list.is_empty() {
                updated.meta.tags = dedup_tags(tag_list.to_vec());
            }
        }
        if let Some(rc) = root_capable {
            updated.root_capable = rc;
        }
        if let Some(rr) = reboot_required {
            updated.reboot_required = rr;
        }
        if let Some(svcs) = pending_services {
            updated.pending_services = svcs;
        }
        updated.last_seen = updated.last_seen.max(now);
        updated.last_scan_at = Some(
            updated
                .last_scan_at
                .map_or(scanned_at, |prev| prev.max(scanned_at)),
        );

        if let Some(db) = &self.db {
            if let Ok(mut conn) = db.lock() {
                if let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                    let _ = upsert_agent_tx(&tx, &updated);
                    let _ = tx.commit();
                }
            }
        }
        inner.agents.insert(agent_id.to_string(), updated.clone());
        Some(updated)
    }

    pub fn list_agents(&self) -> Vec<AgentRecord> {
        let inner = self.inner.lock().unwrap();
        inner.agents.values().cloned().collect()
    }

    pub fn get_agent(&self, agent_id: &str) -> Option<AgentRecord> {
        let inner = self.inner.lock().unwrap();
        inner.agents.get(agent_id).cloned()
    }

    pub fn has_agent_for_hostname(&self, hostname: &str) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.agents.values().any(|a| a.hostname == hostname)
    }

    pub fn list_enrollment_tokens(&self) -> Vec<EnrollmentToken> {
        let inner = self.inner.lock().unwrap();
        inner.enroll_tokens.values().cloned().collect()
    }
}

fn upsert_agent_tx(tx: &rusqlite::Transaction<'_>, rec: &AgentRecord) -> Result<(), String> {
    let meta_json = rec.meta.to_json().to_json_string();
    let pending_json = serde_json::to_string(&rec.pending_services)
        .map_err(|e| format!("serialize pending_services: {e}"))?;
    tx.execute(
        "INSERT INTO web_agents (
            agent_id, hostname, token_hash, os_name, os_version, arch, kernel,
            meta_json, assigned_admin, owner, root_capable, service_mode,
            reboot_required, pending_services_json, enrolled_at, last_seen,
            last_scan_at, revoked
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12,
            ?13, ?14, ?15, ?16,
            ?17, ?18
        )
        ON CONFLICT(agent_id) DO UPDATE SET
            hostname = excluded.hostname,
            token_hash = excluded.token_hash,
            os_name = excluded.os_name,
            os_version = excluded.os_version,
            arch = excluded.arch,
            kernel = excluded.kernel,
            meta_json = excluded.meta_json,
            assigned_admin = excluded.assigned_admin,
            owner = excluded.owner,
            root_capable = excluded.root_capable,
            service_mode = excluded.service_mode,
            reboot_required = excluded.reboot_required,
            pending_services_json = excluded.pending_services_json,
            enrolled_at = excluded.enrolled_at,
            last_seen = excluded.last_seen,
            last_scan_at = excluded.last_scan_at,
            revoked = excluded.revoked",
        params![
            rec.agent_id,
            rec.hostname,
            rec.token_hash,
            rec.os_name,
            rec.os_version,
            rec.arch,
            rec.kernel,
            meta_json,
            rec.assigned_admin,
            rec.owner,
            if rec.root_capable { 1i64 } else { 0i64 },
            rec.service_mode,
            if rec.reboot_required { 1i64 } else { 0i64 },
            pending_json,
            rec.enrolled_at as i64,
            rec.last_seen as i64,
            rec.last_scan_at.map(|v| v as i64),
            if rec.revoked { 1i64 } else { 0i64 },
        ],
    )
    .map_err(|e| format!("persist agent {}: {e}", rec.agent_id))?;
    Ok(())
}

fn dedup_tags(tags: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in tags {
        let t = raw.trim();
        if !t.is_empty() && !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize(s: &str) -> String {
    s.chars()
        .take(18)
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_enroll_assign_revoke_and_remove() {
        let store = AuthStore::new();
        let (enroll_tok, _) = store
            .create_enrollment_token_with_admin("prod-wave1", 3600, 1, "ziozzang")
            .unwrap();
        let (agent, bearer) = store
            .enroll_agent_ext(
                &enroll_tok,
                "rhel9-app01",
                "Red Hat Enterprise Linux",
                "9.4",
                "x86_64",
                TargetMeta {
                    target_type: "host".to_string(),
                    ..Default::default()
                },
                true,
            )
            .expect("enroll should succeed");

        assert!(agent.root_capable);
        assert_eq!(agent.assigned_admin, "ziozzang");
        assert!(store.verify_bearer(&bearer).is_some());

        let updated = store
            .assign_admin(&agent.agent_id, "secops-lead")
            .expect("assign admin");
        assert_eq!(updated.assigned_admin, "secops-lead");

        store.revoke_agent(&agent.agent_id).expect("revoke");
        assert!(store.verify_bearer(&bearer).is_none());

        store.remove_agent(&agent.agent_id).expect("remove");
        assert!(store.get_agent(&agent.agent_id).is_none());
    }

    #[test]
    fn test_auth_store_persists_tokens_and_agents_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("state/control-web.sqlite");
        let (tok_multi, tok_single, agent1_id, bearer1);
        {
            let store = AuthStore::open(&db_path).unwrap();
            (tok_multi, _) = store
                .create_enrollment_token_ext(
                    "wave-a",
                    3600,
                    3,
                    "adm1",
                    "team-qa",
                    vec!["prod".into(), "gpu".into()],
                )
                .unwrap();
            (tok_single, _) = store
                .create_enrollment_token("single-use", 3600, 1)
                .unwrap();

            let (agt, tok) = store
                .enroll_agent_full(
                    &tok_multi,
                    "node-01",
                    "Rocky Linux",
                    "9.5",
                    "x86_64",
                    "5.14.0-503.el9.x86_64",
                    TargetMeta {
                        target_type: "host".into(),
                        tags: vec!["container".into()],
                        ..Default::default()
                    },
                    false,
                    "qa",
                    "daemon",
                )
                .unwrap();
            agent1_id = agt.agent_id;
            bearer1 = tok;
            store
                .update_agent_snapshot_info(
                    &agent1_id,
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    None,
                    None,
                    None,
                    None,
                    1_765_000_123,
                )
                .unwrap();
        }

        // Reopen store cleanly (simulating server restart).
        let reopened = AuthStore::open(&db_path).unwrap();
        let agt1 = reopened.get_agent(&agent1_id).expect("agent1 persisted");
        assert_eq!(agt1.hostname, "node-01");
        assert_eq!(agt1.kernel, "5.14.0-503.el9.x86_64");
        assert_eq!(agt1.owner, "qa");
        assert_eq!(agt1.service_mode, "daemon");
        assert_eq!(agt1.last_scan_at, Some(1_765_000_123));
        assert!(agt1.meta.tags.contains(&"prod".to_string()));
        assert!(agt1.meta.tags.contains(&"container".to_string()));
        assert!(reopened.verify_bearer(&bearer1).is_some());

        // Remaining uses of `tok_multi` (was 3, 1 used => 2 left) and unused `tok_single` survive!
        let (agt2, bearer2) = reopened
            .enroll_agent_ext(
                &tok_single,
                "node-02",
                "Red Hat Enterprise Linux",
                "9.4",
                "aarch64",
                TargetMeta::default(),
                true,
            )
            .expect("persisted enrollment token still valid after restart");
        assert_ne!(agt2.agent_id, agent1_id);
        assert!(reopened.verify_bearer(&bearer2).is_some());
        // Single-use token is now exhausted.
        assert!(reopened
            .enroll_agent_ext(
                &tok_single,
                "node-03",
                "RHEL",
                "9.4",
                "x86_64",
                TargetMeta::default(),
                true,
            )
            .is_err());

        // Revoking persists too.
        reopened.revoke_agent(&agent1_id).unwrap();
        let reopened2 = AuthStore::open(&db_path).unwrap();
        assert!(reopened2.verify_bearer(&bearer1).is_none());
        assert!(reopened2.verify_bearer(&bearer2).is_some());
        assert!(reopened2.get_agent(&agent1_id).unwrap().revoked);
    }
}
