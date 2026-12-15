//! Persistent fleet-wide and per-host vulnerability review & risk-acceptance exceptions.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::audit::AuditLog;
use crate::web_store::open_control_web_connection;

pub const VALID_DECISIONS: &[&str] = &["accept_risk", "deferred", "false_positive"];

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VulnExceptionRecord {
    pub exception_id: String,
    pub cve_id: String,
    pub advisory_id: String,
    /// Empty string means fleet-wide across all hosts.
    pub agent_id: String,
    pub package_name: String,
    pub decision: String,
    pub reason: String,
    pub approver: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
}

impl VulnExceptionRecord {
    /// Automatic expiry re-exposure invariant:
    /// an exception is active iff not revoked and `now < expires_at`.
    pub fn is_active(&self, now: u64) -> bool {
        !self.revoked && now < self.expires_at
    }

    pub fn matches(
        &self,
        cve_id: &str,
        advisory_id: &str,
        agent_id: &str,
        package_name: &str,
    ) -> bool {
        self.cve_id.eq_ignore_ascii_case(cve_id.trim())
            && (self.advisory_id.is_empty()
                || self.advisory_id.eq_ignore_ascii_case(advisory_id.trim()))
            && (self.agent_id.is_empty() || self.agent_id == agent_id)
            && (self.package_name.is_empty() || self.package_name == package_name)
    }
}

#[derive(Debug, Clone)]
pub struct CreateVulnExceptionRequest {
    pub cve_id: String,
    pub advisory_id: String,
    pub agent_id: String,
    pub package_name: String,
    pub decision: String,
    pub reason: String,
    pub approver: String,
    pub expires_at: Option<u64>,
    pub ttl_secs: Option<u64>,
}

pub struct VulnReviewStore {
    db: Arc<Mutex<Connection>>,
}

impl VulnReviewStore {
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

    pub fn create_exception(
        &self,
        audit: &AuditLog,
        req: CreateVulnExceptionRequest,
    ) -> Result<VulnExceptionRecord, String> {
        self.create_exception_at(audit, req, unix_now())
    }

    pub fn create_exception_at(
        &self,
        audit: &AuditLog,
        req: CreateVulnExceptionRequest,
        now: u64,
    ) -> Result<VulnExceptionRecord, String> {
        let cve_id = req.cve_id.trim().to_ascii_uppercase();
        if cve_id.is_empty() {
            return Err("cve_id is required".to_string());
        }
        let decision = req.decision.trim().to_string();
        if !VALID_DECISIONS.contains(&decision.as_str()) {
            return Err(format!(
                "invalid decision '{}'; expected one of {:?}",
                req.decision, VALID_DECISIONS
            ));
        }
        let reason = req.reason.trim().to_string();
        if reason.is_empty() {
            return Err("reason must not be empty".to_string());
        }
        let approver = req.approver.trim().to_string();
        if approver.is_empty() {
            return Err("approver is required".to_string());
        }

        let expires_at = match (req.expires_at, req.ttl_secs) {
            (Some(exp), _) => {
                if exp <= now {
                    return Err("expires_at must be strictly in the future".to_string());
                }
                exp
            }
            (None, Some(ttl)) => {
                if ttl == 0 {
                    return Err("ttl_secs must be positive".to_string());
                }
                now.saturating_add(ttl)
            }
            (None, None) => return Err("expires_at or positive ttl_secs is required".to_string()),
        };

        let advisory_id = req.advisory_id.trim().to_string();
        let agent_id = req.agent_id.trim().to_string();
        let package_name = req.package_name.trim().to_string();

        let exception_id = {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "vuln_review db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin create vuln exception tx: {e}"))?;
            let seq = next_seq_tx(&tx)?;
            let exception_id = format!("exc-{seq:06}");
            tx.execute(
                "INSERT INTO web_vuln_exceptions (
                    exception_id, cve_id, advisory_id, agent_id, package_name,
                    decision, reason, approver, created_at, expires_at, revoked
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)",
                params![
                    exception_id,
                    cve_id,
                    advisory_id,
                    agent_id,
                    package_name,
                    decision,
                    reason,
                    approver,
                    now as i64,
                    expires_at as i64,
                ],
            )
            .map_err(|e| format!("insert web_vuln_exceptions: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit create vuln exception tx: {e}"))?;
            exception_id
        };

        let scope = if agent_id.is_empty() {
            "fleet".to_string()
        } else {
            agent_id.clone()
        };
        audit.record(
            &approver,
            "vuln_exception.create",
            &cve_id,
            "ok",
            &format!(
                "exception_id={}, decision={}, scope={}, pkg={}, expires_at={}, reason={}",
                exception_id, decision, scope, package_name, expires_at, reason
            ),
        );

        self.get_exception(&exception_id)?
            .ok_or_else(|| format!("created exception missing: {exception_id}"))
    }

    pub fn revoke_exception(
        &self,
        audit: &AuditLog,
        exception_id: &str,
        actor: &str,
    ) -> Result<VulnExceptionRecord, String> {
        let id = exception_id.trim();
        if id.is_empty() {
            return Err("exception_id is required".to_string());
        }
        let rec = {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "vuln_review db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin revoke vuln exception tx: {e}"))?;
            let existing =
                query_exception_tx(&tx, id)?.ok_or_else(|| format!("exception not found: {id}"))?;
            if !existing.revoked {
                tx.execute(
                    "UPDATE web_vuln_exceptions SET revoked = 1 WHERE exception_id = ?1",
                    [id],
                )
                .map_err(|e| format!("revoke exception {id}: {e}"))?;
            }
            let updated = query_exception_tx(&tx, id)?
                .ok_or_else(|| format!("exception missing after update: {id}"))?;
            tx.commit()
                .map_err(|e| format!("commit revoke vuln exception tx: {e}"))?;
            updated
        };

        let scope = if rec.agent_id.is_empty() {
            "fleet"
        } else {
            rec.agent_id.as_str()
        };
        audit.record(
            actor,
            "vuln_exception.revoke",
            &rec.cve_id,
            "ok",
            &format!(
                "exception_id={}, scope={}, decision={}",
                rec.exception_id, scope, rec.decision
            ),
        );
        Ok(rec)
    }

    pub fn get_exception(&self, exception_id: &str) -> Result<Option<VulnExceptionRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "vuln_review db poisoned".to_string())?;
        conn.query_row(
            "SELECT exception_id, cve_id, advisory_id, agent_id, package_name,
                    decision, reason, approver, created_at, expires_at, revoked
             FROM web_vuln_exceptions WHERE exception_id = ?1",
            [exception_id],
            decode_exception_row,
        )
        .optional()
        .map_err(|e| format!("get vuln exception {exception_id}: {e}"))
    }

    pub fn list_exceptions(&self) -> Result<Vec<VulnExceptionRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "vuln_review db poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT exception_id, cve_id, advisory_id, agent_id, package_name,
                        decision, reason, approver, created_at, expires_at, revoked
                 FROM web_vuln_exceptions
                 ORDER BY created_at DESC, rowid DESC",
            )
            .map_err(|e| format!("prepare list vuln exceptions: {e}"))?;
        let rows = stmt
            .query_map([], decode_exception_row)
            .map_err(|e| format!("query vuln exceptions: {e}"))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| format!("collect vuln exceptions: {e}"))
    }

    pub fn list_active_at(&self, now: u64) -> Result<Vec<VulnExceptionRecord>, String> {
        let all = self.list_exceptions()?;
        Ok(all.into_iter().filter(|e| e.is_active(now)).collect())
    }
}

pub fn select_active_exception<'a>(
    exceptions: &'a [VulnExceptionRecord],
    cve_id: &str,
    advisory_id: &str,
    agent_id: &str,
    package_name: &str,
    now: u64,
) -> Option<&'a VulnExceptionRecord> {
    exceptions
        .iter()
        .filter(|e| e.is_active(now) && e.matches(cve_id, advisory_id, agent_id, package_name))
        .max_by_key(|e| {
            (
                !e.agent_id.is_empty(),
                !e.package_name.is_empty(),
                !e.advisory_id.is_empty(),
                e.created_at,
                e.expires_at,
            )
        })
}

fn query_exception_tx(
    tx: &rusqlite::Transaction<'_>,
    exception_id: &str,
) -> Result<Option<VulnExceptionRecord>, String> {
    tx.query_row(
        "SELECT exception_id, cve_id, advisory_id, agent_id, package_name,
                decision, reason, approver, created_at, expires_at, revoked
         FROM web_vuln_exceptions WHERE exception_id = ?1",
        [exception_id],
        decode_exception_row,
    )
    .optional()
    .map_err(|e| format!("query vuln exception {exception_id}: {e}"))
}

fn decode_exception_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<VulnExceptionRecord> {
    Ok(VulnExceptionRecord {
        exception_id: row.get(0)?,
        cve_id: row.get(1)?,
        advisory_id: row.get(2)?,
        agent_id: row.get(3)?,
        package_name: row.get(4)?,
        decision: row.get(5)?,
        reason: row.get(6)?,
        approver: row.get(7)?,
        created_at: row.get::<_, i64>(8)?.max(0) as u64,
        expires_at: row.get::<_, i64>(9)?.max(0) as u64,
        revoked: row.get::<_, i64>(10)? != 0,
    })
}

fn next_seq_tx(tx: &rusqlite::Transaction<'_>) -> Result<u64, String> {
    tx.execute(
        "INSERT OR IGNORE INTO web_sequences (name, val) VALUES ('vuln_exception', 0)",
        [],
    )
    .map_err(|e| format!("init vuln_exception sequence: {e}"))?;
    tx.execute(
        "UPDATE web_sequences SET val = val + 1 WHERE name = 'vuln_exception'",
        [],
    )
    .map_err(|e| format!("advance vuln_exception sequence: {e}"))?;
    let val: i64 = tx
        .query_row(
            "SELECT val FROM web_sequences WHERE name = 'vuln_exception'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("read vuln_exception sequence: {e}"))?;
    Ok(val.max(1) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exception_lifecycle_auto_expiry_and_audit_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(tmp.path().join("audit.jsonl"));
        let store = VulnReviewStore::open(tmp.path().join("control-web.sqlite")).unwrap();

        let now = 1_700_000_000u64;
        // Validation guards
        assert!(store
            .create_exception_at(
                &audit,
                CreateVulnExceptionRequest {
                    cve_id: "".into(),
                    advisory_id: "".into(),
                    agent_id: "".into(),
                    package_name: "".into(),
                    decision: "accept_risk".into(),
                    reason: "ok".into(),
                    approver: "admin:ops".into(),
                    expires_at: Some(now + 100),
                    ttl_secs: None,
                },
                now
            )
            .is_err());
        assert!(store
            .create_exception_at(
                &audit,
                CreateVulnExceptionRequest {
                    cve_id: "CVE-2024-1111".into(),
                    advisory_id: "".into(),
                    agent_id: "".into(),
                    package_name: "".into(),
                    decision: "accept_risk".into(),
                    reason: "   ".into(),
                    approver: "admin:ops".into(),
                    expires_at: Some(now + 100),
                    ttl_secs: None,
                },
                now
            )
            .is_err());
        assert!(store
            .create_exception_at(
                &audit,
                CreateVulnExceptionRequest {
                    cve_id: "CVE-2024-1111".into(),
                    advisory_id: "".into(),
                    agent_id: "".into(),
                    package_name: "".into(),
                    decision: "accept_risk".into(),
                    reason: "not reachable".into(),
                    approver: "admin:ops".into(),
                    expires_at: Some(now),
                    ttl_secs: None,
                },
                now
            )
            .is_err());

        let exc = store
            .create_exception_at(
                &audit,
                CreateVulnExceptionRequest {
                    cve_id: "cve-2024-2398".into(),
                    advisory_id: "".into(),
                    agent_id: "".into(),
                    package_name: "curl-minimal".into(),
                    decision: "deferred".into(),
                    reason: "scheduled maintenance window".into(),
                    approver: "admin:sec".into(),
                    expires_at: Some(now + 300),
                    ttl_secs: None,
                },
                now,
            )
            .unwrap();
        assert_eq!(exc.cve_id, "CVE-2024-2398");
        assert!(exc.is_active(now));
        assert!(exc.is_active(now + 299));
        // Automatic expiry re-exposure when now >= expires_at!
        assert!(!exc.is_active(now + 300));
        assert!(!exc.is_active(now + 999));

        let all = store.list_exceptions().unwrap();
        assert!(select_active_exception(
            &all,
            "CVE-2024-2398",
            "RHSA-2024:5529",
            "agt-000001",
            "curl-minimal",
            now + 100
        )
        .is_some());
        assert!(select_active_exception(
            &all,
            "CVE-2024-2398",
            "RHSA-2024:5529",
            "agt-000001",
            "curl-minimal",
            now + 300
        )
        .is_none());
        assert_eq!(store.list_active_at(now + 299).unwrap().len(), 1);
        assert_eq!(store.list_active_at(now + 300).unwrap().len(), 0);

        let revoked = store
            .revoke_exception(&audit, &exc.exception_id, "admin:sec")
            .unwrap();
        assert!(revoked.revoked);
        assert!(!revoked.is_active(now + 10));

        let (valid, count) = audit.verify_chain();
        assert!(valid);
        assert_eq!(count, 2);
    }
}
