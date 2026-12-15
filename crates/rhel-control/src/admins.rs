//! Administrator RBAC, API key issuance, and per-host administrator assignment store.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::AdminUser;
use rhel_core::sha256::sha256_hex;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::web_store::open_control_web_connection;

struct AdminInner {
    admins: BTreeMap<String, AdminUser>,
    /// Maps `hostname` or `scan_id` -> `username` (assigned owner/operator).
    host_assignments: BTreeMap<String, String>,
    seq: u64,
}

pub struct AdminStore {
    inner: Mutex<AdminInner>,
    db: Option<Arc<Mutex<Connection>>>,
}

impl Default for AdminStore {
    fn default() -> Self {
        Self::new_with_defaults()
    }
}

impl AdminStore {
    pub fn new_with_defaults() -> Self {
        Self {
            inner: Mutex::new(AdminInner {
                admins: BTreeMap::new(),
                host_assignments: BTreeMap::new(),
                seq: 1,
            }),
            db: None,
        }
    }

    /// Opens an administrator store backed by `control-web.sqlite`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let db = open_control_web_connection(path)?;
        Self::open_with_connection(db)
    }

    pub fn open_with_connection(db: Arc<Mutex<Connection>>) -> Result<Self, String> {
        let (admins, host_assignments, seq) = {
            let conn = db.lock().map_err(|_| "admin db poisoned".to_string())?;
            let mut admins = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT admin_id, username, display_name, email, role, api_key_hash, created_at, active
                         FROM web_admins",
                    )
                    .map_err(|e| format!("prepare web_admins query: {e}"))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok(AdminUser {
                            admin_id: r.get(0)?,
                            username: r.get(1)?,
                            display_name: r.get(2)?,
                            email: r.get(3)?,
                            role: r.get(4)?,
                            api_key_hash: r.get(5)?,
                            created_at: r.get::<_, i64>(6)? as u64,
                            active: r.get::<_, i64>(7)? != 0,
                        })
                    })
                    .map_err(|e| format!("query web_admins: {e}"))?;
                for row in rows {
                    let adm = row.map_err(|e| format!("decode web_admins row: {e}"))?;
                    admins.insert(adm.admin_id.clone(), adm);
                }
            }

            let mut host_assignments = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare("SELECT host_key, admin_username FROM web_host_assignments")
                    .map_err(|e| format!("prepare web_host_assignments query: {e}"))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| format!("query web_host_assignments: {e}"))?;
                for row in rows {
                    let (k, v) = row.map_err(|e| format!("decode assignment row: {e}"))?;
                    host_assignments.insert(k, v);
                }
            }

            let db_seq: Option<i64> = conn
                .query_row(
                    "SELECT val FROM web_sequences WHERE name = 'admin_seq'",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("query admin_seq: {e}"))?;
            let seq = db_seq
                .map(|v| v.max(1) as u64)
                .unwrap_or((admins.len() as u64) + 1);
            (admins, host_assignments, seq)
        };

        Ok(Self {
            inner: Mutex::new(AdminInner {
                admins,
                host_assignments,
                seq,
            }),
            db: Some(db),
        })
    }

    pub fn create_admin(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
        role: &str,
    ) -> Result<(AdminUser, String), String> {
        let uname = username.trim();
        if uname.is_empty() {
            return Err("username cannot be empty".to_string());
        }
        let valid_role = match role {
            "super_admin" | "operator" | "auditor" => role,
            _ => "operator",
        };
        let now = unix_now();
        let mut inner = self.inner.lock().unwrap();
        if inner
            .admins
            .values()
            .any(|a| a.username.eq_ignore_ascii_case(uname))
        {
            return Err(format!("admin username '{}' already exists", uname));
        }

        let n = inner.seq;
        let next_seq = n.saturating_add(1);
        let admin_id = format!("adm-{}-{}", sanitize(uname), n);
        let secret = crate::control::Secret::generate().map_err(|e| e.to_string())?;
        let raw_key = format!("rhel_adm_{}", secret.expose());
        let api_key_hash = sha256_hex(raw_key.as_bytes());

        let user = AdminUser {
            admin_id: admin_id.clone(),
            username: uname.to_string(),
            display_name: if display_name.trim().is_empty() {
                uname.to_string()
            } else {
                display_name.trim().to_string()
            },
            email: email.trim().to_string(),
            role: valid_role.to_string(),
            api_key_hash,
            created_at: now,
            active: true,
        };

        if let Some(db) = &self.db {
            let mut conn = db.lock().map_err(|_| "admin db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin create_admin tx: {e}"))?;
            tx.execute(
                "INSERT INTO web_admins (admin_id, username, display_name, email, role, api_key_hash, created_at, active)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    user.admin_id,
                    user.username,
                    user.display_name,
                    user.email,
                    user.role,
                    user.api_key_hash,
                    user.created_at as i64,
                    1i64,
                ],
            )
            .map_err(|e| format!("persist admin {}: {e}", user.username))?;
            tx.execute(
                "INSERT INTO web_sequences(name, val) VALUES('admin_seq', ?1)
                 ON CONFLICT(name) DO UPDATE SET val = excluded.val",
                params![next_seq as i64],
            )
            .map_err(|e| format!("persist admin_seq: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit create_admin: {e}"))?;
        }

        inner.seq = next_seq;
        inner.admins.insert(admin_id, user.clone());
        Ok((user, raw_key))
    }

    pub fn deactivate_admin(&self, admin_id_or_username: &str) -> Result<AdminUser, String> {
        let mut inner = self.inner.lock().unwrap();
        let target_id = inner
            .admins
            .values()
            .find(|a| a.admin_id == admin_id_or_username || a.username == admin_id_or_username)
            .map(|a| a.admin_id.clone())
            .ok_or_else(|| format!("admin not found: {}", admin_id_or_username))?;

        if let Some(db) = &self.db {
            let conn = db.lock().map_err(|_| "admin db poisoned".to_string())?;
            conn.execute(
                "UPDATE web_admins SET active = 0 WHERE admin_id = ?1",
                [&target_id],
            )
            .map_err(|e| format!("persist deactivate_admin: {e}"))?;
        }

        let adm = inner
            .admins
            .get_mut(&target_id)
            .ok_or_else(|| format!("admin not found: {}", admin_id_or_username))?;
        adm.active = false;
        Ok(adm.clone())
    }

    pub fn verify_api_key(&self, raw_key: &str) -> Option<AdminUser> {
        let hash = sha256_hex(raw_key.trim().as_bytes());
        let inner = self.inner.lock().unwrap();
        inner
            .admins
            .values()
            .find(|a| a.active && a.api_key_hash == hash)
            .cloned()
    }

    pub fn find_active_admin(&self, id_or_username: &str) -> Option<AdminUser> {
        let q = id_or_username.trim();
        if q.is_empty() {
            return None;
        }
        let inner = self.inner.lock().unwrap();
        inner
            .admins
            .values()
            .find(|a| a.active && (a.admin_id == q || a.username == q))
            .cloned()
    }

    pub fn list_admins(&self) -> Vec<AdminUser> {
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<AdminUser> = inner.admins.values().cloned().collect();
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.username.cmp(&b.username))
        });
        out
    }

    pub fn assign_host(&self, host_key: &str, admin_username: &str) -> Result<String, String> {
        let trimmed_admin = admin_username.trim();
        let mut inner = self.inner.lock().unwrap();
        let canonical = if trimmed_admin.is_empty() {
            String::new()
        } else {
            inner
                .admins
                .values()
                .find(|a| a.active && (a.admin_id == trimmed_admin || a.username == trimmed_admin))
                .map(|a| a.username.clone())
                .ok_or_else(|| format!("active admin '{}' not found", trimmed_admin))?
        };

        if let Some(db) = &self.db {
            let conn = db.lock().map_err(|_| "admin db poisoned".to_string())?;
            if canonical.is_empty() {
                conn.execute(
                    "DELETE FROM web_host_assignments WHERE host_key = ?1",
                    [host_key],
                )
                .map_err(|e| format!("delete host assignment: {e}"))?;
            } else {
                conn.execute(
                    "INSERT INTO web_host_assignments (host_key, admin_username)
                     VALUES (?1, ?2)
                     ON CONFLICT(host_key) DO UPDATE SET admin_username = excluded.admin_username",
                    params![host_key, canonical],
                )
                .map_err(|e| format!("upsert host assignment: {e}"))?;
            }
        }

        if canonical.is_empty() {
            inner.host_assignments.remove(host_key);
        } else {
            inner
                .host_assignments
                .insert(host_key.to_string(), canonical.clone());
        }
        Ok(canonical)
    }

    pub fn get_assigned_admin(&self, host_key: &str) -> String {
        self.inner
            .lock()
            .unwrap()
            .host_assignments
            .get(host_key)
            .cloned()
            .unwrap_or_default()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize(s: &str) -> String {
    s.chars()
        .take(16)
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
    fn test_admin_create_assign_and_deactivate() {
        let store = AdminStore::new_with_defaults();
        assert!(store.list_admins().is_empty());

        let (op, key) = store
            .create_admin("infra-kim", "Kim Infra", "kim@internal", "operator")
            .unwrap();
        assert!(store.verify_api_key(&key).is_some());

        let owner = store.assign_host("rhel9-prod-web01", "infra-kim").unwrap();
        assert_eq!(owner, "infra-kim");
        assert_eq!(store.get_assigned_admin("rhel9-prod-web01"), "infra-kim");

        store.deactivate_admin(&op.admin_id).unwrap();
        assert!(store.verify_api_key(&key).is_none());
        assert!(store.assign_host("rhel9-prod-db01", "infra-kim").is_err());
    }

    #[test]
    fn test_admin_store_persists_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("state/control-web.sqlite");
        let (op, key);
        {
            let store = AdminStore::open(&db_path).unwrap();
            let (created, raw_key) = store
                .create_admin("sec-lee", "Lee Sec", "lee@internal", "super_admin")
                .unwrap();
            op = created;
            key = raw_key;
            store.assign_host("web01.local", "sec-lee").unwrap();
        }

        let reopened = AdminStore::open(&db_path).unwrap();
        assert_eq!(reopened.list_admins().len(), 1);
        assert!(reopened.verify_api_key(&key).is_some());
        assert_eq!(reopened.get_assigned_admin("web01.local"), "sec-lee");

        let (second, _) = reopened
            .create_admin("ops-park", "Park Ops", "park@internal", "operator")
            .unwrap();
        assert_ne!(second.admin_id, op.admin_id);
        reopened.deactivate_admin(&op.admin_id).unwrap();

        let reopened2 = AdminStore::open(&db_path).unwrap();
        assert!(reopened2.verify_api_key(&key).is_none());
        assert!(reopened2.find_active_admin("ops-park").is_some());
    }
}
