//! Administrator RBAC, API key issuance, and per-host administrator assignment store.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::AdminUser;
use rhel_core::sha256::sha256_hex;

pub struct AdminStore {
    admins: Mutex<BTreeMap<String, AdminUser>>,
    /// Maps `hostname` or `scan_id` -> `username` (assigned owner/operator).
    host_assignments: Mutex<BTreeMap<String, String>>,
    seq: Mutex<u64>,
}

impl AdminStore {
    pub fn new_with_defaults() -> Self {
        let store = Self {
            admins: Mutex::new(BTreeMap::new()),
            host_assignments: Mutex::new(BTreeMap::new()),
            seq: Mutex::new(1),
        };
        let _ = store.create_admin("ziozzang", "Jioh Jung", "ziozzang@gmail.com", "super_admin");
        let _ = store.create_admin(
            "secops-lead",
            "SecOps Lead",
            "secops@internal.local",
            "operator",
        );
        store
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
        let n = {
            let mut g = self.seq.lock().unwrap();
            let v = *g;
            *g += 1;
            v
        };

        let mut guard = self.admins.lock().unwrap();
        if guard
            .values()
            .any(|a| a.username.eq_ignore_ascii_case(uname))
        {
            return Err(format!("admin username '{}' already exists", uname));
        }

        let admin_id = format!("adm-{}-{}", sanitize(uname), n);
        let raw_key = format!(
            "rhel_adm_{}",
            &sha256_hex(format!("admin|{}|{}|{}", admin_id, now, n).as_bytes())[..32]
        );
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
        guard.insert(admin_id, user.clone());
        Ok((user, raw_key))
    }

    pub fn deactivate_admin(&self, admin_id_or_username: &str) -> Result<AdminUser, String> {
        let mut guard = self.admins.lock().unwrap();
        for adm in guard.values_mut() {
            if adm.admin_id == admin_id_or_username || adm.username == admin_id_or_username {
                adm.active = false;
                return Ok(adm.clone());
            }
        }
        Err(format!("admin not found: {}", admin_id_or_username))
    }

    pub fn verify_api_key(&self, raw_key: &str) -> Option<AdminUser> {
        let hash = sha256_hex(raw_key.trim().as_bytes());
        let guard = self.admins.lock().unwrap();
        guard
            .values()
            .find(|a| a.active && a.api_key_hash == hash)
            .cloned()
    }

    pub fn find_active_admin(&self, id_or_username: &str) -> Option<AdminUser> {
        let q = id_or_username.trim();
        if q.is_empty() {
            return None;
        }
        let guard = self.admins.lock().unwrap();
        guard
            .values()
            .find(|a| a.active && (a.admin_id == q || a.username == q))
            .cloned()
    }

    pub fn list_admins(&self) -> Vec<AdminUser> {
        let guard = self.admins.lock().unwrap();
        let mut out: Vec<AdminUser> = guard.values().cloned().collect();
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.username.cmp(&b.username))
        });
        out
    }

    pub fn assign_host(&self, host_key: &str, admin_username: &str) -> Result<String, String> {
        let trimmed_admin = admin_username.trim();
        if !trimmed_admin.is_empty() && self.find_active_admin(trimmed_admin).is_none() {
            return Err(format!("active admin '{}' not found", trimmed_admin));
        }
        let mut map = self.host_assignments.lock().unwrap();
        if trimmed_admin.is_empty() {
            map.remove(host_key);
            Ok(String::new())
        } else {
            let canonical = self
                .find_active_admin(trimmed_admin)
                .map(|a| a.username)
                .unwrap_or_else(|| trimmed_admin.to_string());
            map.insert(host_key.to_string(), canonical.clone());
            Ok(canonical)
        }
    }

    pub fn get_assigned_admin(&self, host_key: &str) -> String {
        self.host_assignments
            .lock()
            .unwrap()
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
        assert!(store.list_admins().len() >= 2);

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
}
