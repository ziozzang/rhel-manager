use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::{AgentRecord, TargetMeta};
use rhel_core::sha256::sha256_hex;

#[derive(Debug, Clone)]
pub struct EnrollmentToken {
    pub token_hash: String,
    pub label: String,
    pub default_admin: String,
    pub expires_at: u64,
    pub remaining_uses: u32,
}

pub struct AuthStore {
    enroll_tokens: Mutex<BTreeMap<String, EnrollmentToken>>,
    agents: Mutex<BTreeMap<String, AgentRecord>>,
    counter: Mutex<u64>,
}

impl AuthStore {
    pub fn new() -> Self {
        Self {
            enroll_tokens: Mutex::new(BTreeMap::new()),
            agents: Mutex::new(BTreeMap::new()),
            counter: Mutex::new(1),
        }
    }

    pub fn create_enrollment_token(
        &self,
        label: &str,
        ttl_secs: u64,
        max_uses: u32,
    ) -> (String, u64) {
        self.create_enrollment_token_with_admin(label, ttl_secs, max_uses, "")
    }

    /// Generates a short-lived bootstrap enrollment token with an optional pre-assigned administrator.
    pub fn create_enrollment_token_with_admin(
        &self,
        label: &str,
        ttl_secs: u64,
        max_uses: u32,
        default_admin: &str,
    ) -> (String, u64) {
        let now = unix_now();
        let seq = self.next_seq();
        let raw = format!(
            "rhel_enroll_{}",
            &sha256_hex(format!("enroll|{}|{}|{}", now, seq, label).as_bytes())[..28]
        );
        let hash = sha256_hex(raw.as_bytes());
        let expires_at = now + ttl_secs.max(60);

        let mut guard = self.enroll_tokens.lock().unwrap();
        guard.insert(
            hash.clone(),
            EnrollmentToken {
                token_hash: hash,
                label: label.to_string(),
                default_admin: default_admin.trim().to_string(),
                expires_at,
                remaining_uses: max_uses.max(1),
            },
        );
        (raw, expires_at)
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
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the existing control-plane call contract"
    )]
    pub fn enroll_agent_ext(
        &self,
        enrollment_token: &str,
        hostname: &str,
        os_name: &str,
        os_version: &str,
        arch: &str,
        mut meta: TargetMeta,
        root_capable: bool,
    ) -> Result<(AgentRecord, String), String> {
        let now = unix_now();
        let e_hash = sha256_hex(enrollment_token.as_bytes());

        let inherited_admin = {
            let mut tokens = self.enroll_tokens.lock().unwrap();
            let tok = tokens
                .get_mut(&e_hash)
                .ok_or_else(|| "invalid enrollment token".to_string())?;
            if tok.expires_at < now {
                return Err("enrollment token expired".to_string());
            }
            if tok.remaining_uses == 0 {
                return Err("enrollment token exhausted".to_string());
            }
            tok.remaining_uses -= 1;
            tok.default_admin.clone()
        };

        let assigned_admin = if !meta.assigned_admin.is_empty() {
            meta.assigned_admin.clone()
        } else {
            meta.assigned_admin = inherited_admin.clone();
            inherited_admin
        };

        let seq = self.next_seq();
        let agent_id = format!("agt-{}-{}", sanitize(hostname), seq);
        let plain_agent_token = format!(
            "rhel_agt_{}",
            &sha256_hex(format!("agent|{}|{}|{}|{}", agent_id, hostname, now, seq).as_bytes())
                [..36]
        );
        let token_hash = sha256_hex(plain_agent_token.as_bytes());

        let record = AgentRecord {
            agent_id: agent_id.clone(),
            hostname: hostname.to_string(),
            token_hash,
            os_name: os_name.to_string(),
            os_version: os_version.to_string(),
            arch: arch.to_string(),
            meta,
            assigned_admin,
            root_capable,
            reboot_required: false,
            pending_services: Vec::new(),
            enrolled_at: now,
            last_seen: now,
            revoked: false,
        };

        let mut agents = self.agents.lock().unwrap();
        agents.insert(agent_id, record.clone());
        Ok((record, plain_agent_token))
    }

    /// Direct admin-initiated host registration without requiring a separate enrollment token step.
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the existing control-plane call contract"
    )]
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
        let seq = self.next_seq();
        let agent_id = format!("agt-{}-{}", sanitize(hostname), seq);
        let plain_agent_token = format!(
            "rhel_agt_{}",
            &sha256_hex(format!("direct|{}|{}|{}|{}", agent_id, hostname, now, seq).as_bytes())
                [..36]
        );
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
            meta,
            assigned_admin: assigned_admin.trim().to_string(),
            root_capable,
            reboot_required: false,
            pending_services: Vec::new(),
            enrolled_at: now,
            last_seen: now,
            revoked: false,
        };

        let mut agents = self.agents.lock().unwrap();
        agents.insert(agent_id, record.clone());
        Ok((record, plain_agent_token))
    }

    pub fn verify_bearer(&self, bearer_token: &str) -> Option<AgentRecord> {
        let hash = sha256_hex(bearer_token.trim().as_bytes());
        let mut agents = self.agents.lock().unwrap();
        for rec in agents.values_mut() {
            if !rec.revoked && rec.token_hash == hash {
                rec.last_seen = unix_now();
                return Some(rec.clone());
            }
        }
        None
    }

    pub fn revoke_agent(&self, agent_id: &str) -> Result<AgentRecord, String> {
        let mut agents = self.agents.lock().unwrap();
        let rec = agents
            .get_mut(agent_id)
            .ok_or_else(|| format!("agent not found: {}", agent_id))?;
        rec.revoked = true;
        Ok(rec.clone())
    }

    /// Permanently removes (deregisters) a host/agent record from the control plane.
    pub fn remove_agent(&self, agent_id: &str) -> Result<AgentRecord, String> {
        let mut agents = self.agents.lock().unwrap();
        agents
            .remove(agent_id)
            .ok_or_else(|| format!("agent not found: {}", agent_id))
    }

    /// Assigns or updates the responsible administrator for an agent.
    pub fn assign_admin(
        &self,
        agent_id: &str,
        admin_username: &str,
    ) -> Result<AgentRecord, String> {
        let mut agents = self.agents.lock().unwrap();
        let rec = agents
            .get_mut(agent_id)
            .ok_or_else(|| format!("agent not found: {}", agent_id))?;
        rec.assigned_admin = admin_username.trim().to_string();
        rec.meta.assigned_admin = rec.assigned_admin.clone();
        Ok(rec.clone())
    }

    /// Updates live system handling state reported by the host agent after scans or patches.
    pub fn update_system_state(
        &self,
        agent_id_or_host: &str,
        root_capable: bool,
        reboot_required: bool,
        pending_services: Vec<String>,
    ) -> Option<AgentRecord> {
        let mut agents = self.agents.lock().unwrap();
        for rec in agents.values_mut() {
            if rec.agent_id == agent_id_or_host || rec.hostname == agent_id_or_host {
                rec.root_capable = root_capable;
                rec.reboot_required = reboot_required;
                rec.pending_services = pending_services;
                rec.last_seen = unix_now();
                return Some(rec.clone());
            }
        }
        None
    }

    pub fn list_agents(&self) -> Vec<AgentRecord> {
        let agents = self.agents.lock().unwrap();
        agents.values().cloned().collect()
    }

    pub fn get_agent(&self, agent_id: &str) -> Option<AgentRecord> {
        let agents = self.agents.lock().unwrap();
        agents.get(agent_id).cloned()
    }

    fn next_seq(&self) -> u64 {
        let mut c = self.counter.lock().unwrap();
        let v = *c;
        *c += 1;
        v
    }
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::new()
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
        let (enroll_tok, _) =
            store.create_enrollment_token_with_admin("prod-wave1", 3600, 1, "ziozzang");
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
}
