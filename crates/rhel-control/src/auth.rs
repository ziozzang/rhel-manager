use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::{AgentRecord, TargetMeta};
use rhel_core::sha256::sha256_hex;

#[derive(Debug, Clone)]
pub struct EnrollmentToken {
    pub token_hash: String,
    pub label: String,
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

    /// Generates a short-lived bootstrap enrollment token (plaintext returned once).
    pub fn create_enrollment_token(&self, label: &str, ttl_secs: u64, max_uses: u32) -> (String, u64) {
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
                expires_at,
                remaining_uses: max_uses.max(1),
            },
        );
        (raw, expires_at)
    }

    /// Enrolls a host or container agent using a valid bootstrap token, issuing a per-agent Bearer token.
    pub fn enroll_agent(
        &self,
        enrollment_token: &str,
        hostname: &str,
        os_name: &str,
        os_version: &str,
        arch: &str,
        meta: TargetMeta,
    ) -> Result<(AgentRecord, String), String> {
        let now = unix_now();
        let e_hash = sha256_hex(enrollment_token.as_bytes());

        {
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
        }

        let seq = self.next_seq();
        let agent_id = format!("agt-{}-{}", sanitize(hostname), seq);
        let plain_agent_token = format!(
            "rhel_agt_{}",
            &sha256_hex(format!("agent|{}|{}|{}|{}", agent_id, hostname, now, seq).as_bytes())[..36]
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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize(s: &str) -> String {
    s.chars()
        .take(18)
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_enroll_verify_revoke() {
        let store = AuthStore::new();
        let (enroll_tok, _) = store.create_enrollment_token("prod-wave1", 3600, 1);
        let (agent, bearer) = store
            .enroll_agent(
                &enroll_tok,
                "rhel9-app01",
                "Red Hat Enterprise Linux",
                "9.4",
                "x86_64",
                TargetMeta {
                    target_type: "container".to_string(),
                    image_ref: "registry.access.redhat.com/ubi9/ubi:9.4".to_string(),
                    ..Default::default()
                },
            )
            .expect("enroll should succeed");

        assert!(store.verify_bearer(&bearer).is_some());
        // Single-use enrollment token cannot be reused
        assert!(store
            .enroll_agent(&enroll_tok, "rhel9-app02", "RHEL", "9.4", "x86_64", TargetMeta::default())
            .is_err());

        store.revoke_agent(&agent.agent_id).expect("revoke");
        assert!(store.verify_bearer(&bearer).is_none());
    }
}
