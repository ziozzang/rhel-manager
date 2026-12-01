use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::json;
use rhel_core::model::AuditEntry;
use rhel_core::sha256::sha256_hex;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Append-only, SHA-256 hash-chained audit log for compliance & tamper detection.
pub struct AuditLog {
    path: PathBuf,
    entries: Mutex<Vec<AuditEntry>>,
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut entries = Vec::new();
        if let Ok(raw) = fs::read_to_string(&path) {
            for line in raw.lines() {
                let l = line.trim();
                if l.is_empty() {
                    continue;
                }
                if let Ok(v) = json::parse(l) {
                    entries.push(AuditEntry {
                        seq: v.get_f64("seq") as u64,
                        timestamp: v.get_f64("timestamp") as u64,
                        actor: v.get_str("actor"),
                        action: v.get_str("action"),
                        target: v.get_str("target"),
                        status: v.get_str("status"),
                        detail: v.get_str("detail"),
                        prev_hash: v.get_str("prev_hash"),
                        entry_hash: v.get_str("entry_hash"),
                    });
                }
            }
        }
        Self {
            path,
            entries: Mutex::new(entries),
        }
    }

    pub fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        status: &str,
        detail: &str,
    ) -> AuditEntry {
        let mut guard = self.entries.lock().unwrap();
        let (seq, prev_hash) = match guard.last() {
            Some(last) => (last.seq + 1, last.entry_hash.clone()),
            None => (1, GENESIS_HASH.to_string()),
        };
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let entry_hash = compute_hash(
            &prev_hash, seq, timestamp, actor, action, target, status, detail,
        );
        let entry = AuditEntry {
            seq,
            timestamp,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            status: status.to_string(),
            detail: detail.to_string(),
            prev_hash,
            entry_hash,
        };

        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{}", entry.to_json().to_json_string());
        }
        guard.push(entry.clone());
        entry
    }

    pub fn list(&self, limit: usize) -> Vec<AuditEntry> {
        let guard = self.entries.lock().unwrap();
        let start = guard.len().saturating_sub(limit);
        guard[start..].iter().rev().cloned().collect()
    }

    /// Verifies the full SHA-256 hash chain from genesis to the latest entry.
    pub fn verify_chain(&self) -> (bool, usize) {
        let guard = self.entries.lock().unwrap();
        let mut expected_prev = GENESIS_HASH.to_string();
        for e in guard.iter() {
            if e.prev_hash != expected_prev {
                return (false, guard.len());
            }
            let recomputed = compute_hash(
                &e.prev_hash,
                e.seq,
                e.timestamp,
                &e.actor,
                &e.action,
                &e.target,
                &e.status,
                &e.detail,
            );
            if recomputed != e.entry_hash {
                return (false, guard.len());
            }
            expected_prev = e.entry_hash.clone();
        }
        (true, guard.len())
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Preserve the existing control-plane call contract"
)]
fn compute_hash(
    prev_hash: &str,
    seq: u64,
    ts: u64,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: &str,
) -> String {
    let material = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        prev_hash, seq, ts, actor, action, target, status, detail
    );
    sha256_hex(material.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn test_audit_hash_chain() {
        let tmp = env::temp_dir().join(format!("rhel-audit-test-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let log = AuditLog::open(&tmp);
        log.record(
            "admin",
            "enrollment.create",
            "global",
            "ok",
            "created token",
        );
        log.record(
            "agent:web01",
            "agent.enroll",
            "web01",
            "ok",
            "enrolled host",
        );
        let (valid, count) = log.verify_chain();
        assert!(valid);
        assert_eq!(count, 2);
        let _ = fs::remove_file(&tmp);
    }
}
