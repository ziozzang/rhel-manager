//! Persistent patch automation policies, risk-gated patch proposal queue, and audit trail.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::audit::AuditLog;
use crate::web_store::open_control_web_connection;

pub const DEFAULT_MAX_SCAN_FRESHNESS_SECS: u64 = 86_400; // 24h

pub const VALID_PROPOSAL_STATUSES: &[&str] = &[
    "pending_approval",
    "auto_eligible",
    "approved",
    "auto_dispatched",
    "rejected",
    "superseded",
];

pub const VALID_RISK_TIERS: &[&str] = &["low_auto", "high_approval_required"];

pub const VALID_GPU_COMPAT_STATUSES: &[&str] =
    &["not_applicable", "compatible", "incompatible_blocked"];

pub const VALID_RISK_REASONS: &[&str] = &[
    "reboot_required",
    "kernel_change",
    "gpu_driver_check",
    "service_restart_required",
    "package_removal",
    "stale_scan",
    "core_package",
];

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn validate_scope_key(raw: &str) -> Result<String, String> {
    let key = raw.trim();
    if key == "global" {
        return Ok("global".to_string());
    }
    if let Some(group) = key.strip_prefix("group:") {
        let g = group.trim();
        if g.is_empty()
            || g.len() > 128
            || !g
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("invalid group scope_key: {raw}"));
        }
        return Ok(format!("group:{g}"));
    }
    if let Some(agent) = key.strip_prefix("agent:") {
        let a = agent.trim();
        if a.is_empty()
            || a.len() > 128
            || !a
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("invalid agent scope_key: {raw}"));
        }
        return Ok(format!("agent:{a}"));
    }
    Err(format!(
        "scope_key must be 'global', 'group:<name>', or 'agent:<id>': {raw}"
    ))
}

fn parse_hhmm(s: &str) -> Result<u32, String> {
    let (hh_s, mm_s) = s
        .trim()
        .split_once(':')
        .ok_or_else(|| format!("invalid HH:MM time: {s}"))?;
    if hh_s.len() != 2 || mm_s.len() != 2 {
        return Err(format!("time must use HH:MM format: {s}"));
    }
    let hh: u32 = hh_s
        .parse()
        .map_err(|_| format!("invalid hour in time: {s}"))?;
    let mm: u32 = mm_s
        .parse()
        .map_err(|_| format!("invalid minute in time: {s}"))?;
    if hh > 23 || mm > 59 {
        return Err(format!("time out of 24h range: {s}"));
    }
    Ok(hh * 60 + mm)
}

/// Parses optional maintenance window `"HH:MM-HH:MM"` with optional `"UTC"` or `"KST"` suffix.
pub fn validate_maintenance_window(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let (range_part, tz_part) = match trimmed.split_once(char::is_whitespace) {
        Some((r, tz)) => (r.trim(), tz.trim().to_ascii_uppercase()),
        None => (trimmed, String::new()),
    };
    if !tz_part.is_empty() && tz_part != "UTC" && tz_part != "KST" {
        return Err(format!(
            "unsupported maintenance_window timezone '{tz_part}'; expected UTC or KST"
        ));
    }
    let (start_s, end_s) = range_part
        .split_once('-')
        .ok_or_else(|| format!("maintenance_window must be HH:MM-HH:MM: {raw}"))?;
    let _ = parse_hhmm(start_s)?;
    let _ = parse_hhmm(end_s)?;
    if tz_part.is_empty() {
        Ok(format!("{}-{}", start_s.trim(), end_s.trim()))
    } else {
        Ok(format!("{}-{} {}", start_s.trim(), end_s.trim(), tz_part))
    }
}

pub fn is_within_maintenance_window(window: &str, unix_secs: u64) -> bool {
    let trimmed = window.trim();
    if trimmed.is_empty() {
        return true;
    }
    let (range_part, tz_part) = match trimmed.split_once(char::is_whitespace) {
        Some((r, tz)) => (r.trim(), tz.trim().to_ascii_uppercase()),
        None => (trimmed, String::new()),
    };
    let Some((start_s, end_s)) = range_part.split_once('-') else {
        return false;
    };
    let (Ok(start_min), Ok(end_min)) = (parse_hhmm(start_s), parse_hhmm(end_s)) else {
        return false;
    };
    let offset_secs: u64 = if tz_part == "KST" { 9 * 3600 } else { 0 };
    let cur_min = (((unix_secs.saturating_add(offset_secs)) % 86_400) / 60) as u32;
    if start_min == end_min {
        true
    } else if start_min < end_min {
        cur_min >= start_min && cur_min < end_min
    } else {
        cur_min >= start_min || cur_min < end_min
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PatchPolicyRecord {
    pub scope_key: String,
    pub auto_patch_enabled: bool,
    pub max_scan_freshness_secs: u64,
    pub allow_service_restart_auto: bool,
    pub allow_reboot_auto: bool,
    pub allow_kernel_auto: bool,
    pub allow_removal_auto: bool,
    pub maintenance_window: String,
    pub updated_by: String,
    pub updated_at: u64,
}

impl PatchPolicyRecord {
    pub fn default_global() -> Self {
        Self {
            scope_key: "global".to_string(),
            auto_patch_enabled: false,
            max_scan_freshness_secs: DEFAULT_MAX_SCAN_FRESHNESS_SECS,
            allow_service_restart_auto: false,
            allow_reboot_auto: false,
            allow_kernel_auto: false,
            allow_removal_auto: false,
            maintenance_window: String::new(),
            updated_by: "system".to_string(),
            updated_at: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpsertPatchPolicyRequest {
    #[serde(default)]
    pub auto_patch_enabled: Option<bool>,
    #[serde(default)]
    pub max_scan_freshness_secs: Option<u64>,
    #[serde(default)]
    pub allow_service_restart_auto: Option<bool>,
    #[serde(default)]
    pub allow_reboot_auto: Option<bool>,
    #[serde(default)]
    pub allow_kernel_auto: Option<bool>,
    #[serde(default)]
    pub allow_removal_auto: Option<bool>,
    #[serde(default)]
    pub maintenance_window: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PatchProposalRecord {
    pub proposal_id: String,
    pub agent_id: String,
    pub snapshot_id: String,
    pub mirror_signature: String,
    pub status: String,
    pub risk_tier: String,
    pub risk_reasons: Vec<String>,
    pub packages: Vec<String>,
    pub resolved_nevras: Vec<String>,
    pub repos: Vec<String>,
    pub affected_services: Vec<String>,
    pub reboot_required: bool,
    pub gpu_compat_status: String,
    pub gpu_compat_detail: String,
    pub scan_age_secs: u64,
    pub estimated_bytes: u64,
    pub cve_ids: Vec<String>,
    pub dispatched_job_id: String,
    pub approved_by: String,
    pub approved_at: Option<u64>,
    pub rejected_by: String,
    pub rejection_reason: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct CreatePatchProposalRequest {
    pub agent_id: String,
    pub snapshot_id: String,
    pub mirror_signature: String,
    pub status: String,
    pub risk_tier: String,
    pub risk_reasons: Vec<String>,
    pub packages: Vec<String>,
    pub resolved_nevras: Vec<String>,
    pub repos: Vec<String>,
    pub affected_services: Vec<String>,
    pub reboot_required: bool,
    pub gpu_compat_status: String,
    pub gpu_compat_detail: String,
    pub scan_age_secs: u64,
    pub estimated_bytes: u64,
    pub cve_ids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PatchProposalFilter {
    pub status: Option<String>,
    pub risk_tier: Option<String>,
    pub agent_id: Option<String>,
}

pub struct PatchPolicyStore {
    db: Arc<Mutex<Connection>>,
}

impl PatchPolicyStore {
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

    pub fn get_policy(&self, scope_key: &str) -> Result<Option<PatchPolicyRecord>, String> {
        let key = validate_scope_key(scope_key)?;
        let conn = self
            .db
            .lock()
            .map_err(|_| "patch_policy db poisoned".to_string())?;
        query_policy_conn(&conn, &key)
    }

    pub fn list_policies(&self) -> Result<Vec<PatchPolicyRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "patch_policy db poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT scope_key, auto_patch_enabled, max_scan_freshness_secs,
                        allow_service_restart_auto, allow_reboot_auto, allow_kernel_auto,
                        allow_removal_auto, maintenance_window, updated_by, updated_at
                 FROM web_patch_policies
                 ORDER BY CASE WHEN scope_key = 'global' THEN 0 ELSE 1 END, scope_key ASC",
            )
            .map_err(|e| format!("prepare list web_patch_policies: {e}"))?;
        let rows = stmt
            .query_map([], decode_policy_row)
            .map_err(|e| format!("query list web_patch_policies: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("decode patch policy row: {e}"))?);
        }
        if !out.iter().any(|p| p.scope_key == "global") {
            out.insert(0, PatchPolicyRecord::default_global());
        }
        Ok(out)
    }

    /// Resolves effective policy with precedence `agent:<id>` -> `group:<tag>` -> `global`.
    pub fn resolve_effective_policy(
        &self,
        agent_id: &str,
        tags: &[String],
    ) -> Result<PatchPolicyRecord, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "patch_policy db poisoned".to_string())?;
        let agent_key = format!("agent:{}", agent_id.trim());
        if let Some(p) = query_policy_conn(&conn, &agent_key)? {
            return Ok(p);
        }
        let mut sorted_tags: Vec<String> = tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        sorted_tags.sort();
        sorted_tags.dedup();
        for tag in sorted_tags {
            let group_key = format!("group:{tag}");
            if let Some(p) = query_policy_conn(&conn, &group_key)? {
                return Ok(p);
            }
        }
        Ok(query_policy_conn(&conn, "global")?.unwrap_or_else(PatchPolicyRecord::default_global))
    }

    pub fn upsert_policy(
        &self,
        audit: &AuditLog,
        scope_key: &str,
        req: UpsertPatchPolicyRequest,
        actor: &str,
    ) -> Result<PatchPolicyRecord, String> {
        let key = validate_scope_key(scope_key)?;
        let actor_clean = actor.trim();
        if actor_clean.is_empty() {
            return Err("actor is required".to_string());
        }
        let now = unix_now();
        let rec = {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "patch_policy db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin upsert patch policy tx: {e}"))?;
            let base = query_policy_tx(&tx, &key)?
                .or_else(|| query_policy_tx(&tx, "global").ok().flatten())
                .unwrap_or_else(PatchPolicyRecord::default_global);
            let max_fresh = req
                .max_scan_freshness_secs
                .unwrap_or(base.max_scan_freshness_secs);
            if max_fresh == 0 || max_fresh > 365 * 86_400 {
                return Err(
                    "max_scan_freshness_secs must be between 1 and 31536000 (365 days)".to_string(),
                );
            }
            let window = match req.maintenance_window {
                Some(ref w) => validate_maintenance_window(w)?,
                None => base.maintenance_window,
            };
            let next = PatchPolicyRecord {
                scope_key: key.clone(),
                auto_patch_enabled: req.auto_patch_enabled.unwrap_or(base.auto_patch_enabled),
                max_scan_freshness_secs: max_fresh,
                allow_service_restart_auto: req
                    .allow_service_restart_auto
                    .unwrap_or(base.allow_service_restart_auto),
                allow_reboot_auto: req.allow_reboot_auto.unwrap_or(base.allow_reboot_auto),
                allow_kernel_auto: req.allow_kernel_auto.unwrap_or(base.allow_kernel_auto),
                allow_removal_auto: req.allow_removal_auto.unwrap_or(base.allow_removal_auto),
                maintenance_window: window,
                updated_by: actor_clean.to_string(),
                updated_at: now,
            };
            tx.execute(
                "INSERT INTO web_patch_policies (
                    scope_key, auto_patch_enabled, max_scan_freshness_secs,
                    allow_service_restart_auto, allow_reboot_auto, allow_kernel_auto,
                    allow_removal_auto, maintenance_window, updated_by, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(scope_key) DO UPDATE SET
                    auto_patch_enabled = excluded.auto_patch_enabled,
                    max_scan_freshness_secs = excluded.max_scan_freshness_secs,
                    allow_service_restart_auto = excluded.allow_service_restart_auto,
                    allow_reboot_auto = excluded.allow_reboot_auto,
                    allow_kernel_auto = excluded.allow_kernel_auto,
                    allow_removal_auto = excluded.allow_removal_auto,
                    maintenance_window = excluded.maintenance_window,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at",
                params![
                    next.scope_key,
                    i64::from(next.auto_patch_enabled),
                    next.max_scan_freshness_secs as i64,
                    i64::from(next.allow_service_restart_auto),
                    i64::from(next.allow_reboot_auto),
                    i64::from(next.allow_kernel_auto),
                    i64::from(next.allow_removal_auto),
                    next.maintenance_window,
                    next.updated_by,
                    next.updated_at as i64,
                ],
            )
            .map_err(|e| format!("upsert web_patch_policies: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit upsert patch policy tx: {e}"))?;
            next
        };

        audit.record(
            actor_clean,
            "patch_policy.update",
            &rec.scope_key,
            "ok",
            &format!(
                "auto_patch_enabled={}, max_scan_freshness_secs={}, window={}",
                rec.auto_patch_enabled, rec.max_scan_freshness_secs, rec.maintenance_window
            ),
        );
        Ok(rec)
    }

    pub fn supersede_open_proposals_for_agent(&self, agent_id: &str) -> Result<usize, String> {
        let now = unix_now();
        let conn = self
            .db
            .lock()
            .map_err(|_| "patch_policy db poisoned".to_string())?;
        let changed = conn
            .execute(
                "UPDATE web_patch_proposals
                 SET status = 'superseded', updated_at = ?2
                 WHERE agent_id = ?1 AND status IN ('pending_approval', 'auto_eligible')",
                params![agent_id, now as i64],
            )
            .map_err(|e| format!("supersede proposals for {agent_id}: {e}"))?;
        Ok(changed)
    }

    pub fn supersede_and_create_proposal(
        &self,
        req: CreatePatchProposalRequest,
    ) -> Result<(usize, PatchProposalRecord), String> {
        if req.agent_id.trim().is_empty() {
            return Err("agent_id is required".to_string());
        }
        if !VALID_PROPOSAL_STATUSES.contains(&req.status.as_str()) {
            return Err(format!("invalid proposal status: {}", req.status));
        }
        if !VALID_RISK_TIERS.contains(&req.risk_tier.as_str()) {
            return Err(format!("invalid risk_tier: {}", req.risk_tier));
        }
        if !VALID_GPU_COMPAT_STATUSES.contains(&req.gpu_compat_status.as_str()) {
            return Err(format!(
                "invalid gpu_compat_status: {}",
                req.gpu_compat_status
            ));
        }
        let now = unix_now();
        let reasons_json = serde_json::to_string(&req.risk_reasons)
            .map_err(|e| format!("serialize risk_reasons: {e}"))?;
        let pkgs_json =
            serde_json::to_string(&req.packages).map_err(|e| format!("serialize packages: {e}"))?;
        let nevras_json = serde_json::to_string(&req.resolved_nevras)
            .map_err(|e| format!("serialize resolved_nevras: {e}"))?;
        let repos_json =
            serde_json::to_string(&req.repos).map_err(|e| format!("serialize repos: {e}"))?;
        let svcs_json = serde_json::to_string(&req.affected_services)
            .map_err(|e| format!("serialize affected_services: {e}"))?;
        let cves_json =
            serde_json::to_string(&req.cve_ids).map_err(|e| format!("serialize cve_ids: {e}"))?;

        let (superseded, proposal_id) = {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "patch_policy db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin create proposal tx: {e}"))?;
            let superseded = tx
                .execute(
                    "UPDATE web_patch_proposals
                     SET status = 'superseded', updated_at = ?2
                     WHERE agent_id = ?1 AND status IN ('pending_approval', 'auto_eligible')",
                    params![req.agent_id, now as i64],
                )
                .map_err(|e| format!("supersede old proposals: {e}"))?;

            let seq = next_proposal_seq_tx(&tx)?;
            let proposal_id = format!("prop-{seq:06}");
            tx.execute(
                "INSERT INTO web_patch_proposals (
                    proposal_id, agent_id, snapshot_id, mirror_signature, status,
                    risk_tier, risk_reasons_json, packages_json, resolved_nevras_json,
                    repos_json, affected_services_json, reboot_required,
                    gpu_compat_status, gpu_compat_detail, scan_age_secs, estimated_bytes,
                    cve_ids_json, dispatched_job_id, approved_by, approved_at,
                    rejected_by, rejection_reason, created_at, updated_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9,
                    ?10, ?11, ?12,
                    ?13, ?14, ?15, ?16,
                    ?17, '', '', NULL,
                    '', '', ?18, ?18
                 )",
                params![
                    proposal_id,
                    req.agent_id,
                    req.snapshot_id,
                    req.mirror_signature,
                    req.status,
                    req.risk_tier,
                    reasons_json,
                    pkgs_json,
                    nevras_json,
                    repos_json,
                    svcs_json,
                    i64::from(req.reboot_required),
                    req.gpu_compat_status,
                    req.gpu_compat_detail,
                    req.scan_age_secs as i64,
                    req.estimated_bytes as i64,
                    cves_json,
                    now as i64,
                ],
            )
            .map_err(|e| format!("insert web_patch_proposals: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit create proposal tx: {e}"))?;
            (superseded, proposal_id)
        };

        let created = self
            .get_proposal(&proposal_id)?
            .ok_or_else(|| format!("created proposal missing: {proposal_id}"))?;
        Ok((superseded, created))
    }

    pub fn get_proposal(&self, proposal_id: &str) -> Result<Option<PatchProposalRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "patch_policy db poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT proposal_id, agent_id, snapshot_id, mirror_signature, status,
                        risk_tier, risk_reasons_json, packages_json, resolved_nevras_json,
                        repos_json, affected_services_json, reboot_required,
                        gpu_compat_status, gpu_compat_detail, scan_age_secs, estimated_bytes,
                        cve_ids_json, dispatched_job_id, approved_by, approved_at,
                        rejected_by, rejection_reason, created_at, updated_at
                 FROM web_patch_proposals
                 WHERE proposal_id = ?1",
            )
            .map_err(|e| format!("prepare get proposal: {e}"))?;
        stmt.query_row([proposal_id], decode_proposal_row)
            .optional()
            .map_err(|e| format!("query get proposal: {e}"))
    }

    pub fn list_proposals(
        &self,
        filter: &PatchProposalFilter,
    ) -> Result<Vec<PatchProposalRecord>, String> {
        let conn = self
            .db
            .lock()
            .map_err(|_| "patch_policy db poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT proposal_id, agent_id, snapshot_id, mirror_signature, status,
                        risk_tier, risk_reasons_json, packages_json, resolved_nevras_json,
                        repos_json, affected_services_json, reboot_required,
                        gpu_compat_status, gpu_compat_detail, scan_age_secs, estimated_bytes,
                        cve_ids_json, dispatched_job_id, approved_by, approved_at,
                        rejected_by, rejection_reason, created_at, updated_at
                 FROM web_patch_proposals
                 WHERE (?1 IS NULL OR status = ?1)
                   AND (?2 IS NULL OR risk_tier = ?2)
                   AND (?3 IS NULL OR agent_id = ?3)
                 ORDER BY created_at DESC, rowid DESC",
            )
            .map_err(|e| format!("prepare list proposals: {e}"))?;
        let rows = stmt
            .query_map(
                params![
                    filter.status.as_deref(),
                    filter.risk_tier.as_deref(),
                    filter.agent_id.as_deref(),
                ],
                decode_proposal_row,
            )
            .map_err(|e| format!("query list proposals: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("decode proposal row: {e}"))?);
        }
        Ok(out)
    }

    pub fn mark_auto_dispatched(
        &self,
        audit: &AuditLog,
        proposal_id: &str,
        job_id: &str,
        actor: &str,
    ) -> Result<PatchProposalRecord, String> {
        let now = unix_now();
        {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "patch_policy db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin auto_dispatch proposal tx: {e}"))?;
            let (risk_tier, status): (String, String) = tx
                .query_row(
                    "SELECT risk_tier, status FROM web_patch_proposals WHERE proposal_id = ?1",
                    [proposal_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| format!("query proposal {proposal_id}: {e}"))?
                .ok_or_else(|| format!("proposal not found: {proposal_id}"))?;
            // Enforce Lean 4 invariant at the persistence layer as defense-in-depth.
            if risk_tier != "low_auto" || status != "auto_eligible" {
                return Err(format!(
                    "cannot auto-dispatch proposal {proposal_id} with risk_tier={risk_tier}, status={status}"
                ));
            }
            tx.execute(
                "UPDATE web_patch_proposals
                 SET status = 'auto_dispatched',
                     dispatched_job_id = ?2,
                     updated_at = ?3
                 WHERE proposal_id = ?1",
                params![proposal_id, job_id, now as i64],
            )
            .map_err(|e| format!("update auto_dispatched {proposal_id}: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit auto_dispatch proposal tx: {e}"))?;
        }
        let updated = self
            .get_proposal(proposal_id)?
            .ok_or_else(|| format!("proposal missing after auto_dispatch: {proposal_id}"))?;
        audit.record(
            actor,
            "patch_proposal.auto_dispatch",
            &updated.agent_id,
            "ok",
            &format!(
                "proposal_id={}, job_id={}, packages={:?}",
                updated.proposal_id, job_id, updated.packages
            ),
        );
        Ok(updated)
    }

    pub fn mark_approved_and_dispatched(
        &self,
        audit: &AuditLog,
        proposal_id: &str,
        actor: &str,
        job_id: &str,
    ) -> Result<PatchProposalRecord, String> {
        let now = unix_now();
        {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "patch_policy db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin approve proposal tx: {e}"))?;
            let status: String = tx
                .query_row(
                    "SELECT status FROM web_patch_proposals WHERE proposal_id = ?1",
                    [proposal_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("query proposal {proposal_id}: {e}"))?
                .ok_or_else(|| format!("proposal not found: {proposal_id}"))?;
            if !matches!(status.as_str(), "pending_approval" | "auto_eligible") {
                return Err(format!(
                    "proposal {proposal_id} cannot be approved from status '{status}'"
                ));
            }
            tx.execute(
                "UPDATE web_patch_proposals
                 SET status = 'approved',
                     dispatched_job_id = ?2,
                     approved_by = ?3,
                     approved_at = ?4,
                     updated_at = ?4
                 WHERE proposal_id = ?1",
                params![proposal_id, job_id, actor, now as i64],
            )
            .map_err(|e| format!("update approved {proposal_id}: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit approve proposal tx: {e}"))?;
        }
        let updated = self
            .get_proposal(proposal_id)?
            .ok_or_else(|| format!("proposal missing after approve: {proposal_id}"))?;
        audit.record(
            actor,
            "patch_proposal.approve",
            &updated.agent_id,
            "ok",
            &format!(
                "proposal_id={}, job_id={}, risk_tier={}, packages={:?}",
                updated.proposal_id, job_id, updated.risk_tier, updated.packages
            ),
        );
        Ok(updated)
    }

    pub fn reject_proposal(
        &self,
        audit: &AuditLog,
        proposal_id: &str,
        actor: &str,
        reason: &str,
    ) -> Result<PatchProposalRecord, String> {
        let now = unix_now();
        let reason_clean = if reason.trim().is_empty() {
            "rejected by operator"
        } else {
            reason.trim()
        };
        {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "patch_policy db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin reject proposal tx: {e}"))?;
            let status: String = tx
                .query_row(
                    "SELECT status FROM web_patch_proposals WHERE proposal_id = ?1",
                    [proposal_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("query proposal {proposal_id}: {e}"))?
                .ok_or_else(|| format!("proposal not found: {proposal_id}"))?;
            if !matches!(status.as_str(), "pending_approval" | "auto_eligible") {
                return Err(format!(
                    "proposal {proposal_id} cannot be rejected from status '{status}'"
                ));
            }
            tx.execute(
                "UPDATE web_patch_proposals
                 SET status = 'rejected',
                     rejected_by = ?2,
                     rejection_reason = ?3,
                     updated_at = ?4
                 WHERE proposal_id = ?1",
                params![proposal_id, actor, reason_clean, now as i64],
            )
            .map_err(|e| format!("update rejected {proposal_id}: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit reject proposal tx: {e}"))?;
        }
        let updated = self
            .get_proposal(proposal_id)?
            .ok_or_else(|| format!("proposal missing after reject: {proposal_id}"))?;
        audit.record(
            actor,
            "patch_proposal.reject",
            &updated.agent_id,
            "ok",
            &format!(
                "proposal_id={}, reason={}",
                updated.proposal_id, reason_clean
            ),
        );
        Ok(updated)
    }
}

fn next_proposal_seq_tx(tx: &rusqlite::Transaction<'_>) -> Result<u64, String> {
    let cur: Option<i64> = tx
        .query_row(
            "SELECT val FROM web_sequences WHERE name = 'patch_proposal_seq'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("query patch_proposal_seq: {e}"))?;
    let seq = cur.unwrap_or(0).max(0) as u64 + 1;
    tx.execute(
        "INSERT INTO web_sequences(name, val) VALUES('patch_proposal_seq', ?1)
         ON CONFLICT(name) DO UPDATE SET val = excluded.val",
        params![seq as i64],
    )
    .map_err(|e| format!("update patch_proposal_seq: {e}"))?;
    Ok(seq)
}

fn query_policy_conn(
    conn: &Connection,
    scope_key: &str,
) -> Result<Option<PatchPolicyRecord>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT scope_key, auto_patch_enabled, max_scan_freshness_secs,
                    allow_service_restart_auto, allow_reboot_auto, allow_kernel_auto,
                    allow_removal_auto, maintenance_window, updated_by, updated_at
             FROM web_patch_policies WHERE scope_key = ?1",
        )
        .map_err(|e| format!("prepare query policy: {e}"))?;
    stmt.query_row([scope_key], decode_policy_row)
        .optional()
        .map_err(|e| format!("query policy {scope_key}: {e}"))
}

fn query_policy_tx(
    tx: &rusqlite::Transaction<'_>,
    scope_key: &str,
) -> Result<Option<PatchPolicyRecord>, String> {
    let mut stmt = tx
        .prepare(
            "SELECT scope_key, auto_patch_enabled, max_scan_freshness_secs,
                    allow_service_restart_auto, allow_reboot_auto, allow_kernel_auto,
                    allow_removal_auto, maintenance_window, updated_by, updated_at
             FROM web_patch_policies WHERE scope_key = ?1",
        )
        .map_err(|e| format!("prepare tx query policy: {e}"))?;
    stmt.query_row([scope_key], decode_policy_row)
        .optional()
        .map_err(|e| format!("query tx policy {scope_key}: {e}"))
}

fn decode_policy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PatchPolicyRecord> {
    Ok(PatchPolicyRecord {
        scope_key: row.get(0)?,
        auto_patch_enabled: row.get::<_, i64>(1)? != 0,
        max_scan_freshness_secs: row.get::<_, i64>(2)?.max(1) as u64,
        allow_service_restart_auto: row.get::<_, i64>(3)? != 0,
        allow_reboot_auto: row.get::<_, i64>(4)? != 0,
        allow_kernel_auto: row.get::<_, i64>(5)? != 0,
        allow_removal_auto: row.get::<_, i64>(6)? != 0,
        maintenance_window: row.get(7)?,
        updated_by: row.get(8)?,
        updated_at: row.get::<_, i64>(9)?.max(0) as u64,
    })
}

fn decode_proposal_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PatchProposalRecord> {
    let reasons_s: String = row.get(6)?;
    let pkgs_s: String = row.get(7)?;
    let nevras_s: String = row.get(8)?;
    let repos_s: String = row.get(9)?;
    let svcs_s: String = row.get(10)?;
    let cves_s: String = row.get(16)?;
    let approved_at: Option<i64> = row.get(19)?;

    Ok(PatchProposalRecord {
        proposal_id: row.get(0)?,
        agent_id: row.get(1)?,
        snapshot_id: row.get(2)?,
        mirror_signature: row.get(3)?,
        status: row.get(4)?,
        risk_tier: row.get(5)?,
        risk_reasons: serde_json::from_str(&reasons_s).unwrap_or_default(),
        packages: serde_json::from_str(&pkgs_s).unwrap_or_default(),
        resolved_nevras: serde_json::from_str(&nevras_s).unwrap_or_default(),
        repos: serde_json::from_str(&repos_s).unwrap_or_default(),
        affected_services: serde_json::from_str(&svcs_s).unwrap_or_default(),
        reboot_required: row.get::<_, i64>(11)? != 0,
        gpu_compat_status: row.get(12)?,
        gpu_compat_detail: row.get(13)?,
        scan_age_secs: row.get::<_, i64>(14)?.max(0) as u64,
        estimated_bytes: row.get::<_, i64>(15)?.max(0) as u64,
        cve_ids: serde_json::from_str(&cves_s).unwrap_or_default(),
        dispatched_job_id: row.get(17)?,
        approved_by: row.get(18)?,
        approved_at: approved_at.map(|v| v.max(0) as u64),
        rejected_by: row.get(20)?,
        rejection_reason: row.get(21)?,
        created_at: row.get::<_, i64>(22)?.max(0) as u64,
        updated_at: row.get::<_, i64>(23)?.max(0) as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_defaults_precedence_and_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(tmp.path().join("audit.jsonl"));
        let store = PatchPolicyStore::open(tmp.path().join("control-web.sqlite")).unwrap();

        // Global is safe-by-default (`auto_patch_enabled = false`, 24h freshness).
        let eff = store
            .resolve_effective_policy("agt-001", &["gpu".into()])
            .unwrap();
        assert_eq!(eff.scope_key, "global");
        assert!(!eff.auto_patch_enabled);
        assert_eq!(eff.max_scan_freshness_secs, 86_400);

        // Group overrides global; agent overrides group.
        store
            .upsert_policy(
                &audit,
                "group:gpu",
                UpsertPatchPolicyRequest {
                    auto_patch_enabled: Some(true),
                    max_scan_freshness_secs: Some(3600),
                    maintenance_window: Some("22:00-04:00 KST".into()),
                    ..Default::default()
                },
                "admin:ops",
            )
            .unwrap();
        let grp = store
            .resolve_effective_policy("agt-001", &["gpu".into()])
            .unwrap();
        assert_eq!(grp.scope_key, "group:gpu");
        assert!(grp.auto_patch_enabled);
        assert_eq!(grp.max_scan_freshness_secs, 3600);
        assert_eq!(grp.maintenance_window, "22:00-04:00 KST");

        store
            .upsert_policy(
                &audit,
                "agent:agt-001",
                UpsertPatchPolicyRequest {
                    auto_patch_enabled: Some(false),
                    ..Default::default()
                },
                "admin:ops",
            )
            .unwrap();
        let agt = store
            .resolve_effective_policy("agt-001", &["gpu".into()])
            .unwrap();
        assert_eq!(agt.scope_key, "agent:agt-001");
        assert!(!agt.auto_patch_enabled);

        assert!(store
            .upsert_policy(
                &audit,
                "bad-scope",
                UpsertPatchPolicyRequest::default(),
                "admin:ops",
            )
            .is_err());
        assert!(store
            .upsert_policy(
                &audit,
                "global",
                UpsertPatchPolicyRequest {
                    maintenance_window: Some("25:99-01:00".into()),
                    ..Default::default()
                },
                "admin:ops",
            )
            .is_err());

        let (valid, count) = audit.verify_chain();
        assert!(valid);
        assert_eq!(count, 2);
    }

    #[test]
    fn proposal_lifecycle_supersede_approve_reject_and_defense_in_depth() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(tmp.path().join("audit.jsonl"));
        let store = PatchPolicyStore::open(tmp.path().join("control-web.sqlite")).unwrap();

        let (sup0, p1) = store
            .supersede_and_create_proposal(CreatePatchProposalRequest {
                agent_id: "agt-1".into(),
                snapshot_id: "snap-1".into(),
                mirror_signature: "sig-a".into(),
                status: "pending_approval".into(),
                risk_tier: "high_approval_required".into(),
                risk_reasons: vec!["service_restart_required".into()],
                packages: vec!["openssl-libs".into()],
                resolved_nevras: vec!["openssl-libs-1:3.0.7-28.el9_4.x86_64".into()],
                repos: vec!["rhel-9.4-eus-baseos-x86_64".into()],
                affected_services: vec!["nginx.service".into()],
                reboot_required: false,
                gpu_compat_status: "not_applicable".into(),
                gpu_compat_detail: String::new(),
                scan_age_secs: 30,
                estimated_bytes: 2048,
                cve_ids: vec!["CVE-2024-0001".into()],
            })
            .unwrap();
        assert_eq!(sup0, 0);
        assert_eq!(p1.proposal_id, "prop-000001");

        // Defense-in-depth: high_approval_required cannot be auto-dispatched.
        assert!(store
            .mark_auto_dispatched(&audit, &p1.proposal_id, "njob-000001", "system")
            .is_err());

        // Supersede p1 with p2 on mirror change.
        let (sup1, p2) = store
            .supersede_and_create_proposal(CreatePatchProposalRequest {
                agent_id: "agt-1".into(),
                snapshot_id: "snap-1".into(),
                mirror_signature: "sig-b".into(),
                status: "pending_approval".into(),
                risk_tier: "high_approval_required".into(),
                risk_reasons: vec!["reboot_required".into()],
                packages: vec!["kernel-core".into()],
                resolved_nevras: vec!["kernel-core-0:5.14.0-427.13.1.el9_4.x86_64".into()],
                repos: vec!["rhel-9.4-eus-baseos-x86_64".into()],
                affected_services: vec![],
                reboot_required: true,
                gpu_compat_status: "incompatible_blocked".into(),
                gpu_compat_detail: "missing matching kmod-nvidia".into(),
                scan_age_secs: 45,
                estimated_bytes: 50_000_000,
                cve_ids: vec!["CVE-2024-5555".into()],
            })
            .unwrap();
        assert_eq!(sup1, 1);
        assert_eq!(p2.proposal_id, "prop-000002");
        assert_eq!(
            store.get_proposal(&p1.proposal_id).unwrap().unwrap().status,
            "superseded"
        );

        let approved = store
            .mark_approved_and_dispatched(&audit, &p2.proposal_id, "admin:ops", "njob-000009")
            .unwrap();
        assert_eq!(approved.status, "approved");
        assert_eq!(approved.dispatched_job_id, "njob-000009");
        assert!(approved.approved_at.is_some());

        // Cannot reject an already approved proposal.
        assert!(store
            .reject_proposal(&audit, &p2.proposal_id, "admin:ops", "too late")
            .is_err());

        // Low-risk proposal can auto-dispatch, then cannot be approved again.
        let (_, p3) = store
            .supersede_and_create_proposal(CreatePatchProposalRequest {
                agent_id: "agt-2".into(),
                snapshot_id: "snap-2".into(),
                mirror_signature: "sig-b".into(),
                status: "auto_eligible".into(),
                risk_tier: "low_auto".into(),
                risk_reasons: vec![],
                packages: vec!["jq".into()],
                resolved_nevras: vec!["jq-0:1.6-16.el9.x86_64".into()],
                repos: vec!["rhel-9.4-eus-appstream-x86_64".into()],
                affected_services: vec![],
                reboot_required: false,
                gpu_compat_status: "not_applicable".into(),
                gpu_compat_detail: String::new(),
                scan_age_secs: 10,
                estimated_bytes: 194_000,
                cve_ids: vec!["CVE-2024-7777".into()],
            })
            .unwrap();
        let auto_disp = store
            .mark_auto_dispatched(&audit, &p3.proposal_id, "njob-000010", "system:planner")
            .unwrap();
        assert_eq!(auto_disp.status, "auto_dispatched");

        let (_, p4) = store
            .supersede_and_create_proposal(CreatePatchProposalRequest {
                agent_id: "agt-3".into(),
                snapshot_id: "snap-3".into(),
                mirror_signature: "sig-b".into(),
                status: "pending_approval".into(),
                risk_tier: "high_approval_required".into(),
                risk_reasons: vec!["stale_scan".into()],
                packages: vec!["jq".into()],
                resolved_nevras: vec!["jq-0:1.6-16.el9.x86_64".into()],
                repos: vec!["rhel-9.4-eus-appstream-x86_64".into()],
                affected_services: vec![],
                reboot_required: false,
                gpu_compat_status: "not_applicable".into(),
                gpu_compat_detail: String::new(),
                scan_age_secs: 200_000,
                estimated_bytes: 194_000,
                cve_ids: vec![],
            })
            .unwrap();
        let rejected = store
            .reject_proposal(
                &audit,
                &p4.proposal_id,
                "admin:ops",
                "waiting for fresh scan",
            )
            .unwrap();
        assert_eq!(rejected.status, "rejected");
        assert_eq!(rejected.rejection_reason, "waiting for fresh scan");

        let (valid, count) = audit.verify_chain();
        assert!(valid);
        assert_eq!(count, 3);
    }

    #[test]
    fn maintenance_window_utc_kst_and_overnight() {
        assert!(is_within_maintenance_window("", 0));
        // 02:30 UTC (9000s into day)
        assert!(is_within_maintenance_window("02:00-04:00 UTC", 9000));
        assert!(!is_within_maintenance_window("03:00-04:00 UTC", 9000));
        // 18:00 UTC == 03:00 KST -> inside 22:00-04:00 KST
        assert!(is_within_maintenance_window(
            "22:00-04:00 KST",
            18 * 3600 + 600
        ));
        assert!(!is_within_maintenance_window(
            "22:00-04:00 KST",
            10 * 3600 + 600
        ));
    }
}
