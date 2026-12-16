//! Server-side patch simulation from stored snapshots/`rpmdb`, exact `mapped_libs`
//! restart analysis, GPU kernel <-> `kmod-nvidia` compatibility checking, Lean 4 risk
//! gating (`high_risk_or_stale_never_auto_approved`), and NAS mirror auto-reevaluation.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read};
use std::net::TcpStream;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use flate2::read::GzDecoder;
use rhel_control::patch_policy::{
    is_within_maintenance_window, CreatePatchProposalRequest, PatchPolicyRecord,
    PatchProposalFilter, PatchProposalRecord, UpsertPatchPolicyRequest,
};
use rhel_core::model::{AgentRecord, Finding, InstalledPackage, ScanSummary};
use rhel_core::rpmver::{check_evr_match, compare_evr, parse_nevra};
use rhel_core::sha256::sha256_hex;
use rhel_core::storage_path::StorageName;
use rhel_repocache::richdep::usrmove_alias;
use rhel_rpmdb::{read_snapshot, ReadSeek};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agent_snapshots;
use crate::node_ops_api;
use crate::stream_delivery::{resolve_package_action, MirrorPkg, MirrorRepoIndex};
use crate::vuln_review_api::{self, auto_select_repos_for_remediation, parse_evr_triplet};
use crate::{percent_decode, send_error, send_response, unix_now, AppState};

const MAX_RPMDB_UNCOMPRESSED_BYTES: usize = 64 << 20;
const DEFAULT_MIRROR_WATCH_SECS: u64 = 60;

const CORE_PACKAGES: &[&str] = &[
    "glibc",
    "glibc-common",
    "glibc-minimal-langpack",
    "systemd",
    "systemd-libs",
    "systemd-udev",
    "udev",
    "openssl-libs",
    "openssl-fips-provider",
    "openssl-fips-provider-so",
    "dbus",
    "dbus-broker",
    "dbus-daemon",
    "rpm",
    "rpm-libs",
    "dnf",
    "libdnf",
    "bash",
    "coreutils",
    "coreutils-single",
];

#[derive(Debug, Clone, Default, Serialize)]
pub(super) struct EvaluateSummary {
    pub ok: bool,
    pub mirror_signature: String,
    pub evaluated_hosts: usize,
    pub proposals_created: usize,
    pub auto_dispatched_count: usize,
    pub pending_approval_count: usize,
    pub auto_eligible_count: usize,
    pub superseded_count: usize,
    pub skipped_clean: usize,
    pub skipped_no_snapshot: usize,
    pub skipped_active_job: usize,
    pub errors: Vec<String>,
    pub proposals: Vec<PatchProposalRecord>,
}

#[derive(Debug, Deserialize, Default)]
struct EvaluatePayload {
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    auto_dispatch: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
struct DecisionReasonPayload {
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RiskClassification {
    pub risk_tier: String,
    pub risk_reasons: Vec<String>,
}

/// Pure Lean 4 `ClosedLoopStateMachine.high_risk_or_stale_never_auto_approved` risk gate.
/// Any high-risk trigger or stale scan (`scan_age_secs > max_scan_freshness_secs`) ALWAYS
/// produces `high_approval_required` and can NEVER be auto-dispatched.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit risk trigger inputs mirror Lean 4 RiskTriggers structure"
)]
pub(super) fn classify_patch_risk(
    reboot_required: bool,
    kernel_change: bool,
    core_package: bool,
    affected_services: &[String],
    has_removal: bool,
    gpu_compat_status: &str,
    touches_gpu_pkg: bool,
    scan_age_secs: u64,
    max_scan_freshness_secs: u64,
) -> RiskClassification {
    let mut reasons = Vec::new();
    if reboot_required {
        reasons.push("reboot_required".to_string());
    }
    if kernel_change {
        reasons.push("kernel_change".to_string());
    }
    if gpu_compat_status != "not_applicable" || touches_gpu_pkg {
        reasons.push("gpu_driver_check".to_string());
    }
    if !affected_services.is_empty() {
        reasons.push("service_restart_required".to_string());
    }
    if has_removal {
        reasons.push("package_removal".to_string());
    }
    if scan_age_secs > max_scan_freshness_secs {
        reasons.push("stale_scan".to_string());
    }
    if core_package {
        reasons.push("core_package".to_string());
    }

    let high_risk = reboot_required
        || kernel_change
        || core_package
        || !affected_services.is_empty()
        || has_removal
        || gpu_compat_status == "incompatible_blocked"
        || gpu_compat_status != "not_applicable"
        || touches_gpu_pkg
        || scan_age_secs > max_scan_freshness_secs;

    RiskClassification {
        risk_tier: if high_risk {
            "high_approval_required".to_string()
        } else {
            "low_auto".to_string()
        },
        risk_reasons: reasons,
    }
}

fn send_serde_json<T: Serialize>(stream: &mut TcpStream, status: u16, value: &T) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &bytes,
        None,
    );
}

pub(super) fn handle_planner_route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path
        .trim_start_matches("/api/v1/planner/")
        .trim_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    match (method, parts.as_slice()) {
        ("GET", ["policies"]) => handle_get_policies(stream, state),
        ("PUT", ["policies", scope_raw]) => {
            handle_put_policy(stream, scope_raw, body, admin_actor, state)
        }
        ("POST", ["evaluate"]) => handle_post_evaluate(stream, body, admin_actor, state),
        ("GET", ["proposals"]) => handle_get_proposals(stream, query, state),
        ("POST", ["proposals", proposal_id, "approve"]) => {
            handle_approve_proposal(stream, proposal_id, body, admin_actor, state)
        }
        ("POST", ["proposals", proposal_id, "reject"]) => {
            handle_reject_proposal(stream, proposal_id, body, admin_actor, state)
        }
        _ => send_error(stream, 404, "unknown planner endpoint"),
    }
}

fn handle_get_policies(stream: &mut TcpStream, state: &AppState) {
    match state.patch_policy.list_policies() {
        Ok(policies) => {
            let global = policies
                .iter()
                .find(|p| p.scope_key == "global")
                .cloned()
                .unwrap_or_else(PatchPolicyRecord::default_global);
            send_serde_json(
                stream,
                200,
                &json!({
                    "count": policies.len(),
                    "global": global,
                    "policies": policies,
                }),
            );
        }
        Err(e) => send_error(stream, 500, &e),
    }
}

fn handle_put_policy(
    stream: &mut TcpStream,
    scope_raw: &str,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let scope_key = percent_decode(scope_raw);
    let req: UpsertPatchPolicyRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            send_error(stream, 400, &format!("invalid patch policy json: {e}"));
            return;
        }
    };
    match state
        .patch_policy
        .upsert_policy(&state.audit, &scope_key, req, admin_actor)
    {
        Ok(rec) => send_serde_json(stream, 200, &rec),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn handle_post_evaluate(stream: &mut TcpStream, body: &[u8], admin_actor: &str, state: &AppState) {
    let req: EvaluatePayload = if body.iter().all(|b| b.is_ascii_whitespace()) {
        EvaluatePayload::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(p) => p,
            Err(e) => {
                send_error(stream, 400, &format!("invalid evaluate json: {e}"));
                return;
            }
        }
    };

    let target_agent = req
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(aid) = target_agent {
        if StorageName::new(aid).is_err() {
            send_error(stream, 400, "invalid agent_id");
            return;
        }
    }

    match evaluate_proposals(
        state,
        target_agent,
        req.auto_dispatch,
        admin_actor,
        unix_now(),
    ) {
        Ok(summary) => send_serde_json(stream, 200, &summary),
        Err((code, msg)) => send_error(stream, code, &msg),
    }
}

fn handle_get_proposals(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    state: &AppState,
) {
    let filter = PatchProposalFilter {
        status: query
            .get("status")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        risk_tier: query
            .get("risk_tier")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        agent_id: query
            .get("agent_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    };
    let mirror_sig = compute_mirror_signature(state.stream_gateway.mirror_root());
    match state.patch_policy.list_proposals(&filter) {
        Ok(proposals) => {
            let mut pending = 0usize;
            let mut eligible = 0usize;
            let mut auto_disp = 0usize;
            let mut approved = 0usize;
            let mut rejected = 0usize;
            for p in &proposals {
                match p.status.as_str() {
                    "pending_approval" => pending += 1,
                    "auto_eligible" => eligible += 1,
                    "auto_dispatched" => auto_disp += 1,
                    "approved" => approved += 1,
                    "rejected" => rejected += 1,
                    _ => {}
                }
            }
            send_serde_json(
                stream,
                200,
                &json!({
                    "count": proposals.len(),
                    "mirror_signature": mirror_sig,
                    "pending_approval_count": pending,
                    "auto_eligible_count": eligible,
                    "auto_dispatched_count": auto_disp,
                    "approved_count": approved,
                    "rejected_count": rejected,
                    "proposals": proposals,
                }),
            );
        }
        Err(e) => send_error(stream, 500, &e),
    }
}

fn handle_approve_proposal(
    stream: &mut TcpStream,
    proposal_id: &str,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    if StorageName::new(proposal_id).is_err() {
        send_error(stream, 400, "invalid proposal_id");
        return;
    }
    let decision: DecisionReasonPayload = if body.iter().all(|b| b.is_ascii_whitespace()) {
        DecisionReasonPayload::default()
    } else {
        serde_json::from_slice(body).unwrap_or_default()
    };

    let prop = match state.patch_policy.get_proposal(proposal_id) {
        Ok(Some(p)) => p,
        Ok(None) => {
            send_error(stream, 404, "proposal not found");
            return;
        }
        Err(e) => {
            send_error(stream, 500, &e);
            return;
        }
    };

    if !matches!(prop.status.as_str(), "pending_approval" | "auto_eligible") {
        send_error(
            stream,
            409,
            &format!(
                "proposal {} cannot be approved from status '{}'",
                prop.proposal_id, prop.status
            ),
        );
        return;
    }

    let reason = if !decision.reason.trim().is_empty() {
        format!(
            "Approved proposal {}: {}",
            prop.proposal_id,
            decision.reason.trim()
        )
    } else {
        format!(
            "Approved proposal {} (risk_tier={})",
            prop.proposal_id, prop.risk_tier
        )
    };

    let job = match node_ops_api::create_signed_package_job(
        state,
        node_ops_api::PackageJobSpec {
            agent_id: &prop.agent_id,
            admin_actor,
            action_kind: "pkg_upgrade",
            repos: prop.repos.clone(),
            packages: prop.packages.clone(),
            reason,
            expires_in_secs: None,
        },
    ) {
        Ok(j) => j,
        Err((code, msg)) => {
            send_error(stream, code, &msg);
            return;
        }
    };

    match state.patch_policy.mark_approved_and_dispatched(
        &state.audit,
        &prop.proposal_id,
        admin_actor,
        &job.job_id,
    ) {
        Ok(updated) => send_serde_json(
            stream,
            200,
            &json!({
                "ok": true,
                "proposal": updated,
                "job_id": job.job_id,
                "job": job,
            }),
        ),
        Err(e) => send_error(stream, 500, &e),
    }
}

fn handle_reject_proposal(
    stream: &mut TcpStream,
    proposal_id: &str,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    if StorageName::new(proposal_id).is_err() {
        send_error(stream, 400, "invalid proposal_id");
        return;
    }
    let decision: DecisionReasonPayload = if body.iter().all(|b| b.is_ascii_whitespace()) {
        DecisionReasonPayload::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(d) => d,
            Err(e) => {
                send_error(stream, 400, &format!("invalid reject json: {e}"));
                return;
            }
        }
    };

    match state.patch_policy.reject_proposal(
        &state.audit,
        proposal_id,
        admin_actor,
        &decision.reason,
    ) {
        Ok(updated) => send_serde_json(
            stream,
            200,
            &json!({
                "ok": true,
                "proposal": updated,
            }),
        ),
        Err(e) if e.contains("not found") => send_error(stream, 404, &e),
        Err(e) if e.contains("cannot be rejected") => send_error(stream, 409, &e),
        Err(e) => send_error(stream, 400, &e),
    }
}

/// Computes a deterministic SHA-256 signature from `<mirror_root>/state/*.published.json`
/// (sorted filenames + mtime + size + file SHA-256), falling back to
/// `<mirror_root>/repos/*/repodata/repomd.xml` when no `.published.json` files exist yet.
pub(super) fn compute_mirror_signature(mirror_root: &Path) -> String {
    let mut state_records =
        collect_signature_entries(&mirror_root.join("state"), ".published.json");
    if state_records.is_empty() {
        let repos_dir = mirror_root.join("repos");
        if let Ok(entries) = fs::read_dir(&repos_dir) {
            let mut repo_names: Vec<String> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_str()?.to_string();
                    e.path()
                        .join("repodata/repomd.xml")
                        .is_file()
                        .then_some(name)
                })
                .collect();
            repo_names.sort();
            for repo_id in repo_names {
                let repomd = repos_dir.join(&repo_id).join("repodata/repomd.xml");
                if let Some(line) = hash_regular_file("repomd", &repo_id, &repomd) {
                    state_records.push(line);
                }
            }
        }
    }
    if state_records.is_empty() {
        return String::new();
    }
    sha256_hex(state_records.join("\n").as_bytes())
}

fn collect_signature_entries(dir: &Path, suffix: &str) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let fname = e.file_name().to_str()?.to_string();
            fname.ends_with(suffix).then_some(fname)
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|fname| hash_regular_file("state", &fname, &dir.join(&fname)))
        .collect()
}

fn hash_regular_file(kind: &str, label: &str, path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let f = open_regular_file(path).ok()?;
    let mut bytes = Vec::new();
    f.take(8 << 20).read_to_end(&mut bytes).ok()?;
    let digest = sha256_hex(&bytes);
    Some(format!("{kind}:{label}:{mtime_ns}:{}:{digest}", meta.len()))
}

fn open_regular_file(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    opts.custom_flags(0o400000); // O_NOFOLLOW
    opts.open(path)
}

pub(super) fn parse_mirror_watch_secs() -> u64 {
    match env::var("RHEL_MIRROR_WATCH_SECS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .unwrap_or(DEFAULT_MIRROR_WATCH_SECS),
        _ => DEFAULT_MIRROR_WATCH_SECS,
    }
}

/// Checks if the NAS mirror signature changed since `last_sig` and automatically re-evaluates
/// all enrolled hosts when new metadata has been published.
pub(super) fn mirror_watcher_step(
    state: &AppState,
    last_sig: &mut String,
) -> Option<EvaluateSummary> {
    let mirror_root = state.stream_gateway.mirror_root();
    if !mirror_root.is_dir() {
        return None;
    }
    let current = compute_mirror_signature(mirror_root);
    if current.is_empty() || current == *last_sig {
        return None;
    }
    let prev = last_sig.clone();
    *last_sig = current.clone();
    match evaluate_proposals(state, None, None, "system:mirror-watcher", unix_now()) {
        Ok(summary) => {
            state.audit.record(
                "system:mirror-watcher",
                "mirror.watcher.reevaluate",
                "fleet",
                "ok",
                &format!(
                    "prev_sig={}, new_sig={}, evaluated={}, proposals={}, auto_dispatched={}",
                    &prev[..prev.len().min(12)],
                    &current[..current.len().min(12)],
                    summary.evaluated_hosts,
                    summary.proposals_created,
                    summary.auto_dispatched_count
                ),
            );
            Some(summary)
        }
        Err((code, msg)) => {
            state.audit.record(
                "system:mirror-watcher",
                "mirror.watcher.reevaluate",
                "fleet",
                "error",
                &format!("code={code}, err={msg}"),
            );
            None
        }
    }
}

pub(super) fn spawn_mirror_watcher_if_enabled(state: Arc<AppState>) {
    let watch_secs = parse_mirror_watch_secs();
    if watch_secs == 0 {
        return;
    }
    let mirror_root = state.stream_gateway.mirror_root().to_path_buf();
    if !mirror_root.is_dir() && state.mirror_root.is_none() {
        return;
    }
    let mut last_sig = compute_mirror_signature(&mirror_root);
    let interval = Duration::from_secs(watch_secs);
    let _ = thread::Builder::new()
        .name("mirror-watcher".to_string())
        .spawn(move || loop {
            thread::sleep(interval);
            let _ = mirror_watcher_step(&state, &mut last_sig);
        });
}

enum HostEvalResult {
    Created {
        proposal: PatchProposalRecord,
        superseded: usize,
        auto_dispatched: bool,
    },
    Clean {
        superseded: usize,
    },
    NoSnapshot,
    ActiveDispatched {
        proposal: PatchProposalRecord,
    },
}

pub(super) fn evaluate_proposals(
    state: &AppState,
    agent_id_filter: Option<&str>,
    auto_dispatch_override: Option<bool>,
    actor: &str,
    now: u64,
) -> Result<EvaluateSummary, (u16, String)> {
    let agents: Vec<AgentRecord> = match agent_id_filter {
        Some(aid) => {
            let Some(agt) = state.auth.get_agent(aid) else {
                return Err((404, format!("agent not found: {aid}")));
            };
            if agt.revoked {
                return Err((400, format!("agent is revoked: {aid}")));
            }
            vec![agt]
        }
        None => state
            .auth
            .list_agents()
            .into_iter()
            .filter(|a| !a.revoked)
            .collect(),
    };

    let mirror_sig = compute_mirror_signature(state.stream_gateway.mirror_root());
    let mut summary = EvaluateSummary {
        ok: true,
        mirror_signature: mirror_sig.clone(),
        ..Default::default()
    };

    for agt in &agents {
        match evaluate_single_agent(state, agt, &mirror_sig, auto_dispatch_override, actor, now) {
            Ok(HostEvalResult::Created {
                proposal,
                superseded,
                auto_dispatched,
            }) => {
                summary.evaluated_hosts += 1;
                summary.proposals_created += 1;
                summary.superseded_count += superseded;
                if auto_dispatched {
                    summary.auto_dispatched_count += 1;
                } else if proposal.status == "pending_approval" {
                    summary.pending_approval_count += 1;
                } else if proposal.status == "auto_eligible" {
                    summary.auto_eligible_count += 1;
                }
                summary.proposals.push(proposal);
            }
            Ok(HostEvalResult::Clean { superseded }) => {
                summary.evaluated_hosts += 1;
                summary.superseded_count += superseded;
                summary.skipped_clean += 1;
            }
            Ok(HostEvalResult::NoSnapshot) => {
                if agent_id_filter.is_some() {
                    return Err((
                        400,
                        format!("no snapshot available for agent {}", agt.agent_id),
                    ));
                }
                summary.skipped_no_snapshot += 1;
            }
            Ok(HostEvalResult::ActiveDispatched { proposal }) => {
                summary.evaluated_hosts += 1;
                summary.skipped_active_job += 1;
                summary.proposals.push(proposal);
            }
            Err(err) => {
                summary.evaluated_hosts += 1;
                summary.errors.push(format!("{}: {err}", agt.agent_id));
            }
        }
    }

    state.audit.record(
        actor,
        "patch_planner.evaluate",
        agent_id_filter.unwrap_or("fleet"),
        if summary.errors.is_empty() {
            "ok"
        } else {
            "partial"
        },
        &format!(
            "evaluated={}, created={}, auto_dispatched={}, pending={}, eligible={}, errors={}",
            summary.evaluated_hosts,
            summary.proposals_created,
            summary.auto_dispatched_count,
            summary.pending_approval_count,
            summary.auto_eligible_count,
            summary.errors.len()
        ),
    );

    Ok(summary)
}

fn has_active_dispatched_proposal_for_state(
    state: &AppState,
    agent_id: &str,
    snapshot_id: &str,
    mirror_sig: &str,
) -> Option<PatchProposalRecord> {
    let existing = state
        .patch_policy
        .list_proposals(&PatchProposalFilter {
            agent_id: Some(agent_id.to_string()),
            ..Default::default()
        })
        .ok()?;
    for p in existing {
        if matches!(p.status.as_str(), "auto_dispatched" | "approved")
            && p.snapshot_id == snapshot_id
            && p.mirror_signature == mirror_sig
            && !p.dispatched_job_id.is_empty()
        {
            if let Ok(Some(job)) = state.node_ops.get_job(&p.dispatched_job_id) {
                if !rhel_control::node_ops::is_terminal_status(&job.status) {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn evaluate_single_agent(
    state: &AppState,
    agent: &AgentRecord,
    mirror_sig: &str,
    auto_dispatch_override: Option<bool>,
    actor: &str,
    now: u64,
) -> Result<HostEvalResult, String> {
    let Some(snap) = state.snapshots.latest_for_agent(&agent.agent_id) else {
        return Ok(HostEvalResult::NoSnapshot);
    };

    if let Some(active_prop) = has_active_dispatched_proposal_for_state(
        state,
        &agent.agent_id,
        &snap.snapshot_id,
        mirror_sig,
    ) {
        return Ok(HostEvalResult::ActiveDispatched {
            proposal: active_prop,
        });
    }

    let scan_ref_ts = if snap.scanned_at > 0 {
        snap.scanned_at
    } else {
        agent.last_scan_at.unwrap_or(0)
    };
    let scan_age_secs = now.saturating_sub(scan_ref_ts);

    let effective_tags = if snap.tags.is_empty() {
        &agent.meta.tags
    } else {
        &snap.tags
    };
    let policy = state
        .patch_policy
        .resolve_effective_policy(&agent.agent_id, effective_tags)?;

    let scan = agent_snapshots::host_scan_from_snapshot(&snap);
    let summary = vuln_review_api::get_or_analyze_agent_summary(state, &agent.agent_id)
        .unwrap_or_else(|| state.matcher.read().unwrap().analyze(&scan));
    let exceptions = state.vuln_review.list_exceptions()?;

    let mut pkg_set = BTreeSet::new();
    let mut fixed_evrs: HashMap<String, String> = HashMap::new();
    let mut cve_set = BTreeSet::new();

    for f in &summary.findings {
        if f.fixed_evr.is_empty() || f.pending_reboot || f.status == "pending_reboot" {
            continue;
        }
        if Finding::classify_track(&f.fixed_evr) != "A" {
            continue;
        }
        let unexcepted = is_finding_unexcepted(&exceptions, f, &agent.agent_id, now);
        if !unexcepted {
            continue;
        }
        pkg_set.insert(f.package_name.clone());
        fixed_evrs
            .entry(f.package_name.clone())
            .and_modify(|prev| {
                if let (Some((pa, pv, pr)), Some((na, nv, nr))) =
                    (parse_evr_triplet(prev), parse_evr_triplet(&f.fixed_evr))
                {
                    if compare_evr(&na, &nv, &nr, &pa, &pv, &pr) == Ordering::Greater {
                        *prev = f.fixed_evr.clone();
                    }
                }
            })
            .or_insert_with(|| f.fixed_evr.clone());
        for c in &f.cves {
            let cid = c.id.trim().to_ascii_uppercase();
            if !cid.is_empty() {
                cve_set.insert(cid);
            }
        }
    }

    if pkg_set.is_empty() {
        let superseded = state
            .patch_policy
            .supersede_open_proposals_for_agent(&agent.agent_id)?;
        return Ok(HostEvalResult::Clean { superseded });
    }

    let target_packages: Vec<String> = pkg_set.into_iter().collect();
    let installed = node_ops_api::extract_installed_packages_from_snapshot(state, &agent.agent_id)
        .unwrap_or_else(|| scan.packages.clone());

    let Some(sim) = simulate_upgrade_plan(state, agent, &target_packages, &fixed_evrs, &installed)?
    else {
        let superseded = state
            .patch_policy
            .supersede_open_proposals_for_agent(&agent.agent_id)?;
        return Ok(HostEvalResult::Clean { superseded });
    };

    let upgraded_pkg_names = collect_upgraded_pkg_names(&sim.selected_nevras, &sim.target_packages);
    let upgraded_vec: Vec<String> = upgraded_pkg_names.iter().cloned().collect();
    let upgraded_mirror_pkgs =
        resolve_selected_mirror_pkgs(&sim.repo_indexes, &sim.selected_nevras);

    let has_removal = detect_obsolete_removals(&upgraded_mirror_pkgs, &installed);

    let (mut reboot_required, affected_services) = analyze_restart_precision(
        state,
        &snap,
        &scan,
        &summary,
        &installed,
        &upgraded_pkg_names,
        &upgraded_vec,
    );

    let core_package = upgraded_pkg_names.iter().any(|p| is_core_package(p));
    let kernel_change = upgraded_pkg_names.iter().any(|p| is_kernel_package(p));
    let touches_gpu_pkg = upgraded_pkg_names.iter().any(|p| is_nvidia_package(p));
    for pkg in &upgraded_pkg_names {
        if rhel_graph::restart::reboot_trigger_reason(pkg).is_some() {
            reboot_required = true;
        }
    }

    let (gpu_compat_status, gpu_compat_detail) = check_gpu_kernel_compat(
        state,
        agent,
        &installed,
        &sim.repos,
        &sim.repo_indexes,
        &upgraded_mirror_pkgs,
    );

    let risk = classify_patch_risk(
        reboot_required,
        kernel_change,
        core_package,
        &affected_services,
        has_removal,
        &gpu_compat_status,
        touches_gpu_pkg,
        scan_age_secs,
        policy.max_scan_freshness_secs,
    );

    let initial_status = if risk.risk_tier == "high_approval_required" {
        "pending_approval".to_string()
    } else {
        "auto_eligible".to_string()
    };

    let cve_ids: Vec<String> = cve_set.into_iter().collect();
    let (superseded, proposal) =
        state
            .patch_policy
            .supersede_and_create_proposal(CreatePatchProposalRequest {
                agent_id: agent.agent_id.clone(),
                snapshot_id: snap.snapshot_id.clone(),
                mirror_signature: mirror_sig.to_string(),
                status: initial_status,
                risk_tier: risk.risk_tier.clone(),
                risk_reasons: risk.risk_reasons.clone(),
                packages: sim.target_packages.clone(),
                resolved_nevras: sim.selected_nevras.clone(),
                repos: sim.repos.clone(),
                affected_services,
                reboot_required,
                gpu_compat_status,
                gpu_compat_detail,
                scan_age_secs,
                estimated_bytes: sim.estimated_bytes,
                cve_ids: cve_ids.clone(),
            })?;

    let should_auto_dispatch = risk.risk_tier == "low_auto"
        && policy.auto_patch_enabled
        && auto_dispatch_override.unwrap_or(true)
        && is_within_maintenance_window(&policy.maintenance_window, now);

    if should_auto_dispatch {
        let reason = if cve_ids.is_empty() {
            format!("Auto-patch low-risk proposal {}", proposal.proposal_id)
        } else {
            format!(
                "Auto-patch low-risk proposal {} ({})",
                proposal.proposal_id,
                cve_ids.join(",")
            )
        };
        let job = node_ops_api::create_signed_package_job(
            state,
            node_ops_api::PackageJobSpec {
                agent_id: &agent.agent_id,
                admin_actor: actor,
                action_kind: "pkg_upgrade",
                repos: proposal.repos.clone(),
                packages: proposal.packages.clone(),
                reason,
                expires_in_secs: None,
            },
        )
        .map_err(|(_, msg)| msg)?;

        let dispatched = state.patch_policy.mark_auto_dispatched(
            &state.audit,
            &proposal.proposal_id,
            &job.job_id,
            actor,
        )?;
        return Ok(HostEvalResult::Created {
            proposal: dispatched,
            superseded,
            auto_dispatched: true,
        });
    }

    Ok(HostEvalResult::Created {
        proposal,
        superseded,
        auto_dispatched: false,
    })
}

fn is_finding_unexcepted(
    exceptions: &[rhel_control::vuln_review::VulnExceptionRecord],
    finding: &Finding,
    agent_id: &str,
    now: u64,
) -> bool {
    if finding.cves.is_empty() {
        return rhel_control::vuln_review::select_active_exception(
            exceptions,
            &finding.advisory_id,
            &finding.advisory_id,
            agent_id,
            &finding.package_name,
            now,
        )
        .is_none();
    }
    finding.cves.iter().any(|c| {
        rhel_control::vuln_review::select_active_exception(
            exceptions,
            &c.id,
            &finding.advisory_id,
            agent_id,
            &finding.package_name,
            now,
        )
        .is_none()
    })
}

struct SimulatedPlan {
    repos: Vec<String>,
    repo_indexes: Vec<MirrorRepoIndex>,
    target_packages: Vec<String>,
    selected_nevras: Vec<String>,
    estimated_bytes: u64,
}

fn simulate_upgrade_plan(
    state: &AppState,
    agent: &AgentRecord,
    target_packages: &[String],
    fixed_evrs: &HashMap<String, String>,
    installed: &[InstalledPackage],
) -> Result<Option<SimulatedPlan>, String> {
    let arch = if agent.arch.is_empty() {
        "x86_64"
    } else {
        agent.arch.as_str()
    };

    if let Ok(repos) =
        auto_select_repos_for_remediation(state, agent, target_packages, fixed_evrs, installed)
    {
        if let Ok(plan) = resolve_package_action(
            &state.stream_gateway,
            &repos,
            target_packages,
            "pkg_upgrade",
            arch,
            installed,
        ) {
            if plan_has_actual_upgrade(&plan.selected_nevras, installed) {
                let indexes = load_repo_indexes(&state.stream_gateway, &repos)?;
                let estimated_bytes = plan.blobs.iter().map(|b| b.size).sum();
                return Ok(Some(SimulatedPlan {
                    repos,
                    repo_indexes: indexes,
                    target_packages: target_packages.to_vec(),
                    selected_nevras: plan.selected_nevras,
                    estimated_bytes,
                }));
            }
        }
    }

    // Fallback: combine all compatible mirror repos (OS + CUDA/NVIDIA) and filter to packages
    // that actually have an upgrade candidate available in the mirror.
    let all_repos = discover_compatible_mirror_repos(state, agent);
    if all_repos.is_empty() {
        return Ok(None);
    }
    let indexes = load_repo_indexes(&state.stream_gateway, &all_repos)?;
    let available_targets: Vec<String> = target_packages
        .iter()
        .filter(|pkg| repo_has_newer_upgrade(&indexes, pkg, arch, installed))
        .cloned()
        .collect();
    if available_targets.is_empty() {
        return Ok(None);
    }

    let plan = resolve_package_action(
        &state.stream_gateway,
        &all_repos,
        &available_targets,
        "pkg_upgrade",
        arch,
        installed,
    )?;
    if !plan_has_actual_upgrade(&plan.selected_nevras, installed) {
        return Ok(None);
    }
    let estimated_bytes = plan.blobs.iter().map(|b| b.size).sum();
    Ok(Some(SimulatedPlan {
        repos: all_repos,
        repo_indexes: indexes,
        target_packages: available_targets,
        selected_nevras: plan.selected_nevras,
        estimated_bytes,
    }))
}

fn load_repo_indexes(
    gateway: &crate::stream_delivery::StreamGateway,
    repos: &[String],
) -> Result<Vec<MirrorRepoIndex>, String> {
    let mut out = Vec::with_capacity(repos.len());
    for repo_id in repos {
        out.push(gateway.load_repo_index(repo_id)?);
    }
    Ok(out)
}

fn discover_compatible_mirror_repos(state: &AppState, agent: &AgentRecord) -> Vec<String> {
    let repos_dir = state.stream_gateway.mirror_root().join("repos");
    let arch = if agent.arch.is_empty() {
        "x86_64"
    } else {
        agent.arch.as_str()
    };
    let os_major = agent.os_version.trim().split('.').next().unwrap_or("9");
    let rhel_prefix = format!("rhel-{os_major}");
    let mut out = BTreeSet::new();

    if let Ok(entries) = fs::read_dir(&repos_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() || !p.join("repodata/repomd.xml").is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if has_conflicting_arch(name, arch) {
                continue;
            }
            if name.starts_with(&rhel_prefix)
                || name.starts_with("cuda")
                || name.starts_with("nvidia")
            {
                out.insert(name.to_string());
            }
        }
    }

    if let Ok(cfg) = state.repo_config.read() {
        for r in &cfg.repositories {
            if r.enabled
                && repos_dir
                    .join(&r.repo_id)
                    .join("repodata/repomd.xml")
                    .is_file()
                && !has_conflicting_arch(&r.repo_id, arch)
            {
                out.insert(r.repo_id.clone());
            }
        }
    }
    out.into_iter().collect()
}

fn has_conflicting_arch(repo_id: &str, target_arch: &str) -> bool {
    for known in ["x86_64", "aarch64", "ppc64le", "s390x"] {
        if known != target_arch && repo_id.contains(known) {
            return true;
        }
    }
    false
}

fn repo_has_newer_upgrade(
    indexes: &[MirrorRepoIndex],
    pkg_name: &str,
    arch: &str,
    installed: &[InstalledPackage],
) -> bool {
    let inst_matches: Vec<&InstalledPackage> = installed
        .iter()
        .filter(|p| {
            p.name == pkg_name && (p.arch == arch || p.arch == "noarch" || p.arch.is_empty())
        })
        .collect();
    for idx in indexes {
        if let Some(ids) = idx.by_name.get(pkg_name) {
            for &i in ids {
                let cand = &idx.packages[i];
                if cand.arch != arch && cand.arch != "noarch" {
                    continue;
                }
                if inst_matches.is_empty() {
                    return true;
                }
                if inst_matches.iter().any(|inst| {
                    compare_evr(
                        &cand.epoch,
                        &cand.version,
                        &cand.release,
                        &inst.epoch,
                        &inst.version,
                        &inst.release,
                    ) == Ordering::Greater
                }) {
                    return true;
                }
            }
        }
    }
    false
}

fn plan_has_actual_upgrade(selected_nevras: &[String], installed: &[InstalledPackage]) -> bool {
    for nevra in selected_nevras {
        let Some(parsed) = parse_nevra(nevra) else {
            continue;
        };
        let matching: Vec<&InstalledPackage> = installed
            .iter()
            .filter(|p| {
                p.name == parsed.name
                    && (p.arch == parsed.arch || p.arch.is_empty() || parsed.arch == "noarch")
            })
            .collect();
        if matching.is_empty() {
            return true;
        }
        if matching.iter().any(|inst| {
            compare_evr(
                &parsed.epoch,
                &parsed.version,
                &parsed.release,
                &inst.epoch,
                &inst.version,
                &inst.release,
            ) == Ordering::Greater
        }) {
            return true;
        }
    }
    false
}

fn collect_upgraded_pkg_names(
    selected_nevras: &[String],
    target_packages: &[String],
) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = target_packages.iter().cloned().collect();
    for nevra in selected_nevras {
        if let Some(parsed) = parse_nevra(nevra) {
            set.insert(parsed.name);
        }
    }
    set
}

fn resolve_selected_mirror_pkgs<'a>(
    indexes: &'a [MirrorRepoIndex],
    selected_nevras: &[String],
) -> Vec<&'a MirrorPkg> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for nevra in selected_nevras {
        let Some(parsed) = parse_nevra(nevra) else {
            continue;
        };
        for idx in indexes {
            if let Some(ids) = idx.by_name.get(&parsed.name) {
                for &i in ids {
                    let p = &idx.packages[i];
                    if p.epoch == parsed.epoch
                        && p.version == parsed.version
                        && p.release == parsed.release
                        && (parsed.arch.is_empty() || p.arch == parsed.arch)
                        && seen.insert(p.sha256.clone())
                    {
                        out.push(p);
                    }
                }
            }
        }
    }
    out
}

fn detect_obsolete_removals(upgraded_pkgs: &[&MirrorPkg], installed: &[InstalledPackage]) -> bool {
    for pkg in upgraded_pkgs {
        for obs in &pkg.obsoletes {
            if obs.name == pkg.name {
                continue;
            }
            for inst in installed {
                if inst.name == obs.name
                    && check_evr_match(
                        &rhel_core::rpmver::normalize_evr(
                            &inst.epoch,
                            &inst.version,
                            &inst.release,
                        ),
                        obs.flag.as_deref(),
                        &obs.evr,
                    )
                {
                    return true;
                }
            }
        }
    }
    false
}

fn is_core_package(name: &str) -> bool {
    CORE_PACKAGES.contains(&name)
}

fn is_kernel_package(name: &str) -> bool {
    matches!(
        name,
        "kernel"
            | "kernel-core"
            | "kernel-modules"
            | "kernel-modules-core"
            | "kernel-modules-extra"
            | "kernel-devel"
            | "kernel-headers"
            | "kernel-rt"
            | "kernel-rt-core"
            | "kernel-rt-modules"
            | "kernel-rt-modules-core"
    ) || name.starts_with("kernel-modules-")
}

fn is_nvidia_package(name: &str) -> bool {
    name.starts_with("nvidia") || name.starts_with("kmod-nvidia")
}

/// Extracts installed file paths for `upgraded_pkg_names` from the server-stored raw `rpmdb`.
fn extract_rpmdb_file_lists(
    scan_dir: &Path,
    snap: &rhel_control::snapshots::AgentSnapshotRecord,
    upgraded_pkg_names: &BTreeSet<String>,
) -> Option<HashSet<String>> {
    if !snap.raw_rpmdb.present || snap.raw_rpmdb.path.is_empty() {
        return None;
    }
    let rpmdb_root = scan_dir.join("rpmdb").canonicalize().ok()?;
    let artifact_path = Path::new(&snap.raw_rpmdb.path);
    let meta = fs::symlink_metadata(artifact_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let canon = artifact_path.canonicalize().ok()?;
    if !canon.starts_with(&rpmdb_root) {
        return None;
    }
    let raw_bytes = fs::read(&canon).ok()?;
    let uncompressed = decompress_rpmdb_bytes(&raw_bytes, &snap.raw_rpmdb.compression).ok()?;

    let wal_bytes = if snap.raw_rpmdb.wal_present {
        let wal_name = format!("{}.rpmdb-wal", snap.snapshot_id);
        canon
            .parent()
            .map(|p| p.join(wal_name))
            .filter(|wp| {
                fs::symlink_metadata(wp).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            })
            .and_then(|wp| fs::read(wp).ok())
    } else {
        None
    };

    let mut wal_cursor = wal_bytes.as_ref().map(Cursor::new);
    let parsed = read_snapshot(
        Cursor::new(&uncompressed),
        wal_cursor.as_mut().map(|c| c as &mut dyn ReadSeek),
    )
    .ok()?;

    let mut files = HashSet::new();
    for pkg in parsed.packages {
        if !upgraded_pkg_names.contains(&pkg.name) {
            continue;
        }
        for entry in pkg.files.iter() {
            // Treat missing RPMTAG_FILESTATES (None) as installed along with RPMFILE_STATE_NORMAL/NETSHARED.
            if matches!(entry.state, None | Some(0 | 3)) {
                let p = String::from_utf8_lossy(&entry.path()).into_owned();
                if !p.is_empty() {
                    if let Some(alias) = usrmove_alias(&p) {
                        files.insert(alias);
                    }
                    files.insert(p);
                }
            }
        }
    }
    Some(files)
}

#[derive(Debug, Clone)]
pub(super) struct RpmdbPackageFiles {
    pub name: String,
    pub evr: String,
    pub arch: String,
    pub files: Vec<String>,
}

/// Reads all installed packages and their full installed file path lists from a host's
/// stored raw `rpmdb.sqlite` snapshot (supports `rpm -qf` and `rpm -ql` completely offline).
pub(super) fn read_agent_rpmdb_package_files(
    scan_dir: &Path,
    snap: &rhel_control::snapshots::AgentSnapshotRecord,
) -> Option<Vec<RpmdbPackageFiles>> {
    if !snap.raw_rpmdb.present || snap.raw_rpmdb.path.is_empty() {
        return None;
    }
    let rpmdb_root = scan_dir.join("rpmdb").canonicalize().ok()?;
    let artifact_path = Path::new(&snap.raw_rpmdb.path);
    let meta = fs::symlink_metadata(artifact_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let canon = artifact_path.canonicalize().ok()?;
    if !canon.starts_with(&rpmdb_root) {
        return None;
    }
    let raw_bytes = fs::read(&canon).ok()?;
    let uncompressed = decompress_rpmdb_bytes(&raw_bytes, &snap.raw_rpmdb.compression).ok()?;
    let wal_bytes = if snap.raw_rpmdb.wal_present {
        let wal_name = format!("{}.rpmdb-wal", snap.snapshot_id);
        canon
            .parent()
            .map(|p| p.join(wal_name))
            .filter(|wp| {
                fs::symlink_metadata(wp).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            })
            .and_then(|wp| fs::read(wp).ok())
    } else {
        None
    };
    let mut wal_cursor = wal_bytes.as_ref().map(Cursor::new);
    let parsed = read_snapshot(
        Cursor::new(&uncompressed),
        wal_cursor.as_mut().map(|c| c as &mut dyn ReadSeek),
    )
    .ok()?;

    let mut out = Vec::with_capacity(parsed.packages.len());
    for pkg in parsed.packages {
        let evr = format!(
            "{}:{}-{}",
            pkg.epoch.unwrap_or(0),
            pkg.version,
            pkg.release
        );
        let mut files = Vec::new();
        for entry in pkg.files.iter() {
            if matches!(entry.state, None | Some(0 | 3)) {
                let p = String::from_utf8_lossy(&entry.path()).into_owned();
                if !p.is_empty() {
                    files.push(p);
                }
            }
        }
        out.push(RpmdbPackageFiles {
            name: pkg.name,
            evr,
            arch: pkg.arch.unwrap_or_default(),
            files,
        });
    }
    Some(out)
}

/// Reads the full RPM header file list (`rpm -qlp`) directly from a local `.rpm` file on disk
/// (reads only lead + signature header + main header, never decompressing the payload).
pub(super) fn read_rpm_file_paths_from_disk(rpm_path: &Path) -> Option<Vec<String>> {
    use std::io::Read;
    let mut f = fs::File::open(rpm_path).ok()?;
    // Read up to 4 MiB which covers lead + signature + main header even for huge packages.
    let mut buf = Vec::with_capacity(65536);
    f.by_ref().take(4 * 1024 * 1024).read_to_end(&mut buf).ok()?;
    if buf.len() < 96 + 16 || &buf[0..4] != b"\xed\xab\xee\xdb" {
        return None;
    }
    let sig_start = 96usize;
    if &buf[sig_start..sig_start + 4] != b"\x8e\xad\xe8\x01" {
        return None;
    }
    let sig_nindex = u32::from_be_bytes(buf[sig_start + 8..sig_start + 12].try_into().ok()?) as usize;
    let sig_hsize = u32::from_be_bytes(buf[sig_start + 12..sig_start + 16].try_into().ok()?) as usize;
    let sig_len = 16usize
        .checked_add(sig_nindex.checked_mul(16)?)?
        .checked_add(sig_hsize)?;
    let sig_padded = (sig_len + 7) & !7;
    let hdr_start = sig_start.checked_add(sig_padded)?;
    if buf.len() < hdr_start + 16 || &buf[hdr_start..hdr_start + 4] != b"\x8e\xad\xe8\x01" {
        return None;
    }
    let hdr_nindex = u32::from_be_bytes(buf[hdr_start + 8..hdr_start + 12].try_into().ok()?) as usize;
    let hdr_hsize = u32::from_be_bytes(buf[hdr_start + 12..hdr_start + 16].try_into().ok()?) as usize;
    let hdr_len = 16usize
        .checked_add(hdr_nindex.checked_mul(16)?)?
        .checked_add(hdr_hsize)?;
    let hdr_end = hdr_start.checked_add(hdr_len)?;
    if hdr_end > buf.len() {
        return None;
    }
    let parsed = rhel_rpmdb::parse_header(&buf[hdr_start..hdr_end]).ok()?;
    let mut files: Vec<String> = parsed
        .files
        .iter()
        .map(|e| String::from_utf8_lossy(&e.path()).into_owned())
        .filter(|p| !p.is_empty())
        .collect();
    files.sort();
    files.dedup();
    Some(files)
}

fn decompress_rpmdb_bytes(bytes: &[u8], compression: &str) -> Result<Vec<u8>, String> {
    let comp = compression.trim().to_ascii_lowercase();
    let is_gzip =
        comp == "gzip" || comp == "gz" || (comp.is_empty() && bytes.starts_with(&[0x1f, 0x8b]));
    if is_gzip {
        let dec = GzDecoder::new(Cursor::new(bytes));
        let mut out = Vec::new();
        dec.take((MAX_RPMDB_UNCOMPRESSED_BYTES as u64) + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("decompress gzip rpmdb: {e}"))?;
        if out.len() > MAX_RPMDB_UNCOMPRESSED_BYTES {
            return Err("decompressed rpmdb exceeds 64 MiB limit".to_string());
        }
        Ok(out)
    } else if comp == "zstd" || comp == "zst" {
        let dec = zstd::stream::Decoder::new(Cursor::new(bytes))
            .map_err(|e| format!("open zstd rpmdb: {e}"))?;
        let mut out = Vec::new();
        dec.take((MAX_RPMDB_UNCOMPRESSED_BYTES as u64) + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("decompress zstd rpmdb: {e}"))?;
        if out.len() > MAX_RPMDB_UNCOMPRESSED_BYTES {
            return Err("decompressed rpmdb exceeds 64 MiB limit".to_string());
        }
        Ok(out)
    } else if comp.is_empty() || comp == "none" {
        if bytes.len() > MAX_RPMDB_UNCOMPRESSED_BYTES {
            return Err("raw rpmdb exceeds 64 MiB limit".to_string());
        }
        Ok(bytes.to_vec())
    } else {
        Err(format!("unsupported rpmdb compression: {compression}"))
    }
}

fn normalize_proc_path(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_suffix(" (deleted)")
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

fn path_matches_file_set(raw: &str, file_set: &HashSet<String>) -> bool {
    let norm = normalize_proc_path(raw);
    if norm.is_empty() {
        return false;
    }
    if file_set.contains(&norm) {
        return true;
    }
    if let Some(alias) = usrmove_alias(&norm) {
        if file_set.contains(&alias) {
            return true;
        }
    }
    false
}

fn analyze_restart_precision(
    state: &AppState,
    snap: &rhel_control::snapshots::AgentSnapshotRecord,
    scan: &rhel_core::model::HostScan,
    summary: &ScanSummary,
    installed: &[InstalledPackage],
    upgraded_pkg_names: &BTreeSet<String>,
    upgraded_vec: &[String],
) -> (bool, Vec<String>) {
    let mut reboot_required = upgraded_pkg_names
        .iter()
        .any(|p| rhel_graph::restart::reboot_trigger_reason(p).is_some());
    let mut affected_services = BTreeSet::new();

    // Check active services explicitly bound to upgraded packages in snapshot.
    for svc in &scan.services {
        if !matches!(svc.state.as_str(), "inactive" | "dead" | "stopped")
            && svc.packages.iter().any(|p| upgraded_pkg_names.contains(p))
        {
            affected_services.insert(svc.unit.clone());
        }
    }

    if let Some(rpmdb_files) = extract_rpmdb_file_lists(&state.scan_dir, snap, upgraded_pkg_names) {
        // Exact server-side intersection: rpmdb file paths ∩ proc mapped_libs / exe / deleted_libs.
        let mut matched_paths = HashSet::new();
        if let Some(procs) = snap
            .payload
            .get("proc")
            .and_then(|pr| pr.get("processes"))
            .and_then(Value::as_array)
        {
            for proc_item in procs {
                let mut proc_hit = false;
                for key in ["mapped_libs", "deleted_libs"] {
                    if let Some(arr) = proc_item.get(key).and_then(Value::as_array) {
                        for lib_val in arr {
                            if let Some(lib_path) = lib_val.as_str() {
                                if path_matches_file_set(lib_path, &rpmdb_files) {
                                    proc_hit = true;
                                    matched_paths.insert(normalize_proc_path(lib_path));
                                }
                            }
                        }
                    }
                }
                if let Some(exe_path) = proc_item.get("exe").and_then(Value::as_str) {
                    if path_matches_file_set(exe_path, &rpmdb_files) {
                        proc_hit = true;
                        matched_paths.insert(normalize_proc_path(exe_path));
                    }
                }
                if proc_hit {
                    let unit = proc_item
                        .get("unit")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if !unit.is_empty() {
                        affected_services.insert(unit.to_string());
                    } else {
                        let comm = proc_item
                            .get("comm")
                            .and_then(Value::as_str)
                            .unwrap_or("process")
                            .trim();
                        let pid = proc_item.get("pid").and_then(Value::as_u64).unwrap_or(0);
                        affected_services.insert(format!("proc:{comm} (pid={pid})"));
                    }
                }
            }
        }
        if let Some(top_libs) = snap
            .payload
            .get("proc")
            .and_then(|pr| pr.get("mapped_libs"))
            .and_then(Value::as_array)
        {
            for lib_val in top_libs {
                if let Some(lib_path) = lib_val.as_str() {
                    let norm = normalize_proc_path(lib_path);
                    if !matched_paths.contains(&norm) && path_matches_file_set(&norm, &rpmdb_files)
                    {
                        affected_services.insert(format!("mapped-lib:{norm}"));
                    }
                }
            }
        }
    } else {
        // Fallback when raw rpmdb is unavailable: rhel-graph::restart + soname mapped_libs match.
        let graph = rhel_graph::build_dependency_graph(scan, summary);
        let impact = rhel_graph::analyze_impact(&graph, scan, upgraded_vec);
        reboot_required |= impact.reboot_required;
        for svc in impact.impacted_services {
            affected_services.insert(svc);
        }
        let active_units: HashSet<&str> = scan
            .services
            .iter()
            .filter(|s| !matches!(s.state.as_str(), "inactive" | "dead" | "stopped"))
            .map(|s| s.unit.as_str())
            .collect();
        for inferred in impact.inferred_services {
            if active_units.is_empty() || active_units.contains(inferred.as_str()) {
                affected_services.insert(inferred);
            }
        }

        // Also check sonames in `installed` provides against `proc.mapped_libs` if present.
        let mut upgraded_sonames = HashSet::new();
        for inst in installed {
            if upgraded_pkg_names.contains(&inst.name) {
                for prov in &inst.provides {
                    let cap = prov.split_whitespace().next().unwrap_or("");
                    let soname = cap.split('(').next().unwrap_or("");
                    if soname.starts_with("lib") && soname.contains(".so") {
                        upgraded_sonames.insert(soname.to_string());
                    }
                }
            }
        }
        if !upgraded_sonames.is_empty() {
            if let Some(procs) = snap
                .payload
                .get("proc")
                .and_then(|pr| pr.get("processes"))
                .and_then(Value::as_array)
            {
                for proc_item in procs {
                    let hit = proc_item
                        .get("mapped_libs")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| {
                            arr.iter().filter_map(Value::as_str).any(|lp| {
                                let norm = normalize_proc_path(lp);
                                let fname = norm.rsplit('/').next().unwrap_or("");
                                upgraded_sonames
                                    .iter()
                                    .any(|so| fname == so || fname.starts_with(&format!("{so}.")))
                            })
                        });
                    if hit {
                        let unit = proc_item
                            .get("unit")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim();
                        if !unit.is_empty() {
                            affected_services.insert(unit.to_string());
                        } else {
                            let comm = proc_item
                                .get("comm")
                                .and_then(Value::as_str)
                                .unwrap_or("process")
                                .trim();
                            let pid = proc_item.get("pid").and_then(Value::as_u64).unwrap_or(0);
                            affected_services.insert(format!("proc:{comm} (pid={pid})"));
                        }
                    }
                }
            }
        }
    }

    (reboot_required, affected_services.into_iter().collect())
}

fn check_gpu_kernel_compat(
    state: &AppState,
    agent: &AgentRecord,
    installed: &[InstalledPackage],
    chosen_repos: &[String],
    loaded_indexes: &[MirrorRepoIndex],
    upgraded_mirror_pkgs: &[&MirrorPkg],
) -> (String, String) {
    let has_nvidia = installed.iter().any(|p| is_nvidia_package(&p.name));
    if !has_nvidia {
        return ("not_applicable".to_string(), String::new());
    }
    let target_kernel = upgraded_mirror_pkgs
        .iter()
        .copied()
        .find(|p| p.name == "kernel-core")
        .or_else(|| {
            upgraded_mirror_pkgs
                .iter()
                .copied()
                .find(|p| p.name == "kernel")
        })
        .or_else(|| {
            upgraded_mirror_pkgs
                .iter()
                .copied()
                .find(|p| is_kernel_package(&p.name))
        });
    let Some(kernel_pkg) = target_kernel else {
        return ("not_applicable".to_string(), String::new());
    };

    let arch = if agent.arch.is_empty() {
        "x86_64"
    } else {
        agent.arch.as_str()
    };

    // Inspect chosen repos plus any additional cuda-*/nvidia-*/rhel-{major}* mirror repos.
    let mut extra_indexes = Vec::new();
    let chosen_set: HashSet<&str> = chosen_repos.iter().map(String::as_str).collect();
    for repo_id in discover_compatible_mirror_repos(state, agent) {
        if !chosen_set.contains(repo_id.as_str()) {
            if let Ok(idx) = state.stream_gateway.load_repo_index(&repo_id) {
                extra_indexes.push(idx);
            }
        }
    }

    let all_indexes: Vec<&MirrorRepoIndex> =
        loaded_indexes.iter().chain(extra_indexes.iter()).collect();

    let mut has_open_dkms = false;
    let mut has_matching_kernel_devel = installed.iter().any(|p| {
        p.name == "kernel-devel"
            && p.version == kernel_pkg.version
            && p.release == kernel_pkg.release
    });
    let mut precompiled_match: Option<String> = None;

    for idx in &all_indexes {
        for p in &idx.packages {
            if p.arch != arch && p.arch != "noarch" {
                continue;
            }
            if p.name == "kmod-nvidia-open-dkms" {
                has_open_dkms = true;
            }
            if p.name == "kernel-devel"
                && p.version == kernel_pkg.version
                && p.release == kernel_pkg.release
            {
                has_matching_kernel_devel = true;
            }
            if precompiled_match.is_none()
                && p.name.starts_with("kmod-nvidia-")
                && !p.name.contains("dkms")
                && precompiled_kmod_matches_kernel(p, kernel_pkg)
            {
                precompiled_match = Some(format!("{}-{}-{}", p.name, p.version, p.release));
            }
        }
    }

    if let Some(matched) = precompiled_match {
        return (
            "compatible".to_string(),
            format!(
                "사전 빌드 GPU 드라이버 모듈({matched})과 대상 커널({}-{}) 호환 확인",
                kernel_pkg.version, kernel_pkg.release
            ),
        );
    }

    if has_open_dkms && has_matching_kernel_devel {
        return (
            "compatible".to_string(),
            format!(
                "DKMS 호환 확인: kmod-nvidia-open-dkms + kernel-devel-{}-{}",
                kernel_pkg.version, kernel_pkg.release
            ),
        );
    }

    (
        "incompatible_blocked".to_string(),
        format!(
            "대상 NAS 미러에 커널 {}-{}용 사전 빌드 kmod-nvidia-* 또는 (kmod-nvidia-open-dkms + kernel-devel)이 없어 업그레이드 차단",
            kernel_pkg.version, kernel_pkg.release
        ),
    )
}

fn strip_el_dist(rel: &str) -> &str {
    match rel.find(".el") {
        Some(idx) => &rel[..idx],
        None => rel,
    }
}

fn precompiled_kmod_matches_kernel(kmod: &MirrorPkg, kernel: &MirrorPkg) -> bool {
    let k_vr = format!("{}-{}", kernel.version, kernel.release);
    let k_rel_nodist = strip_el_dist(&kernel.release);
    let k_vr_nodist = format!("{}-{}", kernel.version, k_rel_nodist);

    if kmod.name.contains(&k_vr) || (!k_vr_nodist.is_empty() && kmod.name.contains(&k_vr_nodist)) {
        return true;
    }
    if kmod.version.contains(&k_vr_nodist)
        || kmod.release.contains(&k_vr_nodist)
        || kmod.release.contains(&kernel.release)
    {
        return true;
    }
    if kmod
        .files
        .iter()
        .any(|f| f.contains(&k_vr) || (!k_vr_nodist.is_empty() && f.contains(&k_vr_nodist)))
    {
        return true;
    }
    kmod.requires.iter().any(|req| {
        let is_kernel_req = matches!(
            req.name.as_str(),
            "kernel" | "kernel-core" | "kernel-uname-r"
        ) || req.name.starts_with("kernel(");
        if !is_kernel_req {
            return false;
        }
        req.name.contains(&k_vr_nodist)
            || req.evr.contains(&k_vr_nodist)
            || (req.flag.as_deref() == Some("EQ")
                && check_evr_match(&kernel.evr(), Some("EQ"), &req.evr))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream_delivery::XmlCap;
    use std::path::PathBuf;

    #[test]
    fn classify_patch_risk_enforces_lean4_high_risk_or_stale_invariant() {
        let low = classify_patch_risk(
            false,
            false,
            false,
            &[],
            false,
            "not_applicable",
            false,
            86_400,
            86_400,
        );
        assert_eq!(low.risk_tier, "low_auto");
        assert!(low.risk_reasons.is_empty());

        let stale = classify_patch_risk(
            false,
            false,
            false,
            &[],
            false,
            "not_applicable",
            false,
            86_401,
            86_400,
        );
        assert_eq!(stale.risk_tier, "high_approval_required");
        assert_eq!(stale.risk_reasons, vec!["stale_scan".to_string()]);

        let cases = [
            (
                classify_patch_risk(
                    true,
                    false,
                    false,
                    &[],
                    false,
                    "not_applicable",
                    false,
                    10,
                    86_400,
                ),
                "reboot_required",
            ),
            (
                classify_patch_risk(
                    false,
                    true,
                    false,
                    &[],
                    false,
                    "not_applicable",
                    false,
                    10,
                    86_400,
                ),
                "kernel_change",
            ),
            (
                classify_patch_risk(
                    false,
                    false,
                    true,
                    &[],
                    false,
                    "not_applicable",
                    false,
                    10,
                    86_400,
                ),
                "core_package",
            ),
            (
                classify_patch_risk(
                    false,
                    false,
                    false,
                    &["sshd.service".into()],
                    false,
                    "not_applicable",
                    false,
                    10,
                    86_400,
                ),
                "service_restart_required",
            ),
            (
                classify_patch_risk(
                    false,
                    false,
                    false,
                    &[],
                    true,
                    "not_applicable",
                    false,
                    10,
                    86_400,
                ),
                "package_removal",
            ),
            (
                classify_patch_risk(
                    false,
                    false,
                    false,
                    &[],
                    false,
                    "incompatible_blocked",
                    false,
                    10,
                    86_400,
                ),
                "gpu_driver_check",
            ),
            (
                classify_patch_risk(
                    false,
                    false,
                    false,
                    &[],
                    false,
                    "compatible",
                    true,
                    10,
                    86_400,
                ),
                "gpu_driver_check",
            ),
        ];
        for (res, expected_reason) in cases {
            assert_eq!(res.risk_tier, "high_approval_required");
            assert!(
                res.risk_reasons.iter().any(|r| r == expected_reason),
                "missing {expected_reason} in {:?}",
                res.risk_reasons
            );
        }
    }

    #[test]
    fn precompiled_kmod_matches_exact_kernel_and_rejects_older_kernel() {
        let target_kernel = MirrorPkg {
            primary_path: PathBuf::new(),
            name: "kernel-core".into(),
            arch: "x86_64".into(),
            epoch: "0".into(),
            version: "5.14.0".into(),
            release: "427.13.1.el9_4".into(),
            sha256: "a".repeat(64),
            size: 10,
            filename: "kernel-core.rpm".into(),
            provides: vec![],
            requires: vec![],
            obsoletes: vec![],
            files: vec![],
        };
        let old_kmod = MirrorPkg {
            primary_path: PathBuf::new(),
            name: "kmod-nvidia-550.54.15-5.14.0-284.11.1".into(),
            arch: "x86_64".into(),
            epoch: "0".into(),
            version: "550.54.15".into(),
            release: "1.el9".into(),
            sha256: "b".repeat(64),
            size: 10,
            filename: "kmod-old.rpm".into(),
            provides: vec![],
            requires: vec![XmlCap {
                name: "kernel".into(),
                flag: Some("GE".into()),
                evr: "0:5.14.0-284.11.1.el9_2".into(),
            }],
            obsoletes: vec![],
            files: vec![],
        };
        assert!(!precompiled_kmod_matches_kernel(&old_kmod, &target_kernel));

        let matching_kmod = MirrorPkg {
            primary_path: PathBuf::new(),
            name: "kmod-nvidia-580.95.05-5.14.0-427.13.1".into(),
            arch: "x86_64".into(),
            epoch: "0".into(),
            version: "580.95.05".into(),
            release: "1.el9".into(),
            sha256: "c".repeat(64),
            size: 10,
            filename: "kmod-new.rpm".into(),
            provides: vec![],
            requires: vec![],
            obsoletes: vec![],
            files: vec![],
        };
        assert!(precompiled_kmod_matches_kernel(
            &matching_kmod,
            &target_kernel
        ));
    }
}
