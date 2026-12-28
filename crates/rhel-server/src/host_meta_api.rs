//! HTTP handlers for separated host hardware/DNF auto-facts profiles,
//! operator metadata editing, and RFC-4180 CSV bulk import/export.

use std::collections::BTreeSet;
use std::net::TcpStream;

use rhel_control::host_meta::{
    export_metadata_csv, summarize_hardware_facts, HostOperatorMeta, UpdateHostOperatorMeta,
};
use serde_json::{json, Value};

use crate::{send_error, send_response, AppState};

fn send_serde_json<T: serde::Serialize>(stream: &mut TcpStream, status: u16, value: &T) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &bytes,
        None,
    );
}

/// Persists optional `hardware_facts` and `dnf_context` included in an enroll request.
pub(super) fn persist_enroll_facts(
    state: &AppState,
    agent_id: &str,
    body: &[u8],
    enrolled_at: u64,
) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    persist_facts_from_value(state, agent_id, &val, enrolled_at);
}

/// Persists `hardware_facts` and `dnf_context` from a snapshot upload JSON object
/// without touching `web_host_operator_meta`.
pub(super) fn persist_facts_from_value(
    state: &AppState,
    agent_id: &str,
    req: &Value,
    collected_at: u64,
) {
    let hw_opt = req.get("hardware_facts").filter(|v| v.is_object());
    let dnf_opt = req
        .get("dnf_context")
        .or_else(|| req.get("dnf"))
        .filter(|v| v.is_object());
    let non_rpm_opt = req.get("non_rpm_inventory").filter(|v| v.is_object());
    let sync_trigger = req
        .get("sync_trigger")
        .and_then(Value::as_str)
        .or_else(|| {
            req.get("meta")
                .and_then(|m| m.get("sync_trigger"))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .trim()
        .to_string();

    if hw_opt.is_none() && dnf_opt.is_none() && non_rpm_opt.is_none() && sync_trigger.is_empty() {
        return;
    }
    let existing = state.host_meta.get_hardware_facts(agent_id);
    let mut hw_val = hw_opt
        .cloned()
        .or_else(|| existing.as_ref().map(|r| r.hardware_facts.clone()))
        .unwrap_or_else(|| json!({}));

    if let Some(obj) = hw_val.as_object_mut() {
        if let Some(nr) = non_rpm_opt {
            obj.insert("non_rpm_inventory".to_string(), nr.clone());
        } else if !obj.contains_key("non_rpm_inventory") {
            if let Some(prev_nr) = existing
                .as_ref()
                .and_then(|r| r.hardware_facts.get("non_rpm_inventory"))
            {
                obj.insert("non_rpm_inventory".to_string(), prev_nr.clone());
            }
        }
        if !sync_trigger.is_empty() {
            obj.insert("last_sync_trigger".to_string(), json!(sync_trigger));
            obj.insert("last_sync_at".to_string(), json!(collected_at));
        } else if !obj.contains_key("last_sync_trigger") {
            if let Some(prev_t) = existing
                .as_ref()
                .and_then(|r| r.hardware_facts.get("last_sync_trigger"))
            {
                obj.insert("last_sync_trigger".to_string(), prev_t.clone());
            }
        }
    }

    let dnf_val = dnf_opt
        .cloned()
        .or_else(|| existing.as_ref().map(|r| r.dnf_context.clone()))
        .unwrap_or_else(|| json!({}));
    let _ = state
        .host_meta
        .save_hardware_facts(agent_id, &hw_val, &dnf_val, collected_at);
}

fn classify_agent_liveness(last_seen: u64, now: u64) -> (&'static str, u64) {
    if last_seen == 0 {
        return ("offline", u64::MAX);
    }
    let ago = now.saturating_sub(last_seen);
    if ago <= 120 {
        ("online", ago)
    } else if ago <= 600 {
        ("degraded", ago)
    } else {
        ("offline", ago)
    }
}

fn detect_os_family(os_name: &str, os_version: &str) -> String {
    let lower = os_name.to_ascii_lowercase();
    let major = os_version.trim().split('.').next().unwrap_or("");
    if lower.contains("ubuntu") {
        return format!("ubuntu{major}");
    }
    if lower.contains("debian") {
        return format!("debian{major}");
    }
    if lower.contains("alpine") {
        return format!("alpine{major}");
    }
    if !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit()) {
        format!("el{major}")
    } else {
        "el9".to_string()
    }
}

/// Lists all enrolled agents enriched with `hardware_summary`, `operator_meta`,
/// `pinned_repos`, liveness (`online`/`degraded`/`offline`), and agent worker binary status.
pub(super) fn handle_list_agents(stream: &mut TcpStream, state: &AppState) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let agents = state.auth.list_agents();
    let hw_summaries = state.host_meta.list_hardware_summaries();
    let op_metas = state.host_meta.list_operator_meta();
    let pinned_map = state.node_ops.list_all_pinned_repos();
    let bin_status_map = state.node_ops.list_all_agent_binary_status();
    let artifacts = crate::bootstrap::list_agent_artifacts(state);
    let artifact_by_arch: std::collections::HashMap<String, crate::bootstrap::AgentArtifactInfo> =
        artifacts.into_iter().map(|a| (a.arch.clone(), a)).collect();

    let mut out = Vec::with_capacity(agents.len());
    for agt in agents {
        let mut obj: Value = serde_json::from_str(&agt.to_json().to_json_string())
            .unwrap_or_else(|_| json!({ "agent_id": agt.agent_id }));
        let hw_sum = hw_summaries.get(&agt.agent_id).cloned().unwrap_or_default();
        let op_meta = op_metas
            .get(&agt.agent_id)
            .cloned()
            .unwrap_or_else(|| HostOperatorMeta::empty_for(&agt.agent_id));
        let pinned_repos = pinned_map.get(&agt.agent_id).cloned().unwrap_or_default();
        let bin_st = bin_status_map.get(&agt.agent_id);
        let norm_arch = match agt.arch.trim() {
            "aarch64" | "arm64" => "aarch64",
            _ => "x86_64",
        };
        let latest_art = artifact_by_arch.get(norm_arch);
        let cur_sha = bin_st.map(|b| b.binary_sha256.as_str()).unwrap_or("");
        let cur_ver = bin_st.map(|b| b.scanner_version.as_str()).unwrap_or("");
        let latest_sha = latest_art.map(|a| a.sha256.as_str()).unwrap_or("");
        let latest_ver = latest_art.map(|a| a.version.as_str()).unwrap_or("");
        let update_available =
            !latest_sha.is_empty() && !cur_sha.is_empty() && cur_sha != latest_sha;
        let binary_state = if latest_sha.is_empty() {
            "no_artifact"
        } else if cur_sha.is_empty() {
            "unknown"
        } else if cur_sha == latest_sha {
            "up_to_date"
        } else {
            "outdated"
        };
        let hw_rec = state.host_meta.get_hardware_facts(&agt.agent_id);
        let non_rpm_count = hw_rec
            .as_ref()
            .and_then(|r| r.hardware_facts.get("non_rpm_inventory"))
            .and_then(|nr| nr.get("total_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let non_rpm_scanned_at = hw_rec
            .as_ref()
            .and_then(|r| r.hardware_facts.get("non_rpm_inventory"))
            .and_then(|nr| nr.get("scanned_at"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let dmesg_errors = hw_rec
            .as_ref()
            .and_then(|r| r.hardware_facts.get("dmesg"))
            .and_then(|d| d.get("error_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let login_accounts_count = hw_rec
            .as_ref()
            .and_then(|r| r.hardware_facts.get("accounts"))
            .and_then(|a| a.get("login_accounts_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let last_sync_trigger = hw_rec
            .as_ref()
            .and_then(|r| r.hardware_facts.get("last_sync_trigger"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "hardware_summary".to_string(),
                serde_json::to_value(&hw_sum).unwrap_or_else(|_| json!({})),
            );
            map.insert(
                "operator_meta".to_string(),
                serde_json::to_value(&op_meta).unwrap_or_else(|_| json!({})),
            );
            map.insert(
                "pinned_repos".to_string(),
                serde_json::to_value(&pinned_repos).unwrap_or_else(|_| json!([])),
            );
            map.insert("agent_version".to_string(), json!(cur_ver));
            map.insert("agent_binary_sha256".to_string(), json!(cur_sha));
            map.insert("latest_agent_version".to_string(), json!(latest_ver));
            map.insert("latest_agent_sha256".to_string(), json!(latest_sha));
            map.insert(
                "agent_update_available".to_string(),
                json!(update_available),
            );
            map.insert("agent_binary_state".to_string(), json!(binary_state));
            map.insert("non_rpm_count".to_string(), json!(non_rpm_count));
            map.insert("non_rpm_scanned_at".to_string(), json!(non_rpm_scanned_at));
            map.insert("dmesg_error_count".to_string(), json!(dmesg_errors));
            map.insert(
                "login_accounts_count".to_string(),
                json!(login_accounts_count),
            );
            let (liveness, last_seen_ago_secs) = classify_agent_liveness(agt.last_seen, now);
            let os_family = detect_os_family(&agt.os_name, &agt.os_version);
            map.insert("liveness".to_string(), json!(liveness));
            map.insert(
                "last_seen_ago_secs".to_string(),
                if last_seen_ago_secs == u64::MAX {
                    Value::Null
                } else {
                    json!(last_seen_ago_secs)
                },
            );
            map.insert("os_family".to_string(), json!(os_family));
            map.insert("last_sync_trigger".to_string(), json!(last_sync_trigger));
        }
        out.push(obj);
    }
    send_serde_json(stream, 200, &out);
}

/// `GET /api/v1/agents/:id/profile` — returns unified view with clearly separated
/// `{ agent, hardware_facts, hardware_summary, dnf_context, operator_meta }`.
pub(super) fn handle_get_profile(stream: &mut TcpStream, agent_id: &str, state: &AppState) {
    let Some(agent) = state.auth.get_agent(agent_id) else {
        send_error(stream, 404, "agent not found");
        return;
    };

    let agent_val: Value = serde_json::from_str(&agent.to_json().to_json_string())
        .unwrap_or_else(|_| json!({ "agent_id": agent.agent_id }));
    let op_meta = state.host_meta.get_operator_meta(agent_id);

    let (hardware_facts, hardware_summary, dnf_context, collected_at, updated_at) =
        if let Some(hw_rec) = state.host_meta.get_hardware_facts(agent_id) {
            (
                hw_rec.hardware_facts,
                hw_rec.hardware_summary,
                hw_rec.dnf_context,
                hw_rec.collected_at,
                hw_rec.updated_at,
            )
        } else if let Some(snap) = state.snapshots.latest_for_agent(agent_id) {
            let hw = snap
                .payload
                .get("hardware_facts")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let dnf = snap
                .payload
                .get("dnf_context")
                .or_else(|| snap.payload.get("dnf"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let sum = summarize_hardware_facts(&hw);
            (hw, sum, dnf, snap.scanned_at, snap.created_at)
        } else {
            (json!({}), Default::default(), json!({}), 0, 0)
        };

    let latest_snap = state.snapshots.latest_for_agent(agent_id);
    let latest_proc = latest_snap
        .as_ref()
        .and_then(|s| s.payload.get("proc"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let non_rpm_inventory = hardware_facts
        .get("non_rpm_inventory")
        .cloned()
        .or_else(|| {
            latest_snap
                .as_ref()
                .and_then(|s| s.payload.get("non_rpm_inventory"))
                .cloned()
        })
        .unwrap_or_else(|| json!({}));
    let last_sync_trigger = hardware_facts
        .get("last_sync_trigger")
        .and_then(Value::as_str)
        .or_else(|| {
            latest_snap
                .as_ref()
                .and_then(|s| s.payload.get("sync_trigger"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");

    send_serde_json(
        stream,
        200,
        &json!({
            "agent": agent_val,
            "hardware_facts": hardware_facts,
            "hardware_summary": hardware_summary,
            "dnf_context": dnf_context,
            "latest_proc": latest_proc,
            "non_rpm_inventory": non_rpm_inventory,
            "last_sync_trigger": last_sync_trigger,
            "facts_collected_at": collected_at,
            "facts_updated_at": updated_at,
            "operator_meta": op_meta,
        }),
    );
}

/// `GET /api/v1/agents/:id/metadata`
pub(super) fn handle_get_metadata(stream: &mut TcpStream, agent_id: &str, state: &AppState) {
    if state.auth.get_agent(agent_id).is_none() {
        send_error(stream, 404, "agent not found");
        return;
    }
    let meta = state.host_meta.get_operator_meta(agent_id);
    send_serde_json(stream, 200, &meta);
}

/// `PUT|POST /api/v1/agents/:id/metadata`
pub(super) fn handle_put_metadata(
    stream: &mut TcpStream,
    agent_id: &str,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let Some(agent) = state.auth.get_agent(agent_id) else {
        send_error(stream, 404, "agent not found");
        return;
    };
    let update: UpdateHostOperatorMeta = match serde_json::from_slice(body) {
        Ok(u) => u,
        Err(e) => {
            send_error(stream, 400, &format!("invalid metadata json: {e}"));
            return;
        }
    };
    match state.host_meta.upsert_operator_meta(
        &state.audit,
        agent_id,
        &agent.hostname,
        admin_actor,
        update,
    ) {
        Ok(meta) => send_serde_json(
            stream,
            200,
            &json!({
                "ok": true,
                "agent_id": meta.agent_id,
                "owners": meta.owners,
                "description": meta.description,
                "tags": meta.tags,
                "host_group": meta.host_group,
                "criticality": meta.criticality,
                "maintenance_window": meta.maintenance_window,
                "location": meta.location,
                "notes": meta.notes,
                "updated_by": meta.updated_by,
                "updated_at": meta.updated_at,
                "operator_meta": meta,
            }),
        ),
        Err(e) => send_error(stream, 400, &e),
    }
}

/// `GET /api/v1/hosts/metadata/export.csv`
pub(super) fn handle_export_csv(stream: &mut TcpStream, state: &AppState) {
    let agents = state.auth.list_agents();
    let op_metas = state.host_meta.list_operator_meta();
    let hw_summaries = state.host_meta.list_hardware_summaries();
    let csv = export_metadata_csv(&agents, &op_metas, &hw_summaries);
    send_response(
        stream,
        200,
        "text/csv; charset=utf-8",
        csv.as_bytes(),
        Some("attachment; filename=\"hosts-metadata.csv\""),
    );
}

/// `POST /api/v1/hosts/metadata/import.csv`
pub(super) fn handle_import_csv(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let Ok(csv_text) = std::str::from_utf8(body) else {
        send_error(stream, 400, "CSV payload must be valid UTF-8");
        return;
    };
    let known_agents: BTreeSet<String> = state
        .auth
        .list_agents()
        .into_iter()
        .map(|a| a.agent_id)
        .collect();
    match state
        .host_meta
        .import_csv(&state.audit, admin_actor, csv_text, &known_agents)
    {
        Ok(res) => send_serde_json(stream, 200, &res),
        Err(e) => send_error(stream, 400, &e),
    }
}
