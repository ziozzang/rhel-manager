//! HTTP handlers for:
//! 1. Remote repository -> local mirror incremental synchronization (`rhel-mirror`)
//! 2. Immutable mirror snapshots (`<mirror_root>/snapshots/*.json`)
//! 3. Base & Incremental (delta) packed `.zip` export (signed with server Ed25519 key)
//! 4. Verified atomic `.zip` pack import (both direct file upload and local/USB path)

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_mirror::pack::{
    build_live_snapshot_manifest_cancellable, cleanup_stale_part_files,
    compute_snapshot_reclaimable_bytes, create_snapshot_with_progress_cancellable,
    delete_export_pack_in, delete_local_mirror_repo, delete_snapshot,
    deploy_snapshot_with_progress_cancellable, diff_against_live, diff_against_live_detailed,
    diff_manifests, diff_snapshots, diff_snapshots_detailed,
    export_pack_zip_with_progress_cancellable, exports_dir, get_active_deployed_snapshot,
    import_pack_zip_with_progress_cancellable, imports_dir, is_cancelled_err, list_export_packs,
    list_import_history, list_local_mirror_repos, list_snapshot_pins, list_snapshots,
    load_snapshot, prune_snapshots_retention, resolve_pack_file, save_snapshot_manifest,
    set_snapshot_pin, snapshot_options_from_base, validate_safe_id, ImportOptions, PackProgress,
    PackSignature, SnapshotOptions,
};
use rhel_mirror::secdb_pack::{
    create_secdb_snapshot, delete_secdb_snapshot, export_release_pack_zip, export_secdb_pack_zip,
    import_release_pack_zip, import_secdb_pack_zip, inspect_pack_artifact_type,
    list_secdb_snapshots, load_secdb_snapshot, materialize_secdb_snapshot_for_deploy,
    secdb_snapshot_zst_path, ARTIFACT_TYPE_RELEASE, ARTIFACT_TYPE_SECDB,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{send_error, send_response, AppState};

#[derive(Debug, Clone, Serialize, Default)]
struct MirrorSyncState {
    running: bool,
    group: String,
    dry_run: bool,
    started_at: u64,
    finished_at: u64,
    last_exit_code: Option<i32>,
    last_error: String,
    log_path: String,
}

fn sync_state() -> &'static Mutex<MirrorSyncState> {
    static STATE: OnceLock<Mutex<MirrorSyncState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(MirrorSyncState::default()))
}

#[derive(Debug, Clone, Serialize)]
struct PackJobRecord {
    job_id: String,
    kind: String,
    status: String, // "running" | "done" | "failed" | "cancelled"
    stage: String,
    message: String,
    current_item: String,
    done_items: usize,
    total_items: usize,
    done_bytes: u64,
    total_bytes: u64,
    percent: u8,
    started_at: u64,
    finished_at: u64,
    elapsed_secs: u64,
    cancel_requested: bool,
    result: Option<Value>,
    error: Option<String>,
}

fn pack_jobs() -> &'static Mutex<BTreeMap<String, PackJobRecord>> {
    static JOBS: OnceLock<Mutex<BTreeMap<String, PackJobRecord>>> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn pack_job_cancels() -> &'static Mutex<BTreeMap<String, Arc<AtomicBool>>> {
    static CANCELS: OnceLock<Mutex<BTreeMap<String, Arc<AtomicBool>>>> = OnceLock::new();
    CANCELS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn job_cancel_flag(job_id: &str) -> Option<Arc<AtomicBool>> {
    pack_job_cancels()
        .lock()
        .ok()
        .and_then(|m| m.get(job_id).cloned())
}

fn next_pack_job_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("mjob-{}-{n:04}", unix_now())
}

fn is_async_query(query: &BTreeMap<String, String>) -> bool {
    query
        .get("async")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn start_pack_job(kind: &str, stage: &str, message: &str) -> String {
    let id = next_pack_job_id();
    let now = unix_now();
    let rec = PackJobRecord {
        job_id: id.clone(),
        kind: kind.to_string(),
        status: "running".to_string(),
        stage: stage.to_string(),
        message: message.to_string(),
        current_item: String::new(),
        done_items: 0,
        total_items: 0,
        done_bytes: 0,
        total_bytes: 0,
        percent: 2,
        started_at: now,
        finished_at: 0,
        elapsed_secs: 0,
        cancel_requested: false,
        result: None,
        error: None,
    };
    if let Ok(mut map) = pack_jobs().lock() {
        while map.len() >= 32 {
            if let Some(oldest) = map.keys().next().cloned() {
                map.remove(&oldest);
                if let Ok(mut cm) = pack_job_cancels().lock() {
                    cm.remove(&oldest);
                }
            } else {
                break;
            }
        }
        map.insert(id.clone(), rec);
    }
    if let Ok(mut cm) = pack_job_cancels().lock() {
        cm.insert(id.clone(), Arc::new(AtomicBool::new(false)));
    }
    id
}

fn update_pack_job_progress(job_id: &str, p: &PackProgress, message: Option<&str>) {
    if let Ok(mut map) = pack_jobs().lock() {
        if let Some(rec) = map.get_mut(job_id) {
            rec.stage = p.stage.clone();
            rec.current_item = p.current_item.clone();
            rec.done_items = p.done_items;
            rec.total_items = p.total_items;
            rec.done_bytes = p.done_bytes;
            rec.total_bytes = p.total_bytes;
            rec.percent = p.percent.min(99);
            rec.elapsed_secs = unix_now().saturating_sub(rec.started_at);
            if let Some(m) = message {
                rec.message = m.to_string();
            }
        }
    }
}

fn update_pack_job_stage(job_id: &str, stage: &str, message: &str, percent: u8) {
    if let Ok(mut map) = pack_jobs().lock() {
        if let Some(rec) = map.get_mut(job_id) {
            rec.stage = stage.to_string();
            rec.message = message.to_string();
            rec.percent = percent.min(99);
            rec.elapsed_secs = unix_now().saturating_sub(rec.started_at);
        }
    }
}

fn finish_pack_job(job_id: &str, result: Value, message: &str) {
    if let Ok(mut map) = pack_jobs().lock() {
        if let Some(rec) = map.get_mut(job_id) {
            let now = unix_now();
            rec.status = "done".to_string();
            rec.stage = "done".to_string();
            rec.message = message.to_string();
            rec.percent = 100;
            rec.finished_at = now;
            rec.elapsed_secs = now.saturating_sub(rec.started_at);
            rec.result = Some(result);
        }
    }
}

fn fail_pack_job(job_id: &str, err: String) {
    if let Ok(mut map) = pack_jobs().lock() {
        if let Some(rec) = map.get_mut(job_id) {
            let now = unix_now();
            if is_cancelled_err(&err) {
                rec.status = "cancelled".to_string();
                rec.stage = "cancelled".to_string();
                rec.message = "사용자 요청으로 작업이 취소되었습니다.".to_string();
                rec.error = Some("사용자 요청으로 작업이 취소되었습니다.".to_string());
            } else {
                rec.status = "failed".to_string();
                rec.stage = "failed".to_string();
                rec.message = err.clone();
                rec.error = Some(err);
            }
            rec.finished_at = now;
            rec.elapsed_secs = now.saturating_sub(rec.started_at);
        }
    }
}

fn count_enabled_items_in_config(cfg_path: &Path) -> usize {
    let Ok(raw) = fs::read(cfg_path) else {
        return 0;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        return 0;
    };
    let mut n = 0usize;
    for key in ["repos", "feeds", "runtimes"] {
        if let Some(arr) = v.get(key).and_then(Value::as_array) {
            for item in arr {
                let enabled = item.get("enabled").and_then(Value::as_bool).unwrap_or(true);
                if enabled {
                    n += 1;
                }
            }
        }
    }
    n
}

fn compute_sync_progress(st: &MirrorSyncState, cfg_dir: Option<&Path>) -> Value {
    let groups: Vec<&str> = match st.group.as_str() {
        "" | "all" => vec!["security-feeds", "runtimes", "public", "subscription"],
        other => vec![other],
    };
    let mut group_totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut grand_total = 0usize;
    if let Some(cd) = cfg_dir {
        for g in &groups {
            let cnt = count_enabled_items_in_config(&cd.join(format!("mirror-rhel9-{g}.json")));
            group_totals.insert((*g).to_string(), cnt);
            grand_total += cnt;
        }
    }

    let mut current_group = groups.first().copied().unwrap_or("").to_string();
    let mut completed_groups = 0usize;
    let mut group_done: BTreeMap<String, usize> = BTreeMap::new();
    let mut current_repo = String::new();
    let mut cur_status = String::new();
    let mut dl_files = 0usize;
    let mut dl_bytes = 0u64;
    let mut group_dl_files: BTreeMap<String, usize> = BTreeMap::new();
    let mut group_dl_bytes: BTreeMap<String, u64> = BTreeMap::new();

    if !st.log_path.is_empty() {
        if let Ok(raw) = fs::read_to_string(&st.log_path) {
            for line in raw.lines() {
                if let Some(idx) = line.find("--- syncing ") {
                    let rest = &line[idx + 12..];
                    if let Some(g) = rest.split_whitespace().next() {
                        current_group = g.to_string();
                    }
                } else if line.contains(" OK ---") || line.contains(" FAILED (") {
                    completed_groups += 1;
                    if let Some(&tot) = group_totals.get(&current_group) {
                        group_done.insert(current_group.clone(), tot);
                    }
                } else if let Some(pos) = line.find("[PROGRESS] ") {
                    let jstr = &line[pos + 11..];
                    if let Ok(v) = serde_json::from_str::<Value>(jstr) {
                        let d = v.get("done").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let t = v.get("total").and_then(Value::as_u64).unwrap_or(0) as usize;
                        if t > 0 {
                            let prev = group_totals.insert(current_group.clone(), t).unwrap_or(0);
                            grand_total = grand_total.saturating_sub(prev) + t;
                        }
                        group_done.insert(current_group.clone(), d);
                        if let Some(c) = v.get("current").and_then(Value::as_str) {
                            current_repo = c.to_string();
                        }
                        if let Some(s) = v.get("status").and_then(Value::as_str) {
                            cur_status = s.to_string();
                        }
                        let gf = v.get("downloaded_files").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let gb = v.get("downloaded_bytes").and_then(Value::as_u64).unwrap_or(0);
                        group_dl_files.insert(current_group.clone(), gf);
                        group_dl_bytes.insert(current_group.clone(), gb);
                    }
                }
            }
        }
    }

    let completed_items: usize = group_done.values().sum();
    for v in group_dl_files.values() {
        dl_files += *v;
    }
    for v in group_dl_bytes.values() {
        dl_bytes = dl_bytes.saturating_add(*v);
    }

    let now = unix_now();
    let elapsed_secs = if st.started_at > 0 {
        let end = if st.running { now } else { st.finished_at.max(st.started_at) };
        end.saturating_sub(st.started_at)
    } else {
        0
    };

    let percent: u8 = if !st.running && st.finished_at > 0 && st.last_exit_code == Some(0) {
        100
    } else if let Some(v) = (completed_items * 100).checked_div(grand_total) {
        let raw = v.min(99) as u8;
        if st.running && raw == 0 { 2 } else { raw }
    } else if let Some(v) = (completed_groups * 100).checked_div(groups.len()) {
        let raw = v.min(99) as u8;
        if st.running && raw == 0 { 2 } else { raw }
    } else {
        0
    };

    json!({
        "running": st.running,
        "current_group": current_group,
        "current_repo": current_repo,
        "current_status": cur_status,
        "completed_groups": completed_groups.min(groups.len()),
        "total_groups": groups.len(),
        "completed_items": completed_items.min(grand_total.max(completed_items)),
        "total_items": grand_total,
        "downloaded_files": dl_files,
        "downloaded_bytes": dl_bytes,
        "elapsed_secs": elapsed_secs,
        "percent": percent,
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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

fn find_mirror_binary(state: &AppState) -> Option<PathBuf> {
    for dir in crate::bootstrap::candidate_bin_dirs(state) {
        let cand = dir.join("rhel-mirror");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let cand = dir.join("rhel-mirror");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let fallback = PathBuf::from("/usr/local/bin/rhel-mirror");
    if fallback.is_file() {
        return Some(fallback);
    }
    None
}

fn has_mirror_configs(dir: &Path) -> bool {
    dir.join("mirror-rhel9-security-feeds.json").is_file()
        || dir.join("mirror-rhel9-public.json").is_file()
        || dir.join("mirror-rhel9-subscription.json").is_file()
        || dir.join("mirror-rhel9-runtimes.json").is_file()
}

fn find_mirror_config_dir() -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("RHEL_MIRROR_CFG_DIR") {
        let p = PathBuf::from(env_dir);
        if has_mirror_configs(&p) {
            return Some(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    [
        PathBuf::from("data/config"),
        PathBuf::from("/data/scratch/rhel-manager/data/config"),
    ]
    .into_iter()
    .find(|cand| has_mirror_configs(cand))
    .map(|p| fs::canonicalize(&p).unwrap_or(p))
}

fn find_sync_script() -> Option<PathBuf> {
    [
        PathBuf::from("scripts/ops/mirror-sync-all.sh"),
        PathBuf::from("/data/scratch/rhel-manager/scripts/ops/mirror-sync-all.sh"),
    ]
    .into_iter()
    .find(|cand| cand.is_file())
}

fn tail_lines(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let all: Vec<&str> = raw.lines().collect();
    let start = all.len().saturating_sub(max_lines);
    all[start..].iter().map(|s| (*s).to_string()).collect()
}

pub(super) fn handle_mirror_ops_route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    let trimmed = path
        .trim_start_matches("/api/v1/mirror-ops/")
        .trim_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    match (method, parts.as_slice()) {
        ("GET", ["sync", "status"]) => handle_sync_status(stream, state),
        ("POST", ["sync", "run"]) => handle_sync_run(stream, body, admin_actor, state),
        ("GET", ["jobs"]) => handle_list_pack_jobs(stream),
        ("GET", ["jobs", job_id]) => handle_get_pack_job(stream, job_id),
        ("POST", ["jobs", job_id, "cancel"]) => {
            handle_cancel_pack_job(stream, job_id, admin_actor, state)
        }
        ("GET", ["snapshots"]) => handle_list_snapshots(stream, state),
        ("POST", ["snapshots"]) => handle_create_snapshot(stream, query, body, admin_actor, state),
        ("POST", ["snapshots", "pin"]) => handle_pin_snapshot(stream, body, admin_actor, state),
        ("POST", ["snapshots", "prune"]) => {
            handle_prune_snapshots(stream, body, admin_actor, state)
        }
        ("GET", ["snapshots", snap_id]) => handle_get_snapshot_detail(stream, snap_id, state),
        ("POST", ["snapshots", snap_id, "deploy"]) => {
            handle_deploy_snapshot(stream, query, body, snap_id, admin_actor, state)
        }
        ("DELETE", ["snapshots", snap_id]) => {
            handle_delete_snapshot(stream, query, snap_id, admin_actor, state)
        }
        ("POST", ["diff"]) => handle_diff_snapshots(stream, body, state),
        ("POST", ["export"]) => handle_export_pack(stream, query, body, admin_actor, state),
        ("GET", ["secdb", "snapshots"]) => handle_list_secdb_snapshots(stream, state),
        ("POST", ["secdb", "snapshots"]) => {
            handle_create_secdb_snapshot(stream, query, body, admin_actor, state)
        }
        ("POST", ["secdb", "snapshots", snap_id, "deploy"]) => {
            handle_deploy_secdb_snapshot(stream, snap_id, admin_actor, state)
        }
        ("DELETE", ["secdb", "snapshots", snap_id]) => {
            handle_delete_secdb_snapshot(stream, snap_id, admin_actor, state)
        }
        ("POST", ["secdb", "export"]) => {
            handle_export_secdb_pack(stream, query, body, admin_actor, state)
        }
        ("POST", ["release", "export"]) => {
            handle_export_release_pack(stream, query, body, admin_actor, state)
        }
        ("GET", ["local-repos"]) => handle_list_local_mirror_repos(stream, state),
        ("POST", ["local-repos", "gc"]) => handle_gc_local_mirror_pool(stream, admin_actor, state),
        ("DELETE", ["local-repos", repo_id]) => {
            handle_delete_local_mirror_repo(stream, repo_id, admin_actor, state)
        }
        ("POST", ["db", "compact"]) => handle_compact_db(stream, admin_actor, state),
        ("GET", ["backup", "state"]) => handle_backup_state(stream, admin_actor, state),
        ("GET", ["exports"]) => handle_list_exports(stream, state),
        ("POST", ["exports", "cleanup-parts"]) => {
            handle_cleanup_part_files(stream, admin_actor, state)
        }
        ("GET", ["exports", filename]) => handle_download_export(stream, query, filename, state),
        ("POST", ["exports", filename, "apply"]) => {
            handle_apply_export_pack(stream, query, body, filename, admin_actor, state)
        }
        ("DELETE", ["exports", filename]) => {
            handle_delete_export(stream, query, filename, admin_actor, state)
        }
        ("POST", ["import"]) => handle_import_upload(stream, query, body, admin_actor, state),
        ("POST", ["import-path"]) => handle_import_path(stream, query, body, admin_actor, state),
        _ => send_error(stream, 404, "unknown mirror-ops endpoint"),
    }
}

fn handle_list_pack_jobs(stream: &mut TcpStream) {
    let mut jobs: Vec<PackJobRecord> = pack_jobs()
        .lock()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    let now = unix_now();
    for j in &mut jobs {
        if j.status == "running" {
            j.elapsed_secs = now.saturating_sub(j.started_at);
        }
    }
    jobs.sort_by_key(|a| std::cmp::Reverse(a.started_at));
    send_serde_json(stream, 200, &json!({ "jobs": jobs }));
}

fn handle_get_pack_job(stream: &mut TcpStream, job_id: &str) {
    let found = pack_jobs()
        .lock()
        .ok()
        .and_then(|m| m.get(job_id).cloned());
    let Some(mut job) = found else {
        send_error(stream, 404, "pack job not found");
        return;
    };
    if job.status == "running" {
        job.elapsed_secs = unix_now().saturating_sub(job.started_at);
    }
    send_serde_json(stream, 200, &job);
}

fn handle_cancel_pack_job(
    stream: &mut TcpStream,
    job_id: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let Some(flag) = job_cancel_flag(job_id) else {
        send_error(stream, 404, "pack job not found");
        return;
    };
    let mut was_running = false;
    if let Ok(mut map) = pack_jobs().lock() {
        if let Some(rec) = map.get_mut(job_id) {
            if rec.status == "running" {
                was_running = true;
                rec.cancel_requested = true;
                rec.message = "취소 요청됨 — 진행 중인 항목 마무리 후 중단 중...".to_string();
                flag.store(true, Ordering::SeqCst);
            }
        }
    }
    if !was_running {
        send_error(stream, 409, "job is no longer running");
        return;
    }
    state.audit.record(
        admin_actor,
        "mirror_ops.job.cancel",
        job_id,
        "ok",
        "cancel requested by operator",
    );
    send_serde_json(
        stream,
        200,
        &json!({ "ok": true, "job_id": job_id, "cancel_requested": true }),
    );
}

fn handle_prune_snapshots(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    #[derive(Deserialize)]
    struct PruneReq {
        #[serde(default = "default_keep_latest")]
        keep_latest: usize,
        #[serde(default = "default_true_prune")]
        run_gc: bool,
    }
    fn default_keep_latest() -> usize {
        5
    }
    fn default_true_prune() -> bool {
        true
    }
    let req: PruneReq = if body.is_empty() {
        PruneReq {
            keep_latest: 5,
            run_gc: true,
        }
    } else {
        serde_json::from_slice(body).unwrap_or(PruneReq {
            keep_latest: 5,
            run_gc: true,
        })
    };
    let mirror_root = state.stream_gateway.mirror_root();
    match prune_snapshots_retention(mirror_root, req.keep_latest, req.run_gc) {
        Ok(rep) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.snapshot.prune",
                "retention",
                "ok",
                &format!(
                    "keep={} deleted={} gc_blobs={}",
                    rep.keep_latest,
                    rep.deleted_snapshots.len(),
                    rep.gc_removed_blobs
                ),
            );
            send_serde_json(stream, 200, &rep);
        }
        Err(e) => send_error(stream, 400, &format!("prune snapshots failed: {e:#}")),
    }
}

fn handle_cleanup_part_files(stream: &mut TcpStream, admin_actor: &str, state: &AppState) {
    let export_running = pack_jobs()
        .lock()
        .map(|m| {
            m.values()
                .any(|j| j.status == "running" && (j.kind == "repo_export" || j.kind == "secdb_export"))
        })
        .unwrap_or(false);
    let min_age = if export_running { 3600 } else { 0 };
    let mirror_root = state.stream_gateway.mirror_root();
    match cleanup_stale_part_files(mirror_root, min_age) {
        Ok((removed, freed_bytes)) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.exports.cleanup_parts",
                "parts",
                "ok",
                &format!("removed={} freed_bytes={freed_bytes}", removed.len()),
            );
            send_serde_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "removed": removed,
                    "freed_bytes": freed_bytes,
                }),
            );
        }
        Err(e) => send_error(stream, 500, &format!("cleanup .part files failed: {e:#}")),
    }
}

fn handle_list_exports(stream: &mut TcpStream, state: &AppState) {
    let mirror_root = state.stream_gateway.mirror_root();
    let exports = list_export_packs(mirror_root);
    let total_bytes: u64 = exports
        .iter()
        .map(|e| e.get("size_bytes").and_then(Value::as_u64).unwrap_or(0))
        .sum();
    send_serde_json(
        stream,
        200,
        &json!({
            "imports_dir": imports_dir(mirror_root).display().to_string(),
            "exports_dir": exports_dir(mirror_root).display().to_string(),
            "count": exports.len(),
            "total_bytes": total_bytes,
            "exports": exports,
        }),
    );
}

fn handle_delete_export(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    filename: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let mirror_root = state.stream_gateway.mirror_root();
    let source = query.get("source").map(String::as_str);
    match delete_export_pack_in(mirror_root, source, filename) {
        Ok(Some(freed_bytes)) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.export.delete",
                filename,
                "ok",
                &format!("source={:?} freed_bytes={freed_bytes}", source),
            );
            send_serde_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "deleted": filename,
                    "freed_bytes": freed_bytes,
                }),
            );
        }
        Ok(None) => send_error(stream, 404, "export/import pack not found"),
        Err(e) => send_error(stream, 400, &format!("delete pack failed: {e:#}")),
    }
}

fn handle_get_snapshot_detail(stream: &mut TcpStream, snap_id: &str, state: &AppState) {
    let mirror_root = state.stream_gateway.mirror_root();
    match load_snapshot(mirror_root, snap_id) {
        Ok(snap) => send_serde_json(stream, 200, &snap),
        Err(e) => send_error(stream, 404, &format!("snapshot not found: {e:#}")),
    }
}

fn handle_deploy_snapshot(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    snap_id: &str,
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    #[derive(Deserialize)]
    struct DeployReq {
        #[serde(default = "default_true_deploy")]
        prune_removed: bool,
    }
    fn default_true_deploy() -> bool {
        true
    }
    let req: DeployReq = if body.is_empty() {
        DeployReq {
            prune_removed: true,
        }
    } else {
        serde_json::from_slice(body).unwrap_or(DeployReq {
            prune_removed: true,
        })
    };
    let clean_id = match validate_safe_id(snap_id) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("{e:#}"));
            return;
        }
    };
    let prune_removed = req.prune_removed;
    let sid_for_msg = clean_id.clone();

    let execute = move |st: &AppState, actor: &str, jid: Option<&str>| -> Result<Value, String> {
        let mirror_root = st.stream_gateway.mirror_root();
        let cb = jid.map(|id| {
            let id_owned = id.to_string();
            move |p: PackProgress| {
                let msg = format!(
                    "스냅샷 배포(롤백) 중 ({}/{}) · {}",
                    p.done_items, p.total_items, p.current_item
                );
                update_pack_job_progress(&id_owned, &p, Some(&msg));
            }
        });
        let cb_ref: Option<&dyn Fn(PackProgress)> = cb.as_ref().map(|f| f as &dyn Fn(PackProgress));

        let cancel_flag = jid.and_then(job_cancel_flag);
        let rep = deploy_snapshot_with_progress_cancellable(
            mirror_root,
            &clean_id,
            prune_removed,
            cb_ref,
            cancel_flag.as_deref(),
        )
        .map_err(|e| format!("deploy snapshot failed: {e:#}"))?;
        let _ = st
            .trust_pki
            .sync_mirror_gpg_keys(mirror_root, actor, false);
        let _ = st.reload_repos(None, None);
        st.audit.record(
            actor,
            "mirror_ops.snapshot.deploy",
            &rep.snapshot_id,
            "ok",
            &format!(
                "repos={} rpms_linked={} pruned={} sha256={}",
                rep.repos_deployed.len(),
                rep.rpms_linked,
                rep.removed_files_pruned,
                &rep.canonical_state_sha256[..16.min(rep.canonical_state_sha256.len())]
            ),
        );
        Ok(serde_json::to_value(&rep).unwrap_or_else(|_| json!({})))
    };

    if is_async_query(query) {
        let job_id = start_pack_job(
            "repo_deploy",
            "deploying_repos",
            &format!("리포 스냅샷 [{sid_for_msg}] 배포(롤백) 시작..."),
        );
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        thread::spawn(move || match execute(&st, &actor, Some(&jid)) {
            Ok(val) => finish_pack_job(
                &jid,
                val,
                &format!("스냅샷 [{sid_for_msg}] 배포(롤백) 및 SHA-256 동일성 검증 완료"),
            ),
            Err(e) => fail_pack_job(&jid, e),
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    match execute(state, admin_actor, None) {
        Ok(val) => send_serde_json(stream, 200, &val),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn handle_deploy_secdb_snapshot(
    stream: &mut TcpStream,
    snap_id: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let mirror_root = state.stream_gateway.mirror_root();
    let (snap, zst_path, zst_dig) = match materialize_secdb_snapshot_for_deploy(mirror_root, snap_id)
    {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 404, &format!("Sec-DB snapshot load failed: {e:#}"));
            return;
        }
    };
    let mut new_matcher = match rhel_secdb::Matcher::load_from_file(&zst_path) {
        Ok(m) => m,
        Err(e) => {
            send_error(stream, 500, &format!("load Sec-DB snapshot failed: {e}"));
            return;
        }
    };
    let intel = state.matcher.read().unwrap().threat_intel().clone();
    new_matcher.set_threat_intel(intel);
    let ver = new_matcher.version.clone();
    let advisories = new_matcher.advisory_count;
    *state.matcher.write().unwrap() = new_matcher;
    *state.secdb_path.write().unwrap() = zst_path.display().to_string();
    *state.secdb_sha256.write().unwrap() = zst_dig.sha256;

    let rescan = crate::vuln_review_api::reanalyze_all_inventories(
        state,
        admin_actor,
        "mirror_ops.secdb.snapshot.deploy",
    );
    state.audit.record(
        admin_actor,
        "mirror_ops.secdb.snapshot.deploy",
        &snap.snapshot_id,
        "ok",
        &format!(
            "storage={} version={ver} raw_sha256={}",
            snap.storage_kind, snap.raw_sqlite_sha256
        ),
    );
    send_serde_json(
        stream,
        200,
        &json!({
            "ok": true,
            "snapshot_id": snap.snapshot_id,
            "storage_kind": snap.storage_kind,
            "version": ver,
            "advisory_count": advisories,
            "raw_sqlite_sha256": snap.raw_sqlite_sha256,
            "hot_reloaded": true,
            "rescan": rescan,
        }),
    );
}

fn handle_apply_export_pack(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    filename: &str,
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    let mirror_root = state.stream_gateway.mirror_root();
    let source_q = query.get("source").map(String::as_str);
    let (source_dir, zip_path) = match resolve_pack_file(mirror_root, source_q, filename) {
        Ok(Some(found)) => found,
        Ok(None) => {
            send_error(stream, 404, "ZIP pack file not found in imports/ or exports/");
            return;
        }
        Err(e) => {
            send_error(stream, 400, &format!("{e:#}"));
            return;
        }
    };

    #[derive(Deserialize)]
    struct ApplyReq {
        #[serde(default)]
        allow_missing_parent: bool,
        #[serde(default = "default_true_apply")]
        prune_removed: bool,
        #[serde(default)]
        require_signature: bool,
    }
    fn default_true_apply() -> bool {
        true
    }
    let req: ApplyReq = if body.is_empty() {
        ApplyReq {
            allow_missing_parent: false,
            prune_removed: true,
            require_signature: false,
        }
    } else {
        serde_json::from_slice(body).unwrap_or(ApplyReq {
            allow_missing_parent: false,
            prune_removed: true,
            require_signature: false,
        })
    };
    let opts = ImportOptions {
        allow_missing_parent: req.allow_missing_parent,
        prune_removed: req.prune_removed,
        require_signature: req.require_signature,
        expected_pubkey_hex: None,
    };
    let label = format!("{source_dir}/{filename}");

    // Standalone `.zst` Sec-DB drop-in file support!
    if filename.ends_with(".zst") {
        let ver = jiff::Timestamp::now().to_string();
        let snap = match create_secdb_snapshot(
            mirror_root,
            &zip_path,
            None,
            &format!("drop-in {filename}"),
            &ver,
        ) {
            Ok(s) => s,
            Err(e) => {
                send_error(stream, 400, &format!("standalone .zst Sec-DB import failed: {e:#}"));
                return;
            }
        };
        let (_, zst_deploy_path, zst_dig) =
            match materialize_secdb_snapshot_for_deploy(mirror_root, &snap.snapshot_id) {
                Ok(v) => v,
                Err(e) => {
                    send_error(stream, 500, &format!("materialize .zst Sec-DB failed: {e:#}"));
                    return;
                }
            };
        let mut new_matcher = match rhel_secdb::Matcher::load_from_file(&zst_deploy_path) {
            Ok(m) => m,
            Err(e) => {
                send_error(stream, 400, &format!("invalid Sec-DB .zst file: {e}"));
                return;
            }
        };
        let intel = state.matcher.read().unwrap().threat_intel().clone();
        new_matcher.set_threat_intel(intel);
        *state.matcher.write().unwrap() = new_matcher;
        *state.secdb_path.write().unwrap() = zst_deploy_path.display().to_string();
        *state.secdb_sha256.write().unwrap() = zst_dig.sha256;
        let rescan = crate::vuln_review_api::reanalyze_all_inventories(
            state,
            admin_actor,
            "mirror_ops.secdb.dropin_zst",
        );
        state.audit.record(
            admin_actor,
            "mirror_ops.secdb.dropin_zst",
            &snap.snapshot_id,
            "ok",
            &format!("source={label} storage={} raw_sha256={}", snap.storage_kind, snap.raw_sqlite_sha256),
        );
        send_serde_json(
            stream,
            200,
            &json!({
                "artifact_type": "secdb",
                "kind": "zst_raw",
                "snapshot_id": snap.snapshot_id,
                "storage_kind": snap.storage_kind,
                "raw_sqlite_sha256": snap.raw_sqlite_sha256,
                "identity_verified": true,
                "hot_reloaded": true,
                "signature_status": "standalone_zst",
                "rescan": rescan,
            }),
        );
        return;
    }

    if is_async_query(query) {
        let job_id = start_pack_job(
            "pack_import",
            "inspecting",
            &format!("반출 ZIP [{filename}] 검증 및 적용 시작..."),
        );
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        let fname_owned = filename.to_string();
        thread::spawn(move || {
            match run_verified_import(&st, &zip_path, &opts, &actor, &label, Some(&jid)) {
                Ok(report) => {
                    let _ = st.reload_repos(None, None);
                    finish_pack_job(&jid, report, &format!("ZIP [{fname_owned}] 적용 완료"));
                }
                Err(msg) => fail_pack_job(&jid, format!("ZIP 적용 실패: {msg}")),
            }
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    match run_verified_import(state, &zip_path, &opts, admin_actor, &label, None) {
        Ok(report) => {
            let _ = state.reload_repos(None, None);
            send_serde_json(stream, 200, &report);
        }
        Err(msg) => send_error(stream, 400, &format!("ZIP pack apply failed: {msg}")),
    }
}

fn handle_delete_snapshot(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    snap_id: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let force = query
        .get("force")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let mirror_root = state.stream_gateway.mirror_root();
    match delete_snapshot(mirror_root, snap_id, force) {
        Ok(true) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.snapshot.delete",
                snap_id,
                "ok",
                &format!("force={force}"),
            );
            send_serde_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "deleted": snap_id,
                    "force": force,
                }),
            );
        }
        Ok(false) => send_error(stream, 404, "snapshot not found"),
        Err(e) => send_error(stream, 400, &format!("delete snapshot failed: {e:#}")),
    }
}

fn handle_delete_secdb_snapshot(
    stream: &mut TcpStream,
    snap_id: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let mirror_root = state.stream_gateway.mirror_root();
    if let Ok(zst_p) = secdb_snapshot_zst_path(mirror_root, snap_id) {
        let active_p = PathBuf::from(state.secdb_path.read().unwrap().clone());
        let same = active_p == zst_p
            || (fs::canonicalize(&active_p).ok() == fs::canonicalize(&zst_p).ok()
                && zst_p.exists());
        if same {
            send_error(
                stream,
                409,
                "cannot delete Sec-DB snapshot currently loaded as active Sec-DB",
            );
            return;
        }
    }
    match delete_secdb_snapshot(mirror_root, snap_id) {
        Ok(Some(freed_bytes)) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.secdb.snapshot.delete",
                snap_id,
                "ok",
                &format!("freed_bytes={freed_bytes}"),
            );
            send_serde_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "deleted": snap_id,
                    "freed_bytes": freed_bytes,
                }),
            );
        }
        Ok(None) => send_error(stream, 404, "Sec-DB snapshot not found"),
        Err(e) => send_error(stream, 400, &format!("delete Sec-DB snapshot failed: {e:#}")),
    }
}

fn handle_list_local_mirror_repos(stream: &mut TcpStream, state: &AppState) {
    let mirror_root = state.stream_gateway.mirror_root();
    let repos = list_local_mirror_repos(mirror_root);
    let total_rpms: usize = repos.iter().map(|r| r.rpm_count).sum();
    let total_bytes: u64 = repos.iter().map(|r| r.total_bytes).sum();
    send_serde_json(
        stream,
        200,
        &json!({
            "mirror_root": mirror_root.display().to_string(),
            "count": repos.len(),
            "total_rpms": total_rpms,
            "total_bytes": total_bytes,
            "repos": repos,
        }),
    );
}

fn handle_delete_local_mirror_repo(
    stream: &mut TcpStream,
    repo_id: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let mirror_root = state.stream_gateway.mirror_root();
    match delete_local_mirror_repo(mirror_root, repo_id) {
        Ok(true) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.local_repo.delete",
                repo_id,
                "ok",
                "removed local mirrored repo directory and state files",
            );
            send_serde_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "deleted": repo_id,
                }),
            );
        }
        Ok(false) => send_error(stream, 404, "local mirrored repository not found"),
        Err(e) => send_error(stream, 400, &format!("delete local mirror repo failed: {e:#}")),
    }
}

fn handle_gc_local_mirror_pool(stream: &mut TcpStream, admin_actor: &str, state: &AppState) {
    let pool_dir = state.stream_gateway.mirror_root().join("pool");
    match rhel_mirror::gc_pool(&pool_dir) {
        Ok(removed) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.local_repo.gc",
                "pool",
                "ok",
                &format!("removed_unreferenced_blobs={removed}"),
            );
            send_serde_json(
                stream,
                200,
                &json!({
                    "ok": true,
                    "removed_blobs": removed,
                }),
            );
        }
        Err(e) => send_error(stream, 500, &format!("CAS pool GC failed: {e:#}")),
    }
}

fn handle_sync_status(stream: &mut TcpStream, state: &AppState) {
    let mirror_root = state.stream_gateway.mirror_root();
    let st = sync_state()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let last_summary_path = mirror_root.join("logs/auto-sync-last.json");
    let last_auto_summary: Value = fs::read(&last_summary_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);

    let log_tail = if !st.log_path.is_empty() {
        tail_lines(Path::new(&st.log_path), 80)
    } else {
        // Find most recent log under `<mirror_root>/logs/`
        let mut newest: Option<(u64, PathBuf)> = None;
        if let Ok(entries) = fs::read_dir(mirror_root.join("logs")) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.ends_with(".log") {
                    let mtime = ent
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    if newest.as_ref().is_none_or(|(mt, _)| mtime > *mt) {
                        newest = Some((mtime, ent.path()));
                    }
                }
            }
        }
        newest.map(|(_, p)| tail_lines(&p, 60)).unwrap_or_default()
    };

    let cfg_dir = find_mirror_config_dir();
    let progress = compute_sync_progress(&st, cfg_dir.as_deref());
    send_serde_json(
        stream,
        200,
        &json!({
            "mirror_root": mirror_root.display().to_string(),
            "mirror_bin_available": find_mirror_binary(state).is_some(),
            "sync": st,
            "progress": progress,
            "last_auto_summary": last_auto_summary,
            "log_tail": log_tail,
        }),
    );
}

fn handle_sync_run(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    #[derive(Deserialize, Default)]
    struct SyncRunReq {
        #[serde(default)]
        group: String,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        prune: bool,
        #[serde(default)]
        repos: Vec<String>,
    }
    let req: SyncRunReq = if body.is_empty() {
        SyncRunReq::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                send_error(stream, 400, &format!("invalid sync request json: {e}"));
                return;
            }
        }
    };

    let group = match req.group.trim() {
        "" | "all" => "all",
        "subscription" => "subscription",
        "public" => "public",
        "security-feeds" => "security-feeds",
        "runtimes" => "runtimes",
        other => {
            send_error(
                stream,
                400,
                &format!("unsupported mirror sync group: {other} (all|subscription|public|security-feeds|runtimes)"),
            );
            return;
        }
    };

    let Some(mirror_bin) = find_mirror_binary(state) else {
        send_error(stream, 500, "rhel-mirror binary not found on server");
        return;
    };
    let mirror_root = state.stream_gateway.mirror_root().to_path_buf();
    let cfg_dir = find_mirror_config_dir();
    let sync_script = find_sync_script();

    if group != "all" && cfg_dir.is_none() {
        send_error(stream, 500, "mirror config directory not found");
        return;
    }
    if group == "all" && sync_script.is_none() && cfg_dir.is_none() {
        send_error(stream, 500, "mirror sync script and config directory not found");
        return;
    }

    let now = unix_now();
    let log_dir = mirror_root.join("logs");
    let _ = fs::create_dir_all(&log_dir);
    let log_path = log_dir.join(format!("web-sync-{group}-{now}.log"));

    {
        let mut guard = sync_state().lock().unwrap();
        if guard.running {
            send_error(stream, 409, "another remote->local mirror sync is already running");
            return;
        }
        guard.running = true;
        guard.group = group.to_string();
        guard.dry_run = req.dry_run;
        guard.started_at = now;
        guard.finished_at = 0;
        guard.last_exit_code = None;
        guard.last_error.clear();
        guard.log_path = log_path.display().to_string();
    }

    let safe_repos: Vec<String> = req
        .repos
        .into_iter()
        .filter_map(|r| validate_safe_id(&r).ok())
        .collect();
    state.audit.record(
        admin_actor,
        "mirror_ops.sync.run",
        group,
        "ok",
        &format!("dry_run={} prune={} repos={:?}", req.dry_run, req.prune, safe_repos),
    );

    let group_owned = group.to_string();
    let dry_run = req.dry_run;
    let prune = req.prune;
    let log_path_bg = log_path.clone();

    thread::spawn(move || {
        let result: Result<i32, String> = (|| {
            let log_file = File::create(&log_path_bg)
                .map_err(|e| format!("create log {}: {e}", log_path_bg.display()))?;
            let log_err = log_file
                .try_clone()
                .map_err(|e| format!("clone log fd: {e}"))?;

            let mut cmd = if group_owned == "all" {
                if let Some(script) = sync_script {
                    let mut c = Command::new(script);
                    c.env("RHEL_MIRROR_BIN", &mirror_bin);
                    c.env("RHEL_MIRROR_DEST", &mirror_root);
                    if let Some(cd) = &cfg_dir {
                        c.env("RHEL_MIRROR_CFG_DIR", cd);
                    }
                    if dry_run {
                        c.arg("--dry-run");
                    }
                    if prune {
                        c.arg("--prune");
                    }
                    for r in &safe_repos {
                        c.arg("--repo").arg(r);
                    }
                    c
                } else {
                    return Err("mirror-sync-all.sh not found".to_string());
                }
            } else {
                let cd = cfg_dir.ok_or_else(|| "config dir missing".to_string())?;
                let cfg_file = cd.join(format!("mirror-rhel9-{group_owned}.json"));
                let mut c = Command::new(&mirror_bin);
                c.arg("--config")
                    .arg(&cfg_file)
                    .arg("--dest")
                    .arg(&mirror_root);
                if dry_run {
                    c.arg("--dry-run");
                }
                if prune {
                    c.arg("--prune");
                }
                for r in &safe_repos {
                    c.arg("--repo").arg(r);
                }
                c
            };

            let status = cmd
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err))
                .status()
                .map_err(|e| format!("spawn mirror sync: {e}"))?;
            Ok(status.code().unwrap_or(-1))
        })();

        let mut guard = sync_state().lock().unwrap();
        guard.running = false;
        guard.finished_at = unix_now();
        match result {
            Ok(code) => {
                guard.last_exit_code = Some(code);
                if code != 0 {
                    guard.last_error = format!("mirror sync exited with status {code}");
                }
            }
            Err(e) => {
                guard.last_exit_code = Some(-1);
                guard.last_error = e;
            }
        }
    });

    send_serde_json(
        stream,
        202,
        &json!({
            "started": true,
            "group": group,
            "dry_run": dry_run,
            "log_path": log_path.display().to_string(),
        }),
    );
}

fn handle_list_snapshots(stream: &mut TcpStream, state: &AppState) {
    let mirror_root = state.stream_gateway.mirror_root();
    let snaps = list_snapshots(mirror_root).unwrap_or_default();
    let secdb_snaps = list_secdb_snapshots(mirror_root).unwrap_or_default();
    let pins = list_snapshot_pins(mirror_root);
    let exports = list_export_packs(mirror_root);
    let imports = list_import_history(mirror_root);

    let mut available_repos = Vec::new();
    let repos_dir = mirror_root.join("repos");
    if let Ok(entries) = fs::read_dir(&repos_dir) {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if ent.path().join("repodata/repomd.xml").is_file() && validate_safe_id(&name).is_ok() {
                available_repos.push(name);
            }
        }
    }
    available_repos.sort();

    let reclaimable = compute_snapshot_reclaimable_bytes(&snaps);
    let snap_summaries: Vec<Value> = snaps
        .into_iter()
        .map(|s| {
            let repo_ids: Vec<String> = s.repos.keys().cloned().collect();
            let (uniq_blobs, recl_bytes) = reclaimable
                .get(&s.snapshot_id)
                .copied()
                .unwrap_or((0, 0));
            json!({
                "snapshot_id": s.snapshot_id,
                "created_at": s.created_at,
                "label": s.label,
                "parent_snapshot_id": s.parent_snapshot_id,
                "sequence_number": s.sequence_number,
                "repo_count": repo_ids.len(),
                "repos": repo_ids,
                "keys_count": s.keys.len(),
                "security_feeds_count": s.security_feeds.len(),
                "runtimes_count": s.runtimes.len(),
                "total_unique_blobs": s.total_unique_blobs,
                "total_blob_bytes": s.total_blob_bytes,
                "unique_blobs_count": uniq_blobs,
                "reclaimable_bytes": recl_bytes,
                "canonical_state_sha256": s.canonical_state_sha256,
                "manifest_sha256": s.manifest_sha256,
            })
        })
        .collect();

    // Count stale `.part` files in exports/ and imports/ so operator sees wasted space at a glance.
    let mut stale_part_count = 0usize;
    let mut stale_part_bytes = 0u64;
    for dir in [exports_dir(mirror_root), imports_dir(mirror_root)] {
        if let Ok(entries) = fs::read_dir(&dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.ends_with(".zip.part") || name.ends_with(".part") {
                    if let Ok(md) = ent.metadata() {
                        if md.is_file() {
                            stale_part_count += 1;
                            stale_part_bytes = stale_part_bytes.saturating_add(md.len());
                        }
                    }
                }
            }
        }
    }

    let active_deployed = get_active_deployed_snapshot(mirror_root);
    send_serde_json(
        stream,
        200,
        &json!({
            "mirror_root": mirror_root.display().to_string(),
            "imports_dir": imports_dir(mirror_root).display().to_string(),
            "exports_dir": exports_dir(mirror_root).display().to_string(),
            "deployment_mode": state.deployment_mode,
            "active_deployed_snapshot": active_deployed,
            "stale_part_count": stale_part_count,
            "stale_part_bytes": stale_part_bytes,
            "available_repos": available_repos,
            "snapshots": snap_summaries,
            "secdb_snapshots": secdb_snaps,
            "pins": pins,
            "exports": exports,
            "imports": imports,
        }),
    );
}

fn handle_pin_snapshot(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    #[derive(Deserialize)]
    struct PinReq {
        site_name: String,
        snapshot_id: String,
    }
    let req: PinReq = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid pin json: {e}"));
            return;
        }
    };
    let mirror_root = state.stream_gateway.mirror_root();
    match set_snapshot_pin(mirror_root, &req.site_name, &req.snapshot_id) {
        Ok(pins) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.snapshot.pin",
                &req.site_name,
                "ok",
                &format!("snapshot_id={}", req.snapshot_id),
            );
            send_serde_json(stream, 200, &json!({ "pins": pins }));
        }
        Err(e) => send_error(stream, 400, &format!("pin snapshot failed: {e:#}")),
    }
}

fn handle_list_secdb_snapshots(stream: &mut TcpStream, state: &AppState) {
    let mirror_root = state.stream_gateway.mirror_root();
    let snaps = list_secdb_snapshots(mirror_root).unwrap_or_default();
    let active_path = state.secdb_path.read().unwrap().clone();
    let active_sha = state.secdb_sha256.read().unwrap().clone();
    send_serde_json(
        stream,
        200,
        &json!({
            "active_secdb_path": active_path,
            "active_secdb_sha256": active_sha,
            "snapshots": snaps,
        }),
    );
}

fn handle_create_secdb_snapshot(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    #[derive(Deserialize, Default)]
    struct Req {
        snapshot_id: Option<String>,
        #[serde(default)]
        label: String,
        #[serde(default)]
        source_path: String,
    }
    let req: Req = if body.is_empty() {
        Req::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                send_error(stream, 400, &format!("invalid secdb snapshot json: {e}"));
                return;
            }
        }
    };
    let source_path = if !req.source_path.trim().is_empty() {
        PathBuf::from(req.source_path.trim())
    } else {
        let active = PathBuf::from(state.secdb_path.read().unwrap().clone());
        let zst_cand = active.with_file_name("rhel9-secdb.sqlite.zst");
        if active.is_file()
            && active
                .extension()
                .is_some_and(|e| e == "zst" || e == "sqlite" || e == "secdb")
        {
            active
        } else if zst_cand.is_file() {
            zst_cand
        } else {
            active
        }
    };

    let run_fn = |st: &AppState, actor: &str, job_id: Option<&str>| -> Result<Value, String> {
        let mirror_root = st.stream_gateway.mirror_root();
        let ver = jiff::Timestamp::now().to_string();
        if let Some(jid) = job_id {
            let src_sz = fs::metadata(&source_path).map(|m| m.len()).unwrap_or(0);
            update_pack_job_progress(
                jid,
                &PackProgress {
                    stage: "hashing_secdb".to_string(),
                    current_item: source_path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    done_items: 0,
                    total_items: 1,
                    done_bytes: 0,
                    total_bytes: src_sz,
                    percent: 25,
                },
                Some("활성 Sec-DB 압축·원본 SQLite SHA-256 스냅샷 생성 중..."),
            );
        }
        let snap = create_secdb_snapshot(
            mirror_root,
            &source_path,
            req.snapshot_id.as_deref(),
            &req.label,
            &ver,
        )
        .map_err(|e| format!("create Sec-DB snapshot failed: {e:#}"))?;
        st.audit.record(
            actor,
            "mirror_ops.secdb.snapshot",
            &snap.snapshot_id,
            "ok",
            &format!(
                "raw_sha256={} raw_bytes={} zst_bytes={}",
                snap.raw_sqlite_sha256, snap.raw_sqlite_size, snap.zst_size
            ),
        );
        Ok(serde_json::to_value(&snap).unwrap_or_else(|_| json!({})))
    };

    if is_async_query(query) {
        let job_id = start_pack_job(
            "secdb_snapshot",
            "preparing",
            "Sec-DB 스냅샷 생성 준비 중...",
        );
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        let snap_id = req.snapshot_id.clone();
        let label = req.label.clone();
        thread::spawn(move || {
            let mirror_root = st.stream_gateway.mirror_root();
            let ver = jiff::Timestamp::now().to_string();
            let src_sz = fs::metadata(&source_path).map(|m| m.len()).unwrap_or(0);
            update_pack_job_progress(
                &jid,
                &PackProgress {
                    stage: "hashing_secdb".to_string(),
                    current_item: source_path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    done_items: 0,
                    total_items: 1,
                    done_bytes: 0,
                    total_bytes: src_sz,
                    percent: 30,
                },
                Some("활성 Sec-DB 압축·원본 SQLite SHA-256 계산 중..."),
            );
            match create_secdb_snapshot(mirror_root, &source_path, snap_id.as_deref(), &label, &ver) {
                Ok(snap) => {
                    st.audit.record(
                        &actor,
                        "mirror_ops.secdb.snapshot",
                        &snap.snapshot_id,
                        "ok",
                        &format!(
                            "raw_sha256={} raw_bytes={} zst_bytes={}",
                            snap.raw_sqlite_sha256, snap.raw_sqlite_size, snap.zst_size
                        ),
                    );
                    let msg = format!("Sec-DB 스냅샷 생성 완료: {}", snap.snapshot_id);
                    finish_pack_job(
                        &jid,
                        serde_json::to_value(&snap).unwrap_or_else(|_| json!({})),
                        &msg,
                    );
                }
                Err(e) => fail_pack_job(&jid, format!("create Sec-DB snapshot failed: {e:#}")),
            }
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    match run_fn(state, admin_actor, None) {
        Ok(val) => send_serde_json(stream, 201, &val),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn handle_export_secdb_pack(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    #[derive(Deserialize)]
    struct Req {
        #[serde(default)]
        from_snapshot_id: Option<String>,
        #[serde(default)]
        to_snapshot_id: String,
        #[serde(default)]
        label: String,
    }
    let req: Req = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid secdb export json: {e}"));
            return;
        }
    };
    let to_raw = req.to_snapshot_id.trim().to_string();
    let use_live = to_raw.is_empty()
        || to_raw.eq_ignore_ascii_case("__LIVE__")
        || to_raw.eq_ignore_ascii_case("live");
    let explicit_to_id = if use_live {
        None
    } else {
        match validate_safe_id(&to_raw) {
            Ok(v) => Some(v),
            Err(e) => {
                send_error(stream, 400, &format!("{e:#}"));
                return;
            }
        }
    };
    let from_clean = match req.from_snapshot_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match validate_safe_id(raw) {
            Ok(v) => Some(v),
            Err(e) => {
                send_error(stream, 400, &format!("{e:#}"));
                return;
            }
        },
        _ => None,
    };
    let custom_label = req.label.trim().to_string();

    let execute = move |st: &AppState, actor: &str, jid: Option<&str>| -> Result<Value, String> {
        let mirror_root = st.stream_gateway.mirror_root();
        let to_id = if let Some(ref existing) = explicit_to_id {
            existing.clone()
        } else {
            if let Some(id) = jid {
                update_pack_job_stage(
                    id,
                    "hashing_secdb",
                    "현재 활성 Sec-DB 상태 확인 및 체크포인트 스냅샷 생성 중...",
                    20,
                );
            }
            let active = PathBuf::from(st.secdb_path.read().unwrap().clone());
            let zst_cand = active.with_file_name("rhel9-secdb.sqlite.zst");
            let source_path = if active.is_file()
                && active
                    .extension()
                    .is_some_and(|e| e == "zst" || e == "sqlite" || e == "secdb")
            {
                active
            } else if zst_cand.is_file() {
                zst_cand
            } else {
                active
            };
            let ver = jiff::Timestamp::now().to_string();
            let snap_label = if !custom_label.is_empty() {
                custom_label.clone()
            } else if let Some(ref f) = from_clean {
                format!("delta-from-{f}")
            } else {
                "base".to_string()
            };
            let snap = create_secdb_snapshot(mirror_root, &source_path, None, &snap_label, &ver)
                .map_err(|e| format!("create live Sec-DB checkpoint failed: {e:#}"))?;
            if let Some(ref f) = from_clean {
                if let Ok(base_snap) = load_secdb_snapshot(mirror_root, f) {
                    if base_snap.raw_sqlite_sha256 == snap.raw_sqlite_sha256 {
                        let _ = delete_secdb_snapshot(mirror_root, &snap.snapshot_id);
                        return Err(format!(
                            "기준 Sec-DB 스냅샷({f}) 이후 변경된 보안 데이터가 없습니다 (SHA-256 동일)."
                        ));
                    }
                }
            }
            snap.snapshot_id
        };

        let filename = if let Some(ref f) = from_clean {
            format!("secdb-delta-{f}-to-{to_id}.zip")
        } else {
            format!("secdb-base-{to_id}.zip")
        };
        let out_path = exports_dir(mirror_root).join(&filename);
        if let Some(id) = jid {
            let msg = if from_clean.is_some() {
                format!("Sec-DB zstd 바이너리 증분 패치 생성 및 ZIP 패키징 중 ({filename})...")
            } else {
                format!("Sec-DB Base ZIP 패키징 및 Ed25519 서명 중 ({filename})...")
            };
            update_pack_job_stage(id, "packing_secdb", &msg, 55);
        }
        let trust_pki = &st.trust_pki;
        let signer = |manifest_bytes: &[u8]| -> anyhow::Result<PackSignature> {
            let (key_id, pubkey_hex, manifest_sha256, signature_hex) = trust_pki
                .sign_raw_bytes(manifest_bytes)
                .map_err(|e| anyhow::anyhow!(e))?;
            Ok(PackSignature {
                algorithm: "ed25519".to_string(),
                key_id,
                pubkey_hex,
                manifest_sha256,
                signature_hex,
                signed_at: unix_now(),
            })
        };
        let rep = export_secdb_pack_zip(
            mirror_root,
            from_clean.as_deref(),
            &to_id,
            &out_path,
            Some(signer),
        )
        .map_err(|e| format!("Sec-DB ZIP export failed: {e:#}"))?;
        st.audit.record(
            actor,
            "mirror_ops.secdb.export",
            &rep.pack_id,
            "ok",
            &format!(
                "kind={} payload={} saved={} zip_sha256={}",
                rep.kind, rep.payload_size, rep.saved_bytes, rep.zip_sha256
            ),
        );
        let mut val = serde_json::to_value(&rep).unwrap_or_else(|_| json!({}));
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "download_url".to_string(),
                json!(format!("/api/v1/mirror-ops/exports/{}", rep.zip_filename)),
            );
        }
        Ok(val)
    };

    if is_async_query(query) {
        let job_id = start_pack_job(
            "secdb_export",
            "preparing",
            "Sec-DB Base/증분 ZIP 반출 준비 중...",
        );
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        thread::spawn(move || match execute(&st, &actor, Some(&jid)) {
            Ok(val) => {
                let zname = val
                    .get("zip_filename")
                    .and_then(Value::as_str)
                    .unwrap_or("secdb.zip")
                    .to_string();
                finish_pack_job(&jid, val, &format!("Sec-DB ZIP 생성 완료: {zname}"));
            }
            Err(e) => fail_pack_job(&jid, e),
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    match execute(state, admin_actor, None) {
        Ok(val) => send_serde_json(stream, 200, &val),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn handle_export_release_pack(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    #[derive(Deserialize, Default)]
    struct Req {
        #[serde(default)]
        version: String,
        #[serde(default)]
        arch: String,
    }
    let req: Req = if body.is_empty() {
        Req::default()
    } else {
        serde_json::from_slice(body).unwrap_or_default()
    };
    let version = if req.version.trim().is_empty() {
        format!("0.6.0-{}", jiff::Timestamp::now().strftime("%Y%m%d"))
    } else {
        req.version.trim().to_string()
    };
    let arch = if req.arch.trim().is_empty() {
        std::env::consts::ARCH.to_string()
    } else {
        req.arch.trim().to_string()
    };
    let safe_ver = match validate_safe_id(&version) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("{e:#}"));
            return;
        }
    };
    let safe_arch = match validate_safe_id(&arch) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("{e:#}"));
            return;
        }
    };
    let filename = format!("release-{safe_ver}-linux-{safe_arch}.zip");

    let done_filename = filename.clone();
    let execute = move |st: &AppState, actor: &str, jid: Option<&str>| -> Result<Value, String> {
        let bin_dir = crate::bootstrap::candidate_bin_dirs(st)
            .into_iter()
            .find(|d| {
                d.join("rhel-sec-server").is_file() || d.join("rhel-sec-scanner-linux-x86_64").is_file()
            })
            .or_else(|| std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)))
            .unwrap_or_else(|| PathBuf::from("."));
        let out_path = exports_dir(st.stream_gateway.mirror_root()).join(&filename);
        if let Some(id) = jid {
            update_pack_job_stage(
                id,
                "packing_release",
                &format!("바이너리 해시·압축 및 Ed25519 서명 중 ({filename})..."),
                40,
            );
        }
        let trust_pki = &st.trust_pki;
        let signer = |manifest_bytes: &[u8]| -> anyhow::Result<PackSignature> {
            let (key_id, pubkey_hex, manifest_sha256, signature_hex) = trust_pki
                .sign_raw_bytes(manifest_bytes)
                .map_err(|e| anyhow::anyhow!(e))?;
            Ok(PackSignature {
                algorithm: "ed25519".to_string(),
                key_id,
                pubkey_hex,
                manifest_sha256,
                signature_hex,
                signed_at: unix_now(),
            })
        };
        let rep = export_release_pack_zip(&bin_dir, &safe_ver, &safe_arch, &out_path, Some(signer))
            .map_err(|e| format!("release ZIP export failed: {e:#}"))?;
        st.audit.record(
            actor,
            "mirror_ops.release.export",
            &rep.pack_id,
            "ok",
            &format!("binaries={:?} bytes={}", rep.binaries, rep.zip_bytes),
        );
        let mut val = serde_json::to_value(&rep).unwrap_or_else(|_| json!({}));
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "download_url".to_string(),
                json!(format!("/api/v1/mirror-ops/exports/{}", rep.zip_filename)),
            );
        }
        Ok(val)
    };

    if is_async_query(query) {
        let job_id = start_pack_job(
            "release_export",
            "preparing",
            &format!("프로그램 릴리스 ZIP 생성 준비 중 ({done_filename})..."),
        );
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        thread::spawn(move || match execute(&st, &actor, Some(&jid)) {
            Ok(val) => finish_pack_job(&jid, val, &format!("프로그램 릴리스 ZIP 생성 완료: {done_filename}")),
            Err(e) => fail_pack_job(&jid, e),
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    match execute(state, admin_actor, None) {
        Ok(val) => send_serde_json(stream, 200, &val),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn handle_compact_db(stream: &mut TcpStream, admin_actor: &str, state: &AppState) {
    let active_ids: Vec<String> = state
        .auth
        .list_agents()
        .into_iter()
        .map(|a| a.agent_id)
        .collect();
    match state.snapshots.purge_orphan_data(&active_ids) {
        Ok((del_snaps, del_caches, retired)) => {
            crate::agent_snapshots::remove_retired_paths(&state.scan_dir, &retired);
            let compact_res = state.snapshots.compact_database();
            if let Ok(mut cache) = state.fleet_summary_cache.write() {
                let active_set: std::collections::HashSet<&str> =
                    active_ids.iter().map(String::as_str).collect();
                cache.retain(|k, _| active_set.contains(k.as_str()));
            }
            state.audit.record(
                admin_actor,
                "system.db.compact",
                "control-web.sqlite",
                "ok",
                &format!("purged_snaps={del_snaps} purged_caches={del_caches}"),
            );
            send_serde_json(
                stream,
                200,
                &json!({
                    "ok": compact_res.is_ok(),
                    "purged_snapshots": del_snaps,
                    "purged_caches": del_caches,
                    "purged_vuln_caches": del_caches,
                    "compacted": compact_res.is_ok(),
                    "vacuum_error": compact_res.err(),
                }),
            );
        }
        Err(e) => send_error(stream, 500, &format!("db compact failed: {e}")),
    }
}

fn handle_backup_state(stream: &mut TcpStream, admin_actor: &str, state: &AppState) {
    let ts = unix_now();
    let Ok(tmp_dir) = tempfile::tempdir() else {
        send_error(stream, 500, "create backup tempdir failed");
        return;
    };
    let db_bak = tmp_dir.path().join("control-web.sqlite");
    if let Err(e) = state.snapshots.backup_to_path(&db_bak) {
        send_error(stream, 500, &format!("sqlite online backup failed: {e}"));
        return;
    }

    let manifest_path = tmp_dir.path().join("backup-manifest.json");
    let manifest = json!({
        "product": "EL-Manager",
        "created_at": ts,
        "deployment_mode": state.deployment_mode,
        "tls_enabled": state.tls_enabled,
        "contents": ["control-web.sqlite", "config/repos.json", "config/updater.json", "config/alerts.json"],
        "note": "Private signing keys and password hashes are intentionally excluded.",
    });
    let _ = fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap_or_default(),
    );

    let mut entries: Vec<(String, PathBuf)> = vec![
        ("backup-manifest.json".to_string(), manifest_path),
        ("control-web.sqlite".to_string(), db_bak),
    ];
    if state.repo_config_path.is_file() {
        entries.push((
            "config/repos.json".to_string(),
            state.repo_config_path.clone(),
        ));
    }
    if state.updater_config_path.is_file() {
        entries.push((
            "config/updater.json".to_string(),
            state.updater_config_path.clone(),
        ));
    }
    let alerts_p = crate::alerts::config_path(&state.state_dir);
    if alerts_p.is_file() {
        entries.push(("config/alerts.json".to_string(), alerts_p));
    }

    let filename = format!("el-manager-state-backup-{ts}.zip");
    let out_zip = tmp_dir.path().join(&filename);
    let zip_len = match rhel_mirror::secdb_pack::pack_files_to_zip(&entries, &out_zip) {
        Ok(n) => n,
        Err(e) => {
            send_error(stream, 500, &format!("pack backup zip failed: {e:#}"));
            return;
        }
    };

    state.audit.record(
        admin_actor,
        "system.backup.state",
        &filename,
        "ok",
        &format!("bytes={zip_len} entries={}", entries.len()),
    );

    let Ok(mut f) = fs::File::open(&out_zip) else {
        send_error(stream, 500, "open backup zip failed");
        return;
    };
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/zip\r\n\
         Content-Disposition: attachment; filename=\"{filename}\"\r\n\
         Content-Length: {zip_len}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n"
    );
    if stream.write_all(header.as_bytes()).is_err() {
        return;
    }
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = stream.flush();
}

fn handle_create_snapshot(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    #[derive(Deserialize, Default)]
    struct CreateSnapReq {
        snapshot_id: Option<String>,
        #[serde(default)]
        label: String,
        #[serde(default)]
        repos: Vec<String>,
        #[serde(default = "default_true")]
        include_keys: bool,
        #[serde(default)]
        include_security_feeds: bool,
        #[serde(default)]
        include_runtimes: bool,
    }
    fn default_true() -> bool {
        true
    }

    let req: CreateSnapReq = if body.is_empty() {
        CreateSnapReq::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                send_error(stream, 400, &format!("invalid snapshot json: {e}"));
                return;
            }
        }
    };

    let snap_opts = SnapshotOptions {
        snapshot_id: req.snapshot_id,
        label: req.label,
        repos: req.repos,
        include_keys: req.include_keys,
        include_security_feeds: req.include_security_feeds,
        include_runtimes: req.include_runtimes,
    };

    let execute = move |st: &AppState, actor: &str, jid: Option<&str>| -> Result<Value, String> {
        let mirror_root = st.stream_gateway.mirror_root();
        let cb = jid.map(|id| {
            let id_owned = id.to_string();
            move |p: PackProgress| {
                let msg = format!(
                    "리포 스냅샷 스캔 중 ({}/{}): {}",
                    p.done_items, p.total_items, p.current_item
                );
                update_pack_job_progress(&id_owned, &p, Some(&msg));
            }
        });
        let cb_ref: Option<&dyn Fn(PackProgress)> = cb.as_ref().map(|f| f as &dyn Fn(PackProgress));
        let cancel_flag = jid.and_then(job_cancel_flag);
        let snap = create_snapshot_with_progress_cancellable(
            mirror_root,
            &snap_opts,
            cb_ref,
            cancel_flag.as_deref(),
        )
        .map_err(|e| format!("create snapshot failed: {e:#}"))?;
        st.audit.record(
            actor,
            "mirror_ops.snapshot.create",
            &snap.snapshot_id,
            "ok",
            &format!(
                "repos={} blobs={} bytes={}",
                snap.repos.len(),
                snap.total_unique_blobs,
                snap.total_blob_bytes
            ),
        );
        Ok(json!({
            "snapshot_id": snap.snapshot_id,
            "created_at": snap.created_at,
            "label": snap.label,
            "parent_snapshot_id": snap.parent_snapshot_id,
            "sequence_number": snap.sequence_number,
            "repo_count": snap.repos.len(),
            "repos": snap.repos.keys().cloned().collect::<Vec<_>>(),
            "keys_count": snap.keys.len(),
            "security_feeds_count": snap.security_feeds.len(),
            "runtimes_count": snap.runtimes.len(),
            "total_unique_blobs": snap.total_unique_blobs,
            "total_blob_bytes": snap.total_blob_bytes,
            "canonical_state_sha256": snap.canonical_state_sha256,
            "manifest_sha256": snap.manifest_sha256,
        }))
    };

    if is_async_query(query) {
        let job_id = start_pack_job("repo_snapshot", "scanning_repos", "미러 리포 스냅샷 생성 시작...");
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        thread::spawn(move || match execute(&st, &actor, Some(&jid)) {
            Ok(val) => {
                let sid = val
                    .get("snapshot_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                finish_pack_job(&jid, val, &format!("미러 스냅샷 생성 완료: {sid}"));
            }
            Err(e) => fail_pack_job(&jid, e),
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    match execute(state, admin_actor, None) {
        Ok(val) => send_serde_json(stream, 201, &val),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn handle_diff_snapshots(stream: &mut TcpStream, body: &[u8], state: &AppState) {
    #[derive(Deserialize)]
    struct DiffReq {
        #[serde(default)]
        from_snapshot_id: Option<String>,
        #[serde(default)]
        to_snapshot_id: String,
        #[serde(default)]
        repos: Vec<String>,
        #[serde(default)]
        include_packages: bool,
        #[serde(default)]
        max_pkg_per_repo: usize,
    }
    let req: DiffReq = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid diff json: {e}"));
            return;
        }
    };
    let mirror_root = state.stream_gateway.mirror_root();
    let to_raw = req.to_snapshot_id.trim();
    let use_live = to_raw.is_empty()
        || to_raw.eq_ignore_ascii_case("__LIVE__")
        || to_raw.eq_ignore_ascii_case("live");
    if req.include_packages {
        let cap = if req.max_pkg_per_repo == 0 {
            120
        } else {
            req.max_pkg_per_repo.min(500)
        };
        let res = if use_live {
            diff_against_live_detailed(mirror_root, req.from_snapshot_id.as_deref(), req.repos, cap)
        } else {
            diff_snapshots_detailed(mirror_root, req.from_snapshot_id.as_deref(), to_raw, cap)
        };
        match res {
            Ok(detailed) => {
                let mut val = serde_json::to_value(&detailed.summary).unwrap_or_else(|_| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "repo_diffs".to_string(),
                        serde_json::to_value(&detailed.repo_diffs).unwrap_or_else(|_| json!([])),
                    );
                }
                send_serde_json(stream, 200, &val);
            }
            Err(e) => send_error(stream, 400, &format!("detailed diff failed: {e:#}")),
        }
        return;
    }
    let res = if use_live {
        diff_against_live(mirror_root, req.from_snapshot_id.as_deref(), req.repos)
    } else {
        diff_snapshots(mirror_root, req.from_snapshot_id.as_deref(), to_raw)
    };
    match res {
        Ok(diff) => send_serde_json(stream, 200, &diff),
        Err(e) => send_error(stream, 400, &format!("diff snapshots failed: {e:#}")),
    }
}

fn handle_export_pack(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    #[derive(Deserialize)]
    struct ExportReq {
        #[serde(default)]
        from_snapshot_id: Option<String>,
        #[serde(default)]
        to_snapshot_id: String,
        #[serde(default)]
        filename: String,
        #[serde(default)]
        label: String,
        #[serde(default)]
        repos: Vec<String>,
        #[serde(default)]
        include_keys: Option<bool>,
        #[serde(default)]
        include_security_feeds: Option<bool>,
        #[serde(default)]
        include_runtimes: Option<bool>,
        #[serde(default)]
        allow_empty: bool,
    }
    let req: ExportReq = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid export json: {e}"));
            return;
        }
    };

    let to_raw = req.to_snapshot_id.trim().to_string();
    let use_live = to_raw.is_empty()
        || to_raw.eq_ignore_ascii_case("__LIVE__")
        || to_raw.eq_ignore_ascii_case("live");
    let explicit_to_id = if use_live {
        None
    } else {
        match validate_safe_id(&to_raw) {
            Ok(v) => Some(v),
            Err(e) => {
                send_error(stream, 400, &format!("{e:#}"));
                return;
            }
        }
    };
    let from_clean = match req.from_snapshot_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match validate_safe_id(raw) {
            Ok(v) => Some(v),
            Err(e) => {
                send_error(stream, 400, &format!("{e:#}"));
                return;
            }
        },
        _ => None,
    };
    let custom_filename = if !req.filename.trim().is_empty() {
        let base = req.filename.trim().trim_end_matches(".zip");
        match validate_safe_id(base) {
            Ok(safe) => Some(format!("{safe}.zip")),
            Err(e) => {
                send_error(stream, 400, &format!("invalid filename: {e:#}"));
                return;
            }
        }
    } else {
        None
    };
    let custom_label = req.label.trim().to_string();
    let repos_override = req.repos;
    let inc_keys_opt = req.include_keys;
    let inc_feeds_opt = req.include_security_feeds;
    let inc_rt_opt = req.include_runtimes;
    let allow_empty = req.allow_empty;

    let has_from = from_clean.is_some();
    let execute = move |st: &AppState, actor: &str, jid: Option<&str>| -> Result<Value, String> {
        let mirror_root = st.stream_gateway.mirror_root();

        let to_id = if let Some(ref existing) = explicit_to_id {
            existing.clone()
        } else {
            let base_manifest = match from_clean.as_deref() {
                Some(fid) => Some(
                    load_snapshot(mirror_root, fid)
                        .map_err(|e| format!("load base snapshot {fid}: {e:#}"))?,
                ),
                None => None,
            };
            let snap_label = if !custom_label.is_empty() {
                custom_label.clone()
            } else if let Some(ref fid) = from_clean {
                format!("증분(from {fid})")
            } else {
                "베이스(Base)".to_string()
            };
            let mut opts = snapshot_options_from_base(
                base_manifest.as_ref(),
                snap_label,
                repos_override.clone(),
            );
            if let Some(v) = inc_keys_opt {
                opts.include_keys = v;
            }
            if let Some(v) = inc_feeds_opt {
                opts.include_security_feeds = v;
            }
            if let Some(v) = inc_rt_opt {
                opts.include_runtimes = v;
            }
            let scan_cb = jid.map(|id| {
                let id_owned = id.to_string();
                move |p: PackProgress| {
                    let mapped = PackProgress {
                        percent: ((p.percent as u16 * 25) / 100).min(25) as u8,
                        ..p
                    };
                    let msg = format!(
                        "1/2 단계 · 현재 미러 변경분 스캔 중 ({}/{}): {}",
                        mapped.done_items, mapped.total_items, mapped.current_item
                    );
                    update_pack_job_progress(&id_owned, &mapped, Some(&msg));
                }
            });
            let scan_cb_ref: Option<&dyn Fn(PackProgress)> =
                scan_cb.as_ref().map(|f| f as &dyn Fn(PackProgress));

            let cancel_flag = jid.and_then(job_cancel_flag);
            let mut live = build_live_snapshot_manifest_cancellable(
                mirror_root,
                &opts,
                scan_cb_ref,
                cancel_flag.as_deref(),
            )
            .map_err(|e| format!("scan live mirror state failed: {e:#}"))?;
            if let Some(ref base) = base_manifest {
                live.parent_snapshot_id = Some(base.snapshot_id.clone());
                let diff = diff_manifests(Some(base), &live);
                if !allow_empty
                    && diff.changed_repos.is_empty()
                    && diff.added_blobs_count == 0
                    && diff.changed_extra_files == 0
                {
                    return Err(format!(
                        "기준 스냅샷({}) 이후 변경된 리포·RPM이 없습니다 (신규 변경 0건). 새 증분 ZIP을 생성할 필요가 없습니다.",
                        base.snapshot_id
                    ));
                }
            }
            save_snapshot_manifest(mirror_root, &live)
                .map_err(|e| format!("save checkpoint snapshot failed: {e:#}"))?;
            st.audit.record(
                actor,
                "mirror_ops.snapshot.create",
                &live.snapshot_id,
                "ok",
                &format!(
                    "auto_checkpoint=true parent={:?} repos={} blobs={}",
                    live.parent_snapshot_id,
                    live.repos.len(),
                    live.total_unique_blobs
                ),
            );
            live.snapshot_id
        };

        let filename = if let Some(ref cf) = custom_filename {
            cf.clone()
        } else if let Some(ref f) = from_clean {
            format!("delta-{f}-to-{to_id}.zip")
        } else {
            format!("base-{to_id}.zip")
        };

        let out_path = exports_dir(mirror_root).join(&filename);
        let trust_pki = &st.trust_pki;
        let signer = |manifest_bytes: &[u8]| -> anyhow::Result<PackSignature> {
            let (key_id, pubkey_hex, manifest_sha256, signature_hex) = trust_pki
                .sign_raw_bytes(manifest_bytes)
                .map_err(|e| anyhow::anyhow!(e))?;
            Ok(PackSignature {
                algorithm: "ed25519".to_string(),
                key_id,
                pubkey_hex,
                manifest_sha256,
                signature_hex,
                signed_at: unix_now(),
            })
        };
        let is_live_flow = explicit_to_id.is_none();
        let cb = jid.map(|id| {
            let id_owned = id.to_string();
            move |p: PackProgress| {
                let pct = if is_live_flow {
                    (25 + ((p.percent as u16 * 75) / 100)).min(99) as u8
                } else {
                    p.percent
                };
                let mapped = PackProgress { percent: pct, ..p };
                let msg = format!(
                    "{}RPM ZIP 패킹 중 ({}/{}) · {}",
                    if is_live_flow { "2/2 단계 · " } else { "" },
                    mapped.done_items,
                    mapped.total_items,
                    mapped.current_item
                );
                update_pack_job_progress(&id_owned, &mapped, Some(&msg));
            }
        });
        let cb_ref: Option<&dyn Fn(PackProgress)> = cb.as_ref().map(|f| f as &dyn Fn(PackProgress));

        let cancel_flag = jid.and_then(job_cancel_flag);
        let rep = export_pack_zip_with_progress_cancellable(
            mirror_root,
            from_clean.as_deref(),
            &to_id,
            &out_path,
            Some(signer),
            cb_ref,
            cancel_flag.as_deref(),
        )
        .map_err(|e| format!("export ZIP pack failed: {e:#}"))?;
        st.audit.record(
            actor,
            "mirror_ops.pack.export",
            &rep.pack_id,
            "ok",
            &format!(
                "kind={} blobs={} zip_bytes={} sha256={}",
                rep.kind, rep.included_blobs_count, rep.zip_bytes, rep.zip_sha256
            ),
        );
        let mut val = serde_json::to_value(&rep).unwrap_or_else(|_| json!({}));
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "download_url".to_string(),
                json!(format!("/api/v1/mirror-ops/exports/{}", rep.zip_filename)),
            );
        }
        Ok(val)
    };

    if is_async_query(query) {
        let init_msg = if use_live {
            if has_from {
                "기준 스냅샷 대비 현재 NAS 미러 변경분 스캔 및 증분 ZIP 생성 시작..."
            } else {
                "현재 NAS 미러 베이스(Base) 스냅샷 및 ZIP 생성 시작..."
            }
        } else {
            "리포 미러 ZIP 차분 계산 중..."
        };
        let job_id = start_pack_job("repo_export", "diffing", init_msg);
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        thread::spawn(move || match execute(&st, &actor, Some(&jid)) {
            Ok(val) => {
                let zname = val
                    .get("zip_filename")
                    .and_then(Value::as_str)
                    .unwrap_or("pack.zip")
                    .to_string();
                finish_pack_job(&jid, val, &format!("리포 미러 ZIP 생성 완료: {zname}"));
            }
            Err(e) => fail_pack_job(&jid, e),
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    match execute(state, admin_actor, None) {
        Ok(val) => send_serde_json(stream, 200, &val),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn handle_download_export(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    filename: &str,
    state: &AppState,
) {
    let source = query.get("source").map(String::as_str);
    let path = match resolve_pack_file(state.stream_gateway.mirror_root(), source, filename) {
        Ok(Some((_, p))) => p,
        Ok(None) => {
            send_error(stream, 404, "ZIP pack not found");
            return;
        }
        Err(e) => {
            send_error(stream, 400, &format!("{e:#}"));
            return;
        }
    };
    let Ok(mut f) = File::open(&path) else {
        send_error(stream, 404, "export pack not found");
        return;
    };
    let Ok(md) = f.metadata() else {
        send_error(stream, 500, "failed to stat export pack");
        return;
    };
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/zip\r\n\
         Content-Disposition: attachment; filename=\"{filename}\"\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        md.len()
    );
    if stream.write_all(header.as_bytes()).is_err() {
        return;
    }
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = stream.flush();
}

fn run_verified_import(
    state: &AppState,
    zip_path: &Path,
    opts: &ImportOptions,
    admin_actor: &str,
    source_label: &str,
    job_id: Option<&str>,
) -> Result<Value, String> {
    let mirror_root = state.stream_gateway.mirror_root();
    if let Some(id) = job_id {
        update_pack_job_stage(id, "inspecting", "ZIP 매니페스트 유형 판별 중...", 10);
    }
    let artifact_type = inspect_pack_artifact_type(zip_path).map_err(|e| format!("{e:#}"))?;
    let verifier = |manifest_bytes: &[u8], sig: &PackSignature| -> anyhow::Result<()> {
        if !sig.algorithm.eq_ignore_ascii_case("ed25519") {
            anyhow::bail!("unsupported pack signature algorithm: {}", sig.algorithm);
        }
        crate::trust_pki::TrustPki::verify_ed25519_raw(
            manifest_bytes,
            &sig.pubkey_hex,
            &sig.signature_hex,
        )
        .map_err(|e| anyhow::anyhow!(e))
    };

    match artifact_type.as_str() {
        ARTIFACT_TYPE_SECDB => {
            if let Some(id) = job_id {
                update_pack_job_stage(
                    id,
                    "reconstructing_secdb",
                    "Sec-DB 서명·압축 복원 및 원본 SQLite SHA-256 동일성 검증 중...",
                    40,
                );
            }
            let report = import_secdb_pack_zip(
                mirror_root,
                zip_path,
                opts.require_signature,
                Some(verifier),
            )
            .map_err(|e| format!("{e:#}"))?;

            if let Some(id) = job_id {
                update_pack_job_stage(
                    id,
                    "hot_reloading",
                    "Sec-DB 무중단 핫리로드 적용 중...",
                    85,
                );
            }
            let mut reloaded = false;
            let mut rescan_val = Value::Null;
            let zst_path = PathBuf::from(&report.zst_path);
            if let Ok(mut new_matcher) = rhel_secdb::Matcher::load_from_file(&zst_path) {
                let intel = state.matcher.read().unwrap().threat_intel().clone();
                new_matcher.set_threat_intel(intel);
                *state.matcher.write().unwrap() = new_matcher;
                *state.secdb_path.write().unwrap() = report.zst_path.clone();
                *state.secdb_sha256.write().unwrap() = report.zst_sha256.clone();
                reloaded = true;
                rescan_val = crate::vuln_review_api::reanalyze_all_inventories(
                    state,
                    admin_actor,
                    "mirror_ops.secdb.import",
                );
            }
            state.audit.record(
                admin_actor,
                "mirror_ops.secdb.import",
                &report.snapshot_id,
                "ok",
                &format!(
                    "source={} kind={} raw_sha256={} identity_verified={} hot_reloaded={} sig={}",
                    source_label,
                    report.kind,
                    report.raw_sqlite_sha256,
                    report.identity_verified,
                    reloaded,
                    report.signature_status
                ),
            );
            let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("hot_reloaded".to_string(), json!(reloaded));
                obj.insert("rescan".to_string(), rescan_val);
            }
            Ok(val)
        }
        ARTIFACT_TYPE_RELEASE => {
            if let Some(id) = job_id {
                update_pack_job_stage(
                    id,
                    "installing_release",
                    "릴리스 바이너리 서명·SHA-256 검증 및 배치 중...",
                    50,
                );
            }
            let target_bin_dir = state
                .agent_bin_dir
                .clone()
                .or_else(|| {
                    std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(Path::to_path_buf))
                })
                .unwrap_or_else(|| PathBuf::from("."));
            let report = import_release_pack_zip(
                &target_bin_dir,
                zip_path,
                opts.require_signature,
                Some(verifier),
            )
            .map_err(|e| format!("{e:#}"))?;
            state.audit.record(
                admin_actor,
                "mirror_ops.release.import",
                &report.pack_id,
                "ok",
                &format!(
                    "source={} installed={:?} staged={:?} sig={}",
                    source_label,
                    report.installed_binaries,
                    report.staged_binaries,
                    report.signature_status
                ),
            );
            Ok(serde_json::to_value(&report).unwrap_or_else(|_| json!({})))
        }
        _ => {
            let cb = job_id.map(|id| {
                let id_owned = id.to_string();
                move |p: PackProgress| {
                    let msg = format!(
                        "리포 미러 반입 중 ({}/{}) · {}",
                        p.done_items, p.total_items, p.current_item
                    );
                    update_pack_job_progress(&id_owned, &p, Some(&msg));
                }
            });
            let cb_ref: Option<&dyn Fn(PackProgress)> =
                cb.as_ref().map(|f| f as &dyn Fn(PackProgress));
            let cancel_flag = job_id.and_then(job_cancel_flag);
            let report = import_pack_zip_with_progress_cancellable(
                mirror_root,
                zip_path,
                opts,
                Some(verifier),
                cb_ref,
                cancel_flag.as_deref(),
            )
            .map_err(|e| format!("{e:#}"))?;
            let _ = state
                .trust_pki
                .sync_mirror_gpg_keys(mirror_root, admin_actor, false);
            state.audit.record(
                admin_actor,
                "mirror_ops.pack.import",
                &report.snapshot_id,
                "ok",
                &format!(
                    "source={} kind={} blobs_added={} blobs_reused={} repos={} identity={} sig={}",
                    source_label,
                    report.kind,
                    report.blobs_added,
                    report.blobs_reused,
                    report.repos_updated.len(),
                    report.identity_verified,
                    report.signature_status
                ),
            );
            Ok(serde_json::to_value(&report).unwrap_or_else(|_| json!({})))
        }
    }
}

fn handle_import_upload(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    if body.len() < 4 || &body[..2] != b"PK" {
        send_error(stream, 400, "uploaded file is not a valid ZIP archive (missing PK header)");
        return;
    }
    let allow_missing_parent = query
        .get("allow_missing_parent")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let prune_removed = !query
        .get("prune_removed")
        .is_some_and(|v| v == "0" || v.eq_ignore_ascii_case("false"));
    let require_signature = query
        .get("require_signature")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let expected_pubkey_hex = query
        .get("expected_pubkey_hex")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mirror_root = state.stream_gateway.mirror_root();
    let stage_dir = exports_dir(mirror_root);
    if let Err(e) = fs::create_dir_all(&stage_dir) {
        send_error(stream, 500, &format!("create staging dir: {e}"));
        return;
    }
    let tmp_zip = stage_dir.join(format!(".upload-{}.zip", unix_now()));
    if let Err(e) = fs::write(&tmp_zip, body) {
        send_error(stream, 500, &format!("write uploaded ZIP: {e}"));
        return;
    }

    let opts = ImportOptions {
        allow_missing_parent,
        prune_removed,
        require_signature,
        expected_pubkey_hex,
    };

    if is_async_query(query) {
        let job_id = start_pack_job("pack_import", "inspecting", "업로드된 ZIP 무결성 검증 시작...");
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        thread::spawn(move || {
            let res = run_verified_import(&st, &tmp_zip, &opts, &actor, "http_upload", Some(&jid));
            let _ = fs::remove_file(&tmp_zip);
            match res {
                Ok(report) => finish_pack_job(&jid, report, "통합 ZIP 반입 완료"),
                Err(msg) => fail_pack_job(&jid, format!("ZIP pack import failed: {msg}")),
            }
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    let res = run_verified_import(state, &tmp_zip, &opts, admin_actor, "http_upload", None);
    let _ = fs::remove_file(&tmp_zip);

    match res {
        Ok(report) => send_serde_json(stream, 200, &report),
        Err(msg) => send_error(stream, 400, &format!("ZIP pack import failed: {msg}")),
    }
}

fn handle_import_path(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    #[derive(Deserialize)]
    struct ImportPathReq {
        zip_path: String,
        #[serde(default)]
        allow_missing_parent: bool,
        #[serde(default = "default_true")]
        prune_removed: bool,
        #[serde(default)]
        require_signature: bool,
        #[serde(default)]
        expected_pubkey_hex: Option<String>,
    }
    fn default_true() -> bool {
        true
    }

    let req: ImportPathReq = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid import-path json: {e}"));
            return;
        }
    };
    let p = PathBuf::from(req.zip_path.trim());
    if !p.is_file() || !req.zip_path.trim().ends_with(".zip") {
        send_error(
            stream,
            400,
            &format!("ZIP file not found or invalid extension: {}", p.display()),
        );
        return;
    }

    let opts = ImportOptions {
        allow_missing_parent: req.allow_missing_parent,
        prune_removed: req.prune_removed,
        require_signature: req.require_signature,
        expected_pubkey_hex: req.expected_pubkey_hex,
    };

    if is_async_query(query) {
        let job_id = start_pack_job(
            "pack_import",
            "inspecting",
            &format!("{} 무결성 검증 및 반입 시작...", p.display()),
        );
        let jid = job_id.clone();
        let st = Arc::clone(state);
        let actor = admin_actor.to_string();
        thread::spawn(move || {
            let label = p.display().to_string();
            match run_verified_import(&st, &p, &opts, &actor, &label, Some(&jid)) {
                Ok(report) => finish_pack_job(&jid, report, "통합 ZIP 반입 완료"),
                Err(msg) => fail_pack_job(&jid, format!("ZIP pack import failed: {msg}")),
            }
        });
        send_serde_json(stream, 202, &json!({ "async": true, "job_id": job_id }));
        return;
    }

    match run_verified_import(
        state,
        &p,
        &opts,
        admin_actor,
        &p.display().to_string(),
        None,
    ) {
        Ok(report) => send_serde_json(stream, 200, &report),
        Err(msg) => send_error(stream, 400, &format!("ZIP pack import failed: {msg}")),
    }
}
