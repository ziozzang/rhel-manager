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
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_mirror::pack::{
    create_snapshot, diff_snapshots, export_pack_zip, exports_dir, import_pack_zip,
    list_export_packs, list_import_history, list_snapshot_pins, list_snapshots, set_snapshot_pin,
    validate_safe_id, ImportOptions, PackSignature, SnapshotOptions,
};
use rhel_mirror::secdb_pack::{
    create_secdb_snapshot, export_release_pack_zip, export_secdb_pack_zip,
    import_release_pack_zip, import_secdb_pack_zip, inspect_pack_artifact_type,
    list_secdb_snapshots, ARTIFACT_TYPE_RELEASE, ARTIFACT_TYPE_SECDB,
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
    state: &AppState,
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
        ("GET", ["snapshots"]) => handle_list_snapshots(stream, state),
        ("POST", ["snapshots"]) => handle_create_snapshot(stream, body, admin_actor, state),
        ("POST", ["snapshots", "pin"]) => handle_pin_snapshot(stream, body, admin_actor, state),
        ("POST", ["diff"]) => handle_diff_snapshots(stream, body, state),
        ("POST", ["export"]) => handle_export_pack(stream, body, admin_actor, state),
        ("GET", ["secdb", "snapshots"]) => handle_list_secdb_snapshots(stream, state),
        ("POST", ["secdb", "snapshots"]) => handle_create_secdb_snapshot(stream, body, admin_actor, state),
        ("POST", ["secdb", "export"]) => handle_export_secdb_pack(stream, body, admin_actor, state),
        ("POST", ["release", "export"]) => handle_export_release_pack(stream, body, admin_actor, state),
        ("POST", ["db", "compact"]) => handle_compact_db(stream, admin_actor, state),
        ("GET", ["backup", "state"]) => handle_backup_state(stream, admin_actor, state),
        ("GET", ["exports", filename]) => handle_download_export(stream, filename, state),
        ("POST", ["import"]) => handle_import_upload(stream, query, body, admin_actor, state),
        ("POST", ["import-path"]) => handle_import_path(stream, body, admin_actor, state),
        _ => send_error(stream, 404, "unknown mirror-ops endpoint"),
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

    send_serde_json(
        stream,
        200,
        &json!({
            "mirror_root": mirror_root.display().to_string(),
            "mirror_bin_available": find_mirror_binary(state).is_some(),
            "sync": st,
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

    let snap_summaries: Vec<Value> = snaps
        .into_iter()
        .map(|s| {
            let repo_ids: Vec<String> = s.repos.keys().cloned().collect();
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
                "canonical_state_sha256": s.canonical_state_sha256,
                "manifest_sha256": s.manifest_sha256,
            })
        })
        .collect();

    send_serde_json(
        stream,
        200,
        &json!({
            "mirror_root": mirror_root.display().to_string(),
            "deployment_mode": state.deployment_mode,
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
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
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
        // Prefer latest built SQLite Sec-DB (or active zst/sqlite file)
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
    let mirror_root = state.stream_gateway.mirror_root();
    let ver = jiff::Timestamp::now().to_string();
    match create_secdb_snapshot(
        mirror_root,
        &source_path,
        req.snapshot_id.as_deref(),
        &req.label,
        &ver,
    ) {
        Ok(snap) => {
            state.audit.record(
                admin_actor,
                "mirror_ops.secdb.snapshot",
                &snap.snapshot_id,
                "ok",
                &format!(
                    "raw_sha256={} raw_bytes={} zst_bytes={}",
                    snap.raw_sqlite_sha256, snap.raw_sqlite_size, snap.zst_size
                ),
            );
            send_serde_json(stream, 201, &snap);
        }
        Err(e) => send_error(stream, 400, &format!("create Sec-DB snapshot failed: {e:#}")),
    }
}

fn handle_export_secdb_pack(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    #[derive(Deserialize)]
    struct Req {
        #[serde(default)]
        from_snapshot_id: Option<String>,
        to_snapshot_id: String,
    }
    let req: Req = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid secdb export json: {e}"));
            return;
        }
    };
    let to_id = match validate_safe_id(&req.to_snapshot_id) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("{e:#}"));
            return;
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
    let filename = if let Some(ref f) = from_clean {
        format!("secdb-delta-{f}-to-{to_id}.zip")
    } else {
        format!("secdb-base-{to_id}.zip")
    };
    let mirror_root = state.stream_gateway.mirror_root();
    let out_path = exports_dir(mirror_root).join(&filename);
    let trust_pki = &state.trust_pki;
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
    match export_secdb_pack_zip(
        mirror_root,
        from_clean.as_deref(),
        &to_id,
        &out_path,
        Some(signer),
    ) {
        Ok(rep) => {
            state.audit.record(
                admin_actor,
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
            send_serde_json(stream, 200, &val);
        }
        Err(e) => send_error(stream, 400, &format!("Sec-DB ZIP export failed: {e:#}")),
    }
}

fn handle_export_release_pack(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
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
    let bin_dir = crate::bootstrap::candidate_bin_dirs(state)
        .into_iter()
        .find(|d| d.join("rhel-sec-server").is_file() || d.join("rhel-sec-scanner-linux-x86_64").is_file())
        .or_else(|| std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)))
        .unwrap_or_else(|| PathBuf::from("."));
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
    let out_path = exports_dir(state.stream_gateway.mirror_root()).join(&filename);
    let trust_pki = &state.trust_pki;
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
    match export_release_pack_zip(&bin_dir, &safe_ver, &safe_arch, &out_path, Some(signer)) {
        Ok(rep) => {
            state.audit.record(
                admin_actor,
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
            send_serde_json(stream, 200, &val);
        }
        Err(e) => send_error(stream, 400, &format!("release ZIP export failed: {e:#}")),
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
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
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

    let mirror_root = state.stream_gateway.mirror_root();
    match create_snapshot(
        mirror_root,
        &SnapshotOptions {
            snapshot_id: req.snapshot_id,
            label: req.label,
            repos: req.repos,
            include_keys: req.include_keys,
            include_security_feeds: req.include_security_feeds,
            include_runtimes: req.include_runtimes,
        },
    ) {
        Ok(snap) => {
            state.audit.record(
                admin_actor,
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
            send_serde_json(
                stream,
                201,
                &json!({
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
                    "manifest_sha256": snap.manifest_sha256,
                }),
            );
        }
        Err(e) => send_error(stream, 400, &format!("create snapshot failed: {e:#}")),
    }
}

fn handle_diff_snapshots(stream: &mut TcpStream, body: &[u8], state: &AppState) {
    #[derive(Deserialize)]
    struct DiffReq {
        #[serde(default)]
        from_snapshot_id: Option<String>,
        to_snapshot_id: String,
    }
    let req: DiffReq = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid diff json: {e}"));
            return;
        }
    };
    let mirror_root = state.stream_gateway.mirror_root();
    match diff_snapshots(
        mirror_root,
        req.from_snapshot_id.as_deref(),
        &req.to_snapshot_id,
    ) {
        Ok(diff) => send_serde_json(stream, 200, &diff),
        Err(e) => send_error(stream, 400, &format!("diff snapshots failed: {e:#}")),
    }
}

fn handle_export_pack(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    #[derive(Deserialize)]
    struct ExportReq {
        #[serde(default)]
        from_snapshot_id: Option<String>,
        to_snapshot_id: String,
        #[serde(default)]
        filename: String,
    }
    let req: ExportReq = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid export json: {e}"));
            return;
        }
    };

    let to_id = match validate_safe_id(&req.to_snapshot_id) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("{e:#}"));
            return;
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

    let filename = if !req.filename.trim().is_empty() {
        let base = req.filename.trim().trim_end_matches(".zip");
        match validate_safe_id(base) {
            Ok(safe) => format!("{safe}.zip"),
            Err(e) => {
                send_error(stream, 400, &format!("invalid filename: {e:#}"));
                return;
            }
        }
    } else if let Some(ref f) = from_clean {
        format!("delta-{f}-to-{to_id}.zip")
    } else {
        format!("base-{to_id}.zip")
    };

    let mirror_root = state.stream_gateway.mirror_root();
    let out_path = exports_dir(mirror_root).join(&filename);
    let trust_pki = &state.trust_pki;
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

    match export_pack_zip(
        mirror_root,
        from_clean.as_deref(),
        &to_id,
        &out_path,
        Some(signer),
    ) {
        Ok(rep) => {
            state.audit.record(
                admin_actor,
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
            send_serde_json(stream, 200, &val);
        }
        Err(e) => send_error(stream, 400, &format!("export ZIP pack failed: {e:#}")),
    }
}

fn handle_download_export(stream: &mut TcpStream, filename: &str, state: &AppState) {
    if !filename.ends_with(".zip") {
        send_error(stream, 400, "only .zip pack downloads are permitted");
        return;
    }
    let stem = filename.trim_end_matches(".zip");
    if validate_safe_id(stem).is_err() {
        send_error(stream, 400, "invalid export pack filename");
        return;
    }
    let path = exports_dir(state.stream_gateway.mirror_root()).join(filename);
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
) -> Result<Value, String> {
    let mirror_root = state.stream_gateway.mirror_root();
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
            let report = import_secdb_pack_zip(
                mirror_root,
                zip_path,
                opts.require_signature,
                Some(verifier),
            )
            .map_err(|e| format!("{e:#}"))?;

            // Hot-reload active Sec-DB into Matcher immediately (preserving threat intel)!
            let mut reloaded = false;
            let zst_path = PathBuf::from(&report.zst_path);
            if let Ok(mut new_matcher) = rhel_secdb::Matcher::load_from_file(&zst_path) {
                let intel = state.matcher.read().unwrap().threat_intel().clone();
                new_matcher.set_threat_intel(intel);
                *state.matcher.write().unwrap() = new_matcher;
                *state.secdb_path.write().unwrap() = report.zst_path.clone();
                *state.secdb_sha256.write().unwrap() = report.zst_sha256.clone();
                if let Ok(mut cache) = state.fleet_summary_cache.write() {
                    cache.clear();
                }
                reloaded = true;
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
            }
            Ok(val)
        }
        ARTIFACT_TYPE_RELEASE => {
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
            let report = import_pack_zip(mirror_root, zip_path, opts, Some(verifier))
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
    state: &AppState,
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
    let res = run_verified_import(state, &tmp_zip, &opts, admin_actor, "http_upload");
    let _ = fs::remove_file(&tmp_zip);

    match res {
        Ok(report) => send_serde_json(stream, 200, &report),
        Err(msg) => send_error(stream, 400, &format!("ZIP pack import failed: {msg}")),
    }
}

fn handle_import_path(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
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
    match run_verified_import(
        state,
        &p,
        &opts,
        admin_actor,
        &p.display().to_string(),
    ) {
        Ok(report) => send_serde_json(stream, 200, &report),
        Err(msg) => send_error(stream, 400, &format!("ZIP pack import failed: {msg}")),
    }
}
