//! Persistent host snapshot ingestion, raw `rpmdb` artifact storage, and snapshot query APIs.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use flate2::read::GzDecoder;
use rhel_control::snapshots::{AgentSnapshotRecord, RawRpmdbMeta};
use rhel_core::json::{obj, JsonValue};
use rhel_core::model::{AgentRecord, HostScan, InstalledPackage, ServiceBinding, TargetMeta};
use rhel_core::sha256::sha256_hex;
use rhel_core::storage_path::{safe_join, StorageName};
use rhel_rpmdb::{read_snapshot, Backend, ReadSeek};
use serde_json::{json, Value};

use crate::{scan_storage, send_error, send_json, unix_now, AppState};

const MAX_RAW_RPMDB_UNCOMPRESSED: usize = 64 << 20;

fn format_iso_utc(secs: u64) -> String {
    jiff::Timestamp::from_second(secs as i64)
        .map(|ts| ts.to_string())
        .unwrap_or_else(|_| secs.to_string())
}

fn decompress_bounded(bytes: &[u8], compression: &str) -> Result<Vec<u8>, String> {
    match compression {
        "" | "none" => {
            if bytes.len() > MAX_RAW_RPMDB_UNCOMPRESSED {
                return Err("raw rpmdb exceeds uncompressed limit".to_string());
            }
            Ok(bytes.to_vec())
        }
        "gzip" | "gz" => {
            let decoder = GzDecoder::new(Cursor::new(bytes));
            let mut out = Vec::new();
            decoder
                .take((MAX_RAW_RPMDB_UNCOMPRESSED as u64) + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("decompress gzip rpmdb: {e}"))?;
            if out.len() > MAX_RAW_RPMDB_UNCOMPRESSED {
                return Err("decompressed rpmdb exceeds 64 MiB limit".to_string());
            }
            Ok(out)
        }
        other => Err(format!("unsupported rpmdb compression: {other}")),
    }
}

fn save_raw_rpmdb_artifact(
    scan_dir: &Path,
    agent_id: &str,
    snapshot_id: &str,
    blob_bytes: &[u8],
    backend: &str,
    compression: &str,
    wal_bytes: Option<&[u8]>,
) -> Result<String, String> {
    if StorageName::new(agent_id).is_err() || StorageName::new(snapshot_id).is_err() {
        return Err("invalid agent_id or snapshot_id for artifact storage".to_string());
    }
    let rpmdb_root = scan_dir.join("rpmdb");
    fs::create_dir_all(&rpmdb_root).map_err(|e| format!("create rpmdb root: {e}"))?;
    let agent_dir = safe_join(&rpmdb_root, [agent_id]).map_err(|e| format!("agent dir: {e}"))?;
    fs::create_dir_all(&agent_dir).map_err(|e| format!("create agent rpmdb dir: {e}"))?;

    let ext = match (compression, backend) {
        ("gzip" | "gz", _) => "rpmdb.gz",
        ("zstd" | "zst", _) => "rpmdb.zst",
        (_, "bdb") => "rpmdb.bdb",
        _ => "rpmdb.sqlite",
    };
    let fname = format!("{snapshot_id}.{ext}");
    let dest = safe_join(&agent_dir, [&fname]).map_err(|e| format!("artifact path: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(&agent_dir)
        .map_err(|e| format!("create temp blob: {e}"))?;
    tmp.write_all(blob_bytes)
        .map_err(|e| format!("write rpmdb blob: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("sync rpmdb blob: {e}"))?;
    tmp.persist_noclobber(&dest)
        .map_err(|e| format!("persist rpmdb blob: {}", e.error))?;

    if let Some(wal) = wal_bytes.filter(|w| !w.is_empty()) {
        let wal_name = format!("{snapshot_id}.rpmdb-wal");
        if let Ok(wal_dest) = safe_join(&agent_dir, [&wal_name]) {
            if let Ok(mut wtmp) = tempfile::NamedTempFile::new_in(&agent_dir) {
                if wtmp.write_all(wal).is_ok() {
                    let _ = wtmp.persist_noclobber(&wal_dest);
                }
            }
        }
    }

    Ok(dest.to_string_lossy().into_owned())
}

pub(super) fn remove_retired_paths(scan_dir: &Path, paths: &[String]) {
    let Ok(rpmdb_root) = scan_dir.join("rpmdb").canonicalize() else {
        return;
    };
    for raw in paths {
        let p = Path::new(raw);
        if let Ok(canon) = p.canonicalize() {
            if canon.starts_with(&rpmdb_root) {
                let _ = fs::remove_file(&canon);
                if let Some(stem) = canon.file_name().and_then(|n| n.to_str()) {
                    if let Some(base) = stem.split('.').next() {
                        if let Some(parent) = canon.parent() {
                            let _ = fs::remove_file(parent.join(format!("{base}.rpmdb-wal")));
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn remove_agent_artifacts(scan_dir: &Path, agent_id: &str, retired_paths: &[String]) {
    remove_retired_paths(scan_dir, retired_paths);
    if StorageName::new(agent_id).is_ok() {
        let rpmdb_root = scan_dir.join("rpmdb");
        if let Ok(agent_dir) = safe_join(&rpmdb_root, [agent_id]) {
            if agent_dir.is_dir() {
                let _ = fs::remove_dir_all(agent_dir);
            }
        }
    }
}

pub(super) fn parse_packages_value(val: &Value) -> Result<Vec<InstalledPackage>, String> {
    let Some(arr) = val.as_array() else {
        return Ok(Vec::new());
    };
    let mut pkgs = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let epoch = item
            .get("epoch")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        rhel_core::rpmver::parse_epoch(Some(&epoch)).map_err(|e| format!("package {name}: {e}"))?;
        let provides = item
            .get("provides")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let requires = item
            .get("requires")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        pkgs.push(InstalledPackage {
            source_rpm: item
                .get("source_rpm")
                .and_then(Value::as_str)
                .map(str::to_owned),
            name,
            epoch,
            version: item
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            release: item
                .get("release")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            arch: item
                .get("arch")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            install_time: item
                .get("install_time")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            provides,
            requires,
        });
    }
    Ok(pkgs)
}

pub(super) fn parse_services_value(val: &Value) -> Vec<ServiceBinding> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|s| {
            let unit = s.get("unit").and_then(Value::as_str)?.trim().to_string();
            if unit.is_empty() {
                return None;
            }
            let state = s
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("active")
                .to_string();
            let packages = s
                .get("packages")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            Some(ServiceBinding {
                unit,
                state,
                packages,
            })
        })
        .collect()
}

pub(super) fn extract_runtime_from_proc(proc_val: &Value) -> (Vec<String>, Vec<String>) {
    let mut libs = BTreeSet::new();
    let mut procs = BTreeSet::new();
    if let Some(arr) = proc_val.get("mapped_libs").and_then(Value::as_array) {
        for v in arr {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                libs.insert(s.to_string());
            }
        }
    }
    if let Some(arr) = proc_val.get("processes").and_then(Value::as_array) {
        for p in arr {
            if let Some(c) = p
                .get("comm")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                procs.insert(c.to_string());
            }
            if let Some(ex) = p
                .get("exe")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                procs.insert(ex.to_string());
            }
            if let Some(ml) = p.get("mapped_libs").and_then(Value::as_array) {
                for v in ml {
                    if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        libs.insert(s.to_string());
                    }
                }
            }
        }
    }
    (libs.into_iter().collect(), procs.into_iter().collect())
}

pub(super) fn host_scan_from_snapshot(snap: &AgentSnapshotRecord) -> HostScan {
    let packages = snap
        .payload
        .get("packages")
        .and_then(|v| parse_packages_value(v).ok())
        .unwrap_or_default();
    let services = snap
        .payload
        .get("services")
        .map(parse_services_value)
        .unwrap_or_default();
    let proc_val = snap
        .payload
        .get("proc")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let (mapped_libs, running_procs) = extract_runtime_from_proc(&proc_val);
    let mut meta = TargetMeta {
        tags: snap.tags.clone(),
        kernel: snap.kernel.clone(),
        mapped_libs,
        running_procs,
        ..Default::default()
    };
    if snap.bad_blobs > 0 {
        meta.rpmdb_bad_blobs = Some(snap.bad_blobs);
    }
    HostScan {
        scan_id: snap.snapshot_id.clone(),
        hostname: snap.hostname.clone(),
        os_name: snap.os_name.clone(),
        os_version: snap.os_version.clone(),
        arch: snap.arch.clone(),
        kernel: snap.kernel.clone(),
        scanned_at: snap.scanned_at.to_string(),
        scanner_version: snap.scanner_version.clone(),
        meta,
        packages,
        services,
    }
}

fn extract_proc_counts(proc_val: &Value) -> (usize, usize, usize, usize) {
    let processes = proc_val
        .get("processes")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let listeners = proc_val
        .get("listeners")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let mut libs = BTreeSet::new();
    let mut units = BTreeSet::new();
    if let Some(arr) = proc_val.get("mapped_libs").and_then(Value::as_array) {
        for v in arr {
            if let Some(s) = v.as_str() {
                libs.insert(s.to_string());
            }
        }
    }
    if let Some(arr) = proc_val.get("processes").and_then(Value::as_array) {
        for p in arr {
            if let Some(u) = p
                .get("unit")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                units.insert(u.to_string());
            }
            if let Some(ml) = p.get("mapped_libs").and_then(Value::as_array) {
                for v in ml {
                    if let Some(s) = v.as_str() {
                        libs.insert(s.to_string());
                    }
                }
            }
        }
    }
    if let Some(arr) = proc_val.get("services").and_then(Value::as_array) {
        for s in arr {
            if let Some(u) = s.as_str().or_else(|| s.get("unit").and_then(Value::as_str)) {
                if !u.is_empty() {
                    units.insert(u.to_string());
                }
            }
        }
    }
    (processes, units.len(), libs.len(), listeners)
}

fn packages_to_json_value(packages: &[InstalledPackage]) -> Value {
    Value::Array(
        packages
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "epoch": p.epoch,
                    "version": p.version,
                    "release": p.release,
                    "arch": p.arch,
                    "install_time": p.install_time,
                    "source_rpm": p.source_rpm,
                    "provides": p.provides,
                    "requires": p.requires,
                })
            })
            .collect(),
    )
}

pub(super) fn handle_agent_snapshot_upload(
    stream: &mut TcpStream,
    agent_id: &str,
    body: &[u8],
    scan_agent: Option<&AgentRecord>,
    admin_actor: &str,
    state: &AppState,
) {
    if StorageName::new(agent_id).is_err() {
        send_error(stream, 400, "invalid agent_id");
        return;
    }
    if let Some(agt) = scan_agent {
        if agt.agent_id != agent_id {
            send_error(stream, 403, "bearer token does not match target agent");
            return;
        }
    }
    let Some(agent) = state.auth.get_agent(agent_id) else {
        send_error(stream, 404, "agent not found");
        return;
    };
    if agent.revoked {
        send_error(stream, 401, "agent token revoked");
        return;
    }

    let req: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid snapshot json: {e}"));
            return;
        }
    };

    let hostname = req
        .get("hostname")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(agent.hostname.as_str())
        .to_string();
    if hostname != agent.hostname {
        send_error(
            stream,
            403,
            "snapshot hostname does not match registered agent",
        );
        return;
    }

    let snapshot_id = req
        .get("snapshot_id")
        .or_else(|| req.get("scan_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| scan_storage::generated_id(&hostname, "snap-"));
    if StorageName::new(&snapshot_id).is_err() {
        send_error(stream, 400, "invalid snapshot_id");
        return;
    }

    let now = unix_now();
    let scanned_at = req
        .get("scanned_at")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .filter(|&t| t > 0)
        .unwrap_or(now);
    let scanned_at_iso = req
        .get("scanned_at_iso")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format_iso_utc(scanned_at));

    let os_name = req
        .get("os_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(agent.os_name.as_str())
        .to_string();
    let os_version = req
        .get("os_version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(agent.os_version.as_str())
        .to_string();
    let arch = req
        .get("arch")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(agent.arch.as_str())
        .to_string();
    let kernel = req
        .get("kernel")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(agent.kernel.as_str())
        .to_string();
    let scanner_version = req
        .get("scanner_version")
        .and_then(Value::as_str)
        .unwrap_or("rhel-sec-scanner")
        .to_string();
    let owner = req
        .get("owner")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(agent.effective_owner())
        .to_string();
    let service_mode = req
        .get("service_mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(agent.effective_service_mode())
        .to_string();
    let root_capable = req
        .get("root_capable")
        .and_then(Value::as_bool)
        .unwrap_or(agent.root_capable);
    let reboot_required = req
        .get("reboot_required")
        .and_then(Value::as_bool)
        .unwrap_or(agent.reboot_required);

    let mut meta = agent.meta.clone();
    if let Some(meta_val) = req.get("meta") {
        if let Ok(parsed_core) = rhel_core::json::parse(&meta_val.to_string()) {
            match TargetMeta::checked_from_json(&parsed_core) {
                Ok(m) => {
                    if !m.machine_id.is_empty() {
                        meta.machine_id = m.machine_id;
                    }
                    if !m.ip_addrs.is_empty() {
                        meta.ip_addrs = m.ip_addrs;
                    }
                    if !m.tags.is_empty() {
                        meta.tags = m.tags;
                    }
                    if !m.target_type.is_empty() {
                        meta.target_type = m.target_type;
                    }
                    if m.rpmdb_bad_blobs.is_some() {
                        meta.rpmdb_bad_blobs = m.rpmdb_bad_blobs;
                    }
                }
                Err(e) => {
                    send_error(stream, 400, &e);
                    return;
                }
            }
        }
    }
    if let Some(tags_arr) = req.get("tags").and_then(Value::as_array) {
        let tags: Vec<String> = tags_arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect();
        if !tags.is_empty() {
            meta.tags = tags;
        }
    }
    if meta.assigned_admin.is_empty() {
        meta.assigned_admin = agent.assigned_admin.clone();
    }

    let mut packages = match req.get("packages") {
        Some(v) => match parse_packages_value(v) {
            Ok(p) => p,
            Err(e) => {
                send_error(stream, 400, &e);
                return;
            }
        },
        None => Vec::new(),
    };
    let services = req
        .get("services")
        .map(parse_services_value)
        .unwrap_or_default();

    let mut raw_rpmdb = RawRpmdbMeta::default();
    if let Some(raw_obj) = req.get("raw_rpmdb").filter(|v| v.is_object()) {
        if let Some(b64) = raw_obj
            .get("data_b64")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let compression = raw_obj
                .get("compression")
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_ascii_lowercase();
            let compressed_bytes = match BASE64.decode(b64.as_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    send_error(stream, 400, &format!("invalid raw_rpmdb base64: {e}"));
                    return;
                }
            };
            let compressed_sha = sha256_hex(&compressed_bytes);
            let uncompressed_bytes = match decompress_bounded(&compressed_bytes, &compression) {
                Ok(u) => u,
                Err(e) => {
                    send_error(stream, 400, &e);
                    return;
                }
            };
            let uncompressed_sha = sha256_hex(&uncompressed_bytes);
            if let Some(expected_sha) = raw_obj
                .get("sha256")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                if !expected_sha.eq_ignore_ascii_case(&uncompressed_sha) {
                    send_error(stream, 400, "raw_rpmdb sha256 mismatch");
                    return;
                }
            }

            let wal_uncompressed = if let Some(wb64) = raw_obj
                .get("wal_b64")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let wcomp = BASE64
                    .decode(wb64.as_bytes())
                    .map_err(|e| format!("invalid wal_b64: {e}"));
                match wcomp.and_then(|b| decompress_bounded(&b, &compression)) {
                    Ok(w) => Some(w),
                    Err(e) => {
                        send_error(stream, 400, &e);
                        return;
                    }
                }
            } else {
                None
            };

            let mut wal_cursor = wal_uncompressed.as_ref().map(Cursor::new);
            let parsed_snap = match read_snapshot(
                Cursor::new(&uncompressed_bytes),
                wal_cursor.as_mut().map(|c| c as &mut dyn ReadSeek),
            ) {
                Ok(s) => s,
                Err(e) => {
                    send_error(stream, 400, &format!("invalid raw rpmdb database: {e}"));
                    return;
                }
            };
            let backend_str = match parsed_snap.backend {
                Backend::Sqlite => "sqlite",
                Backend::BerkeleyDb => "bdb",
            };
            let saved_path = match save_raw_rpmdb_artifact(
                &state.scan_dir,
                agent_id,
                &snapshot_id,
                &compressed_bytes,
                backend_str,
                &compression,
                wal_uncompressed.as_deref(),
            ) {
                Ok(p) => p,
                Err(e) => {
                    send_error(stream, 500, &e);
                    return;
                }
            };

            let mut parsed_pkgs: Vec<InstalledPackage> = parsed_snap
                .packages
                .into_iter()
                .map(rhel_rpmdb::Package::into_installed)
                .collect();
            parsed_pkgs.sort_by(|a, b| a.name.cmp(&b.name));
            if !parsed_pkgs.is_empty() || packages.is_empty() {
                packages = parsed_pkgs;
            }
            meta.rpmdb_bad_blobs = Some(parsed_snap.bad_blobs);

            raw_rpmdb = RawRpmdbMeta {
                present: true,
                path: saved_path,
                sha256: uncompressed_sha,
                compressed_sha256: compressed_sha,
                bytes: compressed_bytes.len() as u64,
                uncompressed_bytes: uncompressed_bytes.len() as u64,
                backend: backend_str.to_string(),
                compression,
                bad_blobs: parsed_snap.bad_blobs,
                wal_present: wal_uncompressed.as_ref().is_some_and(|w| !w.is_empty()),
                wal_bytes: wal_uncompressed.as_ref().map_or(0, |w| w.len() as u64),
            };
        }
    }

    let state_hash = req
        .get("state_hash")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if !raw_rpmdb.sha256.is_empty() {
                raw_rpmdb.sha256.clone()
            } else {
                sha256_hex(
                    packages
                        .iter()
                        .map(|p| format!("{}:{}-{}.{}\n", p.name, p.epoch, p.version, p.release))
                        .collect::<String>()
                        .as_bytes(),
                )
            }
        });

    let proc_val = req.get("proc").cloned().unwrap_or_else(|| json!({}));
    let dnf_val = req
        .get("dnf_context")
        .or_else(|| req.get("dnf"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let hw_val = req
        .get("hardware_facts")
        .cloned()
        .unwrap_or_else(|| json!({}));
    crate::host_meta_api::persist_facts_from_value(state, agent_id, &req, scanned_at);
    let os_release_val = req.get("os_release").cloned().unwrap_or_else(|| {
        json!({
            "name": os_name,
            "version": os_version,
        })
    });
    let (proc_cnt, mut svc_cnt, mapped_libs_cnt, listener_cnt) = extract_proc_counts(&proc_val);
    if svc_cnt == 0 {
        svc_cnt = services.len();
    }

    let mut scan_meta = meta.clone();
    let (mapped_libs, running_procs) = extract_runtime_from_proc(&proc_val);
    scan_meta.mapped_libs = mapped_libs;
    scan_meta.running_procs = running_procs;
    if scan_meta.kernel.is_empty() {
        scan_meta.kernel = kernel.clone();
    }

    let scan = HostScan {
        scan_id: snapshot_id.clone(),
        hostname: hostname.clone(),
        os_name: os_name.clone(),
        os_version: os_version.clone(),
        arch: arch.clone(),
        kernel: kernel.clone(),
        scanned_at: scanned_at.to_string(),
        scanner_version: scanner_version.clone(),
        meta: scan_meta,
        packages: packages.clone(),
        services: services.clone(),
    };

    let summary = match state.store_scan(scan, Some(&agent.hostname), None) {
        Ok(s) => s,
        Err((code, msg)) => {
            send_error(stream, code, msg);
            return;
        }
    };
    // Keep only the latest scan per enrolled hostname in `state.scans` so host selectors
    // never show duplicate entries for the same server (full history stays in `web_agent_snapshots`).
    if let Ok(mut guard) = state.scans.write() {
        let stale_ids: Vec<String> = guard
            .values()
            .filter(|s| s.hostname == hostname && s.scan_id != snapshot_id)
            .map(|s| s.scan_id.clone())
            .collect();
        for sid in stale_ids {
            let _ = state.records.remove(&sid);
            guard.remove(&sid);
        }
    }

    let pending_services: Vec<String> = req
        .get("pending_services")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_else(|| {
            services
                .iter()
                .filter(|s| s.state == "needs-restart")
                .map(|s| s.unit.clone())
                .collect()
        });

    let _ = state.auth.update_agent_snapshot_info(
        agent_id,
        &os_name,
        &os_version,
        &arch,
        &kernel,
        &owner,
        &service_mode,
        Some(&meta.tags),
        Some(root_capable),
        Some(reboot_required),
        Some(pending_services.clone()),
        scanned_at,
    );

    let sync_trigger = req
        .get("sync_trigger")
        .and_then(Value::as_str)
        .unwrap_or("");
    let non_rpm_val = req
        .get("non_rpm_inventory")
        .cloned()
        .unwrap_or_else(|| json!({}));

    // Deduplicate unchanged periodic snapshots so 5-min/6-hour heartbeats never bloat SQLite.
    let is_unchanged_periodic = (sync_trigger.is_empty() || sync_trigger == "periodic")
        && non_rpm_val.as_object().is_none_or(|m| m.is_empty())
        && state
            .snapshots
            .latest_for_agent(agent_id)
            .is_some_and(|prev| prev.state_hash == state_hash && prev.package_count == packages.len());

    if is_unchanged_periodic {
        let resp = serde_json::to_vec(&json!({
            "ok": true,
            "deduplicated": true,
            "snapshot_id": snapshot_id,
            "agent_id": agent_id,
            "package_count": packages.len(),
            "state_hash": state_hash,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        crate::send_response(stream, 200, "application/json; charset=utf-8", &resp, None);
        return;
    }

    let payload = json!({
        "owner": owner,
        "tags": meta.tags,
        "service_mode": service_mode,
        "root_capable": root_capable,
        "reboot_required": reboot_required,
        "pending_services": pending_services,
        "sync_trigger": sync_trigger,
        "os_release": os_release_val,
        "packages": packages_to_json_value(&packages),
        "services": services.iter().map(|s| json!({"unit": s.unit, "state": s.state, "packages": s.packages})).collect::<Vec<_>>(),
        "proc": proc_val,
        "dnf": dnf_val,
        "dnf_context": dnf_val,
        "hardware_facts": hw_val,
        "non_rpm_inventory": non_rpm_val,
    });

    let rec = AgentSnapshotRecord {
        snapshot_id: snapshot_id.clone(),
        agent_id: agent_id.to_string(),
        hostname: hostname.clone(),
        os_name,
        os_version,
        arch,
        kernel,
        scanned_at,
        scanned_at_iso: scanned_at_iso.clone(),
        scanner_version,
        state_hash: state_hash.clone(),
        owner,
        tags: meta.tags.clone(),
        service_mode,
        root_capable,
        package_count: packages.len(),
        bad_blobs: meta.rpmdb_bad_blobs.unwrap_or(0),
        process_count: proc_cnt,
        service_count: svc_cnt,
        mapped_libs_count: mapped_libs_cnt,
        listener_count: listener_cnt,
        raw_rpmdb: raw_rpmdb.clone(),
        payload,
        created_at: now,
    };

    match state.snapshots.save_snapshot(&rec) {
        Ok(retired) => remove_retired_paths(&state.scan_dir, &retired),
        Err(e) => {
            send_error(stream, 500, &format!("failed to persist snapshot: {e}"));
            return;
        }
    }
    crate::vuln_review_api::cache_agent_summary(state, agent_id, &snapshot_id, &summary);

    state.audit.record(
        admin_actor,
        "agent.snapshot",
        &hostname,
        if meta.rpmdb_is_partial() {
            "partial"
        } else {
            "ok"
        },
        &format!(
            "agent_id={}, snapshot_id={}, pkgs={}, procs={}, libs={}, raw_rpmdb_bytes={}, vuln={}, kev={}",
            agent_id,
            snapshot_id,
            packages.len(),
            proc_cnt,
            mapped_libs_cnt,
            raw_rpmdb.bytes,
            summary.vulnerable_packages,
            summary.kev_count
        ),
    );

    let resp = serde_json::json!({
        "snapshot_id": snapshot_id,
        "scan_id": summary.scan_id,
        "agent_id": agent_id,
        "hostname": hostname,
        "scanned_at": scanned_at,
        "scanned_at_iso": scanned_at_iso,
        "state_hash": state_hash,
        "package_count": packages.len(),
        "bad_blobs": meta.rpmdb_bad_blobs.unwrap_or(0),
        "process_count": proc_cnt,
        "service_count": svc_cnt,
        "mapped_libs_count": mapped_libs_cnt,
        "listener_count": listener_cnt,
        "raw_rpmdb": raw_rpmdb,
        "vulnerable_packages": summary.vulnerable_packages,
        "total_findings": summary.total_findings,
        "kev_count": summary.kev_count,
    });
    let resp_bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
    crate::send_response(
        stream,
        201,
        "application/json; charset=utf-8",
        &resp_bytes,
        None,
    );
}

/// Also persists agent snapshot state when an authenticated agent uses legacy `/api/v1/scans`
/// or `/api/v1/scans/rpmdb`.
pub(super) fn record_legacy_scan_snapshot(
    state: &AppState,
    agent: &AgentRecord,
    scan: &HostScan,
    raw_rpmdb_bytes: Option<&[u8]>,
    summary: Option<&rhel_core::model::ScanSummary>,
) {
    let scanned_at = scan
        .scanned_at
        .parse::<u64>()
        .ok()
        .filter(|&t| t > 0)
        .unwrap_or_else(unix_now);
    let mut raw_meta = RawRpmdbMeta::default();
    if let Some(raw) = raw_rpmdb_bytes {
        if let Ok(path) = save_raw_rpmdb_artifact(
            &state.scan_dir,
            &agent.agent_id,
            &scan.scan_id,
            raw,
            "sqlite",
            "none",
            None,
        ) {
            raw_meta = RawRpmdbMeta {
                present: true,
                path,
                sha256: sha256_hex(raw),
                compressed_sha256: sha256_hex(raw),
                bytes: raw.len() as u64,
                uncompressed_bytes: raw.len() as u64,
                backend: "sqlite".to_string(),
                compression: "none".to_string(),
                bad_blobs: scan.meta.rpmdb_bad_blobs.unwrap_or(0),
                wal_present: false,
                wal_bytes: 0,
            };
        }
    }
    let state_hash = if !raw_meta.sha256.is_empty() {
        raw_meta.sha256.clone()
    } else {
        sha256_hex(
            scan.packages
                .iter()
                .map(|p| format!("{}:{}-{}.{}\n", p.name, p.epoch, p.version, p.release))
                .collect::<String>()
                .as_bytes(),
        )
    };
    let _ = state.auth.update_agent_snapshot_info(
        &agent.agent_id,
        &scan.os_name,
        &scan.os_version,
        &scan.arch,
        &scan.kernel,
        "",
        "",
        Some(&scan.meta.tags),
        None,
        None,
        None,
        scanned_at,
    );
    let rec = AgentSnapshotRecord {
        snapshot_id: scan.scan_id.clone(),
        agent_id: agent.agent_id.clone(),
        hostname: scan.hostname.clone(),
        os_name: scan.os_name.clone(),
        os_version: scan.os_version.clone(),
        arch: scan.arch.clone(),
        kernel: scan.kernel.clone(),
        scanned_at,
        scanned_at_iso: format_iso_utc(scanned_at),
        scanner_version: scan.scanner_version.clone(),
        state_hash,
        owner: agent.effective_owner().to_string(),
        tags: if scan.meta.tags.is_empty() {
            agent.meta.tags.clone()
        } else {
            scan.meta.tags.clone()
        },
        service_mode: agent.effective_service_mode().to_string(),
        root_capable: agent.root_capable,
        package_count: scan.packages.len(),
        bad_blobs: scan.meta.rpmdb_bad_blobs.unwrap_or(0),
        process_count: 0,
        service_count: scan.services.len(),
        mapped_libs_count: 0,
        listener_count: 0,
        raw_rpmdb: raw_meta,
        payload: json!({
            "owner": agent.effective_owner(),
            "tags": scan.meta.tags,
            "service_mode": agent.effective_service_mode(),
            "root_capable": agent.root_capable,
            "os_release": { "name": scan.os_name, "version": scan.os_version },
            "packages": packages_to_json_value(&scan.packages),
            "services": scan.services.iter().map(|s| json!({"unit": s.unit, "state": s.state, "packages": s.packages})).collect::<Vec<_>>(),
            "proc": {},
            "dnf": {},
        }),
        created_at: unix_now(),
    };
    if let Ok(retired) = state.snapshots.save_snapshot(&rec) {
        remove_retired_paths(&state.scan_dir, &retired);
    }
    if let Some(sum) = summary {
        crate::vuln_review_api::cache_agent_summary(state, &agent.agent_id, &scan.scan_id, sum);
    }
}

pub(super) fn handle_get_agent_snapshot(stream: &mut TcpStream, agent_id: &str, state: &AppState) {
    let Some(agent) = state.auth.get_agent(agent_id) else {
        send_error(stream, 404, "agent not found");
        return;
    };
    let Some(snap) = state.snapshots.latest_for_agent(agent_id) else {
        send_error(stream, 404, "no snapshot available for agent");
        return;
    };
    let vuln_summary = crate::vuln_review_api::get_or_analyze_agent_summary(state, &snap.agent_id)
        .map(|sum| {
            json!({
                "scan_id": sum.scan_id,
                "total_packages": sum.total_packages,
                "vulnerable_packages": sum.vulnerable_packages,
                "total_findings": sum.total_findings,
                "critical_count": sum.critical_count,
                "important_count": sum.important_count,
                "moderate_count": sum.moderate_count,
                "kev_count": sum.kev_count,
            })
        });

    let body = json!({
        "snapshot_id": snap.snapshot_id,
        "agent_id": snap.agent_id,
        "hostname": snap.hostname,
        "os_name": snap.os_name,
        "os_version": snap.os_version,
        "arch": snap.arch,
        "kernel": snap.kernel,
        "scanned_at": snap.scanned_at,
        "scanned_at_iso": snap.scanned_at_iso,
        "last_seen_at": agent.last_seen,
        "scanner_version": snap.scanner_version,
        "state_hash": snap.state_hash,
        "owner": agent.effective_owner(),
        "tags": agent.meta.tags,
        "service_mode": agent.effective_service_mode(),
        "root_capable": agent.root_capable,
        "status": agent.status_label(),
        "package_count": snap.package_count,
        "bad_blobs": snap.bad_blobs,
        "process_count": snap.process_count,
        "service_count": snap.service_count,
        "mapped_libs_count": snap.mapped_libs_count,
        "listener_count": snap.listener_count,
        "raw_rpmdb": snap.raw_rpmdb,
        "os_release": snap.payload.get("os_release").cloned().unwrap_or_else(|| json!({})),
        "packages": snap.payload.get("packages").cloned().unwrap_or_else(|| json!([])),
        "services": snap.payload.get("services").cloned().unwrap_or_else(|| json!([])),
        "proc": snap.payload.get("proc").cloned().unwrap_or_else(|| json!({})),
        "dnf": snap.payload.get("dnf").cloned().unwrap_or_else(|| json!({})),
        "dnf_context": snap.payload.get("dnf_context").or_else(|| snap.payload.get("dnf")).cloned().unwrap_or_else(|| json!({})),
        "hardware_facts": snap.payload.get("hardware_facts").cloned().unwrap_or_else(|| json!({})),
        "vulnerability_summary": vuln_summary,
    });
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    crate::send_response(stream, 200, "application/json; charset=utf-8", &bytes, None);
}

pub(super) fn handle_get_agent_snapshots_history(
    stream: &mut TcpStream,
    agent_id: &str,
    state: &AppState,
) {
    if state.auth.get_agent(agent_id).is_none() {
        send_error(stream, 404, "agent not found");
        return;
    }
    let items: Vec<Value> = state
        .snapshots
        .list_for_agent(agent_id, 64)
        .into_iter()
        .map(|s| {
            json!({
                "snapshot_id": s.snapshot_id,
                "agent_id": s.agent_id,
                "hostname": s.hostname,
                "os_version": s.os_version,
                "kernel": s.kernel,
                "scanned_at": s.scanned_at,
                "scanned_at_iso": s.scanned_at_iso,
                "state_hash": s.state_hash,
                "package_count": s.package_count,
                "bad_blobs": s.bad_blobs,
                "process_count": s.process_count,
                "service_count": s.service_count,
                "mapped_libs_count": s.mapped_libs_count,
                "listener_count": s.listener_count,
                "raw_rpmdb": s.raw_rpmdb,
            })
        })
        .collect();
    let bytes = serde_json::to_vec(&items).unwrap_or_else(|_| b"[]".to_vec());
    crate::send_response(stream, 200, "application/json; charset=utf-8", &bytes, None);
}

pub(super) fn handle_agent_heartbeat(
    stream: &mut TcpStream,
    agent_id: &str,
    body_str: &str,
    scan_agent: Option<&AgentRecord>,
    state: &AppState,
) {
    if let Some(agt) = scan_agent {
        if agt.agent_id != agent_id {
            send_error(stream, 403, "bearer token does not match target agent");
            return;
        }
    }
    let Some(agent) = state.auth.get_agent(agent_id) else {
        send_error(stream, 404, "agent not found");
        return;
    };
    let v = rhel_core::json::parse(body_str).unwrap_or(JsonValue::Null);
    let state_hash = v.get_str("state_hash");
    let latest_hash = state
        .snapshots
        .latest_for_agent(agent_id)
        .map(|s| s.state_hash)
        .unwrap_or_default();
    let upload_required = state_hash.is_empty() || state_hash != latest_hash;
    send_json(
        stream,
        200,
        &obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("agent_id", JsonValue::String(agent.agent_id)),
            ("upload_required", JsonValue::Bool(upload_required)),
            ("server_time", JsonValue::Number(unix_now() as f64)),
        ]),
    );
}
