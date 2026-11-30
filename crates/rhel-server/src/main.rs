use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_bundler::RepoIndex;
use rhel_control::audit::AuditLog;
use rhel_control::auth::AuthStore;
use rhel_control::jobs::JobQueue;
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{HostScan, TargetMeta};
use rhel_graph::{
    analyze_impact, analyze_removal_impact, build_dependency_graph, find_unused_leaf_packages,
};
use rhel_rpmdb::parse_rpmdb_sqlite_bytes;
use rhel_secdb::Matcher;

const INDEX_HTML: &str = include_str!("../../../web/index.html");

struct AppState {
    scans: RwLock<BTreeMap<String, HostScan>>,
    matcher: Matcher,
    repo_idx: RepoIndex,
    auth: AuthStore,
    jobs: JobQueue,
    audit: AuditLog,
    scan_dir: PathBuf,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut addr = "0.0.0.0:8080".to_string();
    let mut secdb_path = "data/sec-db/rhel9-sec-db.json".to_string();
    let mut repo_dir = "data/repos".to_string();
    let mut scan_dir = "data/uploads".to_string();
    let mut audit_path = "data/audit/audit.jsonl".to_string();
    let mut seed_sample = String::new();
    let mut seed_dir = "data/samples".to_string();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--addr" | "-addr" if i + 1 < args.len() => {
                addr = normalize_addr(&args[i + 1]);
                i += 2;
            }
            "--secdb" | "-secdb" if i + 1 < args.len() => {
                secdb_path = args[i + 1].clone();
                i += 2;
            }
            "--repos" | "-repos" if i + 1 < args.len() => {
                repo_dir = args[i + 1].clone();
                i += 2;
            }
            "--scans" | "-scans" if i + 1 < args.len() => {
                scan_dir = args[i + 1].clone();
                i += 2;
            }
            "--audit" if i + 1 < args.len() => {
                audit_path = args[i + 1].clone();
                i += 2;
            }
            "--seed-sample" | "-seed-sample" if i + 1 < args.len() => {
                seed_sample = args[i + 1].clone();
                i += 2;
            }
            "--seed-dir" if i + 1 < args.len() => {
                seed_dir = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let matcher = Matcher::load_from_file(&secdb_path).unwrap_or_else(|e| {
        eprintln!("[server] failed to load sec-db: {}", e);
        std::process::exit(1);
    });
    println!(
        "[server] loaded Sec-DB {} ({} advisories)",
        matcher.db.version,
        matcher.db.advisories.len()
    );

    let repo_idx = match RepoIndex::load(&repo_dir) {
        Ok(idx) => {
            println!(
                "[server] indexed local repos {:?} ({} RPM packages)",
                idx.repos,
                idx.packages.len()
            );
            idx
        }
        Err(e) => {
            eprintln!("[server] warning: repo index load failed ({}), using empty index", e);
            RepoIndex::empty(&repo_dir)
        }
    };

    let _ = fs::create_dir_all(&scan_dir);
    let mut scans = BTreeMap::new();
    load_scans_from_dir(&scan_dir, &mut scans);

    if scans.is_empty() {
        if !seed_sample.is_empty() {
            load_single_scan(&seed_sample, &mut scans);
        } else {
            load_scans_from_dir(&seed_dir, &mut scans);
        }
    }
    println!("[server] active host/container targets: {}", scans.len());

    let audit = AuditLog::open(&audit_path);
    audit.record(
        "system",
        "server.start",
        &addr,
        "ok",
        &format!("secdb={}, repos={:?}, targets={}", matcher.db.version, repo_idx.repos, scans.len()),
    );

    let state = Arc::new(AppState {
        scans: RwLock::new(scans),
        matcher,
        repo_idx,
        auth: AuthStore::new(),
        jobs: JobQueue::new(),
        audit,
        scan_dir: PathBuf::from(scan_dir),
    });

    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| {
        eprintln!("[server] bind {} failed: {}", addr, e);
        std::process::exit(1);
    });
    println!("[server] listening on http://{}", addr);

    for stream in listener.incoming().flatten() {
        let st = Arc::clone(&state);
        thread::spawn(move || {
            handle_client(stream, st);
        });
    }
}

fn normalize_addr(a: &str) -> String {
    if a.starts_with(':') {
        format!("0.0.0.0{}", a)
    } else {
        a.to_string()
    }
}

fn load_single_scan(path: &str, scans: &mut BTreeMap<String, HostScan>) {
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(val) = json::parse(&raw) {
            if let Ok(mut sample) = HostScan::from_json(&val) {
                if sample.scan_id.is_empty() {
                    sample.scan_id = format!("{}-sample", sample.hostname);
                }
                scans.insert(sample.scan_id.clone(), sample);
            }
        }
    }
}

fn load_scans_from_dir(dir: &str, scans: &mut BTreeMap<String, HostScan>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        load_single_scan(&p.to_string_lossy(), scans);
    }
}

fn handle_client(mut stream: TcpStream, state: Arc<AppState>) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_path = parts[1];
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let mut content_len: usize = 0;
    let mut bearer_token = String::new();
    let mut req_headers: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val_trim = v.trim().to_string();
            if key_lower == "content-length" {
                content_len = val_trim.parse().unwrap_or(0);
            } else if key_lower == "authorization" {
                if let Some(tok) = val_trim.strip_prefix("Bearer ") {
                    bearer_token = tok.trim().to_string();
                }
            }
            req_headers.insert(key_lower, val_trim);
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }
    let body_str = String::from_utf8_lossy(&body);

    if method == "OPTIONS" {
        send_response(&mut stream, 204, "text/plain", &[], None);
        return;
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
                None,
            );
        }
        ("GET", "/api/v1/health") => {
            let scan_cnt = state.scans.read().map(|s| s.len()).unwrap_or(0);
            let (chain_valid, audit_cnt) = state.audit.verify_chain();
            let res = obj(vec![
                ("status", JsonValue::String("ok".to_string())),
                ("secdb_version", JsonValue::String(state.matcher.db.version.clone())),
                ("advisory_count", JsonValue::Number(state.matcher.db.advisories.len() as f64)),
                ("repos", str_array(&state.repo_idx.repos)),
                ("repo_packages", JsonValue::Number(state.repo_idx.packages.len() as f64)),
                ("loaded_scans", JsonValue::Number(scan_cnt as f64)),
                ("enrolled_agents", JsonValue::Number(state.auth.list_agents().len() as f64)),
                ("audit_entries", JsonValue::Number(audit_cnt as f64)),
                ("audit_chain_valid", JsonValue::Bool(chain_valid)),
            ]);
            send_json(&mut stream, 200, &res);
        }
        ("GET", "/api/v1/repos") => {
            let res = obj(vec![
                ("root_dir", JsonValue::String(state.repo_idx.root_dir.clone())),
                ("repos", str_array(&state.repo_idx.repos)),
                (
                    "packages",
                    JsonValue::Array(state.repo_idx.packages.iter().map(|p| p.to_json()).collect()),
                ),
            ]);
            send_json(&mut stream, 200, &res);
        }
        ("GET", "/api/v1/scans") => {
            let list: Vec<JsonValue> = state
                .scans
                .read()
                .map(|m| {
                    m.values()
                        .map(|scan| state.matcher.analyze(scan).to_json(false))
                        .collect()
                })
                .unwrap_or_default();
            send_json(&mut stream, 200, &JsonValue::Array(list));
        }
        ("POST", "/api/v1/scans") => {
            let actor = if !bearer_token.is_empty() {
                match state.auth.verify_bearer(&bearer_token) {
                    Some(agt) => format!("agent:{}", agt.agent_id),
                    None => {
                        state.audit.record("anonymous", "scan.upload", "unknown", "denied", "invalid or revoked bearer token");
                        send_json(&mut stream, 401, &obj(vec![("error", JsonValue::String("invalid or revoked agent token".to_string()))]));
                        return;
                    }
                }
            } else {
                "ui/cli".to_string()
            };

            match json::parse(&body_str).and_then(|v| HostScan::from_json(&v)) {
                Ok(mut scan) => {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    if scan.scanned_at.is_empty() {
                        scan.scanned_at = format!("{}", ts);
                    }
                    if scan.scan_id.is_empty() {
                        scan.scan_id = format!("{}-{}", scan.hostname, ts);
                    }
                    let persist_path = state.scan_dir.join(format!("{}.json", scan.scan_id));
                    let _ = fs::write(persist_path, scan.to_json().to_json_pretty());
                    let summary = state.matcher.analyze(&scan);
                    state.audit.record(
                        &actor,
                        "scan.upload",
                        &scan.hostname,
                        "ok",
                        &format!(
                            "type={}, pkgs={}, vuln={}, kev={}",
                            scan.meta.target_type,
                            summary.total_packages,
                            summary.vulnerable_packages,
                            summary.kev_count
                        ),
                    );
                    if let Ok(mut guard) = state.scans.write() {
                        guard.insert(scan.scan_id.clone(), scan);
                    }
                    send_json(&mut stream, 201, &summary.to_json(true));
                }
                Err(e) => {
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        // --- Direct Binary RHEL 9+ rpmdb.sqlite Upload ---
        ("POST", "/api/v1/scans/rpmdb") => {
            let actor = if !bearer_token.is_empty() {
                match state.auth.verify_bearer(&bearer_token) {
                    Some(agt) => format!("agent:{}", agt.agent_id),
                    None => {
                        state.audit.record("anonymous", "rpmdb.upload", "unknown", "denied", "invalid or revoked bearer token");
                        send_json(&mut stream, 401, &obj(vec![("error", JsonValue::String("invalid or revoked agent token".to_string()))]));
                        return;
                    }
                }
            } else {
                "ui/cli".to_string()
            };

            match parse_rpmdb_sqlite_bytes(&body) {
                Ok(packages) => {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let hostname = req_headers
                        .get("x-hostname")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("rhel-rpmdb-{}", ts));
                    let os_version = req_headers
                        .get("x-os-version")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "9.4".to_string());
                    let arch = req_headers
                        .get("x-arch")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "x86_64".to_string());
                    let target_type = req_headers
                        .get("x-target-type")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "host".to_string());
                    let image_ref = req_headers.get("x-image-ref").cloned().unwrap_or_default();
                    let tags: Vec<String> = req_headers
                        .get("x-tags")
                        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
                        .unwrap_or_default();

                    let scan_id = format!("{}-rpmdb-{}", hostname, ts);
                    let _ = fs::write(state.scan_dir.join(format!("{}.rpmdb.sqlite", scan_id)), &body);

                    let scan = HostScan {
                        scan_id: scan_id.clone(),
                        hostname: hostname.clone(),
                        os_name: "Red Hat Enterprise Linux".to_string(),
                        os_version,
                        arch,
                        kernel: String::new(),
                        scanned_at: format!("{}", ts),
                        scanner_version: "rpmdb.sqlite-direct".to_string(),
                        meta: TargetMeta {
                            target_type,
                            image_ref,
                            tags,
                            ..Default::default()
                        },
                        packages,
                        services: Vec::new(),
                    };
                    let _ = fs::write(
                        state.scan_dir.join(format!("{}.json", scan_id)),
                        scan.to_json().to_json_pretty(),
                    );
                    let summary = state.matcher.analyze(&scan);
                    state.audit.record(
                        &actor,
                        "rpmdb.upload",
                        &hostname,
                        "ok",
                        &format!(
                            "raw_bytes={}, pkgs={}, vuln={}, kev={}",
                            body.len(),
                            summary.total_packages,
                            summary.vulnerable_packages,
                            summary.kev_count
                        ),
                    );
                    if let Ok(mut guard) = state.scans.write() {
                        guard.insert(scan_id, scan);
                    }
                    send_json(&mut stream, 201, &summary.to_json(true));
                }
                Err(e) => {
                    state.audit.record(&actor, "rpmdb.upload", "unknown", "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        // --- Control Plane: Enrollment Tokens & Agents ---
        ("POST", "/api/v1/tokens/enrollment") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let label = {
                let s = v.get_str("label");
                if s.is_empty() { "default-wave".to_string() } else { s }
            };
            let ttl = v.get_f64("ttl_secs") as u64;
            let ttl = if ttl == 0 { 3600 } else { ttl };
            let max_uses = v.get_f64("max_uses") as u32;
            let max_uses = if max_uses == 0 { 5 } else { max_uses };

            let (token, expires_at) = state.auth.create_enrollment_token(&label, ttl, max_uses);
            state.audit.record(
                "admin",
                "token.enrollment.create",
                &label,
                "ok",
                &format!("ttl={}s, max_uses={}", ttl, max_uses),
            );
            send_json(
                &mut stream,
                201,
                &obj(vec![
                    ("enrollment_token", JsonValue::String(token)),
                    ("label", JsonValue::String(label)),
                    ("expires_at", JsonValue::Number(expires_at as f64)),
                    ("max_uses", JsonValue::Number(max_uses as f64)),
                ]),
            );
        }
        ("POST", "/api/v1/agents/enroll") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String("invalid json".to_string()))]));
                return;
            };
            let enroll_tok = v.get_str("enrollment_token");
            let hostname = v.get_str("hostname");
            let os_name = v.get_str("os_name");
            let os_version = v.get_str("os_version");
            let arch = v.get_str("arch");
            let meta = v.get("meta").map(TargetMeta::from_json).unwrap_or_default();

            match state.auth.enroll_agent(&enroll_tok, &hostname, &os_name, &os_version, &arch, meta) {
                Ok((agent, agent_token)) => {
                    state.audit.record(
                        &format!("agent:{}", agent.agent_id),
                        "agent.enroll",
                        &agent.hostname,
                        "ok",
                        &format!("type={}, os={} {}", agent.meta.target_type, agent.os_name, agent.os_version),
                    );
                    send_json(
                        &mut stream,
                        201,
                        &obj(vec![
                            ("agent", agent.to_json()),
                            ("agent_token", JsonValue::String(agent_token)),
                        ]),
                    );
                }
                Err(e) => {
                    state.audit.record("anonymous", "agent.enroll", &hostname, "denied", &e);
                    send_json(&mut stream, 401, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("GET", "/api/v1/agents") => {
            let list: Vec<JsonValue> = state
                .auth
                .list_agents()
                .into_iter()
                .map(|a| a.to_json())
                .collect();
            send_json(&mut stream, 200, &JsonValue::Array(list));
        }
        ("GET", "/api/v1/jobs") => {
            let list: Vec<JsonValue> = state.jobs.list().into_iter().map(|j| j.to_json()).collect();
            send_json(&mut stream, 200, &JsonValue::Array(list));
        }
        ("POST", "/api/v1/jobs") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String("invalid json".to_string()))]));
                return;
            };
            let scan_id = v.get_str("scan_id");
            let agent_id = v.get_str("agent_id");
            let hostname = v.get_str("hostname");
            let action = v.get_str("action");
            let packages = v.get_string_vec("packages");
            let dry_run = v.get_bool("dry_run");
            let force = v.get_bool("force");

            // Safety gate for `remove` jobs when scan context is available
            if action == "remove" && !force && !scan_id.is_empty() {
                if let Some(scan) = state.scans.read().ok().and_then(|m| m.get(&scan_id).cloned()) {
                    let summary = state.matcher.analyze(&scan);
                    let g = build_dependency_graph(&scan, &summary);
                    let rem = analyze_removal_impact(&g, &scan, &packages);
                    if !rem.protected_conflicts.is_empty() {
                        let msg = format!(
                            "보호 패키지({:?}) 제거가 차단되었습니다. 강제 실행이 필요하면 force=true를 명시하세요.",
                            rem.protected_conflicts
                        );
                        state.audit.record("admin", "job.remove.create", &scan.hostname, "blocked", &msg);
                        send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(msg))]));
                        return;
                    }
                }
            }

            let target_host = if !hostname.is_empty() { hostname } else { scan_id.clone() };
            let target_agent = if !agent_id.is_empty() { agent_id } else { target_host.clone() };

            match state.jobs.enqueue(&target_agent, &target_host, &action, packages.clone(), dry_run, force, "admin") {
                Ok(job) => {
                    state.audit.record(
                        "admin",
                        &format!("job.{}.create", action),
                        &job.hostname,
                        "ok",
                        &format!("job_id={}, dry_run={}, pkgs={:?}", job.job_id, dry_run, packages),
                    );
                    send_json(&mut stream, 201, &job.to_json());
                }
                Err(e) => {
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("GET", "/api/v1/audit") => {
            let (valid, total) = state.audit.verify_chain();
            let entries: Vec<JsonValue> = state
                .audit
                .list(200)
                .into_iter()
                .map(|e| e.to_json())
                .collect();
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("chain_valid", JsonValue::Bool(valid)),
                    ("total_entries", JsonValue::Number(total as f64)),
                    ("entries", JsonValue::Array(entries)),
                ]),
            );
        }
        _ if path.starts_with("/api/v1/scans/") => {
            handle_scan_action(&mut stream, method, path, &body_str, &state);
        }
        _ if path.starts_with("/api/v1/agents/") => {
            handle_agent_action(&mut stream, method, path, &bearer_token, &state);
        }
        _ if path.starts_with("/api/v1/jobs/") => {
            handle_job_action(&mut stream, method, path, &body_str, &bearer_token, &state);
        }
        _ => {
            send_json(
                &mut stream,
                404,
                &obj(vec![("error", JsonValue::String("not found".to_string()))]),
            );
        }
    }
}

fn handle_agent_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    bearer_token: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/agents/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() < 2 {
        send_json(stream, 404, &obj(vec![("error", JsonValue::String("invalid agent endpoint".to_string()))]));
        return;
    }
    let agent_id = parts[0];
    let action = parts[1..].join("/");

    match (method, action.as_str()) {
        ("POST", "revoke") => match state.auth.revoke_agent(agent_id) {
            Ok(agt) => {
                state.audit.record("admin", "agent.revoke", &agt.hostname, "ok", &format!("agent_id={}", agt.agent_id));
                send_json(stream, 200, &agt.to_json());
            }
            Err(e) => send_json(stream, 404, &obj(vec![("error", JsonValue::String(e))])),
        },
        ("GET", "jobs/next") => {
            if !bearer_token.is_empty() && state.auth.verify_bearer(bearer_token).is_none() {
                send_json(stream, 401, &obj(vec![("error", JsonValue::String("unauthorized".to_string()))]));
                return;
            }
            match state.jobs.poll_next(agent_id) {
                Some(job) => send_json(stream, 200, &job.to_json()),
                None => send_response(stream, 204, "application/json", &[], None),
            }
        }
        _ => send_json(stream, 404, &obj(vec![("error", JsonValue::String("unknown agent action".to_string()))])),
    }
}

fn handle_job_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body_str: &str,
    bearer_token: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/jobs/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() == 2 && method == "POST" && parts[1] == "report" {
        let job_id = parts[0];
        let actor = if !bearer_token.is_empty() {
            state
                .auth
                .verify_bearer(bearer_token)
                .map(|a| format!("agent:{}", a.agent_id))
                .unwrap_or_else(|| "agent:unknown".to_string())
        } else {
            "agent:cli".to_string()
        };
        let Ok(v) = json::parse(body_str) else {
            send_json(stream, 400, &obj(vec![("error", JsonValue::String("invalid json".to_string()))]));
            return;
        };
        let status = v.get_str("status");
        let exit_code = v.get_f64("exit_code") as i32;
        let result_log = v.get_str("result_log");
        match state.jobs.report_result(job_id, &status, exit_code, &result_log) {
            Ok(job) => {
                state.audit.record(
                    &actor,
                    &format!("job.{}.{}", job.action, status),
                    &job.hostname,
                    &status,
                    &format!("job_id={}, exit_code={}, pkgs={:?}", job.job_id, exit_code, job.packages),
                );
                send_json(stream, 200, &job.to_json());
            }
            Err(e) => send_json(stream, 404, &obj(vec![("error", JsonValue::String(e))])),
        }
    } else {
        send_json(stream, 404, &obj(vec![("error", JsonValue::String("unknown job action".to_string()))]));
    }
}

fn handle_scan_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body_str: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/scans/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() < 2 {
        send_json(
            stream,
            404,
            &obj(vec![("error", JsonValue::String("invalid endpoint".to_string()))]),
        );
        return;
    }
    let scan_id = parts[0];
    let action = parts[1..].join("/");

    let scan = match state.scans.read().ok().and_then(|m| m.get(scan_id).cloned()) {
        Some(s) => s,
        None => {
            send_json(
                stream,
                404,
                &obj(vec![("error", JsonValue::String(format!("scan not found: {}", scan_id)))]),
            );
            return;
        }
    };

    match (method, action.as_str()) {
        ("GET", "summary") => {
            let summary = state.matcher.analyze(&scan);
            send_json(stream, 200, &summary.to_json(true));
        }
        ("GET", "graph") => {
            let summary = state.matcher.analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            send_json(stream, 200, &g.to_json());
        }
        ("GET", "unused") => {
            let summary = state.matcher.analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            let unused = find_unused_leaf_packages(&g, &scan);
            send_json(
                stream,
                200,
                &JsonValue::Array(unused.into_iter().map(|u| u.to_json()).collect()),
            );
        }
        ("POST", "impact") => {
            let pkgs = parse_packages_array(body_str);
            let summary = state.matcher.analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            let imp = analyze_impact(&g, &scan, &pkgs);
            send_json(stream, 200, &imp.to_json());
        }
        ("POST", "removal-impact") => {
            let pkgs = parse_packages_array(body_str);
            let summary = state.matcher.analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            let rem = analyze_removal_impact(&g, &scan, &pkgs);
            send_json(stream, 200, &rem.to_json());
        }
        ("POST", "bundle/plan") => {
            let pkgs = parse_packages_array(body_str);
            let plan = state.repo_idx.plan_bundle(&scan, &pkgs);
            send_json(stream, 200, &plan.to_json());
        }
        ("POST", "bundle/download") => {
            let pkgs = parse_packages_array(body_str);
            let plan = state.repo_idx.plan_bundle(&scan, &pkgs);
            if plan.resolved_items.is_empty() {
                send_json(
                    stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("no upgradable packages resolved from local repos".to_string()),
                    )]),
                );
                return;
            }
            match state.repo_idx.build_tar_gz(&plan) {
                Ok(bytes) => {
                    state.audit.record(
                        "admin",
                        "bundle.download",
                        &scan.hostname,
                        "ok",
                        &format!("rpms={}, bytes={}", plan.resolved_items.len(), bytes.len()),
                    );
                    let cd = format!("attachment; filename=\"rhel-patch-{}.tar.gz\"", scan.hostname);
                    send_response(stream, 200, "application/gzip", &bytes, Some(&cd));
                }
                Err(e) => {
                    send_json(stream, 500, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        _ => {
            send_json(
                stream,
                404,
                &obj(vec![("error", JsonValue::String(format!("unknown action: {}", action)))]),
            );
        }
    }
}

fn parse_packages_array(body: &str) -> Vec<String> {
    json::parse(body)
        .ok()
        .map(|v| v.get_string_vec("packages"))
        .unwrap_or_default()
}

fn send_json(stream: &mut TcpStream, status: u16, val: &JsonValue) {
    let payload = val.to_json_string();
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        payload.as_bytes(),
        None,
    );
}

fn send_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    content_disposition: Option<&str>,
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    if let Some(cd) = content_disposition {
        header.push_str(&format!("Content-Disposition: {}\r\n", cd));
    }
    header.push_str("\r\n");
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_full_rust_pipeline_and_removal_analysis() {
        let root = Path::new("../..");
        let matcher = Matcher::load_from_file(root.join("data/sec-db/rhel9-sec-db.json"))
            .expect("load sec-db");
        let raw_scan = fs::read_to_string(root.join("data/samples/ubi9-api-container01.json"))
            .expect("read container sample scan");
        let scan = HostScan::from_json(&json::parse(&raw_scan).expect("parse scan"))
            .expect("decode scan");

        assert_eq!(scan.meta.target_type, "container");

        let summary = matcher.analyze(&scan);
        let dep_graph = build_dependency_graph(&scan, &summary);

        // Unused leaf packages in container: curl & openssh-clients are leaf packages not bound to nginx.service
        let unused = find_unused_leaf_packages(&dep_graph, &scan);
        let unused_names: Vec<&str> = unused.iter().map(|u| u.name.as_str()).collect();
        assert!(unused_names.contains(&"curl"));
        assert!(unused_names.contains(&"openssh-clients"));

        // Safe removal of unused curl
        let safe_rem = analyze_removal_impact(&dep_graph, &scan, &["curl".to_string()]);
        assert!(safe_rem.safe_to_remove);

        // Unsafe removal of protected glibc
        let unsafe_rem = analyze_removal_impact(&dep_graph, &scan, &["glibc".to_string()]);
        assert!(!unsafe_rem.safe_to_remove);
        assert!(unsafe_rem.protected_conflicts.contains(&"glibc".to_string()));
    }
}
