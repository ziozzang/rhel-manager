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
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::HostScan;
use rhel_graph::{analyze_impact, build_dependency_graph};
use rhel_secdb::Matcher;

const INDEX_HTML: &str = include_str!("../../../web/index.html");

struct AppState {
    scans: RwLock<BTreeMap<String, HostScan>>,
    matcher: Matcher,
    repo_idx: RepoIndex,
    scan_dir: PathBuf,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut addr = "0.0.0.0:8080".to_string();
    let mut secdb_path = "data/sec-db/rhel9-sec-db.json".to_string();
    let mut repo_dir = "data/repos".to_string();
    let mut scan_dir = "data/uploads".to_string();
    let mut seed_sample = String::new();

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
            "--seed-sample" | "-seed-sample" if i + 1 < args.len() => {
                seed_sample = args[i + 1].clone();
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
    load_persisted_scans(&scan_dir, &mut scans);

    if scans.is_empty() && !seed_sample.is_empty() {
        if let Ok(raw) = fs::read_to_string(&seed_sample) {
            if let Ok(val) = json::parse(&raw) {
                if let Ok(mut sample) = HostScan::from_json(&val) {
                    if sample.scan_id.is_empty() {
                        sample.scan_id = format!("{}-sample", sample.hostname);
                    }
                    println!("[server] preloaded sample scan: {} ({})", sample.scan_id, sample.hostname);
                    scans.insert(sample.scan_id.clone(), sample);
                }
            }
        }
    }

    let state = Arc::new(AppState {
        scans: RwLock::new(scans),
        matcher,
        repo_idx,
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

fn load_persisted_scans(dir: &str, scans: &mut BTreeMap<String, HostScan>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(val) = json::parse(&raw) {
                if let Ok(scan) = HostScan::from_json(&val) {
                    if !scan.scan_id.is_empty() {
                        scans.insert(scan.scan_id.clone(), scan);
                    }
                }
            }
        }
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
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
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
            let res = obj(vec![
                ("status", JsonValue::String("ok".to_string())),
                ("secdb_version", JsonValue::String(state.matcher.db.version.clone())),
                ("advisory_count", JsonValue::Number(state.matcher.db.advisories.len() as f64)),
                ("repos", str_array(&state.repo_idx.repos)),
                ("repo_packages", JsonValue::Number(state.repo_idx.packages.len() as f64)),
                ("loaded_scans", JsonValue::Number(scan_cnt as f64)),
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
        ("POST", "/api/v1/scans") => match json::parse(&body_str).and_then(|v| HostScan::from_json(&v)) {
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
                if let Ok(mut guard) = state.scans.write() {
                    guard.insert(scan.scan_id.clone(), scan);
                }
                send_json(&mut stream, 201, &summary.to_json(true));
            }
            Err(e) => {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                );
            }
        },
        _ if path.starts_with("/api/v1/scans/") => {
            handle_scan_action(&mut stream, method, path, &body_str, &state);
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
        ("POST", "impact") => {
            let pkgs = parse_packages_array(body_str);
            let summary = state.matcher.analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            let imp = analyze_impact(&g, &scan, &pkgs);
            send_json(stream, 200, &imp.to_json());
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
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n",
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
    fn test_full_rust_pipeline() {
        let root = Path::new("../..");
        let matcher = Matcher::load_from_file(root.join("data/sec-db/rhel9-sec-db.json"))
            .expect("load sec-db");
        let raw_scan = fs::read_to_string(root.join("data/samples/rhel9-prod-web01.json"))
            .expect("read sample scan");
        let scan = HostScan::from_json(&json::parse(&raw_scan).expect("parse scan"))
            .expect("decode scan");

        let summary = matcher.analyze(&scan);
        assert_eq!(summary.vulnerable_packages, 10);
        assert_eq!(summary.kev_count, 6);

        let dep_graph = build_dependency_graph(&scan, &summary);
        assert_eq!(dep_graph.nodes.len(), scan.packages.len());

        let impact = analyze_impact(
            &dep_graph,
            &scan,
            &["openssh-server".to_string(), "nginx".to_string()],
        );
        assert!(!impact.required_upgrades.is_empty());
        assert!(impact.impacted_services.contains(&"sshd.service".to_string()));
        assert!(impact.impacted_services.contains(&"nginx.service".to_string()));

        let repo_idx = RepoIndex::load(root.join("data/repos")).expect("load repos");
        assert!(repo_idx.packages.len() >= 10);

        let plan = repo_idx.plan_bundle(
            &scan,
            &["openssh-server".to_string(), "nginx".to_string()],
        );
        assert_eq!(plan.resolved_items.len(), 6);

        let tgz = repo_idx.build_tar_gz(&plan).expect("build tar.gz");
        assert!(tgz.len() > 512);
        assert_eq!(&tgz[0..2], &[0x1f, 0x8b]); // GZIP magic bytes
    }
}
