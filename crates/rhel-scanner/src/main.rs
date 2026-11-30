use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{self, Command};
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::json::{self, obj, JsonValue};
use rhel_core::model::{HostScan, InstalledPackage, TargetMeta};
use rhel_rpmdb::parse_rpmdb_sqlite_file;

const SCANNER_VERSION: &str = "0.3.0-rust-rpmdb";
const DEFAULT_RPMDB_SQLITE: &str = "/var/lib/rpm/rpmdb.sqlite";

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut server_url = String::new();
    let mut out_path = String::new();
    let mut mock_file = String::new();
    let mut rpmdb_path = String::new();
    let mut upload_raw_rpmdb = false;
    let mut hostname_override = String::new();
    let mut enroll_token = String::new();
    let mut bearer_token = String::new();
    let mut target_type = String::new();
    let mut image_ref = String::new();
    let mut tags_csv = String::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--server" | "-s" if i + 1 < args.len() => {
                server_url = args[i + 1].clone();
                i += 2;
            }
            "--out" | "-o" if i + 1 < args.len() => {
                out_path = args[i + 1].clone();
                i += 2;
            }
            "--mock-file" | "-m" if i + 1 < args.len() => {
                mock_file = args[i + 1].clone();
                i += 2;
            }
            "--rpmdb" if i + 1 < args.len() => {
                rpmdb_path = args[i + 1].clone();
                i += 2;
            }
            "--upload-raw-rpmdb" => {
                upload_raw_rpmdb = true;
                i += 1;
            }
            "--hostname" if i + 1 < args.len() => {
                hostname_override = args[i + 1].clone();
                i += 2;
            }
            "--enroll" if i + 1 < args.len() => {
                enroll_token = args[i + 1].clone();
                i += 2;
            }
            "--token" if i + 1 < args.len() => {
                bearer_token = args[i + 1].clone();
                i += 2;
            }
            "--target-type" if i + 1 < args.len() => {
                target_type = args[i + 1].clone();
                i += 2;
            }
            "--image-ref" if i + 1 < args.len() => {
                image_ref = args[i + 1].clone();
                i += 2;
            }
            "--tags" if i + 1 < args.len() => {
                tags_csv = args[i + 1].clone();
                i += 2;
            }
            "--help" | "-h" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("[scanner] unknown argument: {}", other);
                print_usage();
                process::exit(1);
            }
        }
    }

    // Mode 1: Enroll agent with bootstrap token
    if !enroll_token.is_empty() {
        if server_url.is_empty() {
            eprintln!("[scanner] --enroll requires --server http://host:8080");
            process::exit(1);
        }
        let host = resolve_hostname(&hostname_override);
        let (os_name, os_ver) = read_os_release();
        let arch = run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string());
        let meta = build_meta(&target_type, &image_ref, &tags_csv);
        let req_body = obj(vec![
            ("enrollment_token", JsonValue::String(enroll_token)),
            ("hostname", JsonValue::String(host)),
            ("os_name", JsonValue::String(os_name)),
            ("os_version", JsonValue::String(os_ver)),
            ("arch", JsonValue::String(arch)),
            ("meta", meta.to_json()),
        ])
        .to_json_string();

        match http_post_bytes(&server_url, "/api/v1/agents/enroll", "application/json", req_body.as_bytes(), &[], "") {
            Ok((status, body)) => {
                println!("[scanner] enroll HTTP {}\n{}", status, body);
                if !(200..300).contains(&status) {
                    process::exit(1);
                }
                return;
            }
            Err(e) => {
                eprintln!("[scanner] enroll failed: {}", e);
                process::exit(1);
            }
        }
    }

    // Mode 2: Raw rpmdb.sqlite binary upload directly to server (zero JSON conversion on host)
    if upload_raw_rpmdb {
        if server_url.is_empty() {
            eprintln!("[scanner] --upload-raw-rpmdb requires --server http://host:8080");
            process::exit(1);
        }
        let db_path = if !rpmdb_path.is_empty() {
            rpmdb_path.clone()
        } else {
            DEFAULT_RPMDB_SQLITE.to_string()
        };
        let raw = match fs::read(&db_path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[scanner] failed to read {}: {}", db_path, e);
                process::exit(1);
            }
        };
        let host = resolve_hostname(&hostname_override);
        let (_, os_ver) = read_os_release();
        let arch = run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string());
        let meta = build_meta(&target_type, &image_ref, &tags_csv);
        let extra = vec![
            ("X-Hostname", host),
            ("X-OS-Version", os_ver),
            ("X-Arch", arch),
            ("X-Target-Type", meta.target_type),
            ("X-Image-Ref", meta.image_ref),
            ("X-Tags", meta.tags.join(",")),
        ];
        match http_post_bytes(&server_url, "/api/v1/scans/rpmdb", "application/octet-stream", &raw, &extra, &bearer_token) {
            Ok((status, body)) => {
                println!("[scanner] raw rpmdb.sqlite upload HTTP {} ({} bytes)\n{}", status, raw.len(), body);
                if !(200..300).contains(&status) {
                    process::exit(1);
                }
                return;
            }
            Err(e) => {
                eprintln!("[scanner] raw rpmdb upload failed: {}", e);
                process::exit(1);
            }
        }
    }

    // Mode 3: Direct pure-Rust rpmdb.sqlite parse, mock JSON, or live rpm fallback
    let mut scan = if !rpmdb_path.is_empty() {
        match collect_from_rpmdb_sqlite(&rpmdb_path, &hostname_override, &target_type, &image_ref, &tags_csv) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[scanner] direct rpmdb.sqlite parse failed: {}", e);
                process::exit(1);
            }
        }
    } else if !mock_file.is_empty() {
        match load_mock(&mock_file, &hostname_override) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[scanner] failed to load mock file: {}", e);
                process::exit(1);
            }
        }
    } else if Path::new(DEFAULT_RPMDB_SQLITE).exists() {
        // RHEL 9+ default: read /var/lib/rpm/rpmdb.sqlite directly without spawning `rpm`
        match collect_from_rpmdb_sqlite(DEFAULT_RPMDB_SQLITE, &hostname_override, &target_type, &image_ref, &tags_csv) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[scanner] direct rpmdb.sqlite parse failed ({}), falling back to rpm CLI", e);
                collect_live_rhel_cli(&hostname_override, &target_type, &image_ref, &tags_csv).unwrap_or_else(|e2| {
                    eprintln!("[scanner] live rpm scan failed: {}", e2);
                    process::exit(1);
                })
            }
        }
    } else {
        match collect_live_rhel_cli(&hostname_override, &target_type, &image_ref, &tags_csv) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[scanner] live rpm scan failed: {}", e);
                eprintln!("[scanner] tip: pass --rpmdb <rpmdb.sqlite> or --mock-file data/samples/rhel9-prod-web01.json");
                process::exit(1);
            }
        }
    };

    if !target_type.is_empty() {
        scan.meta.target_type = target_type;
    }
    if !image_ref.is_empty() {
        scan.meta.image_ref = image_ref;
    }
    if !tags_csv.is_empty() {
        scan.meta.tags = tags_csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    let payload = scan.to_json().to_json_pretty();

    if !out_path.is_empty() {
        if let Err(e) = fs::write(&out_path, &payload) {
            eprintln!("[scanner] write {} failed: {}", out_path, e);
            process::exit(1);
        }
        println!(
            "[scanner] saved scan ({} packages, type={}) to {}",
            scan.packages.len(),
            scan.meta.target_type,
            out_path
        );
    }

    if !server_url.is_empty() {
        match http_post_bytes(&server_url, "/api/v1/scans", "application/json", payload.as_bytes(), &[], &bearer_token) {
            Ok((status, body)) => {
                println!(
                    "[scanner] uploaded scan to {}/api/v1/scans (HTTP {})\n{}",
                    server_url.trim_end_matches('/'),
                    status,
                    body
                );
                if !(200..300).contains(&status) {
                    process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("[scanner] upload failed: {}", e);
                process::exit(1);
            }
        }
    }

    if out_path.is_empty() && server_url.is_empty() {
        println!("{}", payload);
    }
}

fn print_usage() {
    println!(
        "rhel-sec-scanner {}\nUsage:\n  rhel-sec-scanner --server http://host:8080 --enroll <enrollment_token>\n  rhel-sec-scanner --server http://host:8080 --rpmdb /var/lib/rpm/rpmdb.sqlite --upload-raw-rpmdb [--token <agent_token>]\n  rhel-sec-scanner --rpmdb <rpmdb.sqlite> [--out scan.json] [--server http://host:8080]",
        SCANNER_VERSION
    );
}

fn resolve_hostname(override_host: &str) -> String {
    if !override_host.is_empty() {
        override_host.to_string()
    } else {
        run_cmd_trim("hostname", &[]).unwrap_or_else(|| "rhel-node".to_string())
    }
}

fn collect_from_rpmdb_sqlite(
    db_path: &str,
    override_host: &str,
    target_type: &str,
    image_ref: &str,
    tags_csv: &str,
) -> Result<HostScan, String> {
    let packages = parse_rpmdb_sqlite_file(db_path)?;
    let hostname = resolve_hostname(override_host);
    let (os_name, os_version) = read_os_release();
    let kernel = run_cmd_trim("uname", &["-r"]).unwrap_or_default();
    let arch = run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string());
    let ts = unix_now();
    Ok(HostScan {
        scan_id: format!("{}-{}", sanitize_id(&hostname), ts),
        hostname,
        os_name,
        os_version,
        arch,
        kernel,
        scanned_at: format!("{}", ts),
        scanner_version: SCANNER_VERSION.to_string(),
        meta: build_meta(target_type, image_ref, tags_csv),
        packages,
        services: Vec::new(),
    })
}

fn build_meta(target_type: &str, image_ref: &str, tags_csv: &str) -> TargetMeta {
    let is_container = Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
    let tt = if !target_type.is_empty() {
        target_type.to_string()
    } else if is_container {
        "container".to_string()
    } else {
        "host".to_string()
    };
    let machine_id = fs::read_to_string("/etc/machine-id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let tags = tags_csv
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    TargetMeta {
        target_type: tt,
        machine_id,
        container_id: String::new(),
        image_ref: image_ref.to_string(),
        ip_addrs: Vec::new(),
        tags,
    }
}

fn load_mock(path: &str, hostname_override: &str) -> Result<HostScan, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val = json::parse(&raw)?;
    let mut scan = HostScan::from_json(&val)?;
    if !hostname_override.is_empty() {
        scan.hostname = hostname_override.to_string();
    }
    let ts = unix_now();
    scan.scanned_at = format!("{}", ts);
    scan.scanner_version = SCANNER_VERSION.to_string();
    scan.scan_id = format!("{}-{}", sanitize_id(&scan.hostname), ts);
    Ok(scan)
}

fn collect_live_rhel_cli(
    override_host: &str,
    target_type: &str,
    image_ref: &str,
    tags_csv: &str,
) -> Result<HostScan, String> {
    let output = Command::new("rpm")
        .args([
            "-qa",
            "--qf",
            "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{INSTALLTIME}\n",
        ])
        .output()
        .map_err(|e| format!("failed to execute `rpm`: {}", e))?;

    if !output.status.success() {
        return Err(format!("rpm -qa exited with {}", output.status));
    }

    let hostname = resolve_hostname(override_host);
    let (os_name, os_version) = read_os_release();
    let kernel = run_cmd_trim("uname", &["-r"]).unwrap_or_default();
    let arch = run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut packages = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 5 {
            continue;
        }
        let name = parts[0].to_string();
        let epoch = if parts[1].is_empty() || parts[1] == "(none)" {
            "0".to_string()
        } else {
            parts[1].to_string()
        };
        let install_time = parts.get(5).copied().unwrap_or("").to_string();

        packages.push(InstalledPackage {
            requires: query_rpm_list(&["-qR", &name]),
            provides: query_rpm_list(&["-q", "--provides", &name]),
            name,
            epoch,
            version: parts[2].to_string(),
            release: parts[3].to_string(),
            arch: parts[4].to_string(),
            install_time,
        });
    }

    let ts = unix_now();
    Ok(HostScan {
        scan_id: format!("{}-{}", sanitize_id(&hostname), ts),
        hostname,
        os_name,
        os_version,
        arch,
        kernel,
        scanned_at: format!("{}", ts),
        scanner_version: SCANNER_VERSION.to_string(),
        meta: build_meta(target_type, image_ref, tags_csv),
        packages,
        services: Vec::new(),
    })
}

fn query_rpm_list(args: &[&str]) -> Vec<String> {
    let Ok(out) = Command::new("rpm").args(args).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut set = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let l = line.trim();
        if !l.is_empty() && !l.starts_with("rpmlib(") {
            set.insert(l.to_string());
        }
    }
    set.into_iter().collect()
}

fn read_os_release() -> (String, String) {
    let Ok(raw) = fs::read_to_string("/etc/os-release") else {
        return ("Red Hat Enterprise Linux".to_string(), "9.4".to_string());
    };
    let mut name = "Linux".to_string();
    let mut ver = String::new();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("NAME=") {
            name = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            ver = v.trim_matches('"').to_string();
        }
    }
    (name, ver)
}

fn run_cmd_trim(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn http_post_bytes(
    base_url: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, String)],
    bearer: &str,
) -> Result<(u16, String), String> {
    let stripped = base_url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// server URLs are supported in zero-dep PoC".to_string())?;
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };

    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connect {}: {}", addr, e))?;
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        path,
        host_port,
        content_type,
        body.len()
    );
    if !bearer.is_empty() {
        head.push_str(&format!("Authorization: Bearer {}\r\n", bearer));
    }
    for (k, v) in extra_headers {
        if !v.is_empty() {
            head.push_str(&format!("{}: {}\r\n", k, v));
        }
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes()).map_err(|e| format!("write headers: {}", e))?;
    stream.write_all(body).map_err(|e| format!("write body: {}", e))?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp).map_err(|e| format!("read response: {}", e))?;

    let (resp_head, resp_body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status_line = resp_head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);

    Ok((status, resp_body.to_string()))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize_id(s: &str) -> String {
    let out: String = s
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() {
        "host".to_string()
    } else {
        out
    }
}
