use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{self, Command};
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::json;
use rhel_core::model::{HostScan, InstalledPackage};

const SCANNER_VERSION: &str = "0.1.0-rust";

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut server_url = String::new();
    let mut out_path = String::new();
    let mut mock_file = String::new();
    let mut hostname_override = String::new();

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
            "--hostname" if i + 1 < args.len() => {
                hostname_override = args[i + 1].clone();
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

    let scan = if !mock_file.is_empty() {
        match load_mock(&mock_file, &hostname_override) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[scanner] failed to load mock file: {}", e);
                process::exit(1);
            }
        }
    } else {
        match collect_live_rhel(&hostname_override) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[scanner] live rpm scan failed: {}", e);
                eprintln!(
                    "[scanner] tip: on non-RHEL hosts, pass --mock-file data/samples/rhel9-prod-web01.json"
                );
                process::exit(1);
            }
        }
    };

    let payload = scan.to_json().to_json_pretty();

    if !out_path.is_empty() {
        if let Err(e) = fs::write(&out_path, &payload) {
            eprintln!("[scanner] write {} failed: {}", out_path, e);
            process::exit(1);
        }
        println!(
            "[scanner] saved scan ({} packages) to {}",
            scan.packages.len(),
            out_path
        );
    }

    if !server_url.is_empty() {
        match http_post_json(&server_url, "/api/v1/scans", &payload) {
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
        "rhel-sec-scanner {}\nUsage:\n  rhel-sec-scanner [--server http://host:8080] [--out scan.json] [--mock-file sample.json] [--hostname name]",
        SCANNER_VERSION
    );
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

fn collect_live_rhel(override_host: &str) -> Result<HostScan, String> {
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

    let hostname = if !override_host.is_empty() {
        override_host.to_string()
    } else {
        run_cmd_trim("hostname", &[]).unwrap_or_else(|| "unknown-rhel-host".to_string())
    };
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

fn http_post_json(base_url: &str, path: &str, body: &str) -> Result<(u16, String), String> {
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
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host_port,
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write request: {}", e))?;

    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("read response: {}", e))?;

    let (head, resp_body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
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
