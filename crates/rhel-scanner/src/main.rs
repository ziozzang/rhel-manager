mod agent;
mod artifact;
mod deep;
mod host_facts;
mod inventory;
mod node;
mod node_ops;
mod spool;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rhel_agent_exec::system::is_effective_root;
use rhel_agent_exec::{execute_patch_job, ExecutionConfig};
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{HostScan, InstalledPackage, PackageJob, TargetMeta};
use rhel_rpmdb::parse_rpmdb_file_report;

pub(crate) const SCANNER_VERSION: &str = "0.5.0-agent-self-update";
const DEFAULT_RPMDB_SQLITE: &str = "/var/lib/rpm/rpmdb.sqlite";

fn main() {
    if matches!(
        env::args_os()
            .nth(1)
            .and_then(|s| s.into_string().ok())
            .as_deref(),
        Some("--version" | "-V")
    ) {
        println!("rhel-sec-scanner {SCANNER_VERSION}");
        return;
    }
    if let Some(sub) = env::args_os()
        .nth(1)
        .and_then(|s| s.into_string().ok())
        .filter(|s| matches!(s.as_str(), "bootstrap" | "agent-daemon" | "uninstall"))
    {
        if let Err(e) = agent::run_subcommand(&sub) {
            eprintln!("[{sub}] {e:#}");
            process::exit(1);
        }
        return;
    }
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("node")) {
        if let Err(e) = node::run() {
            eprintln!("[node] {e:#}");
            process::exit(1);
        }
        return;
    }
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("inventory")) {
        if let Err(e) = inventory::run() {
            eprintln!("[inventory] {e:#}");
            process::exit(1);
        }
        return;
    }
    let mut os_args = env::args_os().skip(1);
    if os_args.next().as_deref() == Some(std::ffi::OsStr::new("--rust-artifact")) {
        let Some(path) = os_args.next().filter(|_| os_args.next().is_none()) else {
            eprintln!("Usage: rhel-sec-scanner --rust-artifact <ELF>");
            process::exit(2);
        };
        if let Err(error) = artifact::report(Path::new(&path), std::io::stdout().lock()) {
            eprintln!("[scanner] {path:?}: {error}");
            process::exit(1);
        }
        return;
    }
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
    let mut assigned_admin = String::new();
    let mut agent_id = String::new();
    let mut run_once = false;
    let mut daemon_secs: u64 = 0;
    let mut simulate_root = false;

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
            "--assigned-admin" if i + 1 < args.len() => {
                assigned_admin = args[i + 1].clone();
                i += 2;
            }
            "--agent-id" if i + 1 < args.len() => {
                agent_id = args[i + 1].clone();
                i += 2;
            }
            "--run-once" => {
                run_once = true;
                i += 1;
            }
            "--daemon" if i + 1 < args.len() => {
                daemon_secs = args[i + 1].parse::<u64>().unwrap_or(10).max(1);
                i += 2;
            }
            "--simulate-root" => {
                simulate_root = true;
                i += 1;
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

    // Mode 1: Enroll agent with bootstrap token (reports `root_capable` and optional `assigned_admin`)
    if !enroll_token.is_empty() {
        if server_url.is_empty() {
            eprintln!("[scanner] --enroll requires --server http://host:8080");
            process::exit(1);
        }
        let host = resolve_hostname(&hostname_override);
        let (os_name, os_ver) = read_os_release();
        let arch = run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string());
        let meta = build_meta(&target_type, &image_ref, &tags_csv, &assigned_admin);
        let root_capable = is_effective_root() || simulate_root;
        let req_body = obj(vec![
            ("enrollment_token", JsonValue::String(enroll_token)),
            ("hostname", JsonValue::String(host)),
            ("os_name", JsonValue::String(os_name)),
            ("os_version", JsonValue::String(os_ver)),
            ("arch", JsonValue::String(arch)),
            ("root_capable", JsonValue::Bool(root_capable)),
            ("meta", meta.to_json()),
        ])
        .to_json_string();

        match http_post_text(
            &server_url,
            "/api/v1/agents/enroll",
            "application/json",
            req_body.as_bytes(),
            &[],
            "",
        ) {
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

    // Mode 2: Agent Patch Execution & Closed-Loop Verification (`--run-once` or `--daemon <secs>`)
    if run_once || daemon_secs > 0 {
        if server_url.is_empty() {
            eprintln!("[agent] --run-once / --daemon requires --server http://host:8080");
            process::exit(1);
        }
        let effective_agent_id = if !agent_id.is_empty() {
            agent_id.clone()
        } else {
            resolve_hostname(&hostname_override)
        };

        let exec_cfg = ExecutionConfig {
            simulate_root,
            rpmdb_path: if !rpmdb_path.is_empty() {
                Some(PathBuf::from(&rpmdb_path))
            } else {
                Some(PathBuf::from(DEFAULT_RPMDB_SQLITE))
            },
            proc_root: PathBuf::from("/proc"),
        };

        loop {
            match poll_and_execute_single_job(
                &server_url,
                &effective_agent_id,
                &bearer_token,
                &mock_file,
                &rpmdb_path,
                &hostname_override,
                &target_type,
                &image_ref,
                &tags_csv,
                &assigned_admin,
                &exec_cfg,
            ) {
                Ok(true) => {
                    if run_once {
                        return;
                    }
                }
                Ok(false) => {
                    if run_once {
                        println!("[agent] no pending jobs for {}", effective_agent_id);
                        return;
                    }
                    thread::sleep(Duration::from_secs(daemon_secs));
                }
                Err(e) => {
                    eprintln!("[agent] poll/exec error: {}", e);
                    if run_once {
                        process::exit(1);
                    }
                    thread::sleep(Duration::from_secs(daemon_secs));
                }
            }
        }
    }

    // Mode 3: Raw rpmdb.sqlite binary upload directly to server (zero JSON conversion on host)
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
        let meta = build_meta(&target_type, &image_ref, &tags_csv, &assigned_admin);
        let extra = vec![
            ("X-Hostname", host),
            ("X-OS-Version", os_ver),
            ("X-Arch", arch),
            ("X-Target-Type", meta.target_type),
            ("X-Image-Ref", meta.image_ref),
            ("X-Tags", meta.tags.join(",")),
            ("X-Assigned-Admin", meta.assigned_admin),
        ];
        match http_post_text(
            &server_url,
            "/api/v1/scans/rpmdb",
            "application/octet-stream",
            &raw,
            &extra,
            &bearer_token,
        ) {
            Ok((status, body)) => {
                println!(
                    "[scanner] raw rpmdb.sqlite upload HTTP {} ({} bytes)\n{}",
                    status,
                    raw.len(),
                    body
                );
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

    // Mode 4: Direct pure-Rust rpmdb.sqlite parse, mock JSON, or live rpm fallback
    let mut scan = match collect_current_host_scan(
        &mock_file,
        &rpmdb_path,
        &hostname_override,
        &target_type,
        &image_ref,
        &tags_csv,
        &assigned_admin,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[scanner] {}", e);
            process::exit(1);
        }
    };

    if !target_type.is_empty() {
        scan.meta.target_type = target_type;
    }
    if !image_ref.is_empty() {
        scan.meta.image_ref = image_ref;
    }
    if !assigned_admin.is_empty() {
        scan.meta.assigned_admin = assigned_admin;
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
        match http_post_text(
            &server_url,
            "/api/v1/scans",
            "application/json",
            payload.as_bytes(),
            &[],
            &bearer_token,
        ) {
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

#[allow(clippy::too_many_arguments)]
fn poll_and_execute_single_job(
    server_url: &str,
    agent_id: &str,
    bearer_token: &str,
    mock_file: &str,
    rpmdb_path: &str,
    hostname_override: &str,
    target_type: &str,
    image_ref: &str,
    tags_csv: &str,
    assigned_admin: &str,
    exec_cfg: &ExecutionConfig,
) -> Result<bool, String> {
    let poll_path = format!("/api/v1/agents/{}/jobs/next", agent_id);
    let (status, body_bytes) = http_request_raw(
        "GET",
        server_url,
        &poll_path,
        "application/json",
        &[],
        &[],
        bearer_token,
    )?;
    if status == 204 {
        return Ok(false);
    }
    if !(200..300).contains(&status) {
        return Err(format!(
            "poll HTTP {}: {}",
            status,
            String::from_utf8_lossy(&body_bytes)
        ));
    }

    let body_str = String::from_utf8_lossy(&body_bytes);
    let parsed = json::parse(&body_str).map_err(|e| format!("parse job JSON: {}", e))?;
    let job_val = parsed.get("job").unwrap_or(&parsed);
    if matches!(job_val, JsonValue::Null) || job_val.get_str("job_id").is_empty() {
        return Ok(false);
    }
    let job = PackageJob::from_json(job_val);
    println!(
        "[agent] picked up job {} (action={}, packages={:?}, dry_run={}, policy={})",
        job.job_id, job.action, job.packages, job.dry_run, job.restart_policy
    );

    // Collect baseline host scan before patching (if available)
    let baseline_scan = collect_current_host_scan(
        mock_file,
        rpmdb_path,
        if !hostname_override.is_empty() {
            hostname_override
        } else {
            &job.hostname
        },
        target_type,
        image_ref,
        tags_csv,
        assigned_admin,
    )
    .ok();

    // Download `.tar.gz` patch bundle from server if this is an `upgrade` job
    let bundle_bytes = if job.action == "upgrade" {
        let bundle_path = format!("/api/v1/jobs/{}/bundle", job.job_id);
        let (b_status, b_bytes) = http_request_raw(
            "POST",
            server_url,
            &bundle_path,
            "application/json",
            b"{}",
            &[],
            bearer_token,
        )?;
        if !(200..300).contains(&b_status) {
            let err_msg = format!(
                "bundle download HTTP {}: {}",
                b_status,
                String::from_utf8_lossy(&b_bytes)
            );
            let _ =
                report_job_failure(server_url, &job.job_id, bearer_token, "failed", 2, &err_msg);
            return Ok(true);
        }
        Some(b_bytes)
    } else {
        None
    };

    // Execute patch + system handling + closed-loop rpmdb verification
    let mut outcome = execute_patch_job(
        &job,
        bundle_bytes.as_deref(),
        baseline_scan.as_ref(),
        exec_cfg,
    );

    // Upload updated post-patch HostScan so the server re-evaluates CVEs (`VULNERABLE` -> `FIXED`)!
    if let Some(mut updated_scan) = outcome.updated_scan.clone() {
        if !job.scan_id.is_empty() {
            updated_scan.scan_id = job.scan_id.clone();
        }
        if !mock_file.is_empty() && !job.dry_run && outcome.status == "succeeded" {
            // Persist updated package versions back to mock file when testing locally
            let _ = fs::write(mock_file, updated_scan.to_json().to_json_pretty());
        }
        let scan_payload = updated_scan.to_json().to_json_string();
        if let Ok((s_code, s_body)) = http_post_text(
            server_url,
            "/api/v1/scans",
            "application/json",
            scan_payload.as_bytes(),
            &[],
            bearer_token,
        ) {
            if (200..300).contains(&s_code) {
                if let Ok(resp_json) = json::parse(&s_body) {
                    if let Some(summary) = resp_json.get("summary") {
                        outcome.verification.post_vuln_count =
                            summary.get_f64("vulnerable_packages") as i32;
                    }
                }
            }
        }
    }

    // Report job status + verification report + system state back to server
    let report_body = obj(vec![
        ("status", JsonValue::String(outcome.status.clone())),
        ("exit_code", JsonValue::Number(outcome.exit_code as f64)),
        ("result_log", JsonValue::String(outcome.log.clone())),
        ("pending_services", str_array(&outcome.pending_services)),
        ("verification", outcome.verification.to_json()),
    ])
    .to_json_string();

    let report_path = format!("/api/v1/jobs/{}/report", job.job_id);
    let (r_status, r_body) = http_post_text(
        server_url,
        &report_path,
        "application/json",
        report_body.as_bytes(),
        &[],
        bearer_token,
    )?;
    println!(
        "[agent] reported job {} -> status={} (HTTP {})\n{}",
        job.job_id, outcome.status, r_status, r_body
    );
    Ok(true)
}

fn report_job_failure(
    server_url: &str,
    job_id: &str,
    bearer_token: &str,
    status: &str,
    exit_code: i32,
    msg: &str,
) -> Result<(), String> {
    let body = obj(vec![
        ("status", JsonValue::String(status.to_string())),
        ("exit_code", JsonValue::Number(exit_code as f64)),
        ("result_log", JsonValue::String(msg.to_string())),
    ])
    .to_json_string();
    let path = format!("/api/v1/jobs/{}/report", job_id);
    let _ = http_post_text(
        server_url,
        &path,
        "application/json",
        body.as_bytes(),
        &[],
        bearer_token,
    )?;
    Ok(())
}

fn collect_current_host_scan(
    mock_file: &str,
    rpmdb_path: &str,
    hostname_override: &str,
    target_type: &str,
    image_ref: &str,
    tags_csv: &str,
    assigned_admin: &str,
) -> Result<HostScan, String> {
    if !rpmdb_path.is_empty() {
        collect_from_rpmdb_sqlite(
            rpmdb_path,
            hostname_override,
            target_type,
            image_ref,
            tags_csv,
            assigned_admin,
        )
    } else if !mock_file.is_empty() {
        let mut s = load_mock(mock_file, hostname_override)?;
        if !assigned_admin.is_empty() {
            s.meta.assigned_admin = assigned_admin.to_string();
        }
        Ok(s)
    } else if Path::new(DEFAULT_RPMDB_SQLITE).exists() {
        collect_from_rpmdb_sqlite(
            DEFAULT_RPMDB_SQLITE,
            hostname_override,
            target_type,
            image_ref,
            tags_csv,
            assigned_admin,
        )
        .or_else(|_| {
            collect_live_rhel_cli(
                hostname_override,
                target_type,
                image_ref,
                tags_csv,
                assigned_admin,
            )
        })
    } else {
        collect_live_rhel_cli(
            hostname_override,
            target_type,
            image_ref,
            tags_csv,
            assigned_admin,
        )
    }
}

fn print_usage() {
    println!("rhel-sec-scanner bootstrap --help  (enroll node, run initial scan, and register service/daemon)");
    println!("rhel-sec-scanner agent-daemon --help  (periodic jittered host snapshot daemon)");
    println!("rhel-sec-scanner uninstall --help  (stop agent service/daemon and remove state)");
    println!("rhel-sec-scanner node --help  (enrollment, inventory and signed plan delivery)");
    println!("rhel-sec-scanner inventory --help  (host, running container and image package inventories)");
    println!(
        "rhel-sec-scanner {}\nUsage:\n  \
        rhel-sec-scanner --rust-artifact <ELF>\n  \
        rhel-sec-scanner --server http://host:8080 --enroll <enrollment_token> [--assigned-admin <account>] [--simulate-root]\n  \
        rhel-sec-scanner --server http://host:8080 --agent-id <agent_id> [--token <agent_token>] --run-once [--mock-file host.json] [--simulate-root]\n  \
        rhel-sec-scanner --server http://host:8080 --agent-id <agent_id> [--token <agent_token>] --daemon 10\n  \
        rhel-sec-scanner --server http://host:8080 --rpmdb /var/lib/rpm/rpmdb.sqlite --upload-raw-rpmdb [--token <agent_token>]\n  \
        rhel-sec-scanner --rpmdb <rpmdb.sqlite> [--out scan.json] [--server http://host:8080]",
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
    assigned_admin: &str,
) -> Result<HostScan, String> {
    let report = parse_rpmdb_file_report(db_path).map_err(|e| e.to_string())?;
    let mut meta = build_meta(target_type, image_ref, tags_csv, assigned_admin);
    meta.rpmdb_bad_blobs = Some(report.bad_blobs);
    if meta.rpmdb_is_partial() {
        eprintln!(
            "[scanner] partial rpmdb inventory: {} unreadable headers",
            report.bad_blobs
        );
    }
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
        meta,
        packages: report.packages,
        services: Vec::new(),
    })
}

fn build_meta(
    target_type: &str,
    image_ref: &str,
    tags_csv: &str,
    assigned_admin: &str,
) -> TargetMeta {
    let is_container =
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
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
        assigned_admin: assigned_admin.to_string(),
        rpmdb_bad_blobs: None,
        ..Default::default()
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
    if scan.scan_id.is_empty() {
        scan.scan_id = format!("{}-{}", sanitize_id(&scan.hostname), ts);
    }
    Ok(scan)
}

fn collect_live_rhel_cli(
    override_host: &str,
    target_type: &str,
    image_ref: &str,
    tags_csv: &str,
    assigned_admin: &str,
) -> Result<HostScan, String> {
    let output = Command::new("rpm")
        .args([
            "-qa",
            "--qf",
            "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{INSTALLTIME}|%{SOURCERPM}\n",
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
        let mut pkg = parse_rpm_query_row(line)?;
        pkg.requires = query_rpm_list(&["-qR", &pkg.name]);
        pkg.provides = query_rpm_list(&["-q", "--provides", &pkg.name]);
        packages.push(pkg);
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
        meta: build_meta(target_type, image_ref, tags_csv, assigned_admin),
        packages,
        services: Vec::new(),
    })
}

fn parse_rpm_query_row(line: &str) -> Result<InstalledPackage, String> {
    let fields: Vec<_> = line.split('|').collect();
    let [name, epoch, version, release, arch, install_time, source] = fields.as_slice() else {
        return Err("unexpected rpm query columns".into());
    };
    let optional = |s: &str| (!matches!(s, "" | "(none)")).then(|| s.to_owned());
    let numeric =
        rhel_core::rpmver::parse_epoch(Some(epoch)).map_err(|e| format!("{name}: {e}"))?;
    Ok(InstalledPackage {
        name: (*name).into(),
        epoch: optional(epoch)
            .map(|_| numeric.to_string())
            .unwrap_or_default(),
        version: (*version).into(),
        release: (*release).into(),
        arch: optional(arch).unwrap_or_default(),
        install_time: (*install_time).into(),
        source_rpm: optional(source),
        requires: Vec::new(),
        provides: Vec::new(),
    })
}

#[test]
fn rpm_query_preserves_missing_tags_and_explicit_zero() -> Result<(), String> {
    let key = parse_rpm_query_row("gpg-pubkey|(none)|1|1|(none)|1|(none)")?;
    assert_eq!(
        (key.epoch.as_str(), key.arch.as_str(), key.source_rpm),
        ("", "", None)
    );
    let pkg = parse_rpm_query_row("pkg|0|1|1|noarch|1|pkg-1-1.src.rpm")?;
    assert_eq!(pkg.epoch, "0");
    assert_eq!(pkg.source_rpm.as_deref(), Some("pkg-1-1.src.rpm"));
    assert!(parse_rpm_query_row("pkg|bad|1|1|noarch|1|(none)").is_err());
    Ok(())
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

fn http_post_text(
    base_url: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, String)],
    bearer: &str,
) -> Result<(u16, String), String> {
    let (status, bytes) = http_request_raw(
        "POST",
        base_url,
        path,
        content_type,
        body,
        extra_headers,
        bearer,
    )?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

fn http_request_raw(
    method: &str,
    base_url: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, String)],
    bearer: &str,
) -> Result<(u16, Vec<u8>), String> {
    let stripped = base_url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// server URLs are supported in zero-dep agent".to_string())?;
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };

    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connect {}: {}", addr, e))?;
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        method,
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

    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("write headers: {}", e))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write body: {}", e))?;
    }

    let mut raw_resp = Vec::new();
    stream
        .read_to_end(&mut raw_resp)
        .map_err(|e| format!("read response: {}", e))?;

    let split_idx = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;

    let resp_head = String::from_utf8_lossy(&raw_resp[..split_idx]);
    let resp_body = raw_resp[split_idx + 4..].to_vec();

    let status_line = resp_head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);

    Ok((status, resp_body))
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

#[cfg(test)]
mod rpmdb_coverage_tests {
    use super::*;
    #[test]
    fn partial_inventory_survives_scanner_json_roundtrip() -> Result<(), String> {
        let scan = collect_from_rpmdb_sqlite(
            "../rhel-rpmdb/tests/fixtures/partial.sqlite",
            "partial-host",
            "host",
            "",
            "",
            "",
        )?;
        let wire = scan.to_json();
        assert_eq!(
            wire.get("meta").map(|m| m.get_str("rpmdb_coverage")),
            Some("partial".into())
        );
        let stored = HostScan::from_json(&wire)?;
        assert_eq!(stored.meta.rpmdb_bad_blobs, Some(1));
        assert_eq!(stored.packages.len(), 1);
        Ok(())
    }
}
