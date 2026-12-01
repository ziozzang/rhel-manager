use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use rhel_agent_exec::system::is_effective_root;
use rhel_agent_exec::{execute_patch_job, ExecutionConfig};
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{HostScan, InstalledPackage, PackageJob, TargetMeta};
use rhel_core::spdx::{from_spdx_json, to_syft_spdx_json};
use rhel_deepscan::{inspect_single_artifact_file, run_deep_scan, DeepScanOptions};
use rhel_rpmdb::parse_rpmdb_sqlite_file;

const SCANNER_VERSION: &str = "0.5.0-spdx-container";
const DEFAULT_RPMDB_SQLITE: &str = "/var/lib/rpm/rpmdb.sqlite";

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut server_url = String::new();
    let mut out_path = String::new();
    let mut out_format = String::new(); // "rhel-json" | "spdx-json"
    let mut spdx_out_path = String::new();
    let mut mock_file = String::new();
    let mut rpmdb_path = String::new();
    let mut rootfs_dir = String::new();
    let mut image_tar_path = String::new();
    let mut deep_scan_paths = String::new();
    let mut deep_scan_only = false;
    let mut probe_runtimes = false;
    let mut search_artifact_query = String::new();
    let mut ecosystem_filter = String::new();
    let mut inspect_binary_path = String::new();
    let mut upload_raw_rpmdb = false;
    let mut hostname_override = String::new();
    let mut enroll_token = String::new();
    let mut bearer_token = String::new();
    let mut target_type = String::new();
    let mut container_id = String::new();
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
            "--format" | "-f" if i + 1 < args.len() => {
                out_format = args[i + 1].clone();
                i += 2;
            }
            "--spdx-out" if i + 1 < args.len() => {
                spdx_out_path = args[i + 1].clone();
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
            "--rootfs" if i + 1 < args.len() => {
                rootfs_dir = args[i + 1].clone();
                i += 2;
            }
            "--image-tar" if i + 1 < args.len() => {
                image_tar_path = args[i + 1].clone();
                i += 2;
            }
            "--deep-scan" if i + 1 < args.len() => {
                deep_scan_paths = args[i + 1].clone();
                i += 2;
            }
            "--deep-scan-only" => {
                deep_scan_only = true;
                i += 1;
            }
            "--probe-runtimes" => {
                probe_runtimes = true;
                i += 1;
            }
            "--search-artifact" if i + 1 < args.len() => {
                search_artifact_query = args[i + 1].clone();
                i += 2;
            }
            "--ecosystem" if i + 1 < args.len() => {
                ecosystem_filter = args[i + 1].clone();
                i += 2;
            }
            "--inspect-binary" if i + 1 < args.len() => {
                inspect_binary_path = args[i + 1].clone();
                i += 2;
            }
            "--container-id" if i + 1 < args.len() => {
                container_id = args[i + 1].clone();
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

    // Mode 0: Direct Single Binary / Archive Deep Inspection (`--inspect-binary <file>`)
    if !inspect_binary_path.is_empty() {
        match inspect_single_artifact_file(Path::new(&inspect_binary_path)) {
            Ok((mut list, runtimes)) => {
                if !ecosystem_filter.is_empty() {
                    let ef = ecosystem_filter.to_ascii_lowercase();
                    list.retain(|a| a.ecosystem.to_ascii_lowercase() == ef);
                }
                if !search_artifact_query.is_empty() {
                    let sq = search_artifact_query.to_ascii_lowercase();
                    list.retain(|a| {
                        format!("{} {} {} {}", a.ecosystem, a.name, a.version, a.purl)
                            .to_ascii_lowercase()
                            .contains(&sq)
                    });
                }
                let payload = obj(vec![
                    ("target", JsonValue::String(inspect_binary_path.clone())),
                    ("artifact_count", JsonValue::Number(list.len() as f64)),
                    (
                        "artifacts",
                        JsonValue::Array(list.iter().map(|a| a.to_json()).collect()),
                    ),
                    (
                        "runtimes",
                        JsonValue::Array(runtimes.iter().map(|r| r.to_json()).collect()),
                    ),
                ])
                .to_json_pretty();
                if !out_path.is_empty() {
                    if let Err(e) = fs::write(&out_path, &payload) {
                        eprintln!("[scanner] write {} failed: {}", out_path, e);
                        process::exit(1);
                    }
                } else {
                    let _ = writeln!(std::io::stdout(), "{}", payload);
                }
                return;
            }
            Err(e) => {
                eprintln!("[scanner] inspect-binary failed: {}", e);
                process::exit(1);
            }
        }
    }

    // Mode 1: Enroll agent with bootstrap token
    if !enroll_token.is_empty() {
        if server_url.is_empty() {
            eprintln!("[scanner] --enroll requires --server <url>");
            process::exit(1);
        }
        let host = resolve_hostname(&hostname_override);
        let (os_name, os_ver) = read_os_release_at(Path::new("/etc/os-release"));
        let arch = run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string());
        let mut meta = build_meta(&target_type, &image_ref, &tags_csv, &assigned_admin);
        if !container_id.is_empty() {
            meta.container_id = container_id;
        }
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
            eprintln!("[agent] --run-once / --daemon requires --server <url>");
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

    // Mode 3: Raw rpmdb.sqlite binary upload directly to server
    if upload_raw_rpmdb {
        if server_url.is_empty() {
            eprintln!("[scanner] --upload-raw-rpmdb requires --server <url>");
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
        let (_, os_ver) = read_os_release_at(Path::new("/etc/os-release"));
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

    // Mode 4: Standalone / Server Scan (Host, Container `--rootfs`, OCI/Docker `--image-tar`, Mock/SPDX file)
    let mut scan = if !image_tar_path.is_empty() {
        match collect_from_container_image_tar(
            Path::new(&image_tar_path),
            &hostname_override,
            &image_ref,
            &container_id,
            &tags_csv,
            &assigned_admin,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[scanner] container image-tar scan failed: {}", e);
                process::exit(1);
            }
        }
    } else if !rootfs_dir.is_empty() {
        match collect_from_container_rootfs(
            Path::new(&rootfs_dir),
            &hostname_override,
            &image_ref,
            &container_id,
            &tags_csv,
            &assigned_admin,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[scanner] container rootfs scan failed: {}", e);
                process::exit(1);
            }
        }
    } else if deep_scan_only {
        let host = resolve_hostname(&hostname_override);
        let (os_name, os_version) = read_os_release_at(Path::new("/etc/os-release"));
        let arch = run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string());
        let ts = unix_now();
        HostScan {
            scan_id: format!("{}-{}", sanitize_id(&host), ts),
            hostname: host,
            os_name,
            os_version,
            arch,
            kernel: run_cmd_trim("uname", &["-r"]).unwrap_or_default(),
            scanned_at: format!("{}", ts),
            scanner_version: SCANNER_VERSION.to_string(),
            meta: build_meta(&target_type, &image_ref, &tags_csv, &assigned_admin),
            ..Default::default()
        }
    } else {
        match collect_current_host_scan(
            &mock_file,
            &rpmdb_path,
            &hostname_override,
            &target_type,
            &image_ref,
            &tags_csv,
            &assigned_admin,
        ) {
            Ok(s) => s,
            Err(e) if !deep_scan_paths.is_empty() => {
                let host = resolve_hostname(&hostname_override);
                let (os_name, os_version) = read_os_release_at(Path::new("/etc/os-release"));
                let arch =
                    run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string());
                let ts = unix_now();
                eprintln!(
                    "[scanner] note: RPM DB skipped ({}), continuing with --deep-scan",
                    e
                );
                HostScan {
                    scan_id: format!("{}-{}", sanitize_id(&host), ts),
                    hostname: host,
                    os_name,
                    os_version,
                    arch,
                    kernel: run_cmd_trim("uname", &["-r"]).unwrap_or_default(),
                    scanned_at: format!("{}", ts),
                    scanner_version: SCANNER_VERSION.to_string(),
                    meta: build_meta(&target_type, &image_ref, &tags_csv, &assigned_admin),
                    ..Default::default()
                }
            }
            Err(e) => {
                eprintln!("[scanner] {}", e);
                process::exit(1);
            }
        }
    };

    if !deep_scan_paths.is_empty() || deep_scan_only {
        let paths: Vec<PathBuf> = if deep_scan_paths.is_empty() {
            vec![PathBuf::from(".")]
        } else {
            deep_scan_paths
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect()
        };
        let ds = run_deep_scan(&DeepScanOptions {
            paths,
            probe_live_commands: probe_runtimes,
            search_query: search_artifact_query.clone(),
            ecosystem_filter: ecosystem_filter.clone(),
            ..Default::default()
        });
        scan.artifacts.extend(ds.artifacts);
        scan.runtimes.extend(ds.runtimes);
    }

    if !target_type.is_empty() {
        scan.meta.target_type = target_type;
    }
    if !container_id.is_empty() {
        scan.meta.container_id = container_id;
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

    let fmt_lower = out_format.trim().to_ascii_lowercase();
    let emit_spdx = matches!(
        fmt_lower.as_str(),
        "spdx" | "spdx-json" | "syft" | "syft-spdx" | "spdx-2.3"
    ) || (fmt_lower.is_empty() && out_path.to_ascii_lowercase().ends_with(".spdx.json"));

    let primary_payload = if emit_spdx {
        to_syft_spdx_json(&scan).to_json_pretty()
    } else {
        scan.to_json().to_json_pretty()
    };

    if !spdx_out_path.is_empty() {
        let spdx_str = to_syft_spdx_json(&scan).to_json_pretty();
        if let Err(e) = fs::write(&spdx_out_path, &spdx_str) {
            eprintln!("[scanner] write spdx {} failed: {}", spdx_out_path, e);
            process::exit(1);
        }
        eprintln!(
            "[scanner] wrote Syft-compatible SPDX-2.3 SBOM ({} pkgs, {} artifacts) to {}",
            scan.packages.len(),
            scan.artifacts.len(),
            spdx_out_path
        );
    }

    if !out_path.is_empty() {
        if let Err(e) = fs::write(&out_path, &primary_payload) {
            eprintln!("[scanner] write {} failed: {}", out_path, e);
            process::exit(1);
        }
        eprintln!(
            "[scanner] saved {} ({} packages, {} artifacts, type={}) to {}",
            if emit_spdx { "SPDX-2.3 JSON" } else { "scan JSON" },
            scan.packages.len(),
            scan.artifacts.len(),
            scan.meta.target_type,
            out_path
        );
    }

    if !server_url.is_empty() {
        // Server `/api/v1/scans` natively accepts BOTH `HostScan` JSON and `SPDX-2.3` JSON!
        let upload_bytes = primary_payload.as_bytes();
        match http_post_text(
            &server_url,
            "/api/v1/scans",
            "application/json",
            upload_bytes,
            &[],
            &bearer_token,
        ) {
            Ok((status, body)) => {
                println!(
                    "[scanner] uploaded {} to {}/api/v1/scans (HTTP {})\n{}",
                    if emit_spdx { "SPDX-2.3 SBOM" } else { "scan" },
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
        let _ = writeln!(std::io::stdout(), "{}", primary_payload);
    }
}

/// Scans an unpacked container root filesystem directory (`--rootfs <dir>`).
fn collect_from_container_rootfs(
    rootfs: &Path,
    override_host: &str,
    image_ref: &str,
    container_id: &str,
    tags_csv: &str,
    assigned_admin: &str,
) -> Result<HostScan, String> {
    if !rootfs.is_dir() {
        return Err(format!("rootfs directory not found: {}", rootfs.display()));
    }
    let os_rel_path = if rootfs.join("etc/os-release").is_file() {
        rootfs.join("etc/os-release")
    } else {
        rootfs.join("usr/lib/os-release")
    };
    let (os_name, os_version) = read_os_release_at(&os_rel_path);

    let rpmdb_candidates = [
        rootfs.join("var/lib/rpm/rpmdb.sqlite"),
        rootfs.join("usr/lib/sysimage/rpm/rpmdb.sqlite"),
    ];
    let mut packages = Vec::new();
    for cand in &rpmdb_candidates {
        if cand.is_file() {
            packages = parse_rpmdb_sqlite_file(cand)?;
            break;
        }
    }

    let ds = run_deep_scan(&DeepScanOptions {
        paths: vec![rootfs.to_path_buf()],
        max_depth: 10,
        probe_live_commands: false,
        ..Default::default()
    });
    // Strip the temporary rootfs prefix from artifact/runtime paths so container paths look clean (`/app/...`)
    let prefix_str = rootfs.to_string_lossy().to_string();
    let artifacts = ds
        .artifacts
        .into_iter()
        .map(|mut a| {
            if let Some(rel) = a.location.strip_prefix(&prefix_str) {
                a.location = if rel.starts_with('/') {
                    rel.to_string()
                } else {
                    format!("/{}", rel)
                };
            }
            a
        })
        .collect();
    let runtimes = ds
        .runtimes
        .into_iter()
        .map(|mut r| {
            if let Some(rel) = r.install_path.strip_prefix(&prefix_str) {
                r.install_path = if rel.starts_with('/') {
                    rel.to_string()
                } else {
                    format!("/{}", rel)
                };
            }
            r
        })
        .collect();

    let inferred_name = if !override_host.is_empty() {
        override_host.to_string()
    } else if !image_ref.is_empty() {
        image_ref
            .rsplit('/')
            .next()
            .unwrap_or(image_ref)
            .replace(':', "-")
    } else {
        rootfs
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("container-rootfs")
            .to_string()
    };

    let arch = packages
        .iter()
        .find(|p| !p.arch.is_empty() && p.arch != "noarch")
        .map(|p| p.arch.clone())
        .unwrap_or_else(|| env::consts::ARCH.to_string());

    let mut tags: Vec<String> = tags_csv
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !tags.iter().any(|t| t == "container") {
        tags.push("container".to_string());
    }

    let ts = unix_now();
    Ok(HostScan {
        scan_id: format!("{}-{}", sanitize_id(&inferred_name), ts),
        hostname: inferred_name,
        os_name,
        os_version,
        arch,
        kernel: String::new(),
        scanned_at: format!("{}", ts),
        scanner_version: SCANNER_VERSION.to_string(),
        meta: TargetMeta {
            target_type: "container".to_string(),
            machine_id: String::new(),
            container_id: container_id.to_string(),
            image_ref: image_ref.to_string(),
            ip_addrs: Vec::new(),
            tags,
            assigned_admin: assigned_admin.to_string(),
        },
        packages,
        services: Vec::new(),
        artifacts,
        runtimes,
    })
}

/// Scans a `docker save` / `podman save` / OCI container image `.tar` or `.tar.gz` archive
/// without requiring a container runtime daemon or root privileges!
fn collect_from_container_image_tar(
    tar_path: &Path,
    override_host: &str,
    image_ref_override: &str,
    container_id: &str,
    tags_csv: &str,
    assigned_admin: &str,
) -> Result<HostScan, String> {
    let raw = fs::read(tar_path).map_err(|e| format!("read {}: {}", tar_path.display(), e))?;
    let is_gz = raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b;
    let reader: Box<dyn Read> = if is_gz {
        Box::new(GzDecoder::new(Cursor::new(&raw)))
    } else {
        Box::new(Cursor::new(&raw))
    };

    let tmp_outer = tempfile::tempdir().map_err(|e| format!("tempdir: {}", e))?;
    let stage_dir = tmp_outer.path().join("archive");
    let rootfs_dir = tmp_outer.path().join("rootfs");
    fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&rootfs_dir).map_err(|e| e.to_string())?;

    let mut archive = tar::Archive::new(reader);
    if let Ok(entries) = archive.entries() {
        for mut ent in entries.flatten() {
            let _ = ent.unpack_in(&stage_dir);
        }
    }

    let mut detected_repo_tag = image_ref_override.to_string();
    let manifest_path = stage_dir.join("manifest.json");
    if manifest_path.is_file() {
        // Docker/Podman `manifest.json` format (`[{"RepoTags":[...],"Layers":[".../layer.tar", ...]}]`)
        if let Ok(txt) = fs::read_to_string(&manifest_path) {
            if let Ok(val) = json::parse(&txt) {
                if let Some(first) = val.as_array().and_then(|a| a.first()) {
                    if detected_repo_tag.is_empty() {
                        if let Some(rt) = first
                            .get("RepoTags")
                            .and_then(|a| a.as_array())
                            .and_then(|a| a.first())
                            .and_then(|s| s.as_str())
                        {
                            detected_repo_tag = rt.to_string();
                        }
                    }
                    if let Some(layers) = first.get("Layers").and_then(|a| a.as_array()) {
                        for l in layers {
                            if let Some(rel) = l.as_str() {
                                let lp = stage_dir.join(rel);
                                if lp.is_file() {
                                    unpack_layer_tar_into(&lp, &rootfs_dir);
                                }
                            }
                        }
                    }
                }
            }
        }
    } else if stage_dir.join("etc/os-release").is_file()
        || stage_dir.join("var/lib/rpm/rpmdb.sqlite").is_file()
    {
        // Direct `docker export` flat rootfs tarball!
        return collect_from_container_rootfs(
            &stage_dir,
            override_host,
            if detected_repo_tag.is_empty() {
                tar_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("exported-container")
            } else {
                &detected_repo_tag
            },
            container_id,
            tags_csv,
            assigned_admin,
        );
    } else if stage_dir.join("blobs/sha256").is_dir() {
        // OCI Image Layout (`index.json` + `blobs/sha256/*`)
        if let Ok(blobs) = fs::read_dir(stage_dir.join("blobs/sha256")) {
            for b in blobs.flatten() {
                if b.path().is_file() {
                    unpack_layer_tar_into(&b.path(), &rootfs_dir);
                }
            }
        }
    }

    if detected_repo_tag.is_empty() {
        detected_repo_tag = tar_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("container-image:latest")
            .to_string();
    }

    collect_from_container_rootfs(
        &rootfs_dir,
        override_host,
        &detected_repo_tag,
        container_id,
        tags_csv,
        assigned_admin,
    )
}

fn unpack_layer_tar_into(layer_file: &Path, dest_rootfs: &Path) {
    let Ok(bytes) = fs::read(layer_file) else {
        return;
    };
    let is_gz = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
    let reader: Box<dyn Read> = if is_gz {
        Box::new(GzDecoder::new(Cursor::new(&bytes)))
    } else {
        Box::new(Cursor::new(&bytes))
    };
    let mut tar_arch = tar::Archive::new(reader);
    let Ok(entries) = tar_arch.entries() else {
        return;
    };
    for mut ent in entries.flatten() {
        let Ok(rel_path) = ent.path().map(|p| p.into_owned()) else {
            continue;
        };
        let fname = rel_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if let Some(wh_target) = fname.strip_prefix(".wh.") {
            if wh_target != ".wh..opq" {
                if let Some(parent) = rel_path.parent() {
                    let victim = dest_rootfs.join(parent).join(wh_target);
                    let _ = if victim.is_dir() {
                        fs::remove_dir_all(victim)
                    } else {
                        fs::remove_file(victim)
                    };
                }
            }
            continue;
        }
        let _ = ent.unpack_in(dest_rootfs);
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
    let (status, body_bytes) =
        http_request_raw("GET", server_url, &poll_path, "application/json", &[], &[], bearer_token)?;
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

    let mut baseline_scan = collect_current_host_scan(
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
    if !job.scan_id.is_empty() {
        let raw_scan_path = format!("/api/v1/scans/{}/raw", job.scan_id);
        if let Ok((200, raw_bytes)) = http_request_raw(
            "GET",
            server_url,
            &raw_scan_path,
            "application/json",
            &[],
            &[],
            bearer_token,
        ) {
            if let Ok(val) = json::parse(&String::from_utf8_lossy(&raw_bytes)) {
                if let Ok(server_scan) = HostScan::from_json(&val) {
                    if let Some(ref mut local) = baseline_scan {
                        if local.artifacts.is_empty() {
                            local.artifacts = server_scan.artifacts;
                        }
                        if local.runtimes.is_empty() {
                            local.runtimes = server_scan.runtimes;
                        }
                    } else {
                        baseline_scan = Some(server_scan);
                    }
                }
            }
        }
    }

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
            let _ = report_job_failure(server_url, &job.job_id, bearer_token, "failed", 2, &err_msg);
            return Ok(true);
        }
        Some(b_bytes)
    } else {
        None
    };

    let mut outcome = execute_patch_job(
        &job,
        bundle_bytes.as_deref(),
        baseline_scan.as_ref(),
        exec_cfg,
    );

    if let Some(mut updated_scan) = outcome.updated_scan.clone() {
        if !job.scan_id.is_empty() {
            updated_scan.scan_id = job.scan_id.clone();
        }
        if !mock_file.is_empty() && !job.dry_run && outcome.status == "succeeded" {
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
                    let sum_obj = resp_json.get("summary").unwrap_or(&resp_json);
                    outcome.verification.post_vuln_count = (sum_obj.get_f64("vulnerable_packages")
                        + sum_obj.get_f64("vulnerable_artifacts")
                        + sum_obj.get_f64("vulnerable_runtimes"))
                        as i32;
                }
            }
        }
    }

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
    println!(
        "rhel-sec-scanner {}\nUsage:\n  \
        # Standalone Host / Container SBOM (Syft-compatible SPDX-2.3 or RHEL JSON)\n  \
        rhel-sec-scanner [--rpmdb /var/lib/rpm/rpmdb.sqlite] [--format spdx-json] [--out host.spdx.json]\n  \
        rhel-sec-scanner --rootfs /var/lib/containers/storage/.../merged --image-ref ubi9/app:1.0 --format spdx-json\n  \
        rhel-sec-scanner --image-tar ./ubi9-app.tar --format spdx-json --out ubi9-app.spdx.json\n  \
        # Server Upload & Closed-Loop Agent\n  \
        rhel-sec-scanner --server <url> --enroll <enrollment_token> [--assigned-admin ziozzang]\n  \
        rhel-sec-scanner --server <url> --agent-id <agent_id> [--token <agent_token>] --daemon 10",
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
    let packages = parse_rpmdb_sqlite_file(db_path)?;
    let hostname = resolve_hostname(override_host);
    let (os_name, os_version) = read_os_release_at(Path::new("/etc/os-release"));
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
        meta: build_meta(target_type, image_ref, tags_csv, assigned_admin),
        packages,
        services: Vec::new(),
        ..Default::default()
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
    }
}

fn load_mock(path: &str, hostname_override: &str) -> Result<HostScan, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val = json::parse(&raw)?;
    let mut scan = if val.get_str("spdxVersion").starts_with("SPDX-") {
        from_spdx_json(&val)?
    } else {
        HostScan::from_json(&val)?
    };
    if !hostname_override.is_empty() {
        scan.hostname = hostname_override.to_string();
    }
    let ts = unix_now();
    if scan.scanned_at.is_empty() {
        scan.scanned_at = format!("{}", ts);
    }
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
            "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{INSTALLTIME}\n",
        ])
        .output()
        .map_err(|e| format!("failed to execute `rpm`: {}", e))?;

    if !output.status.success() {
        return Err(format!("rpm -qa exited with {}", output.status));
    }

    let hostname = resolve_hostname(override_host);
    let (os_name, os_version) = read_os_release_at(Path::new("/etc/os-release"));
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
        meta: build_meta(target_type, image_ref, tags_csv, assigned_admin),
        packages,
        services: Vec::new(),
        ..Default::default()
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

fn read_os_release_at(path: &Path) -> (String, String) {
    let Ok(raw) = fs::read_to_string(path) else {
        return ("Red Hat Enterprise Linux".to_string(), "9.4".to_string());
    };
    let mut name = "Red Hat Enterprise Linux".to_string();
    let mut ver = "9.4".to_string();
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
    let (status, bytes) =
        http_request_raw("POST", base_url, path, content_type, body, extra_headers, bearer)?;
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
    let scheme_sep = "://";
    let stripped = base_url
        .trim()
        .split_once(scheme_sep)
        .map(|(_, rest)| rest)
        .unwrap_or(base_url.trim());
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
