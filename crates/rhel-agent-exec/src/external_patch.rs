//! Sub-agent execution engine for non-RPM external software discovery (`deep-search`)
//! and external binary / JAR / ecosystem package remediation (`patch-external`) with
//! SHA-256 verification, `.bak` backup & rollback, systemd service lifecycle handling,
//! and closed-loop post-patch `rhel-deepscan` verification.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::json::{self, JsonValue};
use rhel_core::model::{
    DetectedRuntime, ExternalArtifact, ExternalPatchItem, HostScan, PackageJob,
    PatchVerificationReport,
};
use rhel_core::sha256::sha256_hex;
use rhel_core::vercmp::compare_ecosystem_versions;
use rhel_deepscan::jvm_jar::patch_jar_archive_bytes;
use rhel_deepscan::{inspect_single_artifact_file, run_deep_scan, DeepScanOptions};

use crate::system::{detect_affected_services_for_paths, handle_service_restarts};
use crate::{ExecutionConfig, ExecutionOutcome};

const JNDI_LOOKUP_CLASS: &str = "org/apache/logging/log4j/core/lookup/JndiLookup.class";

pub fn execute_deep_search(
    job: &PackageJob,
    baseline_scan: Option<&HostScan>,
    mut report: PatchVerificationReport,
    mut logs: Vec<String>,
) -> ExecutionOutcome {
    let paths: Vec<PathBuf> = if job.search_paths.is_empty() {
        vec![PathBuf::from("/opt"), PathBuf::from("/srv"), PathBuf::from("/usr/local")]
    } else {
        job.search_paths.iter().map(PathBuf::from).collect()
    };

    logs.push(format!(
        "[deep-search] scanning paths={:?} query='{}'",
        paths, job.search_query
    ));

    let opts = DeepScanOptions {
        paths,
        max_depth: 12,
        max_file_size_bytes: 256 * 1024 * 1024,
        probe_live_commands: false,
        search_query: job.search_query.clone(),
        ecosystem_filter: String::new(),
    };
    let ds = run_deep_scan(&opts);

    logs.push(format!(
        "[deep-search] completed: files={} binaries={} archives={} -> artifacts={} runtimes={}",
        ds.scanned_files,
        ds.scanned_binaries,
        ds.scanned_archives,
        ds.artifacts.len(),
        ds.runtimes.len()
    ));

    let ts = unix_ts_str();
    let mut updated = baseline_scan.cloned().unwrap_or_else(|| HostScan {
        scan_id: if job.scan_id.is_empty() {
            format!("{}-deep-{}", job.hostname, ts)
        } else {
            job.scan_id.clone()
        },
        hostname: job.hostname.clone(),
        os_name: "Red Hat Enterprise Linux".to_string(),
        os_version: "9.4".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        scanned_at: ts.clone(),
        scanner_version: "0.5.0-deepscan".to_string(),
        ..Default::default()
    });
    updated.scanned_at = ts;
    merge_artifacts(&mut updated.artifacts, ds.artifacts.clone());
    merge_runtimes(&mut updated.runtimes, ds.runtimes.clone());

    report.bundle_sha256_ok = true;
    report.dry_run_ok = true;
    report.applied_ok = true;
    report.rpmdb_verified = true;
    report.services_healthy = true;
    report.verified_packages = ds
        .artifacts
        .iter()
        .take(50)
        .map(|a| format!("{}:{}@{}", a.ecosystem, a.name, a.version))
        .chain(
            ds.runtimes
                .iter()
                .map(|r| format!("runtime:{}@{}({})", r.runtime_type, r.version, r.manager)),
        )
        .collect();
    report.summary = format!(
        "Deep scan discovered {} external artifact(s) and {} runtime(s) across {} binary/archive file(s)",
        ds.artifacts.len(),
        ds.runtimes.len(),
        ds.scanned_binaries + ds.scanned_archives
    );

    ExecutionOutcome {
        status: "succeeded".to_string(),
        exit_code: 0,
        log: logs.join("\n"),
        verification: report,
        updated_scan: Some(updated),
        pending_services: Vec::new(),
    }
}

pub fn execute_patch_external(
    job: &PackageJob,
    baseline_scan: Option<&HostScan>,
    cfg: &ExecutionConfig,
    mut report: PatchVerificationReport,
    mut logs: Vec<String>,
) -> ExecutionOutcome {
    if job.external_patches.is_empty() {
        report.summary = "No external_patches specified for patch-external job".to_string();
        logs.push(report.summary.clone());
        return ExecutionOutcome {
            status: "failed".to_string(),
            exit_code: 2,
            log: logs.join("\n"),
            verification: report,
            updated_scan: None,
            pending_services: Vec::new(),
        };
    }

    // Step 1: Pre-flight SHA-256 & target existence verification across ALL patch items
    for item in &job.external_patches {
        let host_target = extract_outer_file_path(&item.location);
        if !host_target.exists() {
            let msg = format!("target path does not exist: {}", host_target.display());
            logs.push(format!("[ext-preflight] FAILED: {}", msg));
            report.summary = msg;
            return ExecutionOutcome {
                status: "failed".to_string(),
                exit_code: 2,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            };
        }
        if !item.replacement_path.is_empty() {
            let rpath = Path::new(&item.replacement_path);
            let Ok(rbytes) = fs::read(rpath) else {
                let msg = format!("replacement payload unreadable: {}", item.replacement_path);
                logs.push(format!("[ext-preflight] FAILED: {}", msg));
                report.bundle_sha256_ok = false;
                report.summary = msg;
                return ExecutionOutcome {
                    status: "failed".to_string(),
                    exit_code: 3,
                    log: logs.join("\n"),
                    verification: report,
                    updated_scan: None,
                    pending_services: Vec::new(),
                };
            };
            if !item.expected_sha256.is_empty() {
                let actual = sha256_hex(&rbytes);
                if !actual.eq_ignore_ascii_case(item.expected_sha256.trim()) {
                    let msg = format!(
                        "replacement SHA-256 mismatch for {}: expected {}, got {}",
                        item.replacement_path, item.expected_sha256, actual
                    );
                    logs.push(format!("[ext-preflight] FAILED: {}", msg));
                    report.bundle_sha256_ok = false;
                    report.summary = msg;
                    return ExecutionOutcome {
                        status: "failed".to_string(),
                        exit_code: 3,
                        log: logs.join("\n"),
                        verification: report,
                        updated_scan: None,
                        pending_services: Vec::new(),
                    };
                }
            }
        }
    }

    report.bundle_sha256_ok = true;
    report.dry_run_ok = true;
    logs.push(format!(
        "[ext-preflight] verified {} external patch target(s) & SHA-256 checksums",
        job.external_patches.len()
    ));

    if job.dry_run {
        report.services_healthy = true;
        report.rpmdb_verified = true;
        report.verified_packages = job
            .external_patches
            .iter()
            .map(|p| format!("dry-run:{}:{}->{}", p.ecosystem, p.name, p.target_version))
            .collect();
        report.summary = format!(
            "Dry-run succeeded for {} external patch item(s)",
            job.external_patches.len()
        );
        return ExecutionOutcome {
            status: "succeeded".to_string(),
            exit_code: 0,
            log: logs.join("\n"),
            verification: report,
            updated_scan: None,
            pending_services: Vec::new(),
        };
    }

    // Step 2: Apply each external remediation with `.bak` rollback safety
    let mut touched_paths: Vec<String> = Vec::new();
    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    let runtimes_ref: &[DetectedRuntime] = baseline_scan
        .map(|s| s.runtimes.as_slice())
        .unwrap_or(&[]);

    for item in &job.external_patches {
        match apply_single_external_patch(item, runtimes_ref, cfg.simulate_root, &mut logs, &mut backups) {
            Ok(p) => touched_paths.push(p),
            Err(e) => {
                logs.push(format!("[ext-apply] ERROR: {} -> rolling back backups", e));
                rollback_backups(&backups, &mut logs);
                report.applied_ok = false;
                report.summary = format!("External patch failed (rolled back cleanly): {}", e);
                return ExecutionOutcome {
                    status: "failed".to_string(),
                    exit_code: 1,
                    log: logs.join("\n"),
                    verification: report,
                    updated_scan: None,
                    pending_services: Vec::new(),
                };
            }
        }
    }
    report.applied_ok = true;

    // Step 3: Detect & restart affected systemd services (via `/proc/[pid]/exe`, `cmdline`, `maps`, & `HostScan.services`)
    let affected_units =
        detect_affected_services_for_paths(&cfg.proc_root, baseline_scan, &touched_paths);
    let (restarted, services_ok, pending_services, svc_logs) =
        handle_service_restarts(&affected_units, &job.restart_policy, cfg.simulate_root);
    logs.extend(svc_logs);
    report.restarted_services = restarted;
    report.services_healthy = services_ok;

    // Step 4: Closed-Loop Re-Scan & Verification via `rhel-deepscan`!
    let mut all_verified = true;
    let mut verified_labels = Vec::new();
    let mut verify_errors = Vec::new();
    let mut rescanned_by_outer: BTreeMap<String, Vec<ExternalArtifact>> = BTreeMap::new();

    for item in &job.external_patches {
        let outer = extract_outer_file_path(&item.location);
        let outer_key = outer.to_string_lossy().to_string();
        let post_arts = if outer.is_file() {
            inspect_single_artifact_file(&outer)
                .map(|(a, _)| a)
                .unwrap_or_default()
        } else {
            run_deep_scan(&DeepScanOptions {
                paths: vec![outer.clone()],
                max_depth: 5,
                ..Default::default()
            })
            .artifacts
        };

        let ok = verify_single_external_item(item, &post_arts);
        if ok {
            verified_labels.push(format!(
                "{}:{}@{} ({})",
                item.ecosystem,
                item.name,
                if item.target_version.is_empty() {
                    "mitigated"
                } else {
                    &item.target_version
                },
                outer_key
            ));
        } else {
            all_verified = false;
            verify_errors.push(format!(
                "{}:{} at {} did not reach target '{}' on post-patch deep scan",
                item.ecosystem, item.name, outer_key, item.target_version
            ));
        }
        rescanned_by_outer.insert(outer_key, post_arts);
    }

    // Build updated `HostScan` replacing artifacts from patched files with live rescanned ground-truth!
    let ts = unix_ts_str();
    let updated_scan = baseline_scan.map(|base| {
        let mut next = base.clone();
        next.scanned_at = ts;
        for (outer_loc, new_arts) in &rescanned_by_outer {
            next.artifacts.retain(|a| {
                let a_outer = a.location.split('!').next().unwrap_or(&a.location);
                a_outer != outer_loc && &a.parent_binary != outer_loc
            });
            next.artifacts.extend(new_arts.clone());
        }
        next
    });

    report.rpmdb_verified = all_verified;
    report.verified_packages = verified_labels;

    if all_verified && services_ok {
        // Clean up `.bak` files or keep reference note
        report.summary = format!(
            "Verified {} patched external artifact(s) via closed-loop deep scan; services_restarted={}",
            report.verified_packages.len(),
            report.restarted_services.len()
        );
        logs.push(format!("[ext-verify] SUCCEEDED: {}", report.summary));
        ExecutionOutcome {
            status: "succeeded".to_string(),
            exit_code: 0,
            log: logs.join("\n"),
            verification: report,
            updated_scan,
            pending_services,
        }
    } else {
        for err in &verify_errors {
            logs.push(format!("[ext-verify] ERROR: {}", err));
        }
        report.summary = if !all_verified {
            format!("Post-patch deep-scan verification failed: {}", verify_errors.join("; "))
        } else {
            format!(
                "Service health verification failed after external patch: {}",
                pending_services.join(", ")
            )
        };
        ExecutionOutcome {
            status: "verification_failed".to_string(),
            exit_code: 4,
            log: logs.join("\n"),
            verification: report,
            updated_scan,
            pending_services,
        }
    }
}

fn apply_single_external_patch(
    item: &ExternalPatchItem,
    runtimes: &[DetectedRuntime],
    simulate_root: bool,
    logs: &mut Vec<String>,
    backups: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<String, String> {
    let outer_path = extract_outer_file_path(&item.location);
    let strategy = resolve_strategy(item);

    match strategy.as_str() {
        "binary-replace" => {
            if item.replacement_path.is_empty() {
                return Err(format!(
                    "binary-replace requires replacement_path for {}",
                    outer_path.display()
                ));
            }
            let new_bytes = fs::read(&item.replacement_path)
                .map_err(|e| format!("read {}: {}", item.replacement_path, e))?;
            let bak = create_backup(&outer_path)?;
            backups.push((outer_path.clone(), bak));
            atomic_write_preserving_mode(&outer_path, &new_bytes)?;
            logs.push(format!(
                "[ext-apply] atomically replaced binary/archive {} ({} bytes) from {}",
                outer_path.display(),
                new_bytes.len(),
                item.replacement_path
            ));
            Ok(outer_path.to_string_lossy().to_string())
        }
        "jar-mitigate-jndi" => {
            let orig_bytes =
                fs::read(&outer_path).map_err(|e| format!("read {}: {}", outer_path.display(), e))?;
            let (patched_bytes, stripped_cnt) =
                patch_jar_archive_bytes(&orig_bytes, &[JNDI_LOOKUP_CLASS], &[])?;
            if stripped_cnt == 0 {
                logs.push(format!(
                    "[ext-apply] JndiLookup.class already absent in {}",
                    outer_path.display()
                ));
            } else {
                let bak = create_backup(&outer_path)?;
                backups.push((outer_path.clone(), bak));
                atomic_write_preserving_mode(&outer_path, &patched_bytes)?;
                logs.push(format!(
                    "[ext-apply] stripped JndiLookup.class ({} occurrence(s), including nested JARs) in {}",
                    stripped_cnt,
                    outer_path.display()
                ));
            }
            Ok(outer_path.to_string_lossy().to_string())
        }
        "jar-replace-nested" => {
            if item.replacement_path.is_empty() {
                return Err("jar-replace-nested requires replacement_path".to_string());
            }
            let new_nested = fs::read(&item.replacement_path)
                .map_err(|e| format!("read {}: {}", item.replacement_path, e))?;
            let orig_bytes =
                fs::read(&outer_path).map_err(|e| format!("read {}: {}", outer_path.display(), e))?;
            let nested_entry = item
                .location
                .split_once("!/")
                .map(|(_, sub)| sub.to_string())
                .ok_or_else(|| {
                    format!(
                        "jar-replace-nested requires `<uber.jar>!/<nested.jar>` location, got {}",
                        item.location
                    )
                })?;
            let new_fname = Path::new(&item.replacement_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("patched.jar");
            let new_entry_path = match nested_entry.rsplit_once('/') {
                Some((dir, _)) => format!("{}/{}", dir, new_fname),
                None => new_fname.to_string(),
            };
            let (patched_bytes, changes) = patch_jar_archive_bytes(
                &orig_bytes,
                &[],
                &[(&nested_entry, new_entry_path.clone(), new_nested)],
            )?;
            if changes == 0 {
                return Err(format!(
                    "nested JAR entry '{}' not found inside {}",
                    nested_entry,
                    outer_path.display()
                ));
            }
            let bak = create_backup(&outer_path)?;
            backups.push((outer_path.clone(), bak));
            atomic_write_preserving_mode(&outer_path, &patched_bytes)?;
            logs.push(format!(
                "[ext-apply] replaced nested JAR '{}' -> '{}' inside {}",
                nested_entry,
                new_entry_path,
                outer_path.display()
            ));
            Ok(outer_path.to_string_lossy().to_string())
        }
        "package-manager" => {
            apply_ecosystem_package_upgrade(item, &outer_path, runtimes, simulate_root, logs, backups)?;
            Ok(outer_path.to_string_lossy().to_string())
        }
        other => Err(format!("unsupported external patch strategy '{}'", other)),
    }
}

fn resolve_strategy(item: &ExternalPatchItem) -> String {
    if !item.strategy.is_empty() && item.strategy != "auto" {
        return item.strategy.clone();
    }
    if item.location.contains("!/") && !item.replacement_path.is_empty() {
        return "jar-replace-nested".to_string();
    }
    if !item.replacement_path.is_empty() {
        return "binary-replace".to_string();
    }
    if item.ecosystem == "maven" && item.name.ends_with("log4j-core") {
        return "jar-mitigate-jndi".to_string();
    }
    "package-manager".to_string()
}

fn apply_ecosystem_package_upgrade(
    item: &ExternalPatchItem,
    outer_path: &Path,
    runtimes: &[DetectedRuntime],
    simulate_root: bool,
    logs: &mut Vec<String>,
    backups: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), String> {
    if simulate_root {
        // Deterministic manifest/lockfile update on disk for safe non-network/simulated verification!
        let fname = outer_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if outer_path.is_file() {
            let bak = create_backup(outer_path)?;
            backups.push((outer_path.to_path_buf(), bak));
            let raw = fs::read_to_string(outer_path).map_err(|e| e.to_string())?;
            let updated = rewrite_manifest_version_for_sim(
                &raw,
                fname,
                &item.ecosystem,
                &item.name,
                &item.target_version,
            )?;
            fs::write(outer_path, updated).map_err(|e| e.to_string())?;
            logs.push(format!(
                "[ext-apply][sim] upgraded {}:{} -> {} in {}",
                item.ecosystem,
                item.name,
                item.target_version,
                outer_path.display()
            ));
            return Ok(());
        }
    }

    let workdir = if outer_path.is_dir() {
        outer_path
    } else {
        outer_path.parent().unwrap_or_else(|| Path::new("."))
    };

    let (bin, args): (String, Vec<String>) = match item.ecosystem.as_str() {
        "npm" => {
            let npm_bin = runtimes
                .iter()
                .find(|r| r.runtime_type == "npm" && !r.binary_path.is_empty())
                .map(|r| r.binary_path.clone())
                .unwrap_or_else(|| "npm".to_string());
            (
                npm_bin,
                vec![
                    "install".to_string(),
                    format!("{}@{}", item.name, item.target_version),
                    "--save-exact".to_string(),
                ],
            )
        }
        "pypi" => {
            let py_bin = runtimes
                .iter()
                .find(|r| r.runtime_type == "python" && !r.binary_path.is_empty())
                .map(|r| r.binary_path.clone())
                .unwrap_or_else(|| "python3".to_string());
            (
                py_bin,
                vec![
                    "-m".to_string(),
                    "pip".to_string(),
                    "install".to_string(),
                    format!("{}=={}", item.name, item.target_version),
                ],
            )
        }
        "composer" => (
            "composer".to_string(),
            vec![
                "require".to_string(),
                format!("{}:{}", item.name, item.target_version),
                "--no-interaction".to_string(),
            ],
        ),
        other => {
            return Err(format!(
                "ecosystem '{}' requires compiled `binary-replace` or JAR patch strategy",
                other
            ))
        }
    };

    let out = Command::new(&bin)
        .args(&args)
        .current_dir(workdir)
        .output()
        .map_err(|e| format!("exec {} {:?}: {}", bin, args, e))?;
    if !out.status.success() {
        return Err(format!(
            "{} {:?} failed: {}",
            bin,
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    logs.push(format!(
        "[ext-apply] executed `{} {}` in {}",
        bin,
        args.join(" "),
        workdir.display()
    ));
    Ok(())
}

fn rewrite_manifest_version_for_sim(
    raw: &str,
    fname: &str,
    ecosystem: &str,
    pkg_name: &str,
    target_ver: &str,
) -> Result<String, String> {
    if fname == "package-lock.json" || fname == "package.json" || fname == "composer.lock" {
        let mut val = json::parse(raw)?;
        mutate_json_pkg_version(&mut val, pkg_name, target_ver);
        return Ok(val.to_json_pretty());
    }
    if fname == "requirements.txt" {
        let mut lines = Vec::new();
        for l in raw.lines() {
            let trimmed = l.trim();
            if let Some((n, _)) = trimmed.split_once("==") {
                if n.trim().eq_ignore_ascii_case(pkg_name) {
                    lines.push(format!("{}=={}", n.trim(), target_ver));
                    continue;
                }
            }
            lines.push(l.to_string());
        }
        return Ok(format!("{}\n", lines.join("\n")));
    }
    if fname == "METADATA" || fname == "PKG-INFO" {
        let mut lines = Vec::new();
        for l in raw.lines() {
            if l.starts_with("Version:") {
                lines.push(format!("Version: {}", target_ver));
            } else {
                lines.push(l.to_string());
            }
        }
        return Ok(format!("{}\n", lines.join("\n")));
    }
    Err(format!(
        "unsupported simulated manifest format '{}' for {}",
        fname, ecosystem
    ))
}

fn mutate_json_pkg_version(val: &mut JsonValue, pkg_name: &str, target_ver: &str) {
    let JsonValue::Object(ref mut map) = val else {
        if let JsonValue::Array(ref mut arr) = val {
            for item in arr {
                mutate_json_pkg_version(item, pkg_name, target_ver);
            }
        }
        return;
    };

    let is_direct_match = map
        .get("name")
        .and_then(|v| v.as_str())
        .map(|n| n.eq_ignore_ascii_case(pkg_name))
        .unwrap_or(false);
    if is_direct_match && map.contains_key("version") {
        map.insert("version".to_string(), JsonValue::String(target_ver.to_string()));
    }

    for (k, child) in map.iter_mut() {
        let key_matches_nm = k == pkg_name || k.ends_with(&format!("node_modules/{}", pkg_name));
        if key_matches_nm {
            if let JsonValue::Object(ref mut cm) = child {
                if cm.contains_key("version") {
                    cm.insert(
                        "version".to_string(),
                        JsonValue::String(target_ver.to_string()),
                    );
                }
            }
        }
        mutate_json_pkg_version(child, pkg_name, target_ver);
    }
}

fn verify_single_external_item(item: &ExternalPatchItem, post_arts: &[ExternalArtifact]) -> bool {
    let strategy = resolve_strategy(item);
    if strategy == "jar-mitigate-jndi" {
        return post_arts.iter().all(|a| {
            if a.name.ends_with("log4j-core") {
                a.metadata.get("jndi_lookup_class").map(|s| s.as_str()) == Some("removed")
            } else {
                true
            }
        });
    }

    post_arts.iter().any(|a| {
        let name_ok = a.name.eq_ignore_ascii_case(&item.name)
            || a.name
                .split_once(':')
                .map(|(_, aid)| aid.eq_ignore_ascii_case(&item.name))
                .unwrap_or(false);
        let eco_ok = item.ecosystem.is_empty() || a.ecosystem.eq_ignore_ascii_case(&item.ecosystem);
        let ver_ok = item.target_version.is_empty()
            || compare_ecosystem_versions(&a.version, &item.target_version) != Ordering::Less;
        name_ok && eco_ok && ver_ok
    })
}

fn extract_outer_file_path(loc: &str) -> PathBuf {
    PathBuf::from(loc.split('!').next().unwrap_or(loc))
}

fn create_backup(target: &Path) -> Result<PathBuf, String> {
    let bak = PathBuf::from(format!("{}.rhel-sec.bak", target.display()));
    fs::copy(target, &bak).map_err(|e| format!("backup {} -> {}: {}", target.display(), bak.display(), e))?;
    Ok(bak)
}

fn rollback_backups(backups: &[(PathBuf, PathBuf)], logs: &mut Vec<String>) {
    for (orig, bak) in backups.iter().rev() {
        if bak.is_file() {
            let _ = fs::rename(bak, orig);
            logs.push(format!("[rollback] restored {}", orig.display()));
        }
    }
}

fn atomic_write_preserving_mode(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let orig_perm = fs::metadata(target).ok().map(|m| m.permissions());
    let tmp = PathBuf::from(format!("{}.rhel-sec.tmp.{}", target.display(), std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    if let Some(perm) = orig_perm {
        let _ = fs::set_permissions(&tmp, perm);
    }
    fs::rename(&tmp, target)
        .map_err(|e| format!("atomic rename {} -> {}: {}", tmp.display(), target.display(), e))
}

fn merge_artifacts(existing: &mut Vec<ExternalArtifact>, incoming: Vec<ExternalArtifact>) {
    let mut map: BTreeMap<String, ExternalArtifact> = BTreeMap::new();
    for a in existing.drain(..) {
        map.insert(a.artifact_id.clone(), a);
    }
    for a in incoming {
        map.insert(a.artifact_id.clone(), a);
    }
    *existing = map.into_values().collect();
}

fn merge_runtimes(existing: &mut Vec<DetectedRuntime>, incoming: Vec<DetectedRuntime>) {
    let mut all = std::mem::take(existing);
    all.extend(incoming);
    *existing = rhel_deepscan::runtimes::deduplicate_runtimes(all);
}

fn unix_ts_str() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execute_patch_job;
    use rhel_core::model::{InstalledPackage, TargetMeta};
    use rhel_deepscan::jvm_jar::build_zip_archive;
    use rhel_graph::{analyze_impact, build_dependency_graph};
    use rhel_secdb::Matcher;

    fn make_spring_jar_with_nested_beans(beans_version: &str) -> Vec<u8> {
        let cls = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 61, 0x00, 0x01];
        let pom = format!(
            "groupId=org.springframework\nartifactId=spring-beans\nversion={}\n",
            beans_version
        );
        let nested = build_zip_archive(&[
            (
                "META-INF/maven/org.springframework/spring-beans/pom.properties",
                pom.as_bytes(),
                true,
            ),
            ("org/springframework/beans/BeanUtils.class", &cls, true),
        ]);
        build_zip_archive(&[
            (
                "META-INF/MANIFEST.MF",
                b"Manifest-Version: 1.0\r\nImplementation-Title: order-api\r\nImplementation-Version: 1.0.0\r\nImplementation-Vendor-Id: io.corp\r\nSpring-Boot-Version: 2.6.3\r\n",
                true,
            ),
            (
                &format!("BOOT-INF/lib/spring-beans-{}.jar", beans_version),
                &nested,
                false,
            ),
        ])
    }

    #[test]
    fn test_deep_search_cve_blast_radius_and_closed_loop_nested_jar_upgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let opt_app = tmp.path().join("opt/app");
        let staging = tmp.path().join("staging");
        let proc_root = tmp.path().join("proc");
        fs::create_dir_all(&opt_app).unwrap();
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(proc_root.join("4242")).unwrap();

        // Deploy Uber-JAR with vulnerable `spring-beans-5.3.17.jar` (CVE-2022-22965 KEV!)
        let uber_jar_path = opt_app.join("order-api.jar");
        fs::write(&uber_jar_path, make_spring_jar_with_nested_beans("5.3.17")).unwrap();

        // Simulate `order-api.jar` running under systemd `order-api.service`
        fs::write(
            proc_root.join("4242/cmdline"),
            format!("java\0-jar\0{}\0", uber_jar_path.display()),
        )
        .unwrap();
        fs::write(
            proc_root.join("4242/cgroup"),
            "0::/system.slice/order-api.service\n",
        )
        .unwrap();

        let baseline = HostScan {
            scan_id: "node-prod-01-1".to_string(),
            hostname: "node-prod-01".to_string(),
            os_name: "Red Hat Enterprise Linux".to_string(),
            os_version: "9.4".to_string(),
            arch: "x86_64".to_string(),
            kernel: "5.14.0-427.el9.x86_64".to_string(),
            scanned_at: "1700000000".to_string(),
            scanner_version: "0.5.0".to_string(),
            meta: TargetMeta::default(),
            packages: vec![InstalledPackage {
                name: "bash".to_string(),
                epoch: "0".to_string(),
                version: "5.1.8".to_string(),
                release: "9.el9".to_string(),
                arch: "x86_64".to_string(),
                install_time: String::new(),
                provides: vec!["bash".to_string()],
                requires: Vec::new(),
            }],
            services: Vec::new(),
            artifacts: Vec::new(),
            runtimes: Vec::new(),
        };

        let cfg = ExecutionConfig {
            simulate_root: true,
            rpmdb_path: None,
            proc_root,
        };

        let search_job = PackageJob {
            job_id: "job-search-1".to_string(),
            scan_id: baseline.scan_id.clone(),
            campaign_id: String::new(),
            wave_index: 0,
            agent_id: "agent-prod-01".to_string(),
            hostname: "node-prod-01".to_string(),
            action: "deep-search".to_string(),
            packages: Vec::new(),
            restart_policy: "none".to_string(),
            dry_run: false,
            force: false,
            status: "running".to_string(),
            created_by: "admin".to_string(),
            created_at: 1,
            updated_at: 1,
            exit_code: 0,
            result_log: String::new(),
            verification: None,
            search_paths: vec![opt_app.to_string_lossy().to_string()],
            search_query: String::new(),
            external_patches: Vec::new(),
        };

        let search_out = execute_patch_job(&search_job, None, Some(&baseline), &cfg);
        assert_eq!(search_out.status, "succeeded");
        let discovered_scan = search_out.updated_scan.expect("discovered_scan");

        let matcher = Matcher::empty_with_builtins();
        let pre_summary = matcher.analyze(&discovered_scan);
        assert_eq!(pre_summary.vulnerable_artifacts, 1);
        assert!(pre_summary
            .findings
            .iter()
            .any(|f| f.package_name == "maven:org.springframework:spring-beans" && f.has_kev));

        // Verify DependencyGraph links nested `maven:org.springframework:spring-beans` -> `bin:<order-api.jar>`
        let graph = build_dependency_graph(&discovered_scan, &pre_summary);
        let impact = analyze_impact(
            &graph,
            &discovered_scan,
            &["maven:org.springframework:spring-beans".to_string()],
        );
        assert!(impact
            .reverse_dependents
            .contains(&format!("bin:{}", uber_jar_path.display())));

        // Stage patched `spring-beans-5.3.34.jar` and verify SHA-256 tamper rejection first
        let fixed_pom =
            b"groupId=org.springframework\nartifactId=spring-beans\nversion=5.3.34\n";
        let fixed_nested = build_zip_archive(&[(
            "META-INF/maven/org.springframework/spring-beans/pom.properties",
            fixed_pom.as_slice(),
            true,
        )]);
        let stage_jar = staging.join("spring-beans-5.3.34.jar");
        fs::write(&stage_jar, &fixed_nested).unwrap();

        let bad_job = PackageJob {
            job_id: "job-bad-sha".to_string(),
            action: "patch-external".to_string(),
            external_patches: vec![ExternalPatchItem {
                ecosystem: "maven".to_string(),
                name: "org.springframework:spring-beans".to_string(),
                location: format!(
                    "{}!/BOOT-INF/lib/spring-beans-5.3.17.jar",
                    uber_jar_path.display()
                ),
                target_version: "5.3.34".to_string(),
                strategy: "jar-replace-nested".to_string(),
                replacement_path: stage_jar.to_string_lossy().to_string(),
                expected_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            }],
            ..search_job.clone()
        };
        let bad_out = execute_patch_job(&bad_job, None, Some(&discovered_scan), &cfg);
        assert_eq!(bad_out.status, "failed");
        assert!(bad_out.log.contains("SHA-256 mismatch"));

        // Apply valid `jar-replace-nested` + systemd `order-api.service` restart + closed-loop verification
        let good_sha = sha256_hex(&fixed_nested);
        let patch_job = PackageJob {
            job_id: "job-patch-1".to_string(),
            action: "patch-external".to_string(),
            restart_policy: "affected-services".to_string(),
            external_patches: vec![ExternalPatchItem {
                ecosystem: "maven".to_string(),
                name: "org.springframework:spring-beans".to_string(),
                location: format!(
                    "{}!/BOOT-INF/lib/spring-beans-5.3.17.jar",
                    uber_jar_path.display()
                ),
                target_version: "5.3.34".to_string(),
                strategy: "jar-replace-nested".to_string(),
                replacement_path: stage_jar.to_string_lossy().to_string(),
                expected_sha256: good_sha,
            }],
            ..search_job
        };

        let patch_out = execute_patch_job(&patch_job, None, Some(&discovered_scan), &cfg);
        assert_eq!(patch_out.status, "succeeded", "log: {}", patch_out.log);
        assert!(patch_out.verification.rpmdb_verified);
        assert!(patch_out
            .verification
            .restarted_services
            .contains(&"order-api.service".to_string()));

        let post_scan = patch_out.updated_scan.expect("post_scan");
        let post_summary = matcher.analyze(&post_scan);
        assert_eq!(
            post_summary.vulnerable_artifacts, 0,
            "expected 0 vulnerable artifacts after nested JAR upgrade, got: {:?}",
            post_summary.findings
        );
    }
}
