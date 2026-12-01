//! Host sub-agent patch execution, system lifecycle handling, and closed-loop verification engine.
//!
//! Pipeline executed by a host agent for each `PackageJob`:
//! 1. **Pre-flight**: Verify effective `root` (`euid == 0` or `simulate_root`), check no concurrent
//!    `rpm`/`dnf` lock, unpack `.tar.gz` bundle, and verify `SHA256SUMS` + `manifest.json`.
//! 2. **Dry-Run**: Run `rpm -Uvh --test` (and `rpm -ivh --test` for install-only `kernel*` packages)
//!    before touching the host filesystem.
//! 3. **Apply**: Apply the RPM transaction (or stop cleanly if `job.dry_run == true`).
//! 4. **System Lifecycle**: Detect `(deleted)` shared libraries in `/proc/[pid]/maps` + service bindings,
//!    map to `systemd` units, execute `restart_policy` (`none` | `affected-services` | `reboot-if-needed`),
//!    and flag `reboot_required` on kernel/`glibc`/`systemd` updates.
//! 5. **Post-Patch Verification**: Re-read `rpmdb.sqlite` (or updated host state), confirm all target
//!    packages reached `target_evr` via `rpmvercmp`, verify restarted services are `active`, and return
//!    a structured `PatchVerificationReport` + updated `HostScan` for server CVE re-evaluation.

pub mod bundle;
pub mod external_patch;
pub mod system;
pub mod verifier;

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::{HostScan, InstalledPackage, PackageJob, PatchVerificationReport};
use rhel_rpmdb::parse_rpmdb_sqlite_file;

use crate::bundle::{unpack_and_verify_bundle, UnpackedRpmItem};
use crate::system::{
    check_no_concurrent_rpm_process, detect_affected_services, handle_service_restarts,
    is_effective_root, is_install_only_kernel_pkg, needs_system_reboot,
};
use crate::verifier::{split_evr, verify_removed_packages, verify_upgraded_packages};

#[derive(Debug, Clone)]
pub struct ExecutionConfig {
    /// Allows safe end-to-end execution on non-root / macOS test hosts against a baseline `HostScan`.
    pub simulate_root: bool,
    /// Path to `/var/lib/rpm/rpmdb.sqlite` on real RHEL 9/10 hosts.
    pub rpmdb_path: Option<PathBuf>,
    /// Root of procfs (`/proc` on Linux; customizable for unit tests).
    pub proc_root: PathBuf,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            simulate_root: false,
            rpmdb_path: Some(PathBuf::from("/var/lib/rpm/rpmdb.sqlite")),
            proc_root: PathBuf::from("/proc"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    /// `"succeeded"` | `"failed"` | `"verification_failed"` | `"blocked"`
    pub status: String,
    pub exit_code: i32,
    pub log: String,
    pub verification: PatchVerificationReport,
    pub updated_scan: Option<HostScan>,
    pub pending_services: Vec<String>,
}

pub fn execute_patch_job(
    job: &PackageJob,
    bundle_tar_gz: Option<&[u8]>,
    baseline_scan: Option<&HostScan>,
    cfg: &ExecutionConfig,
) -> ExecutionOutcome {
    let mut logs: Vec<String> = Vec::new();
    let mut report = PatchVerificationReport {
        post_vuln_count: -1,
        ..Default::default()
    };

    let real_root = is_effective_root();
    let effective_root = real_root || cfg.simulate_root;
    report.is_root = effective_root;

    logs.push(format!(
        "[preflight] job={} action={} host={} dry_run={} policy={} root={} (simulate={})",
        job.job_id,
        job.action,
        job.hostname,
        job.dry_run,
        job.restart_policy,
        effective_root,
        cfg.simulate_root
    ));

    // Read-only `deep-search` can run without root privileges!
    if job.action == "deep-search" {
        return crate::external_patch::execute_deep_search(job, baseline_scan, report, logs);
    }

    if !effective_root {
        let msg = "agent is not running as root (euid != 0); privileged patch execution blocked";
        logs.push(format!("[preflight] BLOCKED: {}", msg));
        report.summary = msg.to_string();
        return ExecutionOutcome {
            status: "blocked".to_string(),
            exit_code: 13,
            log: logs.join("\n"),
            verification: report,
            updated_scan: None,
            pending_services: Vec::new(),
        };
    }

    if job.action != "patch-external" {
        if let Err(lock_err) = check_no_concurrent_rpm_process(&cfg.proc_root) {
            logs.push(format!("[preflight] FAILED: {}", lock_err));
            report.summary = lock_err;
            return ExecutionOutcome {
                status: "failed".to_string(),
                exit_code: 16,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            };
        }
    }

    match job.action.as_str() {
        "upgrade" => execute_upgrade(job, bundle_tar_gz, baseline_scan, cfg, report, logs),
        "remove" => execute_remove(job, baseline_scan, cfg, report, logs),
        "restart-services" => execute_restart_services(job, cfg, report, logs),
        "reboot" => execute_reboot(job, cfg, report, logs),
        "patch-external" => crate::external_patch::execute_patch_external(job, baseline_scan, cfg, report, logs),
        other => {
            let msg = format!("unsupported job action '{}'", other);
            logs.push(msg.clone());
            report.summary = msg;
            ExecutionOutcome {
                status: "failed".to_string(),
                exit_code: 2,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            }
        }
    }
}

fn execute_upgrade(
    job: &PackageJob,
    bundle_tar_gz: Option<&[u8]>,
    baseline_scan: Option<&HostScan>,
    cfg: &ExecutionConfig,
    mut report: PatchVerificationReport,
    mut logs: Vec<String>,
) -> ExecutionOutcome {
    let Some(bundle_bytes) = bundle_tar_gz.filter(|b| !b.is_empty()) else {
        let msg = "missing RPM patch bundle (.tar.gz) for upgrade job".to_string();
        logs.push(format!("[bundle] ERROR: {}", msg));
        report.summary = msg;
        return ExecutionOutcome {
            status: "failed".to_string(),
            exit_code: 2,
            log: logs.join("\n"),
            verification: report,
            updated_scan: None,
            pending_services: Vec::new(),
        };
    };

    let tmp_dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => {
            let msg = format!("failed to allocate temp workdir: {}", e);
            report.summary = msg.clone();
            logs.push(msg);
            return ExecutionOutcome {
                status: "failed".to_string(),
                exit_code: 1,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            };
        }
    };

    // Step 1: Unpack & verify SHA256SUMS + manifest.json
    let verified_bundle = match unpack_and_verify_bundle(bundle_bytes, tmp_dir.path()) {
        Ok(b) => b,
        Err(e) => {
            logs.push(format!("[bundle] SHA-256 / manifest verification FAILED: {}", e));
            report.bundle_sha256_ok = false;
            report.summary = format!("Bundle integrity verification failed: {}", e);
            return ExecutionOutcome {
                status: "failed".to_string(),
                exit_code: 3,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            };
        }
    };

    if verified_bundle.items.is_empty() {
        report.bundle_sha256_ok = true;
        report.dry_run_ok = true;
        report.applied_ok = true;
        report.rpmdb_verified = true;
        report.services_healthy = true;
        report.summary = "All requested packages are already at or above target EVR (0 RPMs needed)".to_string();
        logs.push(format!("[bundle] {}", report.summary));
        return ExecutionOutcome {
            status: "succeeded".to_string(),
            exit_code: 0,
            log: logs.join("\n"),
            verification: report,
            updated_scan: baseline_scan.cloned(),
            pending_services: Vec::new(),
        };
    }

    report.bundle_sha256_ok = true;
    logs.push(format!(
        "[bundle] verified SHA256SUMS & manifest.json ({} RPMs)",
        verified_bundle.items.len()
    ));

    // Separate install-only kernel packages (`rpm -ivh`) from regular upgrades (`rpm -Uvh`)
    let (kernel_items, regular_items): (Vec<&UnpackedRpmItem>, Vec<&UnpackedRpmItem>) =
        verified_bundle
            .items
            .iter()
            .partition(|it| is_install_only_kernel_pkg(&it.name));

    // Step 2: RPM Transaction Dry-Run (`--test`)
    if cfg.simulate_root {
        logs.push(format!(
            "[dry-run][sim] rpm transaction test passed (regular_uvh={}, kernel_ivh={})",
            regular_items.len(),
            kernel_items.len()
        ));
        report.dry_run_ok = true;
    } else {
        if let Err((code, err_log)) = run_rpm_transaction(&regular_items, &kernel_items, true) {
            logs.push(format!("[dry-run] rpm --test FAILED (exit {}): {}", code, err_log));
            report.dry_run_ok = false;
            report.summary = format!("RPM transaction dry-run failed: {}", err_log);
            return ExecutionOutcome {
                status: "failed".to_string(),
                exit_code: code,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            };
        }
        report.dry_run_ok = true;
        logs.push("[dry-run] rpm --test transaction succeeded".to_string());
    }

    // If `job.dry_run` was requested, stop cleanly right here without mutating host state!
    if job.dry_run {
        report.services_healthy = true;
        report.rpmdb_verified = true;
        report.verified_packages = verified_bundle
            .items
            .iter()
            .map(|i| format!("dry-run:{}-{}", i.name, i.target_evr))
            .collect();
        report.summary = format!(
            "Dry-run succeeded for {} RPM(s); host packages were not modified",
            verified_bundle.items.len()
        );
        logs.push(format!("[complete] {}", report.summary));
        return ExecutionOutcome {
            status: "succeeded".to_string(),
            exit_code: 0,
            log: logs.join("\n"),
            verification: report,
            updated_scan: None,
            pending_services: Vec::new(),
        };
    }

    // Step 3: Apply RPM Transaction
    if cfg.simulate_root {
        logs.push(format!(
            "[apply][sim] applied {} RPM update(s): {}",
            verified_bundle.items.len(),
            verified_bundle
                .items
                .iter()
                .map(|i| format!("{}->{}", i.name, i.target_evr))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        report.applied_ok = true;
    } else {
        if let Err((code, err_log)) = run_rpm_transaction(&regular_items, &kernel_items, false) {
            logs.push(format!("[apply] rpm apply FAILED (exit {}): {}", code, err_log));
            report.applied_ok = false;
            report.summary = format!("RPM transaction apply failed: {}", err_log);
            return ExecutionOutcome {
                status: "failed".to_string(),
                exit_code: code,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            };
        }
        report.applied_ok = true;
        logs.push("[apply] rpm transaction committed to rpmdb".to_string());
    }

    // Step 4: System Lifecycle Handling (services + reboot detection)
    let patched_names: Vec<String> = verified_bundle.items.iter().map(|i| i.name.clone()).collect();
    report.reboot_required = needs_system_reboot(&patched_names);
    if report.reboot_required {
        logs.push(format!(
            "[system] reboot_required=true (core system package updated among {:?})",
            patched_names
        ));
    }

    let affected_units = detect_affected_services(&cfg.proc_root, baseline_scan, &patched_names);
    let (restarted, services_ok, pending_services, svc_logs) =
        handle_service_restarts(&affected_units, &job.restart_policy, cfg.simulate_root);
    logs.extend(svc_logs);
    report.restarted_services = restarted;
    report.services_healthy = services_ok;

    // Schedule graceful reboot if `restart_policy == "reboot-if-needed"` and `reboot_required`
    if report.reboot_required && job.restart_policy == "reboot-if-needed" {
        if cfg.simulate_root {
            logs.push("[system][sim] scheduled graceful reboot (`shutdown -r +1`) per reboot-if-needed policy".to_string());
        } else {
            let _ = Command::new("shutdown")
                .args(["-r", "+1", "RHEL Manager security update reboot"])
                .status();
            logs.push("[system] scheduled graceful reboot in 1 minute (`shutdown -r +1`)".to_string());
        }
    }

    // Step 5: Build post-patch package inventory & run Closed-Loop Verification
    let updated_scan = build_post_patch_scan(baseline_scan, &verified_bundle.items, & [], cfg);
    let post_packages: Vec<InstalledPackage> = updated_scan
        .as_ref()
        .map(|s| s.packages.clone())
        .unwrap_or_default();

    let expected_targets: Vec<(String, String)> = verified_bundle
        .items
        .iter()
        .map(|i| (i.name.clone(), i.target_evr.clone()))
        .collect();

    let (rpmdb_ok, verified_pkgs, verify_errs) =
        verify_upgraded_packages(&expected_targets, &post_packages, !cfg.simulate_root);

    report.rpmdb_verified = rpmdb_ok;
    report.verified_packages = verified_pkgs;
    for err in &verify_errs {
        logs.push(format!("[verify] ERROR: {}", err));
    }

    if rpmdb_ok && services_ok {
        report.summary = format!(
            "Verified {} patched RPM(s); services_restarted={}; reboot_required={}",
            report.verified_packages.len(),
            report.restarted_services.len(),
            report.reboot_required
        );
        logs.push(format!("[verify] SUCCEEDED: {}", report.summary));
        ExecutionOutcome {
            status: "succeeded".to_string(),
            exit_code: 0,
            log: logs.join("\n"),
            verification: report,
            updated_scan,
            pending_services,
        }
    } else {
        report.summary = if !rpmdb_ok {
            format!("Post-patch rpmdb verification failed: {}", verify_errs.join("; "))
        } else {
            format!(
                "Service health verification failed after patch for: {}",
                pending_services.join(", ")
            )
        };
        logs.push(format!("[verify] VERIFICATION_FAILED: {}", report.summary));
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

fn execute_remove(
    job: &PackageJob,
    baseline_scan: Option<&HostScan>,
    cfg: &ExecutionConfig,
    mut report: PatchVerificationReport,
    mut logs: Vec<String>,
) -> ExecutionOutcome {
    report.bundle_sha256_ok = true;

    if cfg.simulate_root {
        report.dry_run_ok = true;
        logs.push(format!(
            "[remove][sim] rpm -e --test {:?} passed",
            job.packages
        ));
        if job.dry_run {
            report.rpmdb_verified = true;
            report.services_healthy = true;
            report.summary = format!("Dry-run removal check passed for {:?}", job.packages);
            return ExecutionOutcome {
                status: "succeeded".to_string(),
                exit_code: 0,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            };
        }
        report.applied_ok = true;
    } else {
        let mut test_args = vec!["-e".to_string(), "--test".to_string()];
        if job.force {
            test_args.push("--nodeps".to_string());
        }
        test_args.extend(job.packages.clone());
        match Command::new("rpm").args(&test_args).output() {
            Ok(out) if out.status.success() => {
                report.dry_run_ok = true;
                logs.push("[remove] rpm -e --test succeeded".to_string());
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                report.summary = format!("rpm -e --test failed: {}", err);
                logs.push(report.summary.clone());
                return ExecutionOutcome {
                    status: "failed".to_string(),
                    exit_code: out.status.code().unwrap_or(1),
                    log: logs.join("\n"),
                    verification: report,
                    updated_scan: None,
                    pending_services: Vec::new(),
                };
            }
            Err(e) => {
                report.summary = format!("failed to invoke rpm -e: {}", e);
                logs.push(report.summary.clone());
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

        if job.dry_run {
            report.rpmdb_verified = true;
            report.services_healthy = true;
            report.summary = format!("Dry-run removal check passed for {:?}", job.packages);
            return ExecutionOutcome {
                status: "succeeded".to_string(),
                exit_code: 0,
                log: logs.join("\n"),
                verification: report,
                updated_scan: None,
                pending_services: Vec::new(),
            };
        }

        let mut apply_args = vec!["-e".to_string()];
        if job.force {
            apply_args.push("--nodeps".to_string());
        }
        apply_args.extend(job.packages.clone());
        match Command::new("rpm").args(&apply_args).output() {
            Ok(out) if out.status.success() => {
                report.applied_ok = true;
                logs.push("[remove] rpm -e succeeded".to_string());
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                report.summary = format!("rpm -e failed: {}", err);
                logs.push(report.summary.clone());
                return ExecutionOutcome {
                    status: "failed".to_string(),
                    exit_code: out.status.code().unwrap_or(1),
                    log: logs.join("\n"),
                    verification: report,
                    updated_scan: None,
                    pending_services: Vec::new(),
                };
            }
            Err(e) => {
                report.summary = format!("rpm -e exec error: {}", e);
                logs.push(report.summary.clone());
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

    let updated_scan = build_post_patch_scan(baseline_scan, &[], &job.packages, cfg);
    let post_pkgs = updated_scan
        .as_ref()
        .map(|s| s.packages.clone())
        .unwrap_or_default();
    let (ok, verified, errs) = verify_removed_packages(&job.packages, &post_pkgs);
    report.rpmdb_verified = ok;
    report.verified_packages = verified;
    report.services_healthy = true;

    if ok {
        report.summary = format!("Verified removal of {} package(s)", job.packages.len());
        ExecutionOutcome {
            status: "succeeded".to_string(),
            exit_code: 0,
            log: logs.join("\n"),
            verification: report,
            updated_scan,
            pending_services: Vec::new(),
        }
    } else {
        report.summary = errs.join("; ");
        ExecutionOutcome {
            status: "verification_failed".to_string(),
            exit_code: 4,
            log: logs.join("\n"),
            verification: report,
            updated_scan,
            pending_services: Vec::new(),
        }
    }
}

fn execute_restart_services(
    job: &PackageJob,
    cfg: &ExecutionConfig,
    mut report: PatchVerificationReport,
    mut logs: Vec<String>,
) -> ExecutionOutcome {
    report.bundle_sha256_ok = true;
    report.dry_run_ok = true;
    report.applied_ok = true;
    report.rpmdb_verified = true;

    let units: Vec<String> = job
        .packages
        .iter()
        .map(|u| {
            if u.ends_with(".service") {
                u.clone()
            } else {
                format!("{}.service", u)
            }
        })
        .collect();

    let (restarted, healthy, pending, svc_logs) =
        handle_service_restarts(&units, "affected-services", cfg.simulate_root);
    logs.extend(svc_logs);
    report.restarted_services = restarted;
    report.services_healthy = healthy;

    if healthy {
        report.summary = format!(
            "Restarted and verified {} systemd service(s)",
            report.restarted_services.len()
        );
        ExecutionOutcome {
            status: "succeeded".to_string(),
            exit_code: 0,
            log: logs.join("\n"),
            verification: report,
            updated_scan: None,
            pending_services: pending,
        }
    } else {
        report.summary = format!("Failed to restart service(s): {}", pending.join(", "));
        ExecutionOutcome {
            status: "verification_failed".to_string(),
            exit_code: 4,
            log: logs.join("\n"),
            verification: report,
            updated_scan: None,
            pending_services: pending,
        }
    }
}

fn execute_reboot(
    job: &PackageJob,
    cfg: &ExecutionConfig,
    mut report: PatchVerificationReport,
    mut logs: Vec<String>,
) -> ExecutionOutcome {
    report.bundle_sha256_ok = true;
    report.dry_run_ok = true;
    report.applied_ok = true;
    report.rpmdb_verified = true;
    report.services_healthy = true;
    report.reboot_required = false;

    if job.dry_run {
        report.summary = "Dry-run reboot check succeeded".to_string();
        logs.push(report.summary.clone());
    } else if cfg.simulate_root {
        report.summary = "Simulated system reboot completed; reboot_required cleared".to_string();
        logs.push(format!("[reboot][sim] {}", report.summary));
    } else {
        let status = Command::new("shutdown")
            .args(["-r", "+1", "RHEL Manager operator-initiated reboot"])
            .status();
        match status {
            Ok(s) if s.success() => {
                report.summary = "Scheduled system reboot in 1 minute (`shutdown -r +1`)".to_string();
                logs.push(report.summary.clone());
            }
            other => {
                report.summary = format!("Failed to schedule reboot: {:?}", other);
                logs.push(report.summary.clone());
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

    ExecutionOutcome {
        status: "succeeded".to_string(),
        exit_code: 0,
        log: logs.join("\n"),
        verification: report,
        updated_scan: None,
        pending_services: Vec::new(),
    }
}

fn run_rpm_transaction(
    regular_items: &[&UnpackedRpmItem],
    kernel_items: &[&UnpackedRpmItem],
    dry_run: bool,
) -> Result<(), (i32, String)> {
    if !regular_items.is_empty() {
        let mut args = vec!["-Uvh".to_string()];
        if dry_run {
            args.push("--test".to_string());
        }
        for it in regular_items {
            args.push(it.disk_path.to_string_lossy().to_string());
        }
        run_rpm_cmd(&args)?;
    }

    if !kernel_items.is_empty() {
        // CRITICAL: Never `rpm -Uvh` kernel packages; always install side-by-side with `rpm -ivh`!
        let mut args = vec!["-ivh".to_string()];
        if dry_run {
            args.push("--test".to_string());
        }
        for it in kernel_items {
            args.push(it.disk_path.to_string_lossy().to_string());
        }
        run_rpm_cmd(&args)?;
    }

    Ok(())
}

fn run_rpm_cmd(args: &[String]) -> Result<(), (i32, String)> {
    let out = Command::new("rpm")
        .args(args)
        .output()
        .map_err(|e| (127, format!("exec rpm {:?}: {}", args, e)))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        Err((out.status.code().unwrap_or(1), msg))
    }
}

fn build_post_patch_scan(
    baseline: Option<&HostScan>,
    upgraded: &[UnpackedRpmItem],
    removed: &[String],
    cfg: &ExecutionConfig,
) -> Option<HostScan> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string());

    // On real Linux root hosts, re-read `/var/lib/rpm/rpmdb.sqlite` directly for ground-truth verification!
    if !cfg.simulate_root {
        if let Some(rpmdb) = cfg.rpmdb_path.as_deref().filter(|p| p.is_file()) {
            if let Ok(live_pkgs) = parse_rpmdb_sqlite_file(rpmdb) {
                let mut scan = baseline.cloned().unwrap_or_else(|| HostScan {
                    scan_id: format!("post-patch-{}", ts),
                    hostname: "rhel-host".to_string(),
                    os_name: "Red Hat Enterprise Linux".to_string(),
                    os_version: "9".to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    kernel: String::new(),
                    scanned_at: ts.clone(),
                    scanner_version: "0.4.0-agent-exec".to_string(),
                    meta: Default::default(),
                    packages: Vec::new(),
                    services: Vec::new(),
                    ..Default::default()
                });
                scan.scanned_at = ts;
                scan.packages = live_pkgs;
                return Some(scan);
            }
        }
    }

    // In `simulate_root` mode (or when baseline scan is supplied), deterministically mutate `HostScan`
    let mut scan = baseline?.clone();
    scan.scanned_at = ts.clone();

    if !removed.is_empty() {
        scan.packages.retain(|p| !removed.contains(&p.name));
    }

    for up in upgraded {
        let (ep, ver, rel) = split_evr(&up.target_evr);
        if is_install_only_kernel_pkg(&up.name) {
            // Side-by-side install for kernel packages
            let arch = scan.arch.clone();
            scan.packages.push(InstalledPackage {
                name: up.name.clone(),
                epoch: ep,
                version: ver,
                release: rel,
                arch,
                install_time: ts.clone(),
                provides: vec![up.name.clone()],
                requires: Vec::new(),
            });
        } else if let Some(existing) = scan.packages.iter_mut().find(|p| p.name == up.name) {
            existing.epoch = ep;
            existing.version = ver;
            existing.release = rel;
            existing.install_time = ts.clone();
        } else {
            let arch = scan.arch.clone();
            scan.packages.push(InstalledPackage {
                name: up.name.clone(),
                epoch: ep,
                version: ver,
                release: rel,
                arch,
                install_time: ts.clone(),
                provides: vec![up.name.clone()],
                requires: Vec::new(),
            });
        }
    }

    Some(scan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use rhel_core::json::{obj, str_array, JsonValue};
    use rhel_core::model::{ServiceBinding, TargetMeta};
    use rhel_core::sha256::sha256_hex;
    use std::fs;
    use tar::{Builder, Header};

    fn make_test_bundle_tar_gz(
        pkg_name: &str,
        installed_evr: &str,
        target_evr: &str,
        tamper_sha: bool,
    ) -> Vec<u8> {
        let rpm_filename = format!("{}-{}.x86_64.rpm", pkg_name, target_evr.trim_start_matches("0:"));
        let rpm_payload = format!("MOCK-RPM-BINARY-{}-{}", pkg_name, target_evr).into_bytes();
        let real_sha = sha256_hex(&rpm_payload);
        let declared_sha = if tamper_sha {
            "0000000000000000000000000000000000000000000000000000000000000000".to_string()
        } else {
            real_sha.clone()
        };

        let manifest = obj(vec![
            ("scan_id", JsonValue::String("scan-web01".into())),
            ("hostname", JsonValue::String("web01".into())),
            ("requested_packages", str_array(&[pkg_name.to_string()])),
            (
                "resolved_items",
                JsonValue::Array(vec![obj(vec![
                    ("name", JsonValue::String(pkg_name.into())),
                    ("repo_name", JsonValue::String("BaseOS".into())),
                    ("action", JsonValue::String("upgrade".into())),
                    ("installed_evr", JsonValue::String(installed_evr.into())),
                    ("target_evr", JsonValue::String(target_evr.into())),
                    ("reason", JsonValue::String("target".into())),
                    ("filename", JsonValue::String(rpm_filename.clone())),
                    ("size_bytes", JsonValue::Number(rpm_payload.len() as f64)),
                    ("sha256", JsonValue::String(real_sha)),
                ])]),
            ),
        ])
        .to_json_pretty();

        let sha_sums = format!("{}  rpms/{}\n", declared_sha, rpm_filename);

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut tar = Builder::new(&mut gz);
            let add_file = |tar: &mut Builder<&mut GzEncoder<Vec<u8>>>, path: &str, bytes: &[u8]| {
                let mut h = Header::new_gnu();
                h.set_size(bytes.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                tar.append_data(&mut h, path, bytes).unwrap();
            };
            add_file(
                &mut tar,
                &format!("rhel-patch-bundle/rpms/{}", rpm_filename),
                &rpm_payload,
            );
            add_file(
                &mut tar,
                "rhel-patch-bundle/manifest.json",
                manifest.as_bytes(),
            );
            add_file(
                &mut tar,
                "rhel-patch-bundle/SHA256SUMS",
                sha_sums.as_bytes(),
            );
            tar.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    fn sample_host_scan() -> HostScan {
        HostScan {
            scan_id: "scan-web01".into(),
            hostname: "web01".into(),
            os_name: "Red Hat Enterprise Linux".into(),
            os_version: "9.4".into(),
            arch: "x86_64".into(),
            kernel: "5.14.0-427.el9.x86_64".into(),
            scanned_at: "1700000000".into(),
            scanner_version: "test".into(),
            meta: TargetMeta::default(),
            packages: vec![InstalledPackage {
                name: "openssl-libs".into(),
                epoch: "1".into(),
                version: "3.0.7".into(),
                release: "24.el9".into(),
                arch: "x86_64".into(),
                install_time: "1700000000".into(),
                provides: vec!["libcrypto.so.3()(64bit)".into()],
                requires: Vec::new(),
            }],
            services: vec![ServiceBinding {
                unit: "nginx.service".into(),
                state: "active".into(),
                packages: vec!["openssl-libs".into()],
            }],
            ..Default::default()
        }
    }

    fn sample_job(pkg: &str, dry_run: bool, policy: &str) -> PackageJob {
        PackageJob {
            job_id: "job-1".into(),
            scan_id: "scan-web01".into(),
            campaign_id: String::new(),
            wave_index: 0,
            agent_id: "agt-web01".into(),
            hostname: "web01".into(),
            action: "upgrade".into(),
            packages: vec![pkg.into()],
            restart_policy: policy.into(),
            dry_run,
            force: false,
            status: "running".into(),
            created_by: "ziozzang".into(),
            created_at: 1,
            updated_at: 1,
            exit_code: 0,
            result_log: String::new(),
            verification: None,
            ..Default::default()
        }
    }

    #[test]
    fn test_blocks_when_not_root_and_not_simulated() {
        if is_effective_root() {
            return;
        }
        let job = sample_job("openssl-libs", false, "affected-services");
        let cfg = ExecutionConfig {
            simulate_root: false,
            rpmdb_path: None,
            proc_root: PathBuf::from("/nonexistent-proc"),
        };
        let out = execute_patch_job(&job, None, None, &cfg);
        assert_eq!(out.status, "blocked");
        assert!(!out.verification.is_root);
    }

    #[test]
    fn test_tampered_bundle_sha256_rejected_before_apply() {
        let bundle = make_test_bundle_tar_gz("openssl-libs", "1:3.0.7-24.el9", "1:3.0.7-28.el9_4", true);
        let scan = sample_host_scan();
        let job = sample_job("openssl-libs", false, "affected-services");
        let cfg = ExecutionConfig {
            simulate_root: true,
            rpmdb_path: None,
            proc_root: PathBuf::from("/nonexistent-proc"),
        };
        let out = execute_patch_job(&job, Some(&bundle), Some(&scan), &cfg);
        assert_eq!(out.status, "failed");
        assert!(!out.verification.bundle_sha256_ok);
        assert!(!out.verification.applied_ok);
    }

    #[test]
    fn test_proc_maps_deleted_lib_and_systemd_service_restart_and_verify() {
        // Set up a synthetic `/proc` tree with PID 4242 holding a `(deleted)` libcrypto.so.3
        // inside `/system.slice/sshd.service`!
        let fake_proc = tempfile::tempdir().unwrap();
        let pid_dir = fake_proc.path().join("4242");
        fs::create_dir_all(&pid_dir).unwrap();
        fs::write(
            pid_dir.join("maps"),
            "7f8a1000-7f8a9000 r-xp 00000000 fd:00 12345 /usr/lib64/libcrypto.so.3.0.7;66f012 (deleted)\n",
        )
        .unwrap();
        fs::write(
            pid_dir.join("cgroup"),
            "0::/system.slice/sshd.service\n",
        )
        .unwrap();

        let bundle = make_test_bundle_tar_gz("openssl-libs", "1:3.0.7-24.el9", "1:3.0.7-28.el9_4", false);
        let scan = sample_host_scan();
        let job = sample_job("openssl-libs", false, "affected-services");
        let cfg = ExecutionConfig {
            simulate_root: true,
            rpmdb_path: None,
            proc_root: fake_proc.path().to_path_buf(),
        };

        let out = execute_patch_job(&job, Some(&bundle), Some(&scan), &cfg);
        assert_eq!(out.status, "succeeded");
        assert!(out.verification.is_root);
        assert!(out.verification.bundle_sha256_ok);
        assert!(out.verification.dry_run_ok);
        assert!(out.verification.applied_ok);
        assert!(out.verification.rpmdb_verified);
        assert!(out.verification.services_healthy);
        assert!(!out.verification.reboot_required);
        // Both `nginx.service` (from scan service binding) and `sshd.service` (from /proc/4242/maps) restarted!
        assert!(out.verification.restarted_services.contains(&"nginx.service".to_string()));
        assert!(out.verification.restarted_services.contains(&"sshd.service".to_string()));

        let post_scan = out.updated_scan.expect("updated scan returned");
        assert_eq!(post_scan.packages[0].evr(), "1:3.0.7-28.el9_4");
    }

    #[test]
    fn test_kernel_upgrade_flags_reboot_required_and_installs_side_by_side() {
        let bundle = make_test_bundle_tar_gz("kernel-core", "0:5.14.0-427.el9", "0:5.14.0-427.42.1.el9_4", false);
        let mut scan = sample_host_scan();
        scan.packages.push(InstalledPackage {
            name: "kernel-core".into(),
            epoch: "0".into(),
            version: "5.14.0".into(),
            release: "427.el9".into(),
            arch: "x86_64".into(),
            install_time: "1700000000".into(),
            provides: vec!["kernel-core".into()],
            requires: Vec::new(),
        });
        let job = sample_job("kernel-core", false, "none");
        let cfg = ExecutionConfig {
            simulate_root: true,
            rpmdb_path: None,
            proc_root: PathBuf::from("/nonexistent-proc"),
        };

        let out = execute_patch_job(&job, Some(&bundle), Some(&scan), &cfg);
        assert_eq!(out.status, "succeeded");
        assert!(out.verification.reboot_required);
        // Old kernel-core is preserved side-by-side AND new kernel-core is added
        let post_scan = out.updated_scan.unwrap();
        let kernels: Vec<_> = post_scan
            .packages
            .iter()
            .filter(|p| p.name == "kernel-core")
            .collect();
        assert_eq!(kernels.len(), 2);
    }

    #[test]
    fn test_docker_and_nvidia_gpu_driver_service_restart_and_reboot_flag() {
        let mut scan = sample_host_scan();
        scan.services.push(ServiceBinding {
            unit: "docker.service".into(),
            state: "active".into(),
            packages: Vec::new(),
        });

        // 1) Upgrading `docker-ce` restarts active `docker.service` without requiring OS reboot
        let docker_bundle =
            make_test_bundle_tar_gz("docker-ce", "3:28.0.0-1.el9", "3:29.10.1-1.el9", false);
        let docker_job = sample_job("docker-ce", false, "affected-services");
        let cfg = ExecutionConfig {
            simulate_root: true,
            rpmdb_path: None,
            proc_root: PathBuf::from("/nonexistent-proc"),
        };
        let out_docker = execute_patch_job(&docker_job, Some(&docker_bundle), Some(&scan), &cfg);
        assert_eq!(out_docker.status, "succeeded");
        assert!(!out_docker.verification.reboot_required);
        assert!(out_docker
            .verification
            .restarted_services
            .contains(&"docker.service".to_string()));

        // 2) Upgrading `kmod-nvidia` flags `reboot_required = true` for GPU kernel module reload
        let cuda_bundle = make_test_bundle_tar_gz(
            "kmod-nvidia",
            "3:560.35.03-1.el9",
            "3:570.86.15-1.el9",
            false,
        );
        let cuda_job = sample_job("kmod-nvidia", false, "affected-services");
        let out_cuda = execute_patch_job(&cuda_job, Some(&cuda_bundle), Some(&scan), &cfg);
        assert_eq!(out_cuda.status, "succeeded");
        assert!(out_cuda.verification.reboot_required);
    }
}
