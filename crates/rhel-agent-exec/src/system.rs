//! System lifecycle handler: root privilege check, RPM lock check, `/proc/[pid]/maps`
//! deleted shared library detection, `systemd` cgroup unit mapping, safe service restart,
//! and kernel/GPU-driver/core-library reboot detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use rhel_core::model::HostScan;

/// Checks whether the current process is running as effective UID 0 (`root`).
pub fn is_effective_root() -> bool {
    // Fast pure-file check on Linux via `/proc/self/status`
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                // Format: Real Effective Saved FS
                let mut cols = rest.split_whitespace();
                let _real = cols.next();
                if let Some(eff) = cols.next() {
                    return eff == "0";
                }
            }
        }
    }
    // POSIX fallback (`id -u`) for macOS / BSD / minimal containers
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

/// Checks whether `/var/lib/rpm` has an active RPM transaction lock via `fuser` or lock probe.
/// Note: RHEL leaves an empty `/var/lib/rpm/.rpm.lock` file on disk at rest, so mere file existence
/// is NOT a lock — we only block if another `rpm`/`dnf`/`yum` process is actively running.
pub fn check_no_concurrent_rpm_process(proc_root: &Path) -> Result<(), String> {
    if !proc_root.is_dir() {
        return Ok(());
    }
    let self_pid = std::process::id();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return Ok(());
    };
    for e in entries.flatten() {
        let fname = e.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let comm_path = e.path().join("comm");
        if let Ok(comm) = fs::read_to_string(comm_path) {
            let c = comm.trim();
            if matches!(c, "rpm" | "dnf" | "dnf5" | "yum" | "rpm-ostree") {
                return Err(format!(
                    "another package manager process is currently active ({} pid={})",
                    c, pid
                ));
            }
        }
    }
    Ok(())
}

/// Returns `true` if a package is an install-only kernel package on RHEL
/// (must use `rpm -ivh` side-by-side install rather than `rpm -Uvh` which would erase the running kernel).
pub fn is_install_only_kernel_pkg(name: &str) -> bool {
    matches!(
        name,
        "kernel"
            | "kernel-core"
            | "kernel-modules"
            | "kernel-modules-core"
            | "kernel-modules-extra"
            | "kernel-uki-virt"
            | "kernel-devel"
            | "kernel-rt"
            | "kernel-rt-core"
            | "kernel-rt-modules"
    )
}

/// Returns `true` if updating `name` replaces NVIDIA GPU kernel modules (`nvidia.ko`, `nvidia-uvm.ko`),
/// which requires a controlled node reboot on production GPU hosts.
pub fn is_gpu_kernel_driver_pkg(name: &str) -> bool {
    name.starts_with("kmod-nvidia")
        || name.starts_with("akmod-nvidia")
        || name.starts_with("nvidia-kmod")
        || matches!(
            name,
            "nvidia-driver" | "nvidia-driver-cuda" | "cuda-drivers"
        )
}

/// Returns `true` if updating any of `patched_pkgs` requires a full OS reboot
/// (mirrors `dnf needs-restarting -r` core package set on RHEL 8/9/10 + NVIDIA GPU kernel drivers).
pub fn needs_system_reboot(patched_pkgs: &[String]) -> bool {
    patched_pkgs.iter().any(|name| {
        is_install_only_kernel_pkg(name)
            || is_gpu_kernel_driver_pkg(name)
            || matches!(
                name.as_str(),
                "glibc"
                    | "glibc-common"
                    | "systemd"
                    | "systemd-libs"
                    | "systemd-udev"
                    | "linux-firmware"
                    | "dbus"
                    | "dbus-broker"
                    | "dbus-daemon"
                    | "microcode_ctl"
                    | "shim-x64"
                    | "grub2-common"
            )
    })
}

/// Maps well-known container & GPU runtime packages to their owning `systemd` service units
/// when those units are active in `HostScan.services`.
fn infer_runtime_units_for_package(pkg_name: &str) -> &'static [&'static str] {
    match pkg_name {
        "docker-ce" | "docker-ce-rootless-extras" | "nvidia-container-toolkit"
        | "nvidia-container-toolkit-base" | "libnvidia-container1" => &["docker.service"],
        "containerd.io" | "containerd" => &["containerd.service", "docker.service"],
        "nvidia-persistenced" => &["nvidia-persistenced.service"],
        "nvidia-fabricmanager" | "nvidia-fabric-manager" => &["nvidia-fabricmanager.service"],
        "dcgm" | "datacenter-gpu-manager" => &["nvidia-dcgm.service"],
        _ => &[],
    }
}

/// Scans `<proc_root>/<pid>/maps` to find processes holding `(deleted)` shared libraries (`.so`),
/// returning `(pid, deleted_paths)` sorted by PID.
pub fn detect_deleted_lib_pids_in_proc(proc_root: &Path) -> Vec<(u32, Vec<String>)> {
    let mut results = BTreeMap::<u32, BTreeSet<String>>::new();
    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let maps_path = entry.path().join("maps");
        let Ok(maps_raw) = fs::read_to_string(&maps_path) else {
            continue;
        };
        for line in maps_raw.lines() {
            if !line.contains("(deleted)") {
                continue;
            }
            // Extract mapped path (6th column onwards in `/proc/[pid]/maps`)
            let mut cols = line.split_whitespace();
            let _addr = cols.next();
            let _perms = cols.next();
            let _offset = cols.next();
            let _dev = cols.next();
            let _inode = cols.next();
            let rest: Vec<&str> = cols.collect();
            if rest.is_empty() {
                continue;
            }
            let raw_path = rest.join(" ");
            let clean_path = raw_path
                .trim_end_matches("(deleted)")
                .trim()
                // Handle RPM's `;66f1a2b3` unlink suffix on upgraded `.so` inodes
                .split(';')
                .next()
                .unwrap_or("")
                .to_string();

            if is_shared_lib_or_bin(&clean_path) {
                results.entry(pid).or_default().insert(clean_path);
            }
        }
    }

    results
        .into_iter()
        .map(|(pid, set)| (pid, set.into_iter().collect()))
        .collect()
}

fn is_shared_lib_or_bin(path: &str) -> bool {
    if path.starts_with("/dev/")
        || path.starts_with("/SYSV")
        || path.starts_with("/memfd:")
        || path.starts_with("/tmp/")
        || path.starts_with("/run/")
    {
        return false;
    }
    path.contains(".so")
        || path.starts_with("/usr/bin/")
        || path.starts_with("/usr/sbin/")
        || path.starts_with("/usr/libexec/")
        || path.starts_with("/usr/lib")
        || path.starts_with("/lib")
}

/// Maps a PID to its owning `systemd` `.service` unit by inspecting `<proc_root>/<pid>/cgroup`.
/// Supports both cgroup v2 (`0::/system.slice/nginx.service`) and cgroup v1 (`1:name=systemd:/system.slice/sshd.service`).
pub fn map_pid_to_systemd_service(proc_root: &Path, pid: u32) -> Option<String> {
    let cg_path = proc_root.join(pid.to_string()).join("cgroup");
    let raw = fs::read_to_string(cg_path).ok()?;
    parse_systemd_unit_from_cgroup(&raw)
}

pub fn parse_systemd_unit_from_cgroup(cgroup_content: &str) -> Option<String> {
    for line in cgroup_content.lines() {
        let path_part = line.split(':').nth(2).unwrap_or(line);
        for seg in path_part.split('/').rev() {
            let seg = seg.trim();
            if seg.ends_with(".service") && !seg.starts_with("user@") {
                return Some(seg.to_string());
            }
        }
    }
    None
}

/// Combines live `/proc/[pid]/maps` `(deleted)` shared-library detection, `HostScan.services`
/// package bindings, and Docker/containerd/NVIDIA runtime unit mappings to produce a deduplicated
/// list of impacted `systemd` service units.
pub fn detect_affected_services(
    proc_root: &Path,
    baseline_scan: Option<&HostScan>,
    patched_pkgs: &[String],
) -> Vec<String> {
    let mut units = BTreeSet::new();

    // 1. Live `/proc/[pid]/maps` -> `/proc/[pid]/cgroup` detection
    for (pid, _paths) in detect_deleted_lib_pids_in_proc(proc_root) {
        if let Some(unit) = map_pid_to_systemd_service(proc_root, pid) {
            if !is_excluded_restart_unit(&unit) {
                units.insert(unit);
            }
        }
    }

    // 2. Declared `HostScan.services` package-to-unit bindings + runtime daemon heuristics
    if let Some(scan) = baseline_scan {
        let patched_set: BTreeSet<&str> = patched_pkgs.iter().map(|s| s.as_str()).collect();
        let active_units: BTreeSet<String> = scan
            .services
            .iter()
            .filter(|svc| svc.state == "active" || svc.state.is_empty())
            .map(|svc| {
                if svc.unit.ends_with(".service") {
                    svc.unit.clone()
                } else {
                    format!("{}.service", svc.unit)
                }
            })
            .collect();

        for svc in &scan.services {
            if svc.state != "active" && !svc.state.is_empty() {
                continue;
            }
            let hit = svc.packages.iter().any(|sp| {
                patched_set.contains(sp.as_str())
                    || patched_set.iter().any(|p| {
                        sp.starts_with(&format!("{}-", p)) || p.starts_with(&format!("{}-", sp))
                    })
            });
            if hit && !is_excluded_restart_unit(&svc.unit) {
                let normalized = if svc.unit.ends_with(".service") {
                    svc.unit.clone()
                } else {
                    format!("{}.service", svc.unit)
                };
                units.insert(normalized);
            }
        }

        for pkg in patched_pkgs {
            for candidate_unit in infer_runtime_units_for_package(pkg) {
                if active_units.contains(*candidate_unit) && !is_excluded_restart_unit(candidate_unit)
                {
                    units.insert((*candidate_unit).to_string());
                }
            }
        }
    }

    units.into_iter().collect()
}

/// Detects `systemd` service units running or holding open any of `target_paths`
/// (e.g., `/opt/app/service.jar`, `/usr/local/bin/gateway`, `/opt/jdk-17`) by inspecting
/// `<proc_root>/<pid>/cmdline`, `<proc_root>/<pid>/exe`, `<proc_root>/<pid>/maps`, and `HostScan.services`.
pub fn detect_affected_services_for_paths(
    proc_root: &Path,
    baseline_scan: Option<&HostScan>,
    target_paths: &[String],
) -> Vec<String> {
    let mut units = BTreeSet::new();
    let clean_targets: Vec<&str> = target_paths
        .iter()
        .map(|p| p.split('!').next().unwrap_or(p.as_str()).trim())
        .filter(|p| !p.is_empty())
        .collect();

    if clean_targets.is_empty() {
        return Vec::new();
    }

    if let Ok(entries) = fs::read_dir(proc_root) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            let pdir = entry.path();
            let mut hit = false;

            if let Ok(exe_link) = fs::read_link(pdir.join("exe")) {
                let exe_s = exe_link.to_string_lossy();
                if clean_targets.iter().any(|t| exe_s.contains(t)) {
                    hit = true;
                }
            }
            if !hit {
                if let Ok(cmd_raw) = fs::read(pdir.join("cmdline")) {
                    let cmd_s = String::from_utf8_lossy(&cmd_raw).replace('\0', " ");
                    if clean_targets.iter().any(|t| cmd_s.contains(t)) {
                        hit = true;
                    }
                }
            }
            if !hit {
                if let Ok(maps_raw) = fs::read_to_string(pdir.join("maps")) {
                    if clean_targets.iter().any(|t| maps_raw.contains(t)) {
                        hit = true;
                    }
                }
            }

            if hit {
                if let Some(unit) = map_pid_to_systemd_service(proc_root, pid) {
                    if !is_excluded_restart_unit(&unit) {
                        units.insert(unit);
                    }
                }
            }
        }
    }

    if let Some(scan) = baseline_scan {
        for svc in &scan.services {
            if svc.state != "active" && svc.state != "running" && !svc.state.is_empty() {
                continue;
            }
            let matched = svc.packages.iter().any(|sp| {
                clean_targets
                    .iter()
                    .any(|t| t == sp || t.ends_with(&format!("/{}", sp)) || sp.contains(t))
            });
            if matched && !is_excluded_restart_unit(&svc.unit) {
                let normalized = if svc.unit.ends_with(".service") {
                    svc.unit.clone()
                } else {
                    format!("{}.service", svc.unit)
                };
                units.insert(normalized);
            }
        }
    }

    units.into_iter().collect()
}

fn is_excluded_restart_unit(unit: &str) -> bool {
    matches!(
        unit,
        "dbus.service"
            | "dbus-broker.service"
            | "systemd-journald.service"
            | "systemd-udevd.service"
            | "systemd-logind.service"
            | "rhel-agent.service"
            | "rhel-sec-scanner.service"
    )
}

/// Applies the requested `restart_policy` (`"none"` | `"affected-services"` | `"reboot-if-needed"`).
/// Returns `(restarted_services, all_services_healthy, pending_services, logs)`.
pub fn handle_service_restarts(
    affected_units: &[String],
    restart_policy: &str,
    simulate: bool,
) -> (Vec<String>, bool, Vec<String>, Vec<String>) {
    let mut restarted = Vec::new();
    let mut pending = Vec::new();
    let mut logs = Vec::new();

    if affected_units.is_empty() {
        logs.push("[system] no affected systemd services detected".to_string());
        return (restarted, true, pending, logs);
    }

    if restart_policy == "none" {
        pending.extend(affected_units.iter().cloned());
        logs.push(format!(
            "[system] restart_policy=none -> deferring {} affected service(s): {}",
            pending.len(),
            pending.join(", ")
        ));
        return (restarted, true, pending, logs);
    }

    let mut all_healthy = true;
    for unit in affected_units {
        if simulate {
            if unit.starts_with("fail-") || unit.starts_with("broken-") {
                all_healthy = false;
                pending.push(unit.clone());
                logs.push(format!(
                    "[system][sim] systemctl restart {} FAILED post-restart health check",
                    unit
                ));
            } else {
                restarted.push(unit.clone());
                logs.push(format!(
                    "[system][sim] systemctl restart {} -> is-active=active",
                    unit
                ));
            }
            continue;
        }

        // Real Linux root execution
        let restart_ok = if unit == "sshd.service" {
            Command::new("systemctl")
                .args(["reload-or-restart", "sshd.service"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            Command::new("systemctl")
                .args(["restart", unit])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };

        let active_ok = Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        if restart_ok && active_ok {
            restarted.push(unit.clone());
            logs.push(format!(
                "[system] systemctl restart {} succeeded (is-active=active)",
                unit
            ));
        } else {
            all_healthy = false;
            pending.push(unit.clone());
            logs.push(format!(
                "[system] ERROR: service {} unhealthy after restart (restart_ok={}, active_ok={})",
                unit, restart_ok, active_ok
            ));
        }
    }

    (restarted, all_healthy, pending, logs)
}
