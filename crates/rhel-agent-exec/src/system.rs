use std::{fs, io};

pub fn is_effective_root() -> bool {
    rustix::process::geteuid().is_root()
}

pub(crate) fn check_package_managers() -> io::Result<()> {
    for proc in fs::read_dir("/proc")? {
        let proc = proc?;
        if proc.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let comm = match fs::read_to_string(proc.path().join("comm")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        if matches!(
            comm.trim(),
            "dnf" | "dnf-3" | "dnf5" | "yum" | "microdnf" | "rpm" | "rpm-ostree"
        ) {
            return Err(io::Error::other(format!(
                "package_manager_busy: {}",
                comm.trim()
            )));
        }
    }
    Ok(())
}

/// Only system manager cgroups with a live deleted shared-library mapping.
pub(crate) fn affected_services(
    deadline: std::time::Instant,
) -> io::Result<(std::collections::BTreeSet<String>, bool)> {
    use std::io::{BufRead, BufReader, Read};
    let mut units = std::collections::BTreeSet::new();
    let mut partial = false;
    for proc in fs::read_dir("/proc")? {
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "service_scan_timeout",
            ));
        }
        let proc = proc?;
        if proc.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let scan = (|| -> io::Result<()> {
            let cg = fs::read_to_string(proc.path().join("cgroup"))?;
            let unit = cg
                .lines()
                .filter_map(|s| s.splitn(3, ':').nth(2))
                .filter(|p| p.starts_with("/system.slice/"))
                .filter_map(|p| p.split('/').find(|seg| crate::plan::unit(seg)))
                .next();
            let Some(unit) = unit else { return Ok(()) };
            let file = fs::File::open(proc.path().join("maps"))?;
            let mut maps = BufReader::new(file.take(4 * 1024 * 1024));
            let mut line = String::new();
            while maps.read_line(&mut line)? > 0 {
                if deleted_shared_library(&line) {
                    units.insert(unit.to_owned());
                    break;
                }
                line.clear();
            }
            partial |= maps.into_inner().limit() == 0;
            Ok(())
        })();
        if let Err(err) = scan {
            partial |= err.kind() != io::ErrorKind::NotFound;
        }
    }
    Ok((units, partial))
}

fn deleted_shared_library(line: &str) -> bool {
    let Some(record) = line.trim_end().strip_suffix(" (deleted)") else {
        return false;
    };
    let Some((_, path)) = record.split_once('/') else {
        return false;
    };
    let basename = path.rsplit('/').next().unwrap_or(path);
    let basename = basename.split(';').next().unwrap_or(basename);
    basename.ends_with(".so") || basename.contains(".so.")
}

pub(crate) fn restart_allowed(name: &str, action: &crate::HostPatchAction) -> bool {
    matches!(action.restart, crate::RestartPolicy::Automatic)
        && !protected_service(name)
        && action.services.iter().any(|unit| unit == name)
}

fn protected_service(name: &str) -> bool {
    matches!(
        name,
        "dbus.service"
            | "dbus-broker.service"
            | "systemd-journald.service"
            | "systemd-udevd.service"
            | "systemd-logind.service"
            | "rhel-agent.service"
            | "rhel-sec-scanner.service"
    ) || name.starts_with("rhel-agent-exec@")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_require_deleted_library_evidence() {
        for path in [
            "/usr/lib64/libssl.so.3 (deleted)",
            "/opt/a b/libfoo.so;123 (deleted)",
        ] {
            assert!(deleted_shared_library(&format!(
                "7fa-7fb r-xp 0000 08:01 12 {path}"
            )));
        }
        for path in [
            "/usr/lib64/libssl.so.3",
            "/tmp/dir.so./config (deleted)",
            "/var/lib/x.socket (deleted)",
            "[heap] (deleted)",
        ] {
            assert!(!deleted_shared_library(&format!(
                "7fa-7fb r-xp 0000 08:01 12 {path}"
            )));
        }
    }
    #[test]
    fn restart_requires_both_signed_name_and_automatic_policy() {
        use crate::{HostPatchAction, Operation, RestartPolicy};
        let mut action = HostPatchAction {
            host_id: "h".into(),
            operation: Operation::Install(vec![]),
            changes: vec![],
            dnf_preflight_hash: String::new(),
            restart: RestartPolicy::Automatic,
            services: vec!["first.service".into(), "dbus.service".into()],
            dry_run: false,
        };
        assert!(restart_allowed("first.service", &action));
        assert!(!restart_allowed("other.service", &action));
        assert!(!restart_allowed("dbus.service", &action));
        for policy in [RestartPolicy::ApprovalRequired, RestartPolicy::ReportOnly] {
            action.restart = policy;
            assert!(!restart_allowed("first.service", &action));
        }
    }
}
