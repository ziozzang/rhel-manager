// Validation harness only. Compile outside the product workspace against PR #4.
use rhel_inventory_host::{
    collect, collect_with_ownership, listeners::*, Coverage, Gap, Ownership,
};
use rhel_proc::{Endpoint, Redactor};
use std::path::Path;

fn id(p: &rhel_proc::ProcessId) -> ProcessId {
    ProcessId {
        pid: p.pid,
        start_time_ticks: p.start_time_ticks,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut inventory = if let Some(index) = std::env::args_os().nth(1) {
        let paths: std::collections::HashSet<std::path::PathBuf> = std::fs::read_to_string(index)?
            .lines()
            .map(Into::into)
            .collect();
        collect_with_ownership(|p| {
            if paths.contains(p) {
                Ownership::Rpm
            } else {
                Ownership::NonRpm
            }
        })
    } else {
        collect()
    };
    let stamp = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?;
    let snapshot = rhel_proc::collect(Path::new("/proc"), &Redactor::default())?;
    let c = &snapshot.coverage;
    let mut gaps = Vec::new();
    for (source, access) in [
        ("/proc/[pid]/net", &c.socket_tables),
        ("/proc/[pid]/fd", &c.socket_owner),
        ("/proc/[pid]/ns", &c.namespaces),
        ("/proc", &c.process_list),
        ("/proc/[pid]/cgroup", &c.metadata),
    ] {
        for (reason, count) in &access.failures {
            gaps.push(Gap {
                source: source.into(),
                captured_at_unix_ms: stamp,
                errno: None,
                reason: format!("{count} failures: {reason}"),
            });
        }
    }
    if c.private_collector_namespace || c.restricted_pid_view || c.skipped_pids != 0 {
        gaps.push(Gap {
            source: "/proc".into(),
            captured_at_unix_ms: stamp,
            errno: None,
            reason: format!(
                "restricted process or namespace view, {} skipped PIDs",
                c.skipped_pids
            ),
        });
    }
    let coverage = if c.socket_tables.successful == 0 {
        Coverage::None
    } else if gaps.is_empty() {
        Coverage::Full
    } else {
        Coverage::Partial
    };
    let processes = snapshot
        .processes
        .iter()
        .map(|p| ProcessIdentity {
            id: id(&p.id),
            comm: p.comm.clone(),
            systemd_unit: p.cgroup.unit.clone(),
            container_id: p.cgroup.container_id.clone(),
        })
        .collect();
    let listeners = snapshot
        .listeners
        .into_iter()
        .filter_map(|s| {
            let Endpoint::Inet(local) = s.socket.endpoint else {
                return None;
            };
            let proto = match s.socket.protocol {
                rhel_proc::Protocol::Tcp => Protocol::Tcp,
                rhel_proc::Protocol::Tcp6 => Protocol::Tcp6,
                rhel_proc::Protocol::Udp => Protocol::Udp,
                rhel_proc::Protocol::Udp6 => Protocol::Udp6,
                _ => return None,
            };
            Some(InternetListener {
                proto,
                local,
                netns_inode: s.netns_inode,
                inode: s.socket.inode,
                uid: s.socket.uid,
                owners: s.owners.iter().map(id).collect(),
                host_published: s.host_published.map(|set| set.into_iter().collect()),
            })
        })
        .collect();
    attach(
        &mut inventory,
        ProcObservation {
            captured_at_unix_ms: stamp,
            coverage,
            gaps,
            processes,
            listeners,
        },
    );
    serde_json::to_writer(std::io::stdout().lock(), &inventory)?;
    Ok(())
}
