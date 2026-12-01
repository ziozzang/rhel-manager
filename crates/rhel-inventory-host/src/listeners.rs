//! Narrow data contract for the integration crate. PR #4 owns discovery and
//! its access diagnostics. Preserve every owner, including reused PID identity.
use crate::{Coverage, Gap, Inventory, Section};
use serde_json::json;
use std::{collections::BTreeMap, net::SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd)]
pub struct ProcessId {
    pub pid: u32,
    pub start_time_ticks: u64,
}
#[derive(Debug)]
pub struct ProcessIdentity {
    pub id: ProcessId,
    pub comm: String,
    pub systemd_unit: Option<String>,
    pub container_id: Option<String>,
}
#[derive(Debug)]
pub struct InternetListener {
    pub proto: Protocol,
    pub local: SocketAddr,
    pub netns_inode: u64,
    pub inode: u64,
    pub uid: Option<u32>,
    pub owners: Vec<ProcessId>,
    pub host_published: Option<Vec<SocketAddr>>,
}
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}
/// One rhel-proc collection, timestamped by its caller. Forward namespace,
/// table and ownership failures, even when some sockets still have a PID.
pub struct ProcObservation {
    pub captured_at_unix_ms: i64,
    pub coverage: Coverage,
    pub gaps: Vec<Gap>,
    pub processes: Vec<ProcessIdentity>,
    pub listeners: Vec<InternetListener>,
}
pub fn attach(report: &mut Inventory, input: ProcObservation) {
    let stamp = input.captured_at_unix_ms;
    let processes: BTreeMap<_, _> = input.processes.iter().map(|p| (p.id, p)).collect();
    let mut section = Section {
        coverage: input.coverage,
        records: vec![],
        gaps: input.gaps,
        ..Section::default()
    };
    let source = "rhel-proc::Snapshot (/proc/[pid]/{net,fd,cgroup,stat})";
    if section.gaps.is_empty() && section.coverage != Coverage::Full {
        section.gaps.push(Gap {
            source: source.into(),
            captured_at_unix_ms: stamp,
            errno: None,
            reason: "upstream socket coverage incomplete".into(),
        });
    } else if !section.gaps.is_empty() && section.coverage == Coverage::Full {
        section.coverage = Coverage::Partial;
    }
    let mut unknown = 0usize;
    for socket in input.listeners {
        let addr = socket.local.ip();
        let wildcard = match addr {
            std::net::IpAddr::V6(v) => v
                .to_ipv4_mapped()
                .map_or(v.is_unspecified(), |a| a.is_unspecified()),
            a => a.is_unspecified(),
        };
        let mut emit = |id: Option<ProcessId>| {
            let process = id.and_then(|k| processes.get(&k));
            if process.is_none() {
                unknown += 1;
            }
            let endpoints = socket.host_published.as_deref().unwrap_or_default();
            let published = endpoints
                .first()
                .map(|a| a.port())
                .filter(|port| endpoints.iter().all(|a| a.port() == *port));
            let value = json!({
                "proto":socket.proto, "local_addr":addr, "local_port":socket.local.port(),
                "is_wildcard":wildcard, "netns_inode":socket.netns_inode, "inode":socket.inode, "uid":socket.uid,
                "pid":id.map(|i|i.pid), "start_time_ticks":id.map(|i|i.start_time_ticks),
                "comm":process.map(|p|&p.comm), "systemd_unit":process.and_then(|p|p.systemd_unit.as_ref()),
                "container_id":process.and_then(|p|p.container_id.as_ref()),
                "publication_gap":socket.host_published.is_none().then_some("port bindings unavailable"),
                "host_published":published, "published_endpoints":socket.host_published
            });
            section.record_at(source, value, stamp);
        };
        if socket.owners.is_empty() {
            emit(None);
        } else {
            for id in &socket.owners {
                emit(Some(*id));
            }
        }
    }
    if unknown > 0 {
        section.coverage = Coverage::Partial;
        section.gaps.push(Gap {
            source: source.into(),
            captured_at_unix_ms: stamp,
            errno: None,
            reason: format!("owner identity unavailable for {unknown} listener rows"),
        });
    }
    report.sections.insert("listeners".into(), section);
}
