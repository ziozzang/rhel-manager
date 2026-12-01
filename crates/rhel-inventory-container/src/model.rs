use crate::{invalid, Result, RootLocator};
use serde::Serialize;
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub source: String,
    pub captured_at_unix_ms: i64,
}
impl Evidence {
    pub(crate) fn new(source: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            captured_at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
                .unwrap_or_default(),
        }
    }
}

#[derive(Debug, Serialize)]
pub enum Coverage {
    Full,
    Partial { reason: String },
    None { reason: String },
}
#[derive(Debug, Serialize)]
pub struct Check {
    pub area: String,
    #[serde(flatten)]
    pub evidence: Evidence,
    pub coverage: Coverage,
}
#[derive(Debug, Serialize)]
pub struct Observation {
    pub evidence: Vec<Evidence>,
    #[serde(flatten)]
    pub asset: Asset,
}
#[derive(Debug, Default, Serialize)]
pub struct Inventory {
    pub records: Vec<Observation>,
    pub coverage: Vec<Check>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Asset {
    Engine {
        runtime: String,
        version: String,
        api_version: Option<String>,
    },
    Container(Box<Container>),
    Image {
        runtime: String,
        id: String,
        tags: Vec<String>,
        repo_digests: Vec<String>,
        size_bytes: Option<u64>,
    },
    Volume {
        runtime: String,
        name: String,
        driver: Option<String>,
        mountpoint: Option<String>,
        scope: Option<String>,
    },
    Network {
        runtime: String,
        id: String,
        name: String,
        driver: Option<String>,
        internal: Option<bool>,
    },
    Pod {
        name: String,
        namespace: Option<String>,
        id: Option<String>,
        node: Option<String>,
        state: Option<String>,
        containers: Vec<PodContainer>,
    },
    Node {
        name: String,
        kubelet_version: Option<String>,
    },
    Service {
        name: String,
        namespace: Option<String>,
        cluster_ip: Option<String>,
        service_type: Option<String>,
    },
    NodeImage {
        node: String,
        names: Vec<String>,
        size_bytes: Option<u64>,
    },
    Kubelet {
        static_pod_path: Option<String>,
        cgroup_driver: Option<String>,
        cluster_domain: Option<String>,
        cluster_dns: Vec<String>,
        port: Option<u16>,
        read_only_port: Option<u16>,
    },
}
#[derive(Debug, Serialize)]
pub struct PodContainer {
    pub name: String,
    pub image_ref: Option<String>,
    pub container_id: Option<String>,
    pub image_id: Option<String>,
    pub role: &'static str,
}
#[derive(Debug, Serialize, Default)]
pub struct Container {
    pub container_id: String,
    pub runtime: String,
    pub runtime_namespace: Option<String>,
    pub name: Option<String>,
    pub state: Option<String>,
    pub image_ref: Option<String>,
    pub image_id: Option<String>,
    pub image_digest: Option<String>,
    pub pod: Option<String>,
    pub namespace: Option<String>,
    pub sandbox_id: Option<String>,
    pub init_pid: Option<u32>,
    pub rootfs: Option<RootLocator>,
    pub privileged: Option<bool>,
    pub host_network: Option<bool>,
    pub host_pid: Option<bool>,
    pub ports: Option<Vec<PortMapping>>,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PortMapping {
    pub protocol: String,
    pub destination_port: u16,
    pub host_ip: std::net::IpAddr,
    pub published_port: u16,
}

impl Inventory {
    pub(crate) fn add(&mut self, src: &Evidence, asset: Asset) {
        self.records.push(Observation {
            evidence: vec![src.clone()],
            asset,
        });
    }
    pub(crate) fn check(&mut self, area: &str, src: &Evidence, coverage: Coverage) {
        self.coverage.push(Check {
            area: area.into(),
            evidence: src.clone(),
            coverage,
        });
    }
    pub(crate) fn failure(&mut self, area: &str, src: impl Into<String>, err: io::Error) {
        self.check(
            area,
            &Evidence::new(src),
            Coverage::None {
                reason: err.to_string(),
            },
        );
    }
    pub(crate) fn rows(
        &mut self,
        area: &str,
        src: &Evidence,
        rows: &[serde_json::Value],
        mut visit: impl FnMut(&mut Self, &serde_json::Value) -> Result<()>,
    ) {
        let mut skipped = 0;
        for row in rows {
            if visit(self, row).is_err() {
                skipped += 1;
            }
        }
        let cov = if skipped == 0 {
            Coverage::Full
        } else {
            Coverage::Partial {
                reason: format!("{skipped} malformed records"),
            }
        };
        self.check(area, src, cov);
    }
    pub(crate) fn container(&mut self, mut evidence: Vec<Evidence>, mut row: Container) {
        if let Some(pid) = row.init_pid.filter(|p| *p > 0) {
            let path = format!("/proc/{pid}/root");
            let src = Evidence::new(path);
            match RootLocator::capture(pid, &row.container_id) {
                Ok(loc) => {
                    row.rootfs = Some(loc);
                    self.check("container_rootfs", &src, Coverage::Full);
                    evidence.push(src);
                }
                Err(e) => self.failure("container_rootfs", src.source, e),
            }
        } else if matches!(
            row.state.as_deref(),
            Some("running" | "CONTAINER_RUNNING" | "Running")
        ) {
            self.failure(
                "container_rootfs",
                evidence
                    .first()
                    .map(|s| s.source.as_str())
                    .unwrap_or("runtime"),
                invalid("running container has no verified init PID"),
            );
        }
        self.records.push(Observation {
            evidence,
            asset: Asset::Container(Box::new(row)),
        });
    }
}
