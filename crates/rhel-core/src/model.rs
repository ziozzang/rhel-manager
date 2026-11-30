use crate::json::{obj, str_array, JsonValue};

#[derive(Debug, Clone)]
pub struct TargetMeta {
    pub target_type: String,  // "host" | "container"
    pub machine_id: String,
    pub container_id: String,
    pub image_ref: String,
    pub ip_addrs: Vec<String>,
    pub tags: Vec<String>,
}

impl Default for TargetMeta {
    fn default() -> Self {
        Self {
            target_type: "host".to_string(),
            machine_id: String::new(),
            container_id: String::new(),
            image_ref: String::new(),
            ip_addrs: Vec::new(),
            tags: Vec::new(),
        }
    }
}

impl TargetMeta {
    pub fn from_json(v: &JsonValue) -> Self {
        let tt = v.get_str("target_type");
        Self {
            target_type: if tt.is_empty() { "host".to_string() } else { tt },
            machine_id: v.get_str("machine_id"),
            container_id: v.get_str("container_id"),
            image_ref: v.get_str("image_ref"),
            ip_addrs: v.get_string_vec("ip_addrs"),
            tags: v.get_string_vec("tags"),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("target_type", JsonValue::String(self.target_type.clone())),
            ("machine_id", JsonValue::String(self.machine_id.clone())),
            ("container_id", JsonValue::String(self.container_id.clone())),
            ("image_ref", JsonValue::String(self.image_ref.clone())),
            ("ip_addrs", str_array(&self.ip_addrs)),
            ("tags", str_array(&self.tags)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct HostScan {
    pub scan_id: String,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub kernel: String,
    pub scanned_at: String,
    pub scanner_version: String,
    pub meta: TargetMeta,
    pub packages: Vec<InstalledPackage>,
    pub services: Vec<ServiceBinding>,
}

#[derive(Debug, Clone)]
pub struct InstalledPackage {
    pub name: String,
    pub epoch: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub install_time: String,
    pub provides: Vec<String>,
    pub requires: Vec<String>,
}

impl InstalledPackage {
    pub fn evr(&self) -> String {
        let ep = if self.epoch.is_empty() || self.epoch == "(none)" {
            "0"
        } else {
            &self.epoch
        };
        format!("{}:{}-{}", ep, self.version, self.release)
    }
}

#[derive(Debug, Clone)]
pub struct ServiceBinding {
    pub unit: String,
    pub state: String,
    pub packages: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SecDB {
    pub version: String,
    pub updated_at: String,
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone)]
pub struct Advisory {
    pub id: String,
    pub adv_type: String,
    pub severity: String,
    pub title: String,
    pub issued_date: String,
    pub cves: Vec<CVEInfo>,
    pub affected: Vec<AffectedEntry>,
}

#[derive(Debug, Clone)]
pub struct CVEInfo {
    pub id: String,
    pub cvss_score: f64,
    pub cvss_vector: String,
    pub kev: bool,
    pub kev_date_added: String,
    pub exploit_note: String,
    pub epss: f64,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct AffectedEntry {
    pub os_major: String,
    pub package_name: String,
    pub fixed_epoch: String,
    pub fixed_version: String,
    pub fixed_release: String,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub package_name: String,
    pub installed_evr: String,
    pub fixed_evr: String,
    pub advisory_id: String,
    pub advisory_type: String,
    pub severity: String,
    pub title: String,
    pub max_cvss: f64,
    pub max_epss: f64,
    pub has_kev: bool,
    pub cves: Vec<CVEInfo>,
    pub risk_score: f64,
}

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub scan_id: String,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub scanned_at: String,
    pub meta: TargetMeta,
    pub total_packages: usize,
    pub vulnerable_packages: usize,
    pub total_findings: usize,
    pub critical_count: usize,
    pub important_count: usize,
    pub moderate_count: usize,
    pub kev_count: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct GraphNode {
    pub id: String,
    pub name: String,
    pub evr: String,
    pub fixed_evr: String,
    pub severity: String,
    pub has_kev: bool,
    pub max_cvss: f64,
    pub advisory_count: usize,
    pub direct_deps: Vec<String>,
    pub reverse_deps: Vec<String>,
    pub impacted_services: Vec<String>,
    pub layer: usize,
}

#[derive(Debug, Clone)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub capability: String,
}

#[derive(Debug, Clone)]
pub struct DependencyGraph {
    pub scan_id: String,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone)]
pub struct ImpactAnalysis {
    pub target_packages: Vec<String>,
    pub required_upgrades: Vec<String>,
    pub reverse_dependents: Vec<String>,
    pub impacted_services: Vec<String>,
    pub upgrade_order: Vec<String>,
    pub risk_level: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct UnusedPackageCandidate {
    pub name: String,
    pub evr: String,
    pub severity: String,
    pub has_kev: bool,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RemovalImpact {
    pub target_packages: Vec<String>,
    pub broken_dependents: Vec<String>,
    pub impacted_services: Vec<String>,
    pub protected_conflicts: Vec<String>,
    pub safe_to_remove: bool,
    pub dry_run_command: String,
    pub remove_command: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct RepoPackage {
    pub repo_name: String,
    pub name: String,
    pub epoch: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub relative_path: String,
    pub full_path: String,
    pub size_bytes: u64,
    pub provides: Vec<String>,
    pub requires: Vec<String>,
}

impl RepoPackage {
    pub fn evr(&self) -> String {
        let ep = if self.epoch.is_empty() { "0" } else { &self.epoch };
        format!("{}:{}-{}", ep, self.version, self.release)
    }
}

#[derive(Debug, Clone)]
pub struct BundlePackageItem {
    pub name: String,
    pub repo_name: String,
    pub action: String,
    pub installed_evr: String,
    pub target_evr: String,
    pub reason: String,
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub full_path: String,
}

#[derive(Debug, Clone)]
pub struct BundlePlan {
    pub scan_id: String,
    pub hostname: String,
    pub requested_packages: Vec<String>,
    pub resolved_items: Vec<BundlePackageItem>,
    pub missing_deps: Vec<String>,
    pub total_size_bytes: u64,
    pub install_command: String,
    pub dry_run_command: String,
}

// --- Control Plane Models (Agents, Jobs, Audit) ---

#[derive(Debug, Clone)]
pub struct AgentRecord {
    pub agent_id: String,
    pub hostname: String,
    pub token_hash: String,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub meta: TargetMeta,
    pub enrolled_at: u64,
    pub last_seen: u64,
    pub revoked: bool,
}

impl AgentRecord {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("agent_id", JsonValue::String(self.agent_id.clone())),
            ("hostname", JsonValue::String(self.hostname.clone())),
            ("os_name", JsonValue::String(self.os_name.clone())),
            ("os_version", JsonValue::String(self.os_version.clone())),
            ("arch", JsonValue::String(self.arch.clone())),
            ("meta", self.meta.to_json()),
            ("enrolled_at", JsonValue::Number(self.enrolled_at as f64)),
            ("last_seen", JsonValue::Number(self.last_seen as f64)),
            ("revoked", JsonValue::Bool(self.revoked)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct PackageJob {
    pub job_id: String,
    pub agent_id: String,
    pub hostname: String,
    pub action: String, // "upgrade" | "remove"
    pub packages: Vec<String>,
    pub dry_run: bool,
    pub force: bool,
    pub status: String, // "pending" | "running" | "succeeded" | "failed" | "blocked"
    pub created_by: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub exit_code: i32,
    pub result_log: String,
}

impl PackageJob {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("job_id", JsonValue::String(self.job_id.clone())),
            ("agent_id", JsonValue::String(self.agent_id.clone())),
            ("hostname", JsonValue::String(self.hostname.clone())),
            ("action", JsonValue::String(self.action.clone())),
            ("packages", str_array(&self.packages)),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            ("force", JsonValue::Bool(self.force)),
            ("status", JsonValue::String(self.status.clone())),
            ("created_by", JsonValue::String(self.created_by.clone())),
            ("created_at", JsonValue::Number(self.created_at as f64)),
            ("updated_at", JsonValue::Number(self.updated_at as f64)),
            ("exit_code", JsonValue::Number(self.exit_code as f64)),
            ("result_log", JsonValue::String(self.result_log.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub status: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("seq", JsonValue::Number(self.seq as f64)),
            ("timestamp", JsonValue::Number(self.timestamp as f64)),
            ("actor", JsonValue::String(self.actor.clone())),
            ("action", JsonValue::String(self.action.clone())),
            ("target", JsonValue::String(self.target.clone())),
            ("status", JsonValue::String(self.status.clone())),
            ("detail", JsonValue::String(self.detail.clone())),
            ("prev_hash", JsonValue::String(self.prev_hash.clone())),
            ("entry_hash", JsonValue::String(self.entry_hash.clone())),
        ])
    }
}

// --- JSON Conversions ---

impl HostScan {
    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let hostname = v.get_str("hostname");
        if hostname.is_empty() {
            return Err("hostname is required".to_string());
        }
        let meta = v
            .get("meta")
            .map(TargetMeta::from_json)
            .unwrap_or_default();

        let packages = v
            .get("packages")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|p| InstalledPackage {
                        name: p.get_str("name"),
                        epoch: p.get_str("epoch"),
                        version: p.get_str("version"),
                        release: p.get_str("release"),
                        arch: p.get_str("arch"),
                        install_time: p.get_str("install_time"),
                        provides: p.get_string_vec("provides"),
                        requires: p.get_string_vec("requires"),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let services = v
            .get("services")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|s| ServiceBinding {
                        unit: s.get_str("unit"),
                        state: s.get_str("state"),
                        packages: s.get_string_vec("packages"),
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(HostScan {
            scan_id: v.get_str("scan_id"),
            hostname,
            os_name: v.get_str("os_name"),
            os_version: v.get_str("os_version"),
            arch: v.get_str("arch"),
            kernel: v.get_str("kernel"),
            scanned_at: v.get_str("scanned_at"),
            scanner_version: v.get_str("scanner_version"),
            meta,
            packages,
            services,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("scan_id", JsonValue::String(self.scan_id.clone())),
            ("hostname", JsonValue::String(self.hostname.clone())),
            ("os_name", JsonValue::String(self.os_name.clone())),
            ("os_version", JsonValue::String(self.os_version.clone())),
            ("arch", JsonValue::String(self.arch.clone())),
            ("kernel", JsonValue::String(self.kernel.clone())),
            ("scanned_at", JsonValue::String(self.scanned_at.clone())),
            ("scanner_version", JsonValue::String(self.scanner_version.clone())),
            ("meta", self.meta.to_json()),
            (
                "packages",
                JsonValue::Array(
                    self.packages
                        .iter()
                        .map(|p| {
                            obj(vec![
                                ("name", JsonValue::String(p.name.clone())),
                                ("epoch", JsonValue::String(p.epoch.clone())),
                                ("version", JsonValue::String(p.version.clone())),
                                ("release", JsonValue::String(p.release.clone())),
                                ("arch", JsonValue::String(p.arch.clone())),
                                ("install_time", JsonValue::String(p.install_time.clone())),
                                ("provides", str_array(&p.provides)),
                                ("requires", str_array(&p.requires)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "services",
                JsonValue::Array(
                    self.services
                        .iter()
                        .map(|s| {
                            obj(vec![
                                ("unit", JsonValue::String(s.unit.clone())),
                                ("state", JsonValue::String(s.state.clone())),
                                ("packages", str_array(&s.packages)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

impl SecDB {
    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let advisories = v
            .get("advisories")
            .and_then(|a| a.as_array())
            .ok_or_else(|| "missing advisories array".to_string())?
            .iter()
            .map(|a| {
                let cves = a
                    .get("cves")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .map(|c| CVEInfo {
                                id: c.get_str("id"),
                                cvss_score: c.get_f64("cvss_score"),
                                cvss_vector: c.get_str("cvss_vector"),
                                kev: c.get_bool("kev"),
                                kev_date_added: c.get_str("kev_date_added"),
                                exploit_note: c.get_str("exploit_note"),
                                epss: c.get_f64("epss"),
                                summary: c.get_str("summary"),
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let affected = a
                    .get("affected")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .map(|af| AffectedEntry {
                                os_major: af.get_str("os_major"),
                                package_name: af.get_str("package_name"),
                                fixed_epoch: af.get_str("fixed_epoch"),
                                fixed_version: af.get_str("fixed_version"),
                                fixed_release: af.get_str("fixed_release"),
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                Advisory {
                    id: a.get_str("id"),
                    adv_type: a.get_str("type"),
                    severity: a.get_str("severity"),
                    title: a.get_str("title"),
                    issued_date: a.get_str("issued_date"),
                    cves,
                    affected,
                }
            })
            .collect();

        Ok(SecDB {
            version: v.get_str("version"),
            updated_at: v.get_str("updated_at"),
            advisories,
        })
    }
}

impl CVEInfo {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", JsonValue::String(self.id.clone())),
            ("cvss_score", JsonValue::Number(self.cvss_score)),
            ("cvss_vector", JsonValue::String(self.cvss_vector.clone())),
            ("kev", JsonValue::Bool(self.kev)),
            ("kev_date_added", JsonValue::String(self.kev_date_added.clone())),
            ("exploit_note", JsonValue::String(self.exploit_note.clone())),
            ("epss", JsonValue::Number(self.epss)),
            ("summary", JsonValue::String(self.summary.clone())),
        ])
    }
}

impl Finding {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("package_name", JsonValue::String(self.package_name.clone())),
            ("installed_evr", JsonValue::String(self.installed_evr.clone())),
            ("fixed_evr", JsonValue::String(self.fixed_evr.clone())),
            ("advisory_id", JsonValue::String(self.advisory_id.clone())),
            ("advisory_type", JsonValue::String(self.advisory_type.clone())),
            ("severity", JsonValue::String(self.severity.clone())),
            ("title", JsonValue::String(self.title.clone())),
            ("max_cvss", JsonValue::Number(self.max_cvss)),
            ("max_epss", JsonValue::Number(self.max_epss)),
            ("has_kev", JsonValue::Bool(self.has_kev)),
            (
                "cves",
                JsonValue::Array(self.cves.iter().map(|c| c.to_json()).collect()),
            ),
            ("risk_score", JsonValue::Number(self.risk_score)),
        ])
    }
}

impl ScanSummary {
    pub fn to_json(&self, include_findings: bool) -> JsonValue {
        let findings_val = if include_findings {
            JsonValue::Array(self.findings.iter().map(|f| f.to_json()).collect())
        } else {
            JsonValue::Array(vec![])
        };
        obj(vec![
            ("scan_id", JsonValue::String(self.scan_id.clone())),
            ("hostname", JsonValue::String(self.hostname.clone())),
            ("os_name", JsonValue::String(self.os_name.clone())),
            ("os_version", JsonValue::String(self.os_version.clone())),
            ("arch", JsonValue::String(self.arch.clone())),
            ("scanned_at", JsonValue::String(self.scanned_at.clone())),
            ("meta", self.meta.to_json()),
            ("total_packages", JsonValue::Number(self.total_packages as f64)),
            ("vulnerable_packages", JsonValue::Number(self.vulnerable_packages as f64)),
            ("total_findings", JsonValue::Number(self.total_findings as f64)),
            ("critical_count", JsonValue::Number(self.critical_count as f64)),
            ("important_count", JsonValue::Number(self.important_count as f64)),
            ("moderate_count", JsonValue::Number(self.moderate_count as f64)),
            ("kev_count", JsonValue::Number(self.kev_count as f64)),
            ("findings", findings_val),
        ])
    }
}

impl DependencyGraph {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("scan_id", JsonValue::String(self.scan_id.clone())),
            (
                "nodes",
                JsonValue::Array(
                    self.nodes
                        .iter()
                        .map(|n| {
                            obj(vec![
                                ("id", JsonValue::String(n.id.clone())),
                                ("name", JsonValue::String(n.name.clone())),
                                ("evr", JsonValue::String(n.evr.clone())),
                                ("fixed_evr", JsonValue::String(n.fixed_evr.clone())),
                                ("severity", JsonValue::String(n.severity.clone())),
                                ("has_kev", JsonValue::Bool(n.has_kev)),
                                ("max_cvss", JsonValue::Number(n.max_cvss)),
                                ("advisory_count", JsonValue::Number(n.advisory_count as f64)),
                                ("direct_deps", str_array(&n.direct_deps)),
                                ("reverse_deps", str_array(&n.reverse_deps)),
                                ("impacted_services", str_array(&n.impacted_services)),
                                ("layer", JsonValue::Number(n.layer as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "edges",
                JsonValue::Array(
                    self.edges
                        .iter()
                        .map(|e| {
                            obj(vec![
                                ("from", JsonValue::String(e.from.clone())),
                                ("to", JsonValue::String(e.to.clone())),
                                ("capability", JsonValue::String(e.capability.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

impl ImpactAnalysis {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("target_packages", str_array(&self.target_packages)),
            ("required_upgrades", str_array(&self.required_upgrades)),
            ("reverse_dependents", str_array(&self.reverse_dependents)),
            ("impacted_services", str_array(&self.impacted_services)),
            ("upgrade_order", str_array(&self.upgrade_order)),
            ("risk_level", JsonValue::String(self.risk_level.clone())),
            ("summary", JsonValue::String(self.summary.clone())),
        ])
    }
}

impl UnusedPackageCandidate {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("name", JsonValue::String(self.name.clone())),
            ("evr", JsonValue::String(self.evr.clone())),
            ("severity", JsonValue::String(self.severity.clone())),
            ("has_kev", JsonValue::Bool(self.has_kev)),
            ("reason", JsonValue::String(self.reason.clone())),
        ])
    }
}

impl RemovalImpact {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("target_packages", str_array(&self.target_packages)),
            ("broken_dependents", str_array(&self.broken_dependents)),
            ("impacted_services", str_array(&self.impacted_services)),
            ("protected_conflicts", str_array(&self.protected_conflicts)),
            ("safe_to_remove", JsonValue::Bool(self.safe_to_remove)),
            ("dry_run_command", JsonValue::String(self.dry_run_command.clone())),
            ("remove_command", JsonValue::String(self.remove_command.clone())),
            ("summary", JsonValue::String(self.summary.clone())),
        ])
    }
}

impl RepoPackage {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("repo_name", JsonValue::String(self.repo_name.clone())),
            ("name", JsonValue::String(self.name.clone())),
            ("epoch", JsonValue::String(self.epoch.clone())),
            ("version", JsonValue::String(self.version.clone())),
            ("release", JsonValue::String(self.release.clone())),
            ("arch", JsonValue::String(self.arch.clone())),
            ("relative_path", JsonValue::String(self.relative_path.clone())),
            ("size_bytes", JsonValue::Number(self.size_bytes as f64)),
            ("provides", str_array(&self.provides)),
            ("requires", str_array(&self.requires)),
        ])
    }
}

impl BundlePlan {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("scan_id", JsonValue::String(self.scan_id.clone())),
            ("hostname", JsonValue::String(self.hostname.clone())),
            ("requested_packages", str_array(&self.requested_packages)),
            (
                "resolved_items",
                JsonValue::Array(
                    self.resolved_items
                        .iter()
                        .map(|it| {
                            obj(vec![
                                ("name", JsonValue::String(it.name.clone())),
                                ("repo_name", JsonValue::String(it.repo_name.clone())),
                                ("action", JsonValue::String(it.action.clone())),
                                ("installed_evr", JsonValue::String(it.installed_evr.clone())),
                                ("target_evr", JsonValue::String(it.target_evr.clone())),
                                ("reason", JsonValue::String(it.reason.clone())),
                                ("filename", JsonValue::String(it.filename.clone())),
                                ("size_bytes", JsonValue::Number(it.size_bytes as f64)),
                                ("sha256", JsonValue::String(it.sha256.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("missing_deps", str_array(&self.missing_deps)),
            ("total_size_bytes", JsonValue::Number(self.total_size_bytes as f64)),
            ("install_command", JsonValue::String(self.install_command.clone())),
            ("dry_run_command", JsonValue::String(self.dry_run_command.clone())),
        ])
    }
}
