use crate::json::{obj, str_array, JsonValue};

#[derive(Debug, Clone, PartialEq)]
pub struct TargetMeta {
    pub target_type: String, // "host" | "container"
    pub machine_id: String,
    pub container_id: String,
    pub image_ref: String,
    pub ip_addrs: Vec<String>,
    pub tags: Vec<String>,
    pub assigned_admin: String,
    /// Present only when the RPM database was traversed.
    pub rpmdb_bad_blobs: Option<usize>,
    pub kernel: String,
    pub mapped_libs: Vec<String>,
    pub running_procs: Vec<String>,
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
            assigned_admin: String::new(),
            rpmdb_bad_blobs: None,
            kernel: String::new(),
            mapped_libs: Vec::new(),
            running_procs: Vec::new(),
        }
    }
}

impl TargetMeta {
    pub fn from_json(v: &JsonValue) -> Self {
        let tt = v.get_str("target_type");
        Self {
            target_type: if tt.is_empty() {
                "host".to_string()
            } else {
                tt
            },
            machine_id: v.get_str("machine_id"),
            container_id: v.get_str("container_id"),
            image_ref: v.get_str("image_ref"),
            ip_addrs: v.get_string_vec("ip_addrs"),
            tags: v.get_string_vec("tags"),
            assigned_admin: v.get_str("assigned_admin"),
            rpmdb_bad_blobs: v
                .get("rpmdb_bad_blobs")
                .and_then(JsonValue::as_f64)
                .map(|n| n as usize),
            kernel: v.get_str("kernel"),
            mapped_libs: v.get_string_vec("mapped_libs"),
            running_procs: v.get_string_vec("running_procs"),
        }
    }

    pub fn checked_from_json(v: &JsonValue) -> Result<Self, String> {
        if let Some(n) = v.get("rpmdb_bad_blobs") {
            if !matches!(n, JsonValue::Null)
                && !n
                    .as_f64()
                    .is_some_and(|v| v >= 0. && v <= u32::MAX as f64 && v.fract() == 0.)
            {
                return Err("rpmdb_bad_blobs must be an unsigned count".into());
            }
        }
        Ok(Self::from_json(v))
    }

    pub fn rpmdb_is_partial(&self) -> bool {
        self.rpmdb_bad_blobs.is_some_and(|count| count > 0)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("target_type", JsonValue::String(self.target_type.clone())),
            ("machine_id", JsonValue::String(self.machine_id.clone())),
            ("container_id", JsonValue::String(self.container_id.clone())),
            ("image_ref", JsonValue::String(self.image_ref.clone())),
            ("ip_addrs", str_array(&self.ip_addrs)),
            ("tags", str_array(&self.tags)),
            (
                "assigned_admin",
                JsonValue::String(self.assigned_admin.clone()),
            ),
        ];
        if let Some(count) = self.rpmdb_bad_blobs {
            fields.push(("rpmdb_bad_blobs", JsonValue::Number(count as f64)));
            fields.push((
                "rpmdb_coverage",
                JsonValue::String(if count > 0 { "partial" } else { "complete" }.into()),
            ));
        }
        if !self.kernel.is_empty() {
            fields.push(("kernel", JsonValue::String(self.kernel.clone())));
        }
        if !self.mapped_libs.is_empty() {
            fields.push(("mapped_libs", str_array(&self.mapped_libs)));
        }
        if !self.running_procs.is_empty() {
            fields.push(("running_procs", str_array(&self.running_procs)));
        }
        obj(fields)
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
    pub source_rpm: Option<String>,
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
    pub fn has_explicit_epoch(&self) -> bool {
        !matches!(self.epoch.as_str(), "" | "(none)")
    }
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

#[derive(Debug, Clone, PartialEq)]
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

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub package_name: String,
    pub installed_evr: String,
    pub fixed_evr: String,
    pub arch: String,
    pub advisory_id: String,
    pub advisory_type: String,
    pub severity: String,
    pub title: String,
    pub max_cvss: f64,
    pub max_epss: f64,
    pub has_kev: bool,
    pub track: String,
    pub status: String,
    pub pending_reboot: bool,
    pub in_memory_loaded: bool,
    pub cves: Vec<CVEInfo>,
    pub risk_score: f64,
}

impl Finding {
    pub fn classify_track(fixed_evr: &str) -> &'static str {
        if fixed_evr.trim().is_empty() {
            "B"
        } else {
            "A"
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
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
    pub inferred_services: Vec<String>,
    pub reboot_required: bool,
    pub reboot_recommended: bool,
    pub restart_scope: String,
    pub reboot_reasons: Vec<String>,
    pub recommended_action: String,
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
        let ep = if self.epoch.is_empty() {
            "0"
        } else {
            &self.epoch
        };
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

// --- Control Plane Models (Admins, Agents, Jobs, Verification, Audit) ---

#[derive(Debug, Clone)]
pub struct AdminUser {
    pub admin_id: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub role: String, // "super_admin" | "operator" | "auditor"
    pub api_key_hash: String,
    pub created_at: u64,
    pub active: bool,
}

impl AdminUser {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("admin_id", JsonValue::String(self.admin_id.clone())),
            ("username", JsonValue::String(self.username.clone())),
            ("display_name", JsonValue::String(self.display_name.clone())),
            ("email", JsonValue::String(self.email.clone())),
            ("role", JsonValue::String(self.role.clone())),
            ("created_at", JsonValue::Number(self.created_at as f64)),
            ("active", JsonValue::Bool(self.active)),
        ])
    }
}

#[derive(Debug, Clone, Default)]
pub struct PatchVerificationReport {
    pub is_root: bool,
    pub bundle_sha256_ok: bool,
    pub dry_run_ok: bool,
    pub applied_ok: bool,
    pub rpmdb_verified: bool,
    pub verified_packages: Vec<String>,
    pub restarted_services: Vec<String>,
    pub services_healthy: bool,
    pub reboot_required: bool,
    pub post_vuln_count: i32,
    pub summary: String,
}

impl PatchVerificationReport {
    pub fn from_json(v: &JsonValue) -> Self {
        Self {
            is_root: v.get_bool("is_root"),
            bundle_sha256_ok: v.get_bool("bundle_sha256_ok"),
            dry_run_ok: v.get_bool("dry_run_ok"),
            applied_ok: v.get_bool("applied_ok"),
            rpmdb_verified: v.get_bool("rpmdb_verified"),
            verified_packages: v.get_string_vec("verified_packages"),
            restarted_services: v.get_string_vec("restarted_services"),
            services_healthy: v.get_bool("services_healthy"),
            reboot_required: v.get_bool("reboot_required"),
            post_vuln_count: v.get_f64("post_vuln_count") as i32,
            summary: v.get_str("summary"),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("is_root", JsonValue::Bool(self.is_root)),
            ("bundle_sha256_ok", JsonValue::Bool(self.bundle_sha256_ok)),
            ("dry_run_ok", JsonValue::Bool(self.dry_run_ok)),
            ("applied_ok", JsonValue::Bool(self.applied_ok)),
            ("rpmdb_verified", JsonValue::Bool(self.rpmdb_verified)),
            ("verified_packages", str_array(&self.verified_packages)),
            ("restarted_services", str_array(&self.restarted_services)),
            ("services_healthy", JsonValue::Bool(self.services_healthy)),
            ("reboot_required", JsonValue::Bool(self.reboot_required)),
            (
                "post_vuln_count",
                JsonValue::Number(self.post_vuln_count as f64),
            ),
            ("summary", JsonValue::String(self.summary.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct AgentRecord {
    pub agent_id: String,
    pub hostname: String,
    pub token_hash: String,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub kernel: String,
    pub meta: TargetMeta,
    pub assigned_admin: String,
    pub owner: String,
    pub root_capable: bool,
    pub service_mode: String,
    pub reboot_required: bool,
    pub pending_services: Vec<String>,
    pub enrolled_at: u64,
    pub last_seen: u64,
    pub last_scan_at: Option<u64>,
    pub revoked: bool,
}

impl AgentRecord {
    pub fn status_label(&self) -> &'static str {
        if self.revoked {
            "revoked"
        } else if self.last_scan_at.is_some() {
            "active"
        } else {
            "enrolled"
        }
    }

    pub fn effective_owner(&self) -> &str {
        if self.owner.is_empty() {
            &self.assigned_admin
        } else {
            &self.owner
        }
    }

    pub fn effective_service_mode(&self) -> &str {
        if self.service_mode.is_empty() {
            "unknown"
        } else {
            &self.service_mode
        }
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("agent_id", JsonValue::String(self.agent_id.clone())),
            ("hostname", JsonValue::String(self.hostname.clone())),
            ("os_name", JsonValue::String(self.os_name.clone())),
            ("os_version", JsonValue::String(self.os_version.clone())),
            ("arch", JsonValue::String(self.arch.clone())),
            ("kernel", JsonValue::String(self.kernel.clone())),
            ("meta", self.meta.to_json()),
            ("tags", str_array(&self.meta.tags)),
            (
                "assigned_admin",
                JsonValue::String(self.assigned_admin.clone()),
            ),
            (
                "owner",
                JsonValue::String(self.effective_owner().to_string()),
            ),
            ("root_capable", JsonValue::Bool(self.root_capable)),
            (
                "service_mode",
                JsonValue::String(self.effective_service_mode().to_string()),
            ),
            ("status", JsonValue::String(self.status_label().to_string())),
            ("reboot_required", JsonValue::Bool(self.reboot_required)),
            ("pending_services", str_array(&self.pending_services)),
            ("enrolled_at", JsonValue::Number(self.enrolled_at as f64)),
            ("last_seen", JsonValue::Number(self.last_seen as f64)),
            ("last_seen_at", JsonValue::Number(self.last_seen as f64)),
            (
                "last_scan_at",
                self.last_scan_at
                    .map(|ts| JsonValue::Number(ts as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("revoked", JsonValue::Bool(self.revoked)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct PackageJob {
    pub job_id: String,
    pub scan_id: String,
    pub campaign_id: String,
    pub wave_index: usize,
    pub agent_id: String,
    pub hostname: String,
    pub action: String, // "upgrade" | "remove" | "restart-services" | "reboot"
    pub packages: Vec<String>,
    pub restart_policy: String, // "none" | "affected-services" | "reboot-if-needed"
    pub dry_run: bool,
    pub force: bool,
    pub status: String, // "pending" | "running" | "succeeded" | "failed" | "verification_failed" | "blocked"
    pub created_by: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub exit_code: i32,
    pub result_log: String,
    pub verification: Option<PatchVerificationReport>,
}

impl PackageJob {
    pub fn from_json(v: &JsonValue) -> Self {
        let verification = v
            .get("verification")
            .filter(|x| !matches!(x, JsonValue::Null))
            .map(PatchVerificationReport::from_json);
        let rp = v.get_str("restart_policy");
        Self {
            job_id: v.get_str("job_id"),
            scan_id: v.get_str("scan_id"),
            campaign_id: v.get_str("campaign_id"),
            wave_index: v.get_f64("wave_index") as usize,
            agent_id: v.get_str("agent_id"),
            hostname: v.get_str("hostname"),
            action: v.get_str("action"),
            packages: v.get_string_vec("packages"),
            restart_policy: if rp.is_empty() {
                "affected-services".to_string()
            } else {
                rp
            },
            dry_run: v.get_bool("dry_run"),
            force: v.get_bool("force"),
            status: v.get_str("status"),
            created_by: v.get_str("created_by"),
            created_at: v.get_f64("created_at") as u64,
            updated_at: v.get_f64("updated_at") as u64,
            exit_code: v.get_f64("exit_code") as i32,
            result_log: v.get_str("result_log"),
            verification,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("job_id", JsonValue::String(self.job_id.clone())),
            ("scan_id", JsonValue::String(self.scan_id.clone())),
            ("campaign_id", JsonValue::String(self.campaign_id.clone())),
            ("wave_index", JsonValue::Number(self.wave_index as f64)),
            ("agent_id", JsonValue::String(self.agent_id.clone())),
            ("hostname", JsonValue::String(self.hostname.clone())),
            ("action", JsonValue::String(self.action.clone())),
            ("packages", str_array(&self.packages)),
            (
                "restart_policy",
                JsonValue::String(self.restart_policy.clone()),
            ),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            ("force", JsonValue::Bool(self.force)),
            ("status", JsonValue::String(self.status.clone())),
            ("created_by", JsonValue::String(self.created_by.clone())),
            ("created_at", JsonValue::Number(self.created_at as f64)),
            ("updated_at", JsonValue::Number(self.updated_at as f64)),
            ("exit_code", JsonValue::Number(self.exit_code as f64)),
            ("result_log", JsonValue::String(self.result_log.clone())),
            (
                "verification",
                self.verification
                    .as_ref()
                    .map(|r| r.to_json())
                    .unwrap_or(JsonValue::Null),
            ),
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
            .map(TargetMeta::checked_from_json)
            .transpose()?
            .unwrap_or_default();

        let packages: Vec<InstalledPackage> = v
            .get("packages")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|p| InstalledPackage {
                        source_rpm: p
                            .get("source_rpm")
                            .and_then(JsonValue::as_str)
                            .map(str::to_owned),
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

        for package in &packages {
            crate::rpmver::parse_epoch(Some(&package.epoch))
                .map_err(|e| format!("package {}: {e}", package.name))?;
        }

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
            (
                "scanner_version",
                JsonValue::String(self.scanner_version.clone()),
            ),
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
                                (
                                    "source_rpm",
                                    p.source_rpm
                                        .clone()
                                        .map(JsonValue::String)
                                        .unwrap_or(JsonValue::Null),
                                ),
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
    pub fn from_json(v: &JsonValue) -> Self {
        Self {
            id: v.get_str("id"),
            cvss_score: v.get_f64("cvss_score"),
            cvss_vector: v.get_str("cvss_vector"),
            kev: v.get_bool("kev"),
            kev_date_added: v.get_str("kev_date_added"),
            exploit_note: v.get_str("exploit_note"),
            epss: v.get_f64("epss"),
            summary: v.get_str("summary"),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", JsonValue::String(self.id.clone())),
            ("cvss_score", JsonValue::Number(self.cvss_score)),
            ("cvss_vector", JsonValue::String(self.cvss_vector.clone())),
            ("kev", JsonValue::Bool(self.kev)),
            (
                "kev_date_added",
                JsonValue::String(self.kev_date_added.clone()),
            ),
            ("exploit_note", JsonValue::String(self.exploit_note.clone())),
            ("epss", JsonValue::Number(self.epss)),
            ("summary", JsonValue::String(self.summary.clone())),
        ])
    }
}

impl Finding {
    pub fn from_json(v: &JsonValue) -> Self {
        let fixed_evr = v.get_str("fixed_evr");
        let track = {
            let t = v.get_str("track");
            if t.is_empty() {
                Self::classify_track(&fixed_evr).to_string()
            } else {
                t
            }
        };
        let pending_reboot = v.get_bool("pending_reboot");
        let status = {
            let st = v.get_str("status");
            if st.is_empty() {
                if pending_reboot {
                    "pending_reboot".to_string()
                } else {
                    "vulnerable".to_string()
                }
            } else {
                st
            }
        };
        let cves = v
            .get("cves")
            .and_then(JsonValue::as_array)
            .map(|arr| arr.iter().map(CVEInfo::from_json).collect())
            .unwrap_or_default();
        Self {
            package_name: v.get_str("package_name"),
            installed_evr: v.get_str("installed_evr"),
            fixed_evr,
            arch: v.get_str("arch"),
            advisory_id: v.get_str("advisory_id"),
            advisory_type: v.get_str("advisory_type"),
            severity: v.get_str("severity"),
            title: v.get_str("title"),
            max_cvss: v.get_f64("max_cvss"),
            max_epss: v.get_f64("max_epss"),
            has_kev: v.get_bool("has_kev"),
            track,
            status,
            pending_reboot,
            in_memory_loaded: v.get_bool("in_memory_loaded"),
            cves,
            risk_score: v.get_f64("risk_score"),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let track = if self.track.is_empty() {
            Self::classify_track(&self.fixed_evr).to_string()
        } else {
            self.track.clone()
        };
        let status = if self.status.is_empty() {
            if self.pending_reboot {
                "pending_reboot".to_string()
            } else {
                "vulnerable".to_string()
            }
        } else {
            self.status.clone()
        };
        obj(vec![
            ("package_name", JsonValue::String(self.package_name.clone())),
            (
                "installed_evr",
                JsonValue::String(self.installed_evr.clone()),
            ),
            ("fixed_evr", JsonValue::String(self.fixed_evr.clone())),
            ("arch", JsonValue::String(self.arch.clone())),
            ("advisory_id", JsonValue::String(self.advisory_id.clone())),
            (
                "advisory_type",
                JsonValue::String(self.advisory_type.clone()),
            ),
            ("severity", JsonValue::String(self.severity.clone())),
            ("title", JsonValue::String(self.title.clone())),
            ("max_cvss", JsonValue::Number(self.max_cvss)),
            ("max_epss", JsonValue::Number(self.max_epss)),
            ("has_kev", JsonValue::Bool(self.has_kev)),
            ("track", JsonValue::String(track)),
            ("status", JsonValue::String(status)),
            ("pending_reboot", JsonValue::Bool(self.pending_reboot)),
            ("in_memory_loaded", JsonValue::Bool(self.in_memory_loaded)),
            (
                "cves",
                JsonValue::Array(self.cves.iter().map(|c| c.to_json()).collect()),
            ),
            ("risk_score", JsonValue::Number(self.risk_score)),
        ])
    }
}

impl ScanSummary {
    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let scan_id = v.get_str("scan_id");
        let hostname = v.get_str("hostname");
        if hostname.is_empty() {
            return Err("ScanSummary missing hostname".to_string());
        }
        let meta = v.get("meta").map(TargetMeta::from_json).unwrap_or_default();
        let findings = v
            .get("findings")
            .and_then(JsonValue::as_array)
            .map(|arr| arr.iter().map(Finding::from_json).collect())
            .unwrap_or_default();
        Ok(Self {
            scan_id,
            hostname,
            os_name: v.get_str("os_name"),
            os_version: v.get_str("os_version"),
            arch: v.get_str("arch"),
            scanned_at: v.get_str("scanned_at"),
            meta,
            total_packages: v.get_f64("total_packages") as usize,
            vulnerable_packages: v.get_f64("vulnerable_packages") as usize,
            total_findings: v.get_f64("total_findings") as usize,
            critical_count: v.get_f64("critical_count") as usize,
            important_count: v.get_f64("important_count") as usize,
            moderate_count: v.get_f64("moderate_count") as usize,
            kev_count: v.get_f64("kev_count") as usize,
            findings,
        })
    }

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
            (
                "total_packages",
                JsonValue::Number(self.total_packages as f64),
            ),
            (
                "vulnerable_packages",
                JsonValue::Number(self.vulnerable_packages as f64),
            ),
            (
                "total_findings",
                JsonValue::Number(self.total_findings as f64),
            ),
            (
                "critical_count",
                JsonValue::Number(self.critical_count as f64),
            ),
            (
                "important_count",
                JsonValue::Number(self.important_count as f64),
            ),
            (
                "moderate_count",
                JsonValue::Number(self.moderate_count as f64),
            ),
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
            ("inferred_services", str_array(&self.inferred_services)),
            ("reboot_required", JsonValue::Bool(self.reboot_required)),
            (
                "reboot_recommended",
                JsonValue::Bool(self.reboot_recommended),
            ),
            (
                "restart_scope",
                JsonValue::String(self.restart_scope.clone()),
            ),
            ("reboot_reasons", str_array(&self.reboot_reasons)),
            (
                "recommended_action",
                JsonValue::String(self.recommended_action.clone()),
            ),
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
            (
                "dry_run_command",
                JsonValue::String(self.dry_run_command.clone()),
            ),
            (
                "remove_command",
                JsonValue::String(self.remove_command.clone()),
            ),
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
            (
                "relative_path",
                JsonValue::String(self.relative_path.clone()),
            ),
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
            (
                "total_size_bytes",
                JsonValue::Number(self.total_size_bytes as f64),
            ),
            (
                "install_command",
                JsonValue::String(self.install_command.clone()),
            ),
            (
                "dry_run_command",
                JsonValue::String(self.dry_run_command.clone()),
            ),
        ])
    }
}
