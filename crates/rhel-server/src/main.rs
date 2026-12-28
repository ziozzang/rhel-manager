mod agent_snapshots;
mod alerts;
mod bootstrap;
mod host_meta_api;
mod http_limits;
mod lifecycle;
mod maintenance;
mod mirror_ops_api;
mod node_ops_api;
mod patch_planner;
mod sbom_import;
mod scan_storage;
mod secdb_import;
mod secdb_jobs;
mod standalone_analysis;
mod stream_delivery;
mod tls_proxy;
mod trust_pki;
mod trust_pki_api;
mod vuln_review_api;
mod web_auth;
use maintenance::{Credentials, SecDbVerifier};
mod updater;

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Instant;
use std::time::{SystemTime, UNIX_EPOCH};

use lifecycle::{
    bind_with_retry, current_privilege_status, detect_existing_server,
    enforce_non_root_in_current_process, spawn_background_daemon, stop_server_process,
    write_pid_file, PrivilegeStatus, DEFAULT_BIND_RETRY_MS, DEFAULT_LOG_FILE, DEFAULT_PID_FILE,
    DEFAULT_STOP_TIMEOUT_MS,
};
use rhel_agent_exec::{execute_patch_job, ExecutionConfig};
use rhel_bundler::build_tar_gz_from_plan;
use rhel_control::admins::AdminStore;
use rhel_control::audit::AuditLog;
use rhel_control::auth::AuthStore;
use rhel_control::host_meta::HostMetaStore;
use rhel_control::jobs::JobQueue;
use rhel_control::node_ops::NodeOpsStore;
use rhel_control::patch_policy::PatchPolicyStore;
use rhel_control::rollout::{RolloutCampaign, RolloutManager};
use rhel_control::snapshots::AgentSnapshotStore;
use rhel_control::vuln_review::VulnReviewStore;
use rhel_control::web_store::ControlWebBundle;
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{
    AgentRecord, HostScan, PackageJob, PatchVerificationReport, ScanSummary, TargetMeta,
};
use rhel_core::sha256::sha256_hex;
use rhel_core::storage_path::StorageName;
use rhel_graph::{
    analyze_impact, analyze_removal_impact, build_dependency_graph, find_unused_leaf_packages,
};
use rhel_repocache::config::{
    discover_local_mirror_repos, RepoConnectionSettings, RepoEntryConfig, RepoServerConfig,
};
use rhel_repocache::sync::RepoSourceSpec;
use rhel_repocache::RepoCacheStore;
use rhel_rpmdb::parse_rpmdb_report;
use rhel_secdb::{load_threat_intel, Matcher, ThreatIntelOverlay};
use secdb_jobs::SecDbJobRunner;
use updater::{
    apply_update_to_binary, check_for_updates, rollback_binary, UpdateCheckResult, UpdaterConfig,
    CURRENT_SERVER_VERSION, DEFAULT_UPDATER_CONFIG_PATH,
};

const MAX_SECDB_BYTES: u64 = rhel_secdb_core::delivery::MAX_DATABASE as u64;
const INDEX_HTML: &str = include_str!("../web/index.html");

struct AppState {
    limits: http_limits::Limits,
    scans: RwLock<BTreeMap<String, HostScan>>,
    matcher: RwLock<Matcher>,
    secdb_source: PathBuf,
    secdb_import_dir: PathBuf,
    secdb_path: RwLock<String>,
    secdb_sha256: RwLock<String>,
    repo_dir: RwLock<String>,
    mirror_root: Option<PathBuf>,
    allowed_mirror_roots: Vec<PathBuf>,
    repo_config: RwLock<RepoServerConfig>,
    repo_config_path: PathBuf,
    updater_config: RwLock<UpdaterConfig>,
    updater_config_path: PathBuf,
    last_update_check: RwLock<Option<UpdateCheckResult>>,
    repocache: RepoCacheStore,
    maintenance: Credentials,
    web_auth: web_auth::WebAuth,
    trust_dir: Option<PathBuf>,
    secdb_signing_key: Option<PathBuf>,
    secdb_verifier: Option<Box<dyn SecDbVerifier>>,
    admins: AdminStore,
    auth: AuthStore,
    snapshots: AgentSnapshotStore,
    node_ops: NodeOpsStore,
    vuln_review: VulnReviewStore,
    host_meta: HostMetaStore,
    patch_policy: PatchPolicyStore,
    fleet_summary_cache: RwLock<HashMap<String, vuln_review_api::CachedFleetSummary>>,
    #[allow(dead_code)]
    node_ops_signer: stream_delivery::NodeOpsSigner,
    trust_pki: trust_pki::TrustPki,
    stream_gateway: stream_delivery::StreamGateway,
    jobs: JobQueue,
    secdb_jobs: SecDbJobRunner,
    rollouts: RolloutManager,
    audit: AuditLog,
    scan_dir: PathBuf,
    state_dir: PathBuf,
    records: scan_storage::ScanStorage,
    agent_bin_dir: Option<PathBuf>,
    addr: String,
    deployment_mode: String,
    tls_enabled: bool,
    pid_file: PathBuf,
    log_file: PathBuf,
    privilege: PrivilegeStatus,
}

impl AppState {
    fn store_scan(
        &self,
        scan: HostScan,
        agent_host: Option<&str>,
        raw: Option<&[u8]>,
    ) -> Result<ScanSummary, (u16, &'static str)> {
        scan_storage::authorize_upload(&scan.hostname, &scan.scan_id, agent_host)?;
        let summary = self.matcher.read().unwrap().analyze(&scan);
        let mut scans = self
            .scans
            .write()
            .map_err(|_| (500, "scan store unavailable"))?;
        if scans.contains_key(&scan.scan_id) {
            return Err((409, "scan id already exists"));
        }
        self.records
            .save(&scan, raw)
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::AlreadyExists => (409, "scan id already exists"),
                _ => (500, "could not persist scan"),
            })?;
        scans.insert(scan.scan_id.clone(), scan);
        Ok(summary)
    }

    /// Incrementally synchronizes configured & local repository metadata directly into
    /// the normalized SQLite catalog (`repocache.sqlite`) without holding raw XML in RAM.
    fn reload_repos(
        &self,
        new_dir: Option<&str>,
        explicit_sources: Option<&[(String, PathBuf)]>,
    ) -> Result<(Vec<String>, usize), String> {
        let settings = self.repo_config.read().unwrap().settings.clone();

        let specs: Vec<RepoSourceSpec> =
            if let Some(srcs) = explicit_sources.filter(|s| !s.is_empty()) {
                srcs.iter()
                    .enumerate()
                    .map(|(idx, (rid, path))| RepoSourceSpec {
                        repo_id: rid.clone(),
                        source_url: path.to_string_lossy().to_string(),
                        priority: 10 + idx as i32 * 10,
                        enabled: true,
                    })
                    .collect()
            } else {
                let target_dir = match new_dir.filter(|s| !s.trim().is_empty()) {
                    Some(d) => {
                        let s = d.trim().to_string();
                        *self.repo_dir.write().unwrap() = s.clone();
                        s
                    }
                    None => self.repo_dir.read().unwrap().clone(),
                };

                let mut cfg = self.repo_config.write().unwrap();
                if let Ok(entries) = fs::read_dir(&target_dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        let name = entry.file_name().to_string_lossy().to_string();
                        if p.is_dir() && !name.starts_with('.') {
                            let exists = cfg.repositories.iter().any(|r| r.repo_id == name);
                            if !exists {
                                let prio = if name.eq_ignore_ascii_case("BaseOS") {
                                    10
                                } else if name.eq_ignore_ascii_case("AppStream") {
                                    20
                                } else {
                                    30
                                };
                                cfg.upsert_repo(RepoEntryConfig {
                                    repo_id: name.clone(),
                                    name: format!("Local {} Repository", name),
                                    source_url: p.to_string_lossy().to_string(),
                                    priority: prio,
                                    enabled: true,
                                });
                            }
                        }
                    }
                }

                cfg.to_sync_specs(true, &[])
                    .into_iter()
                    .filter(|s| {
                        let is_http = s.source_url.starts_with("http://")
                            || s.source_url.starts_with("https://");
                        !is_http || cfg.settings.auto_sync_on_startup
                    })
                    .collect()
            };

        if !specs.is_empty() {
            self.repocache
                .sync_sources_with_settings(&specs, &settings, false)?;
        }

        let stats = self.repocache.catalog_stats()?;
        Ok((stats.enabled_repos, stats.total_packages))
    }

    fn get_repo_config_view(&self) -> JsonValue {
        let cfg = self.repo_config.read().unwrap().clone();
        let synced_val = self
            .repocache
            .list_sources()
            .unwrap_or_else(|_| JsonValue::Array(Vec::new()));

        let mut synced_map: BTreeMap<String, JsonValue> = BTreeMap::new();
        if let Some(arr) = synced_val.as_array() {
            for item in arr {
                let id = item.get_str("repo_id");
                if !id.is_empty() {
                    synced_map.insert(id, item.clone());
                }
            }
        }

        let mut merged_repos: Vec<JsonValue> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for r in &cfg.repositories {
            seen.insert(r.repo_id.clone());
            let resolved = cfg.resolve_url(&r.source_url);
            let (pkg_cnt, sha, synced_at, kind) = match synced_map.get(&r.repo_id) {
                Some(s) => (
                    s.get_f64("pkg_count") as i64,
                    s.get_str("primary_sha256"),
                    s.get_str("synced_at"),
                    s.get_str("kind"),
                ),
                None => (
                    0,
                    String::new(),
                    String::new(),
                    if resolved.starts_with("http") {
                        "http".to_string()
                    } else {
                        "local".to_string()
                    },
                ),
            };
            merged_repos.push(obj(vec![
                ("repo_id", JsonValue::String(r.repo_id.clone())),
                ("name", JsonValue::String(r.name.clone())),
                ("source_url", JsonValue::String(r.source_url.clone())),
                ("resolved_url", JsonValue::String(resolved)),
                ("kind", JsonValue::String(kind)),
                ("priority", JsonValue::Number(r.priority as f64)),
                ("enabled", JsonValue::Bool(r.enabled)),
                ("pkg_count", JsonValue::Number(pkg_cnt as f64)),
                ("primary_sha256", JsonValue::String(sha)),
                ("synced_at", JsonValue::String(synced_at)),
            ]));
        }
        for (id, s) in synced_map {
            if !seen.contains(&id) {
                merged_repos.push(s);
            }
        }

        let mut allowed_roots: Vec<String> = Vec::new();
        let mut push_root = |p: &Path| {
            let s = p.to_string_lossy().to_string();
            if !s.is_empty() && !allowed_roots.contains(&s) {
                allowed_roots.push(s);
            }
        };
        if let Some(ref mr) = self.mirror_root {
            push_root(mr);
        }
        for r in &self.allowed_mirror_roots {
            push_root(r);
        }
        let default_mirror = self
            .mirror_root
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                let gw = self.stream_gateway.mirror_root();
                if gw.is_dir() {
                    push_root(gw);
                    gw.to_string_lossy().to_string()
                } else {
                    String::new()
                }
            });

        obj(vec![
            (
                "config_path",
                JsonValue::String(self.repo_config_path.to_string_lossy().to_string()),
            ),
            ("mirror_root", JsonValue::String(default_mirror)),
            ("allowed_mirror_roots", str_array(&allowed_roots)),
            ("settings", cfg.settings.to_json()),
            ("repositories", JsonValue::Array(merged_repos)),
        ])
    }

    fn get_system_status_view(&self) -> JsonValue {
        let exe_path = env::current_exe().unwrap_or_else(|_| PathBuf::from("rhel-sec-server"));
        let has_backup = exe_path.with_extension("prev").exists();
        let live_priv = current_privilege_status(self.privilege.dropped_from_root);
        let upd_cfg = self.updater_config.read().unwrap().clone();
        let last_chk = self
            .last_update_check
            .read()
            .unwrap()
            .as_ref()
            .map(|c| c.to_json())
            .unwrap_or(JsonValue::Null);

        obj(vec![
            (
                "version",
                JsonValue::String(CURRENT_SERVER_VERSION.to_string()),
            ),
            ("os", JsonValue::String(env::consts::OS.to_string())),
            ("arch", JsonValue::String(env::consts::ARCH.to_string())),
            ("pid", JsonValue::Number(std::process::id() as f64)),
            ("addr", JsonValue::String(self.addr.clone())),
            (
                "deployment_mode",
                JsonValue::String(self.deployment_mode.clone()),
            ),
            ("tls_enabled", JsonValue::Bool(self.tls_enabled)),
            (
                "pid_file",
                JsonValue::String(self.pid_file.to_string_lossy().to_string()),
            ),
            (
                "log_file",
                JsonValue::String(self.log_file.to_string_lossy().to_string()),
            ),
            (
                "exe_path",
                JsonValue::String(exe_path.to_string_lossy().to_string()),
            ),
            ("has_rollback_backup", JsonValue::Bool(has_backup)),
            ("privilege", live_priv.to_json()),
            (
                "updater_config_path",
                JsonValue::String(self.updater_config_path.to_string_lossy().to_string()),
            ),
            ("updater", upd_cfg.to_json(true)),
            ("last_update_check", last_chk),
        ])
    }

    fn assign_admin_everywhere(
        &self,
        agent_id: Option<&str>,
        scan_id: Option<&str>,
        hostname_hint: Option<&str>,
        admin_username: &str,
    ) -> Result<String, String> {
        let canonical = if admin_username.trim().is_empty() {
            String::new()
        } else {
            let adm = self
                .admins
                .find_active_admin(admin_username)
                .ok_or_else(|| format!("active admin '{}' not found", admin_username))?;
            adm.username
        };

        let mut target_hostname = hostname_hint.unwrap_or_default().to_string();

        if let Some(aid) = agent_id.filter(|s| !s.is_empty()) {
            let agt = self.auth.assign_admin(aid, &canonical)?;
            target_hostname = agt.hostname;
        }

        if let Ok(mut scans) = self.scans.write() {
            if let Some(sid) = scan_id.filter(|s| !s.is_empty()) {
                if let Some(scan) = scans.get_mut(sid) {
                    scan.meta.assigned_admin = canonical.clone();
                    if target_hostname.is_empty() {
                        target_hostname = scan.hostname.clone();
                    }
                    self.records
                        .save_admin_assignment(scan)
                        .map_err(|e| e.to_string())?;
                }
            }
            if !target_hostname.is_empty() {
                for scan in scans.values_mut() {
                    if scan.hostname == target_hostname {
                        scan.meta.assigned_admin = canonical.clone();
                        self.records
                            .save_admin_assignment(scan)
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
        }

        if agent_id.is_none() && !target_hostname.is_empty() {
            for agt in self.auth.list_agents() {
                if agt.hostname == target_hostname {
                    let _ = self.auth.assign_admin(&agt.agent_id, &canonical);
                }
            }
        }

        if !target_hostname.is_empty() {
            let _ = self.admins.assign_host(&target_hostname, &canonical);
        }
        Ok(canonical)
    }

    fn find_scan_for_job(&self, job: &PackageJob) -> Option<HostScan> {
        let scans = self.scans.read().ok()?;
        if !job.scan_id.is_empty() {
            if let Some(s) = scans.get(&job.scan_id) {
                return Some(s.clone());
            }
        }
        scans
            .values()
            .find(|s| s.hostname == job.hostname || s.scan_id == job.hostname)
            .cloned()
    }

    fn build_bundle_for_job(&self, job_id: &str) -> Result<(PackageJob, Vec<u8>, usize), String> {
        let job = self
            .jobs
            .get(job_id)?
            .ok_or_else(|| format!("job not found: {}", job_id))?;
        let scan = self.find_scan_for_job(&job).ok_or_else(|| {
            format!(
                "host scan not found for job {} ({})",
                job.job_id, job.hostname
            )
        })?;

        let settings = self.repo_config.read().unwrap().settings.clone();
        let mirror_root = self.stream_gateway.mirror_root();
        let plan = self.repocache.plan_host_bundle_with_mirror(
            &scan,
            &job.packages,
            true,
            &settings,
            Some(mirror_root),
        )?;
        let rpm_count = plan.resolved_items.len();
        let bytes = build_tar_gz_from_plan(&plan)?;
        Ok((job, bytes, rpm_count))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the existing control-plane call contract"
    )]
    fn process_job_report(
        &self,
        actor: &str,
        job_id: &str,
        status: &str,
        exit_code: i32,
        result_log: &str,
        mut verification: Option<PatchVerificationReport>,
        pending_services: Vec<String>,
    ) -> Result<(PackageJob, Option<RolloutCampaign>), String> {
        if let Some(ref mut ver) = verification {
            if ver.post_vuln_count < 0 {
                if let Some(existing_job) = self.jobs.get(job_id)? {
                    if let Some(scan) = self.find_scan_for_job(&existing_job) {
                        let summary = self.matcher.read().unwrap().analyze(&scan);
                        ver.post_vuln_count = summary.vulnerable_packages as i32;
                    }
                }
            }
        }

        let job = self.jobs.report_result_ext(
            job_id,
            status,
            exit_code,
            result_log,
            verification.clone(),
        )?;

        if let Some(ref ver) = job.verification {
            let _ = self.auth.update_system_state(
                if !job.agent_id.is_empty() {
                    &job.agent_id
                } else {
                    &job.hostname
                },
                ver.is_root,
                ver.reboot_required,
                pending_services,
            );
        }

        self.audit.record(
            actor,
            &format!("job.{}.{}", job.action, status),
            &job.hostname,
            status,
            &format!(
                "job_id={}, exit_code={}, pkgs={:?}, rpmdb_verified={}, post_vuln={}",
                job.job_id,
                exit_code,
                job.packages,
                job.verification
                    .as_ref()
                    .map(|v| v.rpmdb_verified)
                    .unwrap_or(false),
                job.verification
                    .as_ref()
                    .map(|v| v.post_vuln_count)
                    .unwrap_or(-1)
            ),
        );

        let mut updated_campaign = None;
        if let Some((camp, auto_dispatched)) = self.rollouts.on_job_reported(&self.jobs, &job)? {
            self.audit.record(
                "rollout-engine",
                &format!("campaign.state.{}", camp.status),
                &camp.campaign_id,
                "ok",
                &format!(
                    "wave={}/{}, auto_dispatched={}",
                    camp.current_wave,
                    camp.total_waves,
                    auto_dispatched.len()
                ),
            );
            updated_campaign = Some(camp);
        }

        Ok((job, updated_campaign))
    }

    fn simulate_agent_execution(
        &self,
        actor: &str,
        job_id: &str,
        simulate_root: bool,
    ) -> Result<(PackageJob, Option<RolloutCampaign>), String> {
        let job = self
            .jobs
            .get(job_id)?
            .ok_or_else(|| format!("job not found: {}", job_id))?;

        let baseline = self.find_scan_for_job(&job);
        let bundle_bytes = if job.action == "upgrade" {
            let (_, b, _) = self.build_bundle_for_job(job_id)?;
            Some(b)
        } else {
            None
        };

        let cfg = ExecutionConfig {
            simulate_root,
            rpmdb_path: None,
            proc_root: PathBuf::from("/nonexistent-sim-proc"),
        };

        let mut outcome = execute_patch_job(&job, bundle_bytes.as_deref(), baseline.as_ref(), &cfg);

        if let Some(mut new_scan) = outcome.updated_scan.take() {
            if !job.scan_id.is_empty() {
                new_scan.scan_id = job.scan_id.clone();
            }
            let summary = self
                .store_scan(new_scan, None, None)
                .map_err(|(_, msg)| msg.to_owned())?;
            outcome.verification.post_vuln_count = summary.vulnerable_packages as i32;
        }

        self.process_job_report(
            actor,
            job_id,
            &outcome.status,
            outcome.exit_code,
            &outcome.log,
            Some(outcome.verification),
            outcome.pending_services,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_rollout_from_scans(
        &self,
        actor: &str,
        name: &str,
        scan_ids: &[String],
        packages: Vec<String>,
        restart_policy: &str,
        dry_run: bool,
        auto_advance: bool,
        bulk_wave_size: usize,
    ) -> Result<(RolloutCampaign, Vec<PackageJob>), String> {
        let scans = self.scans.read().map_err(|_| "lock poisoned".to_string())?;
        let agents = self.auth.list_agents();

        let mut target_tuples: Vec<(String, String, String)> = Vec::new();
        if scan_ids.is_empty() {
            let matcher = self.matcher.read().unwrap();
            for scan in scans.values() {
                let sum = matcher.analyze(scan);
                let has_pkg = sum
                    .findings
                    .iter()
                    .any(|f| packages.contains(&f.package_name));
                if has_pkg {
                    let agt_id = agents
                        .iter()
                        .find(|a| !a.revoked && a.hostname == scan.hostname)
                        .map(|a| a.agent_id.clone())
                        .unwrap_or_else(|| scan.hostname.clone());
                    target_tuples.push((scan.scan_id.clone(), agt_id, scan.hostname.clone()));
                }
            }
        } else {
            for sid in scan_ids {
                if let Some(scan) = scans
                    .get(sid)
                    .or_else(|| scans.values().find(|s| &s.hostname == sid))
                {
                    let agt_id = agents
                        .iter()
                        .find(|a| !a.revoked && a.hostname == scan.hostname)
                        .map(|a| a.agent_id.clone())
                        .unwrap_or_else(|| scan.hostname.clone());
                    target_tuples.push((scan.scan_id.clone(), agt_id, scan.hostname.clone()));
                }
            }
        }
        drop(scans);

        let (camp, wave0_jobs) = self.rollouts.create_campaign(
            &self.jobs,
            name,
            target_tuples,
            packages.clone(),
            restart_policy,
            dry_run,
            auto_advance,
            bulk_wave_size,
            actor,
        )?;

        self.audit.record(
            actor,
            "campaign.create",
            &camp.campaign_id,
            "ok",
            &format!(
                "name={}, targets={}, total_waves={}, canary_host={}, pkgs={:?}",
                camp.name,
                camp.targets.len(),
                camp.total_waves,
                camp.targets
                    .first()
                    .map(|t| t.hostname.as_str())
                    .unwrap_or("-"),
                packages
            ),
        );
        Ok((camp, wave0_jobs))
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut addr = "127.0.0.1:8080".to_string();
    let mut secdb_path = "data/sec-db/rhel9-sec-db.json".to_string();
    let mut repo_dir = "data/repos".to_string();
    let mut mirror_root_env = env::var("RHEL_MIRROR_ROOT").unwrap_or_default();
    let mut deployment_mode = env::var("EL_MANAGER_MODE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "external" | "internal" | "combined"))
        .unwrap_or_else(|| "combined".to_string());
    let mut tls_cert_path = env::var_os("EL_MANAGER_TLS_CERT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut tls_key_path = env::var_os("EL_MANAGER_TLS_KEY")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut repo_config_path =
        env::var("RHEL_REPO_CONFIG").unwrap_or_else(|_| "data/config/repos.json".to_string());
    let mut updater_config_path =
        env::var("RHEL_UPDATER_CONFIG").unwrap_or_else(|_| DEFAULT_UPDATER_CONFIG_PATH.to_string());
    let mut repocache_dir = "data/repocache".to_string();
    let mut scan_dir = "data/uploads".to_string();
    let mut state_db_path =
        env::var("RHEL_STATE_DB").unwrap_or_else(|_| "data/state/control-web.sqlite".to_string());
    let mut agent_bin_dir = env::var_os("RHEL_AGENT_BIN_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut audit_path = "data/audit/audit.jsonl".to_string();
    let mut seed_sample = String::new();
    let mut seed_dir = "data/samples".to_string();
    let mut reload_token = env::var("RHEL_RELOAD_TOKEN").unwrap_or_default();

    // Lifecycle & Native Non-Root Daemon options
    let mut pid_file = env::var("RHEL_PID_FILE").unwrap_or_else(|_| DEFAULT_PID_FILE.to_string());
    let mut log_file = env::var("RHEL_LOG_FILE").unwrap_or_else(|_| DEFAULT_LOG_FILE.to_string());
    let mut run_user = env::var("RHEL_RUN_USER").unwrap_or_default();
    let mut allow_root = env::var("RHEL_ALLOW_ROOT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut stop_timeout_ms = DEFAULT_STOP_TIMEOUT_MS;
    let mut replace_existing = true;
    let mut cli_stop = false;
    let mut cli_status = false;
    let mut daemon_mode = false;

    // Self-Update options (GitHub Release / Intranet Mirror / Skip)
    let mut skip_update_check = env::var("RHEL_SKIP_UPDATE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut cli_check_update = false;
    let mut cli_self_update = false;
    let mut cli_auto_update = false;
    let mut cli_rollback_update = false;
    let mut cli_update_mode = String::new();
    let mut cli_update_url = String::new();
    let mut cli_github_repo = String::new();

    // Direct CLI external repo query/sync/probe flags
    let mut cli_repo_probe = String::new();
    let mut cli_repo_sync = String::new();
    let mut cli_repo_query = String::new();
    let mut cli_repo_filter = String::new();
    let mut web_user = env::var("RHEL_WEB_USER").unwrap_or_default();
    let mut web_password = env::var("RHEL_WEB_PASSWORD").unwrap_or_default();
    let mut secdb_signing_key = env::var_os("RHEL_SECDB_SIGNING_KEY")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("rhel-sec-server {}", CURRENT_SERVER_VERSION);
                return;
            }
            "--addr" | "-addr" if i + 1 < args.len() => {
                addr = normalize_addr(&args[i + 1]);
                i += 2;
            }
            "--secdb" | "-secdb" if i + 1 < args.len() => {
                secdb_path = args[i + 1].clone();
                i += 2;
            }
            "--repos" | "-repos" if i + 1 < args.len() => {
                repo_dir = args[i + 1].clone();
                i += 2;
            }
            "--mirror-root" if i + 1 < args.len() => {
                mirror_root_env = args[i + 1].clone();
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                let m = args[i + 1].trim().to_ascii_lowercase();
                if matches!(m.as_str(), "external" | "internal" | "combined") {
                    deployment_mode = m;
                } else {
                    eprintln!("[server] invalid --mode '{m}' (expected external|internal|combined)");
                    std::process::exit(2);
                }
                i += 2;
            }
            "--tls-cert" if i + 1 < args.len() => {
                tls_cert_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--tls-key" if i + 1 < args.len() => {
                tls_key_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--repo-config" if i + 1 < args.len() => {
                repo_config_path = args[i + 1].clone();
                i += 2;
            }
            "--update-config" if i + 1 < args.len() => {
                updater_config_path = args[i + 1].clone();
                i += 2;
            }
            "--repocache" if i + 1 < args.len() => {
                repocache_dir = args[i + 1].clone();
                i += 2;
            }
            "--scans" | "-scans" if i + 1 < args.len() => {
                scan_dir = args[i + 1].clone();
                i += 2;
            }
            "--state-db" if i + 1 < args.len() => {
                state_db_path = args[i + 1].clone();
                i += 2;
            }
            "--agent-bin-dir" if i + 1 < args.len() => {
                agent_bin_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--audit" if i + 1 < args.len() => {
                audit_path = args[i + 1].clone();
                i += 2;
            }
            "--seed-sample" | "-seed-sample" if i + 1 < args.len() => {
                seed_sample = args[i + 1].clone();
                i += 2;
            }
            "--seed-dir" if i + 1 < args.len() => {
                seed_dir = args[i + 1].clone();
                i += 2;
            }
            "--reload-token" if i + 1 < args.len() => {
                reload_token = args[i + 1].clone();
                i += 2;
            }
            "--pid-file" if i + 1 < args.len() => {
                pid_file = args[i + 1].clone();
                i += 2;
            }
            "--log-file" if i + 1 < args.len() => {
                log_file = args[i + 1].clone();
                i += 2;
            }
            "--run-user" if i + 1 < args.len() => {
                run_user = args[i + 1].clone();
                i += 2;
            }
            "--allow-root" => {
                allow_root = true;
                i += 1;
            }
            "--stop-timeout-ms" if i + 1 < args.len() => {
                stop_timeout_ms = args[i + 1].parse().unwrap_or(DEFAULT_STOP_TIMEOUT_MS);
                i += 2;
            }
            "--replace" => {
                replace_existing = true;
                i += 1;
            }
            "--no-replace" | "--strict-bind" => {
                replace_existing = false;
                i += 1;
            }
            "--stop" => {
                cli_stop = true;
                i += 1;
            }
            "--status" => {
                cli_status = true;
                i += 1;
            }
            "--daemon" | "--background" | "--restart" => {
                daemon_mode = true;
                replace_existing = true;
                i += 1;
            }
            "--skip-update-check" => {
                skip_update_check = true;
                i += 1;
            }
            "--check-update" => {
                cli_check_update = true;
                i += 1;
            }
            "--self-update" => {
                cli_self_update = true;
                i += 1;
            }
            "--auto-update" => {
                cli_auto_update = true;
                i += 1;
            }
            "--rollback-update" => {
                cli_rollback_update = true;
                i += 1;
            }
            "--update-mode" if i + 1 < args.len() => {
                cli_update_mode = args[i + 1].clone();
                i += 2;
            }
            "--update-url" if i + 1 < args.len() => {
                cli_update_url = args[i + 1].clone();
                i += 2;
            }
            "--github-repo" if i + 1 < args.len() => {
                cli_github_repo = args[i + 1].clone();
                i += 2;
            }
            "--repo-probe" if i + 1 < args.len() => {
                cli_repo_probe = args[i + 1].clone();
                i += 2;
            }
            "--repo-sync" if i + 1 < args.len() => {
                cli_repo_sync = args[i + 1].clone();
                i += 2;
            }
            "--repo-query" if i + 1 < args.len() => {
                cli_repo_query = args[i + 1].clone();
                i += 2;
            }
            "--repo-id" if i + 1 < args.len() => {
                cli_repo_filter = args[i + 1].clone();
                i += 2;
            }
            "--secdb-signing-key" if i + 1 < args.len() => {
                secdb_signing_key = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--web-user" if i + 1 < args.len() => {
                web_user = args[i + 1].clone();
                i += 2;
            }
            "--web-password" if i + 1 < args.len() => {
                web_password = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let pid_path = PathBuf::from(&pid_file);
    let log_path = PathBuf::from(&log_file);

    // 1. `--status`: non-mutating inspection of active server PID, UID (non-root), and detached TTY
    if cli_status {
        match detect_existing_server(&pid_path, &addr) {
            Ok(Some(srv)) => {
                println!("{}", srv.to_json().to_json_pretty());
                return;
            }
            Ok(None) => {
                let out = obj(vec![
                    ("running", JsonValue::Bool(false)),
                    ("addr", JsonValue::String(addr)),
                    ("pid_file", JsonValue::String(pid_file)),
                ]);
                println!("{}", out.to_json_pretty());
                std::process::exit(1);
            }
            Err(conflict) => {
                let out = obj(vec![
                    ("running", JsonValue::Bool(false)),
                    ("port_conflict", JsonValue::String(conflict.message())),
                ]);
                println!("{}", out.to_json_pretty());
                std::process::exit(2);
            }
        }
    }

    // 2. `--stop`: safely detect verified `rhel-sec-server` and send graceful SIGTERM
    if cli_stop {
        match detect_existing_server(&pid_path, &addr) {
            Ok(Some(srv)) => match stop_server_process(srv.pid, Some(&pid_path), stop_timeout_ms) {
                Ok(outcome) => {
                    let audit = AuditLog::open(&audit_path);
                    audit.record(
                        "cli",
                        "server.stop",
                        &srv.addr,
                        "ok",
                        &format!(
                            "pid={}, signal={}, elapsed_ms={}, source={}",
                            outcome.pid, outcome.signal_used, outcome.elapsed_ms, srv.source
                        ),
                    );
                    println!("{}", outcome.to_json().to_json_pretty());
                    return;
                }
                Err(e) => {
                    eprintln!("[lifecycle] stop failed: {}", e);
                    std::process::exit(1);
                }
            },
            Ok(None) => {
                println!(
                    "{}",
                    obj(vec![
                        ("status", JsonValue::String("already_stopped".to_string())),
                        ("pid_file", JsonValue::String(pid_file)),
                    ])
                    .to_json_pretty()
                );
                return;
            }
            Err(conflict) => {
                eprintln!("[lifecycle] {}", conflict.message());
                std::process::exit(1);
            }
        }
    }

    // Load `updater.json` and apply any CLI overrides
    let mut updater_cfg =
        UpdaterConfig::load_or_init(Path::new(&updater_config_path)).unwrap_or_default();
    if !cli_update_mode.is_empty() {
        updater_cfg.mode = cli_update_mode.to_ascii_lowercase();
    }
    if !cli_update_url.is_empty() {
        updater_cfg.internal_manifest_url = cli_update_url.clone();
        if cli_update_mode.is_empty() {
            updater_cfg.mode = "internal".to_string();
        }
    }
    if !cli_github_repo.is_empty() {
        updater_cfg.github_repo = cli_github_repo.clone();
    }

    // 3. One-shot `--rollback-update`
    if cli_rollback_update {
        let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("rhel-sec-server"));
        match rollback_binary(&exe) {
            Ok(res) => {
                let audit = AuditLog::open(&audit_path);
                audit.record(
                    "cli",
                    "system.update.rollback",
                    &exe.to_string_lossy(),
                    "ok",
                    "restored from .prev backup",
                );
                println!("{}", res.to_json_pretty());
                return;
            }
            Err(e) => {
                eprintln!("[updater] rollback failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    // 4. One-shot `--check-update` or `--self-update`
    if cli_check_update || cli_self_update {
        let chk = match check_for_updates(&updater_cfg, CURRENT_SERVER_VERSION, skip_update_check) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[updater] update check failed: {}", e);
                std::process::exit(1);
            }
        };
        if cli_check_update && !cli_self_update {
            println!("{}", chk.to_json().to_json_pretty());
            return;
        }

        if !chk.update_available {
            println!(
                "{}",
                obj(vec![
                    ("status", JsonValue::String("up_to_date".to_string())),
                    (
                        "current_version",
                        JsonValue::String(chk.current_version.clone()),
                    ),
                    (
                        "latest_version",
                        JsonValue::String(chk.latest_version.clone()),
                    ),
                ])
                .to_json_pretty()
            );
            return;
        }

        let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("rhel-sec-server"));
        match apply_update_to_binary(&updater_cfg, &chk, &exe) {
            Ok(applied) => {
                let audit = AuditLog::open(&audit_path);
                audit.record(
                    "cli",
                    "system.update.apply",
                    &applied.new_version,
                    "ok",
                    &format!(
                        "from={} to={} sha256={} path={}",
                        applied.previous_version,
                        applied.new_version,
                        &applied.sha256[..16.min(applied.sha256.len())],
                        applied.binary_path
                    ),
                );
                // If an active server is currently running (or `--restart` was passed), seamlessly
                // stop the old server and launch the newly upgraded binary as a non-root detached daemon!
                let was_running =
                    detect_existing_server(&pid_path, &addr)
                        .ok()
                        .flatten()
                        .map(|srv| {
                            let _ = stop_server_process(srv.pid, Some(&pid_path), stop_timeout_ms);
                            srv.pid
                        });

                let mut out_fields = vec![("update", applied.to_json())];
                if was_running.is_some() || daemon_mode {
                    let writable = [
                        Path::new(&repocache_dir),
                        Path::new(&scan_dir),
                        Path::new(&audit_path)
                            .parent()
                            .unwrap_or_else(|| Path::new(".")),
                    ];
                    match spawn_background_daemon(
                        Some(&exe),
                        &args,
                        &pid_path,
                        &log_path,
                        &run_user,
                        allow_root,
                        &writable,
                    ) {
                        Ok((rec, uid, _)) => {
                            out_fields.push((
                                "restarted_daemon",
                                obj(vec![
                                    ("pid", JsonValue::Number(rec.pid as f64)),
                                    ("uid", JsonValue::Number(uid as f64)),
                                    (
                                        "replaced_pid",
                                        was_running
                                            .map(|p| JsonValue::Number(p as f64))
                                            .unwrap_or(JsonValue::Null),
                                    ),
                                ]),
                            ));
                        }
                        Err(e) => {
                            eprintln!("[updater] binary updated, but daemon restart failed: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                println!("{}", obj(out_fields).to_json_pretty());
                return;
            }
            Err(e) => {
                eprintln!("[updater] self-update apply failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    let repo_cfg =
        RepoServerConfig::load_or_init(Path::new(&repo_config_path), Some(Path::new(&repo_dir)))
            .unwrap_or_else(|e| {
                eprintln!(
                    "[server] warning: repo config load failed ({}), using defaults",
                    e
                );
                RepoServerConfig::default_with_local_and_presets(Some(Path::new(&repo_dir)))
            });

    // 5. Execute one-shot CLI repo probe / sync / query without disturbing any running HTTP server
    if !cli_repo_probe.is_empty() || !cli_repo_sync.is_empty() || !cli_repo_query.is_empty() {
        let repocache = RepoCacheStore::open(&repocache_dir).unwrap_or_else(|e| {
            eprintln!("[server] failed to open repocache {}: {}", repocache_dir, e);
            std::process::exit(1);
        });
        if !cli_repo_probe.is_empty() {
            let raw_url = repo_cfg
                .repositories
                .iter()
                .find(|r| r.repo_id == cli_repo_probe)
                .map(|r| r.source_url.clone())
                .unwrap_or_else(|| cli_repo_probe.clone());
            let resolved = repo_cfg.resolve_url(&raw_url);
            match repocache.probe(&resolved, &repo_cfg.settings) {
                Ok(res) => println!("{}", res.to_json_pretty()),
                Err(e) => {
                    eprintln!("[repo-probe] failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        if !cli_repo_sync.is_empty() {
            let filter_ids: Vec<String> = if cli_repo_sync == "all" {
                Vec::new()
            } else {
                cli_repo_sync
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            };
            let specs = repo_cfg.to_sync_specs(filter_ids.is_empty(), &filter_ids);
            match repocache.sync_sources_with_settings(&specs, &repo_cfg.settings, false) {
                Ok(res) => println!("{}", res.to_json_pretty()),
                Err(e) => {
                    eprintln!("[repo-sync] failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        if !cli_repo_query.is_empty() {
            let rf = if cli_repo_filter.is_empty() {
                None
            } else {
                Some(cli_repo_filter.as_str())
            };
            match repocache.search_packages(&cli_repo_query, rf, None, 25) {
                Ok(res) => println!("{}", res.to_json_pretty()),
                Err(e) => {
                    eprintln!("[repo-query] failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        return;
    }

    // 6. Optional Startup Auto-Update Check (skipped if `--skip-update-check` / `RHEL_SKIP_UPDATE=1` or `mode == "disabled"`)
    let mut initial_update_check: Option<UpdateCheckResult> = None;
    if !skip_update_check && (updater_cfg.check_on_startup || cli_auto_update) {
        match check_for_updates(&updater_cfg, CURRENT_SERVER_VERSION, false) {
            Ok(chk) => {
                if chk.update_available {
                    println!(
                        "[updater] new release available: {} -> {} (mode={})",
                        chk.current_version, chk.latest_version, chk.mode
                    );
                }
                initial_update_check = Some(chk);
            }
            Err(e) => {
                eprintln!(
                    "[updater] warning: startup release check unreachable ({}), continuing boot",
                    e
                );
            }
        }
    }

    let limits = http_limits::Limits::from_env().unwrap_or_else(|e| {
        eprintln!("[server] {e}");
        std::process::exit(1)
    });

    // 7. Detect & gracefully stop any existing `rhel-sec-server` instance BEFORE opening SQLite WAL or binding port!
    let mut replaced_info: Option<(u32, String, u64, String)> = None;
    match detect_existing_server(&pid_path, &addr) {
        Ok(Some(existing)) => {
            if !replace_existing {
                eprintln!(
                    "[lifecycle] existing rhel-sec-server is already running (pid={}, uid={}, addr={}, source={}). Pass --replace (default) or run --stop first.",
                    existing.pid, existing.uid, existing.addr, existing.source
                );
                std::process::exit(1);
            }
            println!(
                "[lifecycle] detected existing rhel-sec-server (pid={}, uid={}, source={}, addr={}) -> stopping gracefully...",
                existing.pid, existing.uid, existing.source, existing.addr
            );
            match stop_server_process(existing.pid, Some(&pid_path), stop_timeout_ms) {
                Ok(stopped) => {
                    println!(
                        "[lifecycle] stopped previous server pid={} via {} in {}ms",
                        stopped.pid, stopped.signal_used, stopped.elapsed_ms
                    );
                    replaced_info = Some((
                        stopped.pid,
                        stopped.signal_used,
                        stopped.elapsed_ms,
                        existing.source,
                    ));
                }
                Err(e) => {
                    eprintln!("[lifecycle] failed to stop existing server: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Ok(None) => {}
        Err(conflict) => {
            eprintln!("[lifecycle] {}", conflict.message());
            std::process::exit(1);
        }
    }

    let audit_dir = Path::new(&audit_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let state_db_dir = Path::new(&state_db_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let writable_dirs = [
        Path::new(&repocache_dir),
        Path::new(&scan_dir),
        state_db_dir,
        audit_dir,
        pid_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    ];

    // 8. If `--daemon` / `--restart` was requested: spawn native `setsid` + `SIGHUP`-immune + **non-root** worker!
    if daemon_mode {
        if let Some((old_pid, ref sig, elapsed, ref src)) = replaced_info {
            let audit = AuditLog::open(&audit_path);
            audit.record(
                "cli",
                "server.replace",
                &addr,
                "ok",
                &format!(
                    "replaced_pid={}, signal={}, elapsed_ms={}, source={}",
                    old_pid, sig, elapsed, src
                ),
            );
        }
        match spawn_background_daemon(
            None,
            &args,
            &pid_path,
            &log_path,
            &run_user,
            allow_root,
            &writable_dirs,
        ) {
            Ok((rec, eff_uid, user_label)) => {
                println!(
                    "{}",
                    obj(vec![
                        (
                            "status",
                            JsonValue::String("started_detached_daemon".to_string()),
                        ),
                        (
                            "version",
                            JsonValue::String(CURRENT_SERVER_VERSION.to_string()),
                        ),
                        ("pid", JsonValue::Number(rec.pid as f64)),
                        ("uid", JsonValue::Number(eff_uid as f64)),
                        ("is_non_root", JsonValue::Bool(eff_uid != 0)),
                        ("run_user", JsonValue::String(user_label)),
                        ("session_detached", JsonValue::Bool(true)),
                        ("addr", JsonValue::String(addr)),
                        ("pid_file", JsonValue::String(pid_file)),
                        ("log_file", JsonValue::String(log_file)),
                        (
                            "replaced_pid",
                            replaced_info
                                .map(|(p, _, _, _)| JsonValue::Number(p as f64))
                                .unwrap_or(JsonValue::Null),
                        ),
                    ])
                    .to_json_pretty()
                );
                return;
            }
            Err(e) => {
                eprintln!("[lifecycle] daemon start failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    // 9. Enforce non-root execution & SIGHUP immunity in the active server process!
    let privilege = enforce_non_root_in_current_process(&run_user, allow_root, &writable_dirs)
        .unwrap_or_else(|e| {
            eprintln!("[security] {}", e);
            std::process::exit(1);
        });

    let repocache = RepoCacheStore::open(&repocache_dir).unwrap_or_else(|e| {
        eprintln!("[server] failed to open repocache {}: {}", repocache_dir, e);
        std::process::exit(1);
    });

    let trust_dir = match env::var_os("RHEL_TRUST_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => Some(PathBuf::from(dir)),
        None => env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".config/rhel-manager/trust"))
            .filter(|dir| dir.join("root.pub").is_file() && dir.join("policy.json").is_file()),
    };
    if secdb_signing_key.is_none() {
        secdb_signing_key = trust_dir
            .as_deref()
            .and_then(|dir| dir.parent())
            .map(|parent| parent.join("signing.seed"))
            .filter(|path| {
                rhel_trust_store::protected_file(path, 32, true)
                    .map(|b| b.len() == 32)
                    .unwrap_or(false)
            });
    }
    let verifier = trust_dir
        .as_deref()
        .map(rhel_trust_store::LocalPolicy::open)
        .transpose()
        .unwrap_or_else(|e| {
            eprintln!("cannot load configured signing policy: {e}");
            std::process::exit(1)
        });
    let (active_path, secdb_sha) =
        secdb_import::restore(Path::new(&scan_dir), Path::new(&secdb_path)).unwrap_or_else(|e| {
            eprintln!("cannot restore active security database: {e}");
            std::process::exit(1)
        });
    let mut matcher = Matcher::load_active(
        &active_path,
        &Path::new(&scan_dir).join("secdb-cache"),
        &secdb_sha,
    )
    .unwrap_or_else(|e| {
        eprintln!("[server] failed to load sec-db: {e}");
        std::process::exit(1);
    });
    let effective_intel_root = if !mirror_root_env.trim().is_empty() {
        PathBuf::from(mirror_root_env.trim())
    } else {
        PathBuf::from(stream_delivery::DEFAULT_MIRROR_ROOT)
    };
    let kev_env = env::var_os("RHEL_KEV_PATH")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let epss_env = env::var_os("RHEL_EPSS_PATH")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let intel = if kev_env.is_some() || epss_env.is_some() {
        load_threat_intel(kev_env.as_deref(), epss_env.as_deref())
    } else if effective_intel_root.join("security-feeds").is_dir() {
        ThreatIntelOverlay::from_mirror_root(&effective_intel_root)
    } else {
        ThreatIntelOverlay::default()
    };
    let (kev_loaded, epss_loaded) = (intel.kev.len(), intel.epss.len());
    matcher.set_threat_intel(intel);
    if kev_loaded > 0 || epss_loaded > 0 {
        println!(
            "[server] loaded ThreatIntel overlay (kev={}, epss={}, mirror_root={})",
            kev_loaded,
            epss_loaded,
            effective_intel_root.display()
        );
    }
    println!(
        "[server] v{} (uid={}, non_root={}, detached={}) loaded Sec-DB {} [{}] ({} entries, sha256={}...)",
        CURRENT_SERVER_VERSION,
        privilege.euid,
        privilege.is_non_root,
        privilege.session_detached,
        matcher.version,
        matcher.backend_kind,
        matcher.advisory_count,
        &secdb_sha[..secdb_sha.len().min(12)]
    );

    let records = scan_storage::ScanStorage::open(Path::new(&scan_dir)).unwrap_or_else(|e| {
        eprintln!("cannot open scan records: {e}");
        std::process::exit(1)
    });
    let mut scans = BTreeMap::new();
    load_scans_from_dir(&scan_dir, &mut scans);
    records.load(&mut scans);

    if scans.is_empty() {
        if !seed_sample.is_empty() {
            load_single_scan(&seed_sample, &mut scans);
        } else {
            load_scans_from_dir(&seed_dir, &mut scans);
        }
    }

    let maintenance = Credentials::new(
        &reload_token,
        &env::var("RHEL_SUPER_ADMIN_TOKEN").unwrap_or_default(),
        &env::var("RHEL_SUPER_ADMIN_USER").unwrap_or_default(),
    );
    let web_auth = web_auth::WebAuth::new(&web_user, &web_password);
    let control_bundle = ControlWebBundle::open(&state_db_path).unwrap_or_else(|e| {
        eprintln!(
            "[server] failed to open control-web sqlite {}: {}",
            state_db_path, e
        );
        std::process::exit(1);
    });
    let admins = control_bundle.admins;
    let auth = control_bundle.auth;
    let snapshots = control_bundle.snapshots;
    let node_ops = control_bundle.node_ops;
    let vuln_review = control_bundle.vuln_review;
    let host_meta = control_bundle.host_meta;
    let patch_policy = control_bundle.patch_policy;
    let state_dir = Path::new(&state_db_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data/state"));
    let node_ops_signer =
        stream_delivery::NodeOpsSigner::load_or_create(&state_dir.join("node-ops-signing.key"))
            .unwrap_or_else(|e| {
                eprintln!("[server] failed to initialize node-ops signing key: {e}");
                std::process::exit(1);
            });
    if let Some(username) = maintenance.active_super_admin_user() {
        let _ = admins.create_admin(username, username, "", "super_admin");
    }
    if let Some(username) = web_auth.configured_username() {
        if admins.find_active_admin(username).is_none() {
            let _ = admins.create_admin(username, username, "", "super_admin");
        }
    }
    for s in scans.values_mut() {
        if !s.meta.assigned_admin.is_empty() && admins.get_assigned_admin(&s.hostname).is_empty() {
            let _ = admins.assign_host(&s.hostname, &s.meta.assigned_admin);
        }
        if s.meta.target_type == "host" && !auth.has_agent_for_hostname(&s.hostname) {
            let _ = auth.register_host_direct(
                &s.hostname,
                &s.os_name,
                &s.os_version,
                &s.arch,
                s.meta.clone(),
                &s.meta.assigned_admin,
                true,
            );
        }
    }

    let audit = AuditLog::open(&audit_path);
    if let Some((old_pid, ref sig, elapsed, ref src)) = replaced_info {
        audit.record(
            "system",
            "server.replace",
            &addr,
            "ok",
            &format!(
                "replaced_pid={}, signal={}, elapsed_ms={}, source={}, new_pid={}",
                old_pid,
                sig,
                elapsed,
                src,
                std::process::id()
            ),
        );
    }

    let secdb_builder_bin = secdb_jobs::resolve_builder_bin();
    let secdb_job_dir = env::var_os("RHEL_SECDB_JOB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data/secdb-jobs"));

    let mirror_root =
        (!mirror_root_env.trim().is_empty()).then(|| PathBuf::from(mirror_root_env.trim()));
    let stream_gateway =
        stream_delivery::StreamGateway::from_env(state_dir, mirror_root.as_deref()).unwrap_or_else(
            |e| {
                eprintln!("[server] failed to initialize stream gateway: {e}");
                std::process::exit(1);
            },
        );
    let trust_pki = trust_pki::TrustPki::load_or_create(
        state_dir,
        &state_dir.join("node-ops-signing.key"),
        stream_gateway.mirror_root(),
    )
    .unwrap_or_else(|e| {
        eprintln!("[server] failed to initialize trust PKI: {e}");
        std::process::exit(1);
    });
    let allowed_mirror_roots: Vec<PathBuf> = match env::var("RHEL_ALLOWED_MIRROR_ROOTS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .split(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect(),
        _ => vec![
            PathBuf::from(&repo_dir),
            PathBuf::from("/mnt/smb_storage/rhel-mirror"),
        ],
    };

    let tls_config = match (tls_cert_path.as_deref(), tls_key_path.as_deref()) {
        (Some(cert), Some(key)) => match tls_proxy::load_tls_server_config(cert, key) {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                eprintln!("[server] TLS configuration error: {e}");
                std::process::exit(1);
            }
        },
        (Some(_), None) | (None, Some(_)) => {
            eprintln!("[server] both --tls-cert and --tls-key must be specified together");
            std::process::exit(1);
        }
        (None, None) => None,
    };
    let tls_enabled = tls_config.is_some();

    let state = Arc::new(AppState {
        limits,
        scans: RwLock::new(scans),
        matcher: RwLock::new(matcher),
        secdb_import_dir: env::var_os("RHEL_SECDB_IMPORT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| secdb_import::parent_dir(Path::new(&secdb_path)).to_owned()),
        secdb_source: PathBuf::from(&secdb_path),
        secdb_path: RwLock::new(active_path.to_string_lossy().into_owned()),
        secdb_sha256: RwLock::new(secdb_sha),
        repo_dir: RwLock::new(repo_dir),
        mirror_root,
        allowed_mirror_roots,
        repo_config: RwLock::new(repo_cfg),
        repo_config_path: PathBuf::from(&repo_config_path),
        updater_config: RwLock::new(updater_cfg),
        updater_config_path: PathBuf::from(&updater_config_path),
        last_update_check: RwLock::new(initial_update_check),
        repocache,
        maintenance,
        web_auth,
        trust_dir,
        secdb_signing_key,
        secdb_verifier: verifier.map(|p| Box::new(p) as Box<dyn SecDbVerifier>),
        admins,
        auth,
        snapshots,
        node_ops,
        vuln_review,
        host_meta,
        patch_policy,
        fleet_summary_cache: RwLock::new(HashMap::new()),
        node_ops_signer,
        trust_pki,
        stream_gateway,
        jobs: JobQueue::new(),
        secdb_jobs: SecDbJobRunner::new(secdb_builder_bin, secdb_job_dir),
        rollouts: RolloutManager::new(),
        audit,
        scan_dir: PathBuf::from(scan_dir),
        state_dir: state_dir.to_path_buf(),
        records,
        agent_bin_dir,
        addr: addr.clone(),
        deployment_mode,
        tls_enabled,
        pid_file: pid_path.clone(),
        log_file: log_path,
        privilege,
    });

    // Startup DB hygiene: purge snapshots & vuln cache belonging to removed agents and compact if needed.
    {
        let active_ids: Vec<String> = state
            .auth
            .list_agents()
            .into_iter()
            .map(|a| a.agent_id)
            .collect();
        match state.snapshots.purge_orphan_data(&active_ids) {
            Ok((del_snaps, del_caches, retired_paths)) => {
                if !retired_paths.is_empty() {
                    agent_snapshots::remove_retired_paths(&state.scan_dir, &retired_paths);
                }
                if del_snaps > 0 || del_caches > 0 {
                    eprintln!(
                        "[server] startup DB cleanup: purged {del_snaps} orphan/excess snapshots, {del_caches} vuln cache rows"
                    );
                }
                if del_snaps + del_caches >= 50 {
                    match state.snapshots.compact_database() {
                        Ok(()) => eprintln!("[server] SQLite WAL checkpoint & VACUUM completed"),
                        Err(e) => eprintln!("[server] SQLite compact warning: {e}"),
                    }
                }
            }
            Err(e) => eprintln!("[server] startup DB cleanup warning: {e}"),
        }
    }

    let public_listener = bind_with_retry(&addr, DEFAULT_BIND_RETRY_MS).unwrap_or_else(|e| {
        eprintln!("[server] {}", e);
        std::process::exit(1);
    });
    let listener = if let Some(tls_cfg) = tls_config {
        let internal_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| {
            eprintln!("[server] bind internal loopback for TLS proxy: {e}");
            std::process::exit(1);
        });
        let backend_addr = internal_listener.local_addr().unwrap_or_else(|e| {
            eprintln!("[server] loopback local_addr: {e}");
            std::process::exit(1);
        });
        tls_proxy::spawn_tls_front_proxy(
            public_listener,
            backend_addr,
            tls_cfg,
            state.limits.connections,
        );
        println!("[server] native HTTPS/TLS 1.2/1.3 enabled on https://{addr}");
        internal_listener
    } else {
        public_listener
    };
    let (pid_rec, _pid_guard) = write_pid_file(&pid_path, &addr, CURRENT_SERVER_VERSION)
        .unwrap_or_else(|e| {
            eprintln!(
                "[server] failed to write pid file {}: {}",
                pid_path.display(),
                e
            );
            std::process::exit(1);
        });

    let _ = state.reload_repos(None, None);
    {
        let rstats =
            state
                .repocache
                .catalog_stats()
                .unwrap_or(rhel_repocache::query::RepoCatalogStats {
                    enabled_repos: Vec::new(),
                    total_packages: 0,
                    capability_count: 0,
                    resolved_edges: 0,
                    missing_deps: 0,
                    module_streams_count: 0,
                    advisories_count: 0,
                    db_size_bytes: 0,
                });
        let m = state.matcher.read().unwrap();
        let sc = state.scans.read().map(|s| s.len()).unwrap_or(0);
        println!(
            "[server] SQLite repocache {:?} ({} pkgs, {} caps, {} edges, {} KB), config={}",
            rstats.enabled_repos,
            rstats.total_packages,
            rstats.capability_count,
            rstats.resolved_edges,
            rstats.db_size_bytes / 1024,
            repo_config_path
        );
        state.audit.record(
            "system",
            "server.start",
            &addr,
            "ok",
            &format!(
                "version={}, pid={}, uid={}, non_root={}, secdb={}({}), repos={:?}, sqlite_pkgs={}, targets={}",
                CURRENT_SERVER_VERSION,
                pid_rec.pid,
                pid_rec.uid,
                state.privilege.is_non_root,
                m.version,
                m.backend_kind,
                rstats.enabled_repos,
                rstats.total_packages,
                sc
            ),
        );
    }

    println!(
        "[server] listening on {} (pid={}, uid={}, pid_file={})",
        addr,
        pid_rec.pid,
        pid_rec.uid,
        pid_path.display()
    );

    patch_planner::spawn_mirror_watcher_if_enabled(Arc::clone(&state));

    static ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    for stream in listener.incoming().flatten() {
        let Some(slot) = http_limits::Slot::acquire(&ACTIVE, state.limits.connections) else {
            continue;
        };
        let st = Arc::clone(&state);
        let _ = thread::Builder::new().spawn(move || {
            let _slot = slot;
            handle_client(stream, st);
        });
    }
}

fn normalize_addr(a: &str) -> String {
    if a.starts_with(':') {
        format!("0.0.0.0{}", a)
    } else {
        a.to_string()
    }
}

fn load_single_scan(path: &str, scans: &mut BTreeMap<String, HostScan>) {
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(val) = json::parse(&raw) {
            if let Ok(mut sample) = HostScan::from_json(&val) {
                if sample.scan_id.is_empty() {
                    sample.scan_id = format!("{}-sample", sample.hostname);
                }
                scans.insert(sample.scan_id.clone(), sample);
            }
        }
    }
}

fn load_scans_from_dir(dir: &str, scans: &mut BTreeMap<String, HostScan>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        if !e.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        load_single_scan(&p.to_string_lossy(), scans);
    }
}

pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'+' {
            out.push(b' ');
            idx += 1;
        } else if bytes[idx] == b'%' && idx + 2 < bytes.len() {
            let hi = (bytes[idx + 1] as char).to_digit(16);
            let lo = (bytes[idx + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                idx += 3;
                continue;
            }
            out.push(bytes[idx]);
            idx += 1;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_params(raw_path: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some((_, qs)) = raw_path.split_once('?') else {
        return map;
    };
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn handle_client(mut stream: TcpStream, state: Arc<AppState>) {
    let limits = &state.limits;
    if stream.set_write_timeout(Some(limits.write_time)).is_err() {
        return;
    }
    let Ok(input) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(http_limits::RequestReader(
        input,
        Instant::now() + limits.read_time,
    ));
    let mut budget = limits.header_bytes;
    let Ok(req_line) = http_limits::line(&mut reader, &mut budget) else {
        send_error(&mut stream, 400, "incomplete or oversized request line");
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_path = parts[1];
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let query = parse_query_params(raw_path);

    let mut content_len: usize = 0;
    let mut bearer_token = String::new();
    let mut duplicate_authorization = false;
    let mut duplicate_manifest = false;
    let mut req_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut count = 0;
    loop {
        let Ok(line) = http_limits::line(&mut reader, &mut budget) else {
            send_error(&mut stream, 400, "incomplete or oversized headers");
            return;
        };
        if matches!(line.as_str(), "\r\n" | "\n") {
            break;
        }
        count += 1;
        if count > limits.header_count {
            send_error(&mut stream, 400, "too many headers");
            return;
        }
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val_trim = v.trim().to_string();
            if key_lower == "content-length" {
                let length = val_trim.parse::<usize>().ok().filter(|_| {
                    !req_headers.contains_key(&key_lower)
                        && val_trim.bytes().all(|byte| byte.is_ascii_digit())
                });
                let Some(length) = length else {
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![(
                            "error",
                            JsonValue::String("invalid Content-Length".into()),
                        )]),
                    );
                    return;
                };
                content_len = length;
            } else if key_lower == "transfer-encoding" {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("unsupported request framing".into()),
                    )]),
                );
                return;
            } else if key_lower == "authorization" {
                if let Some(tok) = val_trim.strip_prefix("Bearer ") {
                    bearer_token = tok.trim().to_string();
                }
            }
            if req_headers.contains_key(&key_lower) {
                duplicate_authorization |= key_lower == "authorization";
                duplicate_manifest |= key_lower == "x-secdb-manifest";
            }
            req_headers.insert(key_lower, val_trim);
        }
    }

    if content_len > limits.body_limit(method, path) {
        send_error(&mut stream, 413, "request body exceeds size limit");
        return;
    }
    if !method.bytes().all(|byte| byte.is_ascii_uppercase())
        || path.contains("//")
        || (path.ends_with('/') && path != "/")
        || path.split('/').any(|part| matches!(part, "." | ".."))
    {
        send_json(
            &mut stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("unknown endpoint".into()),
            )]),
        );
        return;
    }
    if method == "OPTIONS" {
        send_response(&mut stream, 204, "text/plain", &[], None);
        return;
    }
    let agent_upload = method == "POST"
        && path.starts_with("/api/v1/agents/")
        && (path.ends_with("/snapshot") || path.ends_with("/heartbeat"));
    let agent_node_ops = (method == "GET"
        && path.starts_with("/api/v1/node-ops/agents/")
        && path.ends_with("/next"))
        || (method == "POST"
            && path.starts_with("/api/v1/node-ops/agents/")
            && path.ends_with("/status"));
    let stream_route = (method == "POST" && path == "/api/v1/stream/batch")
        || (method == "GET" && path.starts_with("/api/v1/blobs/sha256/"));
    let scan_upload = agent_upload
        || agent_node_ops
        || stream_route
        || (method == "POST" && matches!(path, "/api/v1/scans" | "/api/v1/scans/rpmdb"));
    let scan_agent = (scan_upload && !duplicate_authorization)
        .then(|| state.auth.verify_bearer(&bearer_token))
        .flatten();
    let admin_actor = if let Some(agent) = &scan_agent {
        format!("agent:{}", agent.agent_id)
    } else if stream_route {
        let has_auth_header = duplicate_authorization || req_headers.contains_key("authorization");
        let cookie_session = (!has_auth_header)
            .then(|| {
                req_headers
                    .get("cookie")
                    .and_then(|c| state.web_auth.authenticate_cookie(c))
            })
            .flatten();
        if let Some(session) = cookie_session {
            format!("web:{}", session.username)
        } else {
            let token = if duplicate_authorization {
                ""
            } else {
                &bearer_token
            };
            match state.maintenance.authenticate(token, &state.admins) {
                Some((_, actor)) => actor,
                None => {
                    state.audit.record(
                        "unverified",
                        "node_ops.stream",
                        path,
                        "denied",
                        "stream authentication required",
                    );
                    send_json(
                        &mut stream,
                        401,
                        &obj(vec![(
                            "error",
                            JsonValue::String("authentication required".into()),
                        )]),
                    );
                    return;
                }
            }
        }
    } else if let Some((required, action)) = maintenance::policy(method, path) {
        let has_auth_header = duplicate_authorization || req_headers.contains_key("authorization");
        let cookie_session = (!has_auth_header)
            .then(|| {
                req_headers
                    .get("cookie")
                    .and_then(|c| state.web_auth.authenticate_cookie(c))
            })
            .flatten();
        let actor = if let Some(session) = cookie_session {
            if method != "GET"
                && req_headers.get("x-requested-with").map(String::as_str) != Some("rhel-console")
            {
                state.audit.record(
                    &format!("web:{}", session.username),
                    action,
                    "server",
                    "denied",
                    "missing CSRF header",
                );
                send_json(
                    &mut stream,
                    403,
                    &obj(vec![(
                        "error",
                        JsonValue::String("missing CSRF header".into()),
                    )]),
                );
                return;
            }
            format!("web:{}", session.username)
        } else {
            let token = if duplicate_authorization {
                ""
            } else {
                &bearer_token
            };
            match state.maintenance.authenticate(token, &state.admins) {
                Some((role, actor)) if role == required => actor,
                Some((_, actor)) => {
                    state.audit.record(
                        &actor,
                        action,
                        "server",
                        "denied",
                        "maintenance role required",
                    );
                    send_json(
                        &mut stream,
                        403,
                        &obj(vec![(
                            "error",
                            JsonValue::String("maintenance role required".into()),
                        )]),
                    );
                    return;
                }
                None => {
                    state.audit.record(
                        "unverified",
                        action,
                        "server",
                        "denied",
                        "maintenance access denied",
                    );
                    send_json(
                        &mut stream,
                        401,
                        &obj(vec![(
                            "error",
                            JsonValue::String("maintenance access denied".into()),
                        )]),
                    );
                    return;
                }
            }
        };
        let denied = match action {
            "system.update.apply" | "system.update.rollback" => {
                Some((503, updater::BINARY_CHANGES_DISABLED))
            }
            "secdb.upload" | "secdb.reload" if duplicate_manifest => {
                Some((400, "duplicate signed manifest"))
            }
            "secdb.upload" | "secdb.reload" | "secdb.refresh" | "secdb.import"
                if state.secdb_verifier.is_none() =>
            {
                secdb_import::ImportError::Unavailable.respond(&mut stream, &state, &actor, action);
                return;
            }
            "secdb.upload" | "secdb.reload"
                if req_headers
                    .get("x-secdb-manifest")
                    .is_none_or(String::is_empty) =>
            {
                Some((400, "signed manifest required"))
            }
            _ => None,
        };
        if let Some((status, message)) = denied {
            state
                .audit
                .record(&actor, action, "server", "denied", message);
            send_json(
                &mut stream,
                status,
                &obj(vec![("error", JsonValue::String(message.into()))]),
            );
            return;
        }
        actor
    } else {
        "anonymous".to_owned()
    };

    let large_secdb_transfer = matches!(
        (method, path),
        ("POST", "/api/v1/secdb/import" | "/api/v1/secdb/upload") | ("GET", "/api/v1/secdb/export")
    ) || (method == "GET"
        && path.starts_with("/api/v1/secdb/jobs/")
        && path.contains("/artifacts/"));
    if large_secdb_transfer {
        let transfer_timeout = std::time::Duration::from_secs(600);
        reader.get_mut().extend_deadline(transfer_timeout);
        let _ = stream.set_write_timeout(Some(limits.write_time.max(transfer_timeout)));
    }

    if method == "GET" && path == "/api/v1/secdb/catalog" {
        secdb_import::handle(&state, &mut stream, "secdb.catalog", &admin_actor, &[]);
        return;
    }
    if method == "GET" && path == "/api/v1/secdb/export" {
        match state.export(query.get("sha256").map(String::as_str)) {
            Ok(package) => {
                state.audit.record(
                    &admin_actor,
                    "secdb.export",
                    "secdb",
                    "ok",
                    "signed edition exported",
                );
                send_response(
                    &mut stream,
                    200,
                    "application/octet-stream",
                    &package,
                    Some("attachment; filename=edition.secdb"),
                );
            }
            Err(e) => e.respond(&mut stream, &state, &admin_actor, "secdb.export"),
        }
        return;
    }
    let Ok(body) = http_limits::read_body(&mut reader, content_len) else {
        send_error(&mut stream, 400, "incomplete request body");
        return;
    };
    let operation = match (method, path) {
        ("POST", "/api/v1/secdb/switch") => Some("secdb.switch"),
        ("POST", "/api/v1/secdb/refresh") => Some("secdb.refresh"),
        ("POST", "/api/v1/secdb/import") => Some("secdb.import"),
        _ => None,
    };
    if let Some(action) = operation {
        secdb_import::handle(&state, &mut stream, action, &admin_actor, &body);
        return;
    }
    let body_str = match (method, path) {
        ("POST", "/api/v1/scans/rpmdb" | "/api/v1/secdb/upload") => std::borrow::Cow::Borrowed(""),
        ("POST", p) if p.starts_with("/api/v1/agents/") && p.ends_with("/snapshot") => {
            std::borrow::Cow::Borrowed("")
        }
        _ => String::from_utf8_lossy(&body),
    };

    match (method, path) {
        ("GET", "/healthz") => {
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("status", JsonValue::String("ok".to_string())),
                    ("version", JsonValue::String(CURRENT_SERVER_VERSION.to_string())),
                    ("deployment_mode", JsonValue::String(state.deployment_mode.clone())),
                    ("tls_enabled", JsonValue::Bool(state.tls_enabled)),
                ]),
            );
        }
        ("GET", "/readyz") => {
            let agents_cnt = state.auth.list_agents().len();
            let secdb_ok = !state.secdb_path.read().unwrap().is_empty();
            send_json(
                &mut stream,
                if secdb_ok { 200 } else { 503 },
                &obj(vec![
                    ("ready", JsonValue::Bool(secdb_ok)),
                    ("agents", JsonValue::Number(agents_cnt as f64)),
                    ("deployment_mode", JsonValue::String(state.deployment_mode.clone())),
                    ("tls_enabled", JsonValue::Bool(state.tls_enabled)),
                ]),
            );
        }
        ("GET", "/metrics") => {
            let now = unix_now();
            let agents = state.auth.list_agents();
            let mut online = 0usize;
            let mut degraded = 0usize;
            let mut offline = 0usize;
            for a in &agents {
                if a.revoked {
                    continue;
                }
                if a.last_seen == 0 {
                    offline += 1;
                } else {
                    let ago = now.saturating_sub(a.last_seen);
                    if ago <= 120 {
                        online += 1;
                    } else if ago <= 600 {
                        degraded += 1;
                    } else {
                        offline += 1;
                    }
                }
            }
            let jobs = state.node_ops.list_jobs(None).unwrap_or_default();
            let running_jobs = jobs
                .iter()
                .filter(|j| {
                    matches!(
                        j.status.as_str(),
                        "queued" | "dispatched" | "streaming" | "applying" | "configuring" | "verifying"
                    )
                })
                .count();
            let failed_jobs = jobs
                .iter()
                .filter(|j| matches!(j.status.as_str(), "failed" | "rejected"))
                .count();
            let metrics_txt = format!(
                "# HELP el_manager_agents_total Enrolled agents by liveness state\n\
                 # TYPE el_manager_agents_total gauge\n\
                 el_manager_agents_total{{state=\"online\"}} {online}\n\
                 el_manager_agents_total{{state=\"degraded\"}} {degraded}\n\
                 el_manager_agents_total{{state=\"offline\"}} {offline}\n\
                 # HELP el_manager_node_jobs_total Recent node jobs by state\n\
                 # TYPE el_manager_node_jobs_total gauge\n\
                 el_manager_node_jobs_total{{state=\"running\"}} {running_jobs}\n\
                 el_manager_node_jobs_total{{state=\"failed\"}} {failed_jobs}\n"
            );
            send_response(
                &mut stream,
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                metrics_txt.as_bytes(),
                None,
            );
        }
        ("GET", "/install.sh") => {
            bootstrap::handle_install_sh(&mut stream, req_headers.get("host").map(String::as_str));
        }
        ("GET", p) if p.starts_with("/downloads/") => {
            bootstrap::handle_download(&mut stream, p, &state);
        }
        ("GET", "/secdb") => send_response(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            include_bytes!("../web/secdb.html"),
            None,
        ),
        ("GET", "/secdb.js") => send_response(
            &mut stream,
            200,
            "text/javascript; charset=utf-8",
            include_bytes!("../web/secdb.js"),
            None,
        ),
        ("GET", "/console.js") => {
            send_response(
                &mut stream,
                200,
                "text/javascript; charset=utf-8",
                include_bytes!("../web/console.js"),
                None,
            );
        }
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
                None,
            );
        }
        ("GET", "/api/v1/auth/me") => {
            let session = req_headers
                .get("cookie")
                .and_then(|c| state.web_auth.authenticate_cookie(c));
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("authenticated", JsonValue::Bool(session.is_some())),
                    (
                        "username",
                        JsonValue::String(session.map(|s| s.username).unwrap_or_default()),
                    ),
                    (
                        "default_username",
                        JsonValue::String(
                            state
                                .web_auth
                                .configured_username()
                                .unwrap_or("admin")
                                .to_string(),
                        ),
                    ),
                    (
                        "password_login_enabled",
                        JsonValue::Bool(state.web_auth.enabled()),
                    ),
                    (
                        "deployment_mode",
                        JsonValue::String(state.deployment_mode.clone()),
                    ),
                ]),
            );
        }
        ("POST", "/api/v1/auth/login") => {
            if !state.web_auth.enabled() {
                send_json(
                    &mut stream,
                    503,
                    &obj(vec![(
                        "error",
                        JsonValue::String("웹 비밀번호 로그인이 설정되지 않았습니다.".into()),
                    )]),
                );
                return;
            }
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String("invalid json".into()))]),
                );
                return;
            };
            let user = v.get_str("username");
            let pass = v.get_str("password");
            match state.web_auth.login(&user, &pass) {
                Ok((token, info)) => {
                    state.audit.record(
                        &format!("web:{}", info.username),
                        "auth.login",
                        "web",
                        "ok",
                        "session started",
                    );
                    let payload = obj(vec![
                        ("authenticated", JsonValue::Bool(true)),
                        ("username", JsonValue::String(info.username)),
                    ]);
                    send_response_with_cookie(
                        &mut stream,
                        200,
                        "application/json; charset=utf-8",
                        payload.to_json_pretty().as_bytes(),
                        None,
                        Some(&web_auth::session_cookie_header(&token, state.tls_enabled)),
                    );
                }
                Err(reason) => {
                    state
                        .audit
                        .record("unverified", "auth.login", "web", "denied", reason);
                    send_json(
                        &mut stream,
                        401,
                        &obj(vec![(
                            "error",
                            JsonValue::String("아이디 또는 비밀번호가 올바르지 않습니다.".into()),
                        )]),
                    );
                }
            }
        }
        ("POST", "/api/v1/auth/logout") => {
            if let Some(cookie) = req_headers.get("cookie") {
                if let Some(session) = state.web_auth.authenticate_cookie(cookie) {
                    state.audit.record(
                        &format!("web:{}", session.username),
                        "auth.logout",
                        "web",
                        "ok",
                        "session ended",
                    );
                }
                state.web_auth.logout(cookie);
            }
            let payload = obj(vec![("authenticated", JsonValue::Bool(false))]);
            send_response_with_cookie(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                payload.to_json_pretty().as_bytes(),
                None,
                Some(&web_auth::clear_cookie_header(state.tls_enabled)),
            );
        }
        ("GET", "/api/v1/health") => {
            let scan_cnt = state.scans.read().map(|s| s.len()).unwrap_or(0);
            let (chain_valid, audit_cnt) = state.audit.verify_chain();
            let matcher = state.matcher.read().unwrap();
            let rstats = state.repocache.catalog_stats().unwrap_or(
                rhel_repocache::query::RepoCatalogStats {
                    enabled_repos: Vec::new(),
                    total_packages: 0,
                    capability_count: 0,
                    resolved_edges: 0,
                    missing_deps: 0,
                    module_streams_count: 0,
                    advisories_count: 0,
                    db_size_bytes: 0,
                },
            );
            let agents = state.auth.list_agents();
            let reboot_pending = agents
                .iter()
                .filter(|a| !a.revoked && a.reboot_required)
                .count();
            let res = obj(vec![
                ("status", JsonValue::String("ok".to_string())),
                (
                    "server_version",
                    JsonValue::String(CURRENT_SERVER_VERSION.to_string()),
                ),
                ("secdb_version", JsonValue::String(matcher.version.clone())),
                (
                    "secdb_backend",
                    JsonValue::String(matcher.backend_kind.clone()),
                ),
                (
                    "secdb_sha256",
                    JsonValue::String(state.secdb_sha256.read().unwrap().clone()),
                ),
                (
                    "advisory_count",
                    JsonValue::Number(matcher.advisory_count as f64),
                ),
                (
                    "intel_kev_count",
                    JsonValue::Number(matcher.threat_intel_counts().0 as f64),
                ),
                (
                    "intel_epss_count",
                    JsonValue::Number(matcher.threat_intel_counts().1 as f64),
                ),
                ("repo_engine", JsonValue::String("sqlite-v2".to_string())),
                ("repos", str_array(&rstats.enabled_repos)),
                (
                    "repo_packages",
                    JsonValue::Number(rstats.total_packages as f64),
                ),
                (
                    "repo_capabilities",
                    JsonValue::Number(rstats.capability_count as f64),
                ),
                (
                    "repo_resolved_edges",
                    JsonValue::Number(rstats.resolved_edges as f64),
                ),
                (
                    "repo_module_streams",
                    JsonValue::Number(rstats.module_streams_count as f64),
                ),
                (
                    "repo_advisories",
                    JsonValue::Number(rstats.advisories_count as f64),
                ),
                (
                    "repocache_sqlite_bytes",
                    JsonValue::Number(rstats.db_size_bytes as f64),
                ),
                ("loaded_scans", JsonValue::Number(scan_cnt as f64)),
                ("enrolled_agents", JsonValue::Number(agents.len() as f64)),
                (
                    "reboot_required_hosts",
                    JsonValue::Number(reboot_pending as f64),
                ),
                (
                    "admins_count",
                    JsonValue::Number(state.admins.list_admins().len() as f64),
                ),
                (
                    "campaigns_count",
                    state
                        .rollouts
                        .list()
                        .map(|list| JsonValue::Number(list.len() as f64))
                        .unwrap_or(JsonValue::Null),
                ),
                ("audit_entries", JsonValue::Number(audit_cnt as f64)),
                ("audit_chain_valid", JsonValue::Bool(chain_valid)),
            ]);
            send_json(&mut stream, 200, &res);
        }
        // --- System Daemon Lifecycle & Self-Upgrade Endpoints ---
        ("GET", "/api/v1/system/status") => {
            send_json(&mut stream, 200, &state.get_system_status_view());
        }
        ("GET", "/api/v1/system/alerts/config") => {
            let cfg = alerts::load_config(&state.state_dir);
            let bytes = serde_json::to_vec(&cfg).unwrap_or_else(|_| b"{}".to_vec());
            send_response(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                &bytes,
                None,
            );
        }
        ("POST", "/api/v1/system/alerts/config") => {
            match serde_json::from_slice::<alerts::AlertWebhookConfig>(&body) {
                Ok(cfg) => match alerts::save_config(&state.state_dir, &cfg) {
                    Ok(()) => {
                        state.audit.record(
                            &admin_actor,
                            "system.alerts.config",
                            "alerts.json",
                            "ok",
                            &format!(
                                "enabled={}, on_job_failure={}, on_kev={}, on_offline={}",
                                !cfg.webhook_url.trim().is_empty(),
                                cfg.on_job_failure,
                                cfg.on_kev_detected,
                                cfg.on_agent_offline
                            ),
                        );
                        let bytes = serde_json::to_vec(&cfg).unwrap_or_else(|_| b"{}".to_vec());
                        send_response(
                            &mut stream,
                            200,
                            "application/json; charset=utf-8",
                            &bytes,
                            None,
                        );
                    }
                    Err(e) => send_error(&mut stream, 400, &e),
                },
                Err(e) => send_error(&mut stream, 400, &format!("invalid alert config json: {e}")),
            }
        }
        ("POST", "/api/v1/system/alerts/test") => {
            let cfg = alerts::load_config(&state.state_dir);
            match alerts::send_webhook_sync(
                &cfg,
                "test",
                "EL-Manager 운영 알림 웹훅 연결 테스트",
                &serde_json::json!({
                    "actor": admin_actor,
                    "deployment_mode": state.deployment_mode,
                    "addr": state.addr,
                }),
            ) {
                Ok(code) => {
                    state.audit.record(
                        &admin_actor,
                        "system.alerts.test",
                        "webhook",
                        "ok",
                        &format!("http_status={code}"),
                    );
                    let bytes = serde_json::to_vec(&serde_json::json!({
                        "ok": true,
                        "status": code,
                    }))
                    .unwrap_or_else(|_| b"{}".to_vec());
                    send_response(
                        &mut stream,
                        200,
                        "application/json; charset=utf-8",
                        &bytes,
                        None,
                    );
                }
                Err(e) => send_error(&mut stream, 400, &e),
            }
        }
        ("GET", "/api/v1/system/update/config") => {
            let cfg = state.updater_config.read().unwrap().clone();
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    (
                        "config_path",
                        JsonValue::String(state.updater_config_path.to_string_lossy().to_string()),
                    ),
                    ("config", cfg.to_json(true)),
                ]),
            );
        }
        ("POST", "/api/v1/system/update/config") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };
            let payload = v.get("config").unwrap_or(&v);
            let save_res = {
                let mut cfg = state.updater_config.write().unwrap();
                let prev_tok = cfg.github_token.clone();
                let mut next = UpdaterConfig::from_json(payload);
                if next.github_token == "********" || next.github_token.is_empty() {
                    next.github_token = prev_tok;
                }
                if payload.get_bool("clear_github_token") {
                    next.github_token.clear();
                }
                if payload.get_bool("clear_proxy_url") {
                    next.proxy_url.clear();
                } else if next.proxy_url == "********"
                    || next.proxy_url == cfg.display_proxy_url()
                    || matches!(payload.get("proxy_url"), None | Some(JsonValue::Null))
                {
                    next.proxy_url.clone_from(&cfg.proxy_url);
                }
                next.save(&state.updater_config_path).map(|()| *cfg = next)
            };
            match save_res {
                Ok(()) => {
                    let snap = state.updater_config.read().unwrap().clone();
                    state.audit.record(
                        &admin_actor,
                        "system.update.config",
                        &state.updater_config_path.to_string_lossy(),
                        "ok",
                        &format!(
                            "mode={}, github_repo={}, internal_url={}, startup_check={}",
                            snap.mode,
                            snap.github_repo,
                            snap.internal_manifest_url,
                            snap.check_on_startup
                        ),
                    );
                    send_json(&mut stream, 200, &state.get_system_status_view());
                }
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("POST", "/api/v1/system/update/check") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let force_skip = v.get_bool("skip");
            let mut cfg = state.updater_config.read().unwrap().clone();
            let override_mode = v.get_str("mode");
            if !override_mode.is_empty() {
                cfg.mode = override_mode;
            }
            let override_url = v.get_str("internal_manifest_url");
            if !override_url.is_empty() {
                cfg.internal_manifest_url = override_url;
            }

            match check_for_updates(&cfg, CURRENT_SERVER_VERSION, force_skip) {
                Ok(chk) => {
                    *state.last_update_check.write().unwrap() = Some(chk.clone());
                    state.audit.record(
                        &admin_actor,
                        "system.update.check",
                        &chk.mode,
                        "ok",
                        &format!(
                            "current={}, latest={}, update_available={}, skipped={}",
                            chk.current_version,
                            chk.latest_version,
                            chk.update_available,
                            chk.skipped
                        ),
                    );
                    send_json(&mut stream, 200, &chk.to_json());
                }
                Err(e) => {
                    state.audit.record(
                        &admin_actor,
                        "system.update.check",
                        &cfg.mode,
                        "failed",
                        &e,
                    );
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        // --- External Sec-DB Reload & Direct Push Upload ---
        ("POST", "/api/v1/secdb/reload") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let db_path = v.get_str("db_path");
            let expected_sha = v.get_str("sha256");
            let new_path = if db_path.is_empty() {
                None
            } else {
                Some(db_path.as_str())
            };
            let exp_sha = if expected_sha.is_empty() {
                None
            } else {
                Some(expected_sha.as_str())
            };

            match state.reload_secdb(
                new_path,
                exp_sha,
                req_headers
                    .get("x-secdb-manifest")
                    .map_or("", String::as_str),
            ) {
                Ok((ver, kind, cnt, sha)) => {
                    state.audit.record(
                        &admin_actor,
                        "secdb.reload",
                        &ver,
                        "ok",
                        &format!(
                            "backend={}, entries={}, sha256={}",
                            kind,
                            cnt,
                            &sha[..16.min(sha.len())]
                        ),
                    );
                    let rescan =
                        vuln_review_api::reanalyze_all_inventories(&state, &admin_actor, "secdb.reload");
                    send_json(
                        &mut stream,
                        200,
                        &obj(vec![
                            ("status", JsonValue::String("reloaded".to_string())),
                            ("secdb_version", JsonValue::String(ver)),
                            ("secdb_backend", JsonValue::String(kind)),
                            ("advisory_count", JsonValue::Number(cnt as f64)),
                            ("sha256", JsonValue::String(sha)),
                            (
                                "reanalyzed_hosts",
                                JsonValue::Number(
                                    rescan["reanalyzed_hosts"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "total_findings",
                                JsonValue::Number(
                                    rescan["total_findings"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "kev_findings",
                                JsonValue::Number(
                                    rescan["kev_findings"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "rescan_ms",
                                JsonValue::Number(
                                    rescan["elapsed_ms"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                        ]),
                    );
                }
                Err(e) => e.respond(&mut stream, &state, &admin_actor, "secdb.reload"),
            }
        }
        ("POST", "/api/v1/secdb/upload") => {
            let exp_sha = req_headers
                .get("x-sha256")
                .or_else(|| query.get("sha256"))
                .map(|s| s.as_str());

            match state.upload_and_reload_secdb(
                &body,
                exp_sha,
                req_headers
                    .get("x-secdb-manifest")
                    .map_or("", String::as_str),
            ) {
                Ok((ver, kind, cnt, sha, saved_path)) => {
                    state.audit.record(
                        &admin_actor,
                        "secdb.upload",
                        &ver,
                        "ok",
                        &format!(
                            "bytes={}, backend={}, entries={}, sha256={}",
                            body.len(),
                            kind,
                            cnt,
                            &sha[..16.min(sha.len())]
                        ),
                    );
                    let rescan =
                        vuln_review_api::reanalyze_all_inventories(&state, &admin_actor, "secdb.upload");
                    send_json(
                        &mut stream,
                        200,
                        &obj(vec![
                            (
                                "status",
                                JsonValue::String("uploaded_and_reloaded".to_string()),
                            ),
                            ("secdb_version", JsonValue::String(ver)),
                            ("secdb_backend", JsonValue::String(kind)),
                            ("advisory_count", JsonValue::Number(cnt as f64)),
                            ("sha256", JsonValue::String(sha)),
                            ("saved_path", JsonValue::String(saved_path)),
                            (
                                "reanalyzed_hosts",
                                JsonValue::Number(
                                    rescan["reanalyzed_hosts"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "total_findings",
                                JsonValue::Number(
                                    rescan["total_findings"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "kev_findings",
                                JsonValue::Number(
                                    rescan["kev_findings"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "rescan_ms",
                                JsonValue::Number(
                                    rescan["elapsed_ms"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                        ]),
                    );
                }
                Err(e) => e.respond(&mut stream, &state, &admin_actor, "secdb.upload"),
            }
        }
        // --- Sec-DB maintenance job queue (전체 만들기 · 증분 갱신 · 내보내기 수집) ---
        ("GET", "/api/v1/secdb/import-status") => {
            let signing_available = state.secdb_verifier.is_some()
                && state.trust_dir.is_some()
                && state.secdb_signing_key.is_some();
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    (
                        "verifier_available",
                        JsonValue::Bool(state.secdb_verifier.is_some()),
                    ),
                    ("signing_available", JsonValue::Bool(signing_available)),
                    (
                        "trust_dir",
                        JsonValue::String(
                            state
                                .trust_dir
                                .as_ref()
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        ),
                    ),
                    (
                        "next_sequence",
                        JsonValue::Number(state.next_sequence() as f64),
                    ),
                    (
                        "manifest_header",
                        JsonValue::String("X-SecDB-Manifest".into()),
                    ),
                    ("max_bytes", JsonValue::Number(MAX_SECDB_BYTES as f64)),
                ]),
            );
        }
        ("GET", "/api/v1/secdb/jobs") => {
            send_json(&mut stream, 200, &state.secdb_jobs.list_json());
        }
        ("POST", "/api/v1/secdb/jobs") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };
            match state.secdb_jobs.enqueue(&state, &admin_actor, &v) {
                Ok(job) => {
                    state.audit.record(
                        &admin_actor,
                        "secdb.job.create",
                        "secdb",
                        "ok",
                        &format!(
                            "job_id={}, kind={}",
                            job.get_str("job_id"),
                            job.get_str("kind")
                        ),
                    );
                    send_json(&mut stream, 201, &job);
                }
                Err(message) => {
                    state.audit.record(
                        &admin_actor,
                        "secdb.job.create",
                        "secdb",
                        "denied",
                        &message,
                    );
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(message))]),
                    );
                }
            }
        }
        ("GET", "/api/v1/secdb/blast-radius") => {
            let pkg = query.get("pkg").map(|s| s.as_str());
            let cve = query.get("cve").map(|s| s.as_str());
            let max_depth = query.get("max_depth").and_then(|s| s.parse::<usize>().ok());
            match state
                .matcher
                .read()
                .unwrap()
                .repo_blast_radius(pkg, cve, max_depth)
            {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        // --- Configurable External & Local Repo Server Endpoints ---
        ("GET", "/api/v1/repocache/config") => {
            send_json(&mut stream, 200, &state.get_repo_config_view());
        }
        ("POST", "/api/v1/repocache/config") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };

            let repositories = v.get("repositories").and_then(|a| a.as_array());
            let Some(entries) = v
                .get("repository")
                .into_iter()
                .chain(repositories.into_iter().flatten())
                .map(RepoEntryConfig::from_json)
                .collect::<Option<Vec<_>>>()
            else {
                send_error(&mut stream, 400, "invalid repository entry");
                return;
            };
            let save_res = {
                let mut current = state.repo_config.write().unwrap();
                let mut cfg = current.clone();
                if let Some(sv) = v.get("settings") {
                    cfg.settings = RepoConnectionSettings::from_json(sv);
                } else if !v.get_str("default_base_url").is_empty()
                    || v.get("timeout_secs").is_some()
                {
                    cfg.settings = RepoConnectionSettings::from_json(&v);
                }

                if repositories.is_some() && v.get_bool("replace_repositories") {
                    cfg.repositories.clear();
                }
                for entry in entries {
                    cfg.upsert_repo(entry);
                }
                cfg.save(&state.repo_config_path).map(|()| *current = cfg)
            };

            match save_res {
                Ok(()) => {
                    let cfg_snap = state.repo_config.read().unwrap().clone();
                    state.audit.record(
                        &admin_actor,
                        "repocache.config.save",
                        &state.repo_config_path.to_string_lossy(),
                        "ok",
                        &format!(
                            "base_url={}, timeout={}s, tls_verify={}, repos={}",
                            cfg_snap.settings.default_base_url,
                            cfg_snap.settings.timeout_secs,
                            cfg_snap.settings.verify_tls,
                            cfg_snap.repositories.len()
                        ),
                    );
                    send_json(&mut stream, 200, &state.get_repo_config_view());
                }
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("POST", "/api/v1/repocache/probe") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let repo_id = v.get_str("repo_id");
            let raw_url = {
                let u = v.get_str("source_url");
                if !u.is_empty() {
                    u
                } else if !repo_id.is_empty() {
                    state
                        .repo_config
                        .read()
                        .unwrap()
                        .repositories
                        .iter()
                        .find(|r| r.repo_id == repo_id)
                        .map(|r| r.source_url.clone())
                        .unwrap_or_default()
                } else {
                    String::new()
                }
            };
            if raw_url.is_empty() {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String(
                            "source_url or registered repo_id is required".to_string(),
                        ),
                    )]),
                );
                return;
            }
            let (resolved_url, settings) = {
                let cfg = state.repo_config.read().unwrap();
                (cfg.resolve_url(&raw_url), cfg.settings.clone())
            };
            match state.repocache.probe(&resolved_url, &settings) {
                Ok(res) => {
                    state.audit.record(
                        &admin_actor,
                        "repocache.probe",
                        &resolved_url,
                        "ok",
                        &format!(
                            "latency={}ms, sha256={}",
                            res.get_f64("latency_ms") as u64,
                            &res.get_str("primary_sha256")
                                [..16.min(res.get_str("primary_sha256").len())]
                        ),
                    );
                    send_json(&mut stream, 200, &res);
                }
                Err(e) => {
                    state.audit.record(
                        &admin_actor,
                        "repocache.probe",
                        &resolved_url,
                        "failed",
                        &e,
                    );
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        ("POST", "/api/v1/repos/reload") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let rdir = v.get_str("repo_dir");
            let new_dir = if rdir.is_empty() {
                None
            } else {
                Some(rdir.as_str())
            };
            let sources: Vec<(String, PathBuf)> = v
                .get("sources")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let id = item.get_str("repo_id");
                            let p = item.get_str("path");
                            if id.is_empty() || p.is_empty() {
                                None
                            } else {
                                Some((id, PathBuf::from(p)))
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();

            let src_slice = if sources.is_empty() {
                None
            } else {
                Some(sources.as_slice())
            };

            match state.reload_repos(new_dir, src_slice) {
                Ok((repos, pkg_cnt)) => {
                    state.audit.record(
                        &admin_actor,
                        "repos.reload",
                        "repos",
                        "ok",
                        &format!("repos={:?}, packages={}", repos, pkg_cnt),
                    );
                    send_json(
                        &mut stream,
                        200,
                        &obj(vec![
                            ("status", JsonValue::String("reloaded".to_string())),
                            ("repos", str_array(&repos)),
                            ("repo_packages", JsonValue::Number(pkg_cnt as f64)),
                        ]),
                    );
                }
                Err(e) => {
                    state
                        .audit
                        .record(&admin_actor, "repos.reload", "repos", "failed", &e);
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        ("POST", "/api/v1/repos/resolve-deps") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let pkgs = v.get_string_vec("packages");
            let arch = v.get_str("arch");
            match state.repocache.plan(&pkgs, &arch) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("GET", "/api/v1/repocache/sources") => match state.repocache.list_sources() {
            Ok(res) => send_json(&mut stream, 200, &res),
            Err(e) => send_json(
                &mut stream,
                500,
                &obj(vec![("error", JsonValue::String(e))]),
            ),
        },
        ("POST", "/api/v1/repocache/sync") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let force = v.get_bool("force");
            let persist = v.get("persist").and_then(|b| b.as_bool()).unwrap_or(true);
            let repo_ids = v.get_string_vec("repo_ids");

            let Some(explicit_entries) = v
                .get("sources")
                .and_then(|a| a.as_array())
                .into_iter()
                .flatten()
                .map(RepoEntryConfig::from_json)
                .collect::<Option<Vec<_>>>()
            else {
                send_error(&mut stream, 400, "invalid repository entry");
                return;
            };
            if repo_ids.iter().any(|id| StorageName::new(id).is_err()) {
                send_error(&mut stream, 400, "invalid repository name");
                return;
            }
            let (specs, settings) = {
                let mut cfg = state.repo_config.write().unwrap();
                if !explicit_entries.is_empty() {
                    if persist {
                        for e in &explicit_entries {
                            cfg.upsert_repo(e.clone());
                        }
                        let _ = cfg.save(&state.repo_config_path);
                    }
                    let sp = explicit_entries
                        .into_iter()
                        .map(|e| RepoSourceSpec {
                            repo_id: e.repo_id,
                            source_url: cfg.resolve_url(&e.source_url),
                            priority: e.priority,
                            enabled: e.enabled,
                        })
                        .collect();
                    (sp, cfg.settings.clone())
                } else {
                    let sp = cfg.to_sync_specs(repo_ids.is_empty(), &repo_ids);
                    (sp, cfg.settings.clone())
                }
            };

            match state
                .repocache
                .sync_sources_with_settings(&specs, &settings, force)
            {
                Ok(res) => {
                    state.audit.record(
                        &admin_actor,
                        "repocache.sync",
                        "repocache.sqlite",
                        "ok",
                        &format!("sources={}, force={}", specs.len(), force),
                    );
                    send_json(&mut stream, 200, &res);
                }
                Err(e) => {
                    state.audit.record(
                        &admin_actor,
                        "repocache.sync",
                        "repocache.sqlite",
                        "failed",
                        &e,
                    );
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        ("GET", "/api/v1/repocache/packages") => {
            let q = query.get("q").map(|s| s.as_str()).unwrap_or("");
            let repo = query.get("repo").map(|s| s.as_str());
            let arch = query.get("arch").map(|s| s.as_str());
            let os_version = query
                .get("os_version")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100);
            match state
                .repocache
                .search_packages_for_os(q, repo, arch, os_version, limit)
            {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("GET", "/api/v1/repocache/package-detail") => {
            let name = query.get("name").map(|s| s.as_str()).unwrap_or("");
            let arch = query.get("arch").map(|s| s.as_str()).unwrap_or("x86_64");
            let os_version = query
                .get("os_version")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let agent_id = query
                .get("agent_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            match state.repocache.package_detail(name, arch, os_version) {
                Ok(Some(mut res)) => {
                    enrich_package_detail_with_files(&state, &mut res, agent_id);
                    send_json(&mut stream, 200, &res);
                }
                Ok(None) => send_json(
                    &mut stream,
                    404,
                    &obj(vec![(
                        "error",
                        JsonValue::String("저장소에서 해당 패키지를 찾지 못했습니다.".to_string()),
                    )]),
                ),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("GET", "/api/v1/repocache/file-owners") => {
            let path_q = query
                .get("path")
                .or_else(|| query.get("q"))
                .map(|s| s.as_str())
                .unwrap_or("");
            let arch = query.get("arch").map(|s| s.as_str()).unwrap_or("x86_64");
            let os_version = query
                .get("os_version")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let agent_id = query
                .get("agent_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(80)
                .clamp(1, 200);
            handle_repocache_file_owners(&mut stream, &state, path_q, arch, os_version, agent_id, limit);
        }
        ("POST", "/api/v1/repocache/plan") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let pkgs = v.get_string_vec("packages");
            let arch = v.get_str("arch");
            let os_version_str = v.get_str("os_version");
            let os_version = (!os_version_str.trim().is_empty()).then_some(os_version_str.as_str());
            match state.repocache.plan_for_os(&pkgs, &arch, os_version) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("POST", "/api/v1/repocache/analyze") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let pkgs = v.get_string_vec("packages");
            let os_version = v.get_str("os_version");
            let arch = v.get_str("arch");
            let max_depth = {
                let d = v.get_f64("max_depth") as usize;
                if d == 0 {
                    5
                } else {
                    d
                }
            };
            match standalone_analysis::analyze(&state, &pkgs, &os_version, &arch, max_depth) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("GET", "/api/v1/repocache/modules") => {
            let repo_id = query
                .get("repo_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            match state.repocache.list_module_streams(repo_id) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("GET", "/api/v1/repocache/advisories") => {
            let repo_id = query
                .get("repo_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let cve = query.get("cve").map(|s| s.trim()).filter(|s| !s.is_empty());
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100);
            match state.repocache.list_advisories(repo_id, cve, limit) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("GET", "/api/v1/repocache/profile") => {
            let os_version = query.get("os_version").map(|s| s.trim()).unwrap_or("");
            if os_version.is_empty() {
                send_error(&mut stream, 400, "os_version query parameter is required");
                return;
            }
            let eus = query.get("eus").is_some_and(|s| {
                matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
            });
            let mut extra_tags: Vec<String> = query
                .get("tags")
                .or_else(|| query.get("extra_tags"))
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(arch) = query
                .get("arch")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                extra_tags.push(format!("arch={arch}"));
            }
            match state
                .repocache
                .resolve_host_repo_profile(os_version, eus, &extra_tags)
            {
                Ok(profile) => send_json(&mut stream, 200, &profile.to_json()),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("POST", "/api/v1/repocache/mirror/discover") => {
            handle_repocache_mirror_discover(&mut stream, &body_str, &admin_actor, &state);
        }
        ("POST", "/api/v1/repocache/mirror/import") => {
            handle_repocache_mirror_import(&mut stream, &body_str, &admin_actor, &state);
        }
        ("GET", "/api/v1/repos") => {
            let repo_dir = state.repo_dir.read().unwrap().clone();
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(2000);
            match state.repocache.repos_overview(&repo_dir, limit) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    500,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        // --- Administrators RBAC ---
        ("GET", "/api/v1/admins") => {
            let list: Vec<JsonValue> = state
                .admins
                .list_admins()
                .into_iter()
                .map(|a| a.to_json())
                .collect();
            send_json(&mut stream, 200, &JsonValue::Array(list));
        }
        ("POST", "/api/v1/admins") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };
            let username = v.get_str("username");
            let display_name = v.get_str("display_name");
            let email = v.get_str("email");
            let role = v.get_str("role");
            match state
                .admins
                .create_admin(&username, &display_name, &email, &role)
            {
                Ok((adm, api_key)) => {
                    state.audit.record(
                        &admin_actor,
                        "admin.create",
                        &adm.username,
                        "ok",
                        &format!("role={}, email={}", adm.role, adm.email),
                    );
                    send_json(
                        &mut stream,
                        201,
                        &obj(vec![
                            ("admin", adm.to_json()),
                            ("api_key", JsonValue::String(api_key)),
                        ]),
                    );
                }
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        // --- Scans & Host Inventory ---
        ("GET", "/api/v1/scans") => {
            let matcher = state.matcher.read().unwrap();
            let list: Vec<JsonValue> = state
                .scans
                .read()
                .map(|m| {
                    m.values()
                        .map(|scan| matcher.analyze(scan).to_json(false))
                        .collect()
                })
                .unwrap_or_default();
            send_json(&mut stream, 200, &JsonValue::Array(list));
        }
        ("POST", "/api/v1/scans") => {
            let actor = admin_actor.clone();
            let hdr_host = req_headers.get("x-hostname").map(String::as_str);
            let hdr_file = req_headers.get("x-filename").map(String::as_str);

            match json::parse(&body_str)
                .and_then(|v| sbom_import::parse_scan_json(&v, hdr_host, hdr_file))
            {
                Ok(mut scan) => {
                    // Enrich SBOM scans whose packages lack RPM requires edges using repocache.
                    let needs_deps = !scan.packages.is_empty()
                        && scan.packages.iter().all(|p| p.requires.is_empty());
                    if needs_deps {
                        let names: Vec<String> =
                            scan.packages.iter().map(|p| p.name.clone()).collect();
                        let dep_map = state.repocache.direct_dep_names(&names, &scan.arch);
                        for pkg in &mut scan.packages {
                            if let Some(deps) = dep_map.get(&pkg.name) {
                                pkg.requires = deps.clone();
                            }
                        }
                    }
                    let ts = unix_now();
                    if scan.scanned_at.is_empty() {
                        scan.scanned_at = format!("{}", ts);
                    }
                    if scan.scan_id.is_empty() {
                        scan.scan_id = scan_storage::generated_id(&scan.hostname, "");
                    }
                    if scan.meta.assigned_admin.is_empty() {
                        scan.meta.assigned_admin = state.admins.get_assigned_admin(&scan.hostname);
                    }

                    let agent_host = scan_agent.as_ref().map(|a| a.hostname.as_str());
                    let agent_scan_copy = scan_agent.as_ref().map(|_| scan.clone());
                    let summary = match state.store_scan(scan, agent_host, None) {
                        Ok(summary) => summary,
                        Err((code, reason)) => {
                            send_error(&mut stream, code, reason);
                            return;
                        }
                    };
                    if let (Some(ref agt), Some(ref sc)) = (&scan_agent, &agent_scan_copy) {
                        agent_snapshots::record_legacy_scan_snapshot(
                            &state,
                            agt,
                            sc,
                            None,
                            Some(&summary),
                        );
                    }
                    if !summary.meta.assigned_admin.is_empty() {
                        let _ = state
                            .admins
                            .assign_host(&summary.hostname, &summary.meta.assigned_admin);
                    }
                    state.audit.record(
                        &actor,
                        "scan.upload",
                        &summary.hostname,
                        if summary.meta.rpmdb_is_partial() {
                            "partial"
                        } else {
                            "ok"
                        },
                        &format!(
                            "rpmdb_bad_blobs={:?}, type={}, pkgs={}, vuln={}, kev={}, admin={}",
                            summary.meta.rpmdb_bad_blobs,
                            summary.meta.target_type,
                            summary.total_packages,
                            summary.vulnerable_packages,
                            summary.kev_count,
                            summary.meta.assigned_admin
                        ),
                    );
                    send_json(&mut stream, 201, &summary.to_json(true));
                }
                Err(e) => {
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        ("POST", "/api/v1/scans/rpmdb") => {
            let actor = admin_actor.clone();

            let ts = unix_now();
            let agent_host = scan_agent.as_ref().map(|a| a.hostname.as_str());
            let hostname = req_headers.get("x-hostname").cloned().unwrap_or_else(|| {
                agent_host
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("rhel-rpmdb-{ts}"))
            });
            let scan_id = scan_storage::generated_id(&hostname, "rpmdb-");
            if let Err((code, reason)) =
                scan_storage::authorize_upload(&hostname, &scan_id, agent_host)
            {
                send_error(&mut stream, code, reason);
                return;
            }
            match parse_rpmdb_report(&body) {
                Ok(report) => {
                    let os_version = req_headers
                        .get("x-os-version")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "9.4".to_string());
                    let arch = req_headers
                        .get("x-arch")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "x86_64".to_string());
                    let target_type = req_headers
                        .get("x-target-type")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "host".to_string());
                    let image_ref = req_headers.get("x-image-ref").cloned().unwrap_or_default();
                    let assigned_admin = req_headers
                        .get("x-assigned-admin")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| state.admins.get_assigned_admin(&hostname));
                    let tags: Vec<String> = req_headers
                        .get("x-tags")
                        .map(|s| {
                            s.split(',')
                                .map(|x| x.trim().to_string())
                                .filter(|x| !x.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();

                    let scan = HostScan {
                        scan_id: scan_id.clone(),
                        hostname: hostname.clone(),
                        os_name: "Red Hat Enterprise Linux".to_string(),
                        os_version,
                        arch,
                        kernel: String::new(),
                        scanned_at: format!("{}", ts),
                        scanner_version: "rpmdb.sqlite-direct".to_string(),
                        meta: TargetMeta {
                            target_type,
                            image_ref,
                            tags,
                            assigned_admin,
                            rpmdb_bad_blobs: Some(report.bad_blobs),
                            ..Default::default()
                        },
                        packages: report.packages,
                        services: Vec::new(),
                    };
                    let agent_scan_copy = scan_agent.as_ref().map(|_| scan.clone());
                    let summary = match state.store_scan(scan, agent_host, Some(&body)) {
                        Ok(summary) => summary,
                        Err((code, reason)) => {
                            send_error(&mut stream, code, reason);
                            return;
                        }
                    };
                    if let (Some(ref agt), Some(ref sc)) = (&scan_agent, &agent_scan_copy) {
                        agent_snapshots::record_legacy_scan_snapshot(
                            &state,
                            agt,
                            sc,
                            Some(&body),
                            Some(&summary),
                        );
                    }
                    state.audit.record(
                        &actor,
                        "rpmdb.upload",
                        &hostname,
                        if summary.meta.rpmdb_is_partial() {
                            "partial"
                        } else {
                            "ok"
                        },
                        &format!(
                            "bad_blobs={}, raw_bytes={}, pkgs={}, vuln={}, kev={}",
                            report.bad_blobs,
                            body.len(),
                            summary.total_packages,
                            summary.vulnerable_packages,
                            summary.kev_count
                        ),
                    );
                    send_json(&mut stream, 201, &summary.to_json(true));
                }
                Err(e) => {
                    let e = e.to_string();
                    state
                        .audit
                        .record(&actor, "rpmdb.upload", "unknown", "failed", &e);
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        // --- Control Plane: Enrollment Tokens, Direct Host Registration & Agents ---
        ("POST", "/api/v1/tokens/enrollment") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let label = {
                let s = v.get_str("label");
                if s.is_empty() {
                    "default-wave".to_string()
                } else {
                    s
                }
            };
            let default_admin = v.get_str("default_admin");
            let default_owner = v.get_str("owner");
            let default_tags = v.get_string_vec("tags");
            let ttl = v.get_f64("ttl_secs") as u64;
            let ttl = if ttl == 0 { 3600 } else { ttl };
            let max_uses = v.get_f64("max_uses") as u32;
            let max_uses = if max_uses == 0 { 5 } else { max_uses };

            let (token, expires_at) = match state.auth.create_enrollment_token_ext(
                &label,
                ttl,
                max_uses,
                &default_admin,
                &default_owner,
                default_tags,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    send_json(
                        &mut stream,
                        500,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                    return;
                }
            };
            state.audit.record(
                &admin_actor,
                "token.enrollment.create",
                &label,
                "ok",
                &format!(
                    "ttl={}s, max_uses={}, default_admin={}",
                    ttl, max_uses, default_admin
                ),
            );
            send_json(
                &mut stream,
                201,
                &obj(vec![
                    ("enrollment_token", JsonValue::String(token)),
                    ("label", JsonValue::String(label)),
                    ("default_admin", JsonValue::String(default_admin)),
                    ("expires_at", JsonValue::Number(expires_at as f64)),
                    ("max_uses", JsonValue::Number(max_uses as f64)),
                ]),
            );
        }
        ("POST", "/api/v1/hosts/register") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };
            let hostname = v.get_str("hostname");
            let os_name = v.get_str("os_name");
            let os_version = v.get_str("os_version");
            let arch = v.get_str("arch");
            let assigned_admin = v.get_str("assigned_admin");
            let root_capable = v
                .get("root_capable")
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            let mut meta = match v.get("meta").map(TargetMeta::checked_from_json).transpose() {
                Ok(meta) => meta.unwrap_or_default(),
                Err(e) => {
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                    return;
                }
            };
            let ip_list = v.get_string_vec("ip_addrs");
            if !ip_list.is_empty() {
                meta.ip_addrs = ip_list;
            }
            let tags_list = v.get_string_vec("tags");
            if !tags_list.is_empty() {
                meta.tags = tags_list;
            }

            if !assigned_admin.is_empty()
                && state.admins.find_active_admin(&assigned_admin).is_none()
            {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String(format!("active admin '{}' not found", assigned_admin)),
                    )]),
                );
                return;
            }

            match state.auth.register_host_direct(
                &hostname,
                &os_name,
                &os_version,
                &arch,
                meta,
                &assigned_admin,
                root_capable,
            ) {
                Ok((agent, plain_token)) => {
                    if !agent.assigned_admin.is_empty() {
                        let _ = state.assign_admin_everywhere(
                            Some(&agent.agent_id),
                            None,
                            Some(&agent.hostname),
                            &agent.assigned_admin,
                        );
                    }
                    state.audit.record(
                        &admin_actor,
                        "host.register",
                        &agent.hostname,
                        "ok",
                        &format!(
                            "agent_id={}, admin={}, root_capable={}",
                            agent.agent_id, agent.assigned_admin, agent.root_capable
                        ),
                    );
                    send_json(
                        &mut stream,
                        201,
                        &obj(vec![
                            ("agent", agent.to_json()),
                            ("agent_token", JsonValue::String(plain_token)),
                        ]),
                    );
                }
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("POST", "/api/v1/agents/enroll") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };
            let enroll_tok = v.get_str("enrollment_token");
            let hostname = v.get_str("hostname");
            let os_name = v.get_str("os_name");
            let os_version = v.get_str("os_version");
            let arch = v.get_str("arch");
            let kernel = v.get_str("kernel");
            let owner = v.get_str("owner");
            let service_mode = v.get_str("service_mode");
            let root_capable = v.get_bool("root_capable");
            let mut meta = match v.get("meta").map(TargetMeta::checked_from_json).transpose() {
                Ok(meta) => meta.unwrap_or_default(),
                Err(e) => {
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                    return;
                }
            };
            let top_tags = v.get_string_vec("tags");
            for t in top_tags {
                if !meta.tags.contains(&t) {
                    meta.tags.push(t);
                }
            }

            match state.auth.enroll_agent_full(
                &enroll_tok,
                &hostname,
                &os_name,
                &os_version,
                &arch,
                &kernel,
                meta,
                root_capable,
                &owner,
                &service_mode,
            ) {
                Ok((agent, agent_token)) => {
                    host_meta_api::persist_enroll_facts(
                        &state,
                        &agent.agent_id,
                        &body,
                        agent.enrolled_at,
                    );
                    if !agent.assigned_admin.is_empty() {
                        let _ = state.assign_admin_everywhere(
                            Some(&agent.agent_id),
                            None,
                            Some(&agent.hostname),
                            &agent.assigned_admin,
                        );
                    }
                    state.audit.record(
                        &format!("agent:{}", agent.agent_id),
                        "agent.enroll",
                        &agent.hostname,
                        "ok",
                        &format!(
                            "type={}, os={} {}, root={}, admin={}",
                            agent.meta.target_type,
                            agent.os_name,
                            agent.os_version,
                            agent.root_capable,
                            agent.assigned_admin
                        ),
                    );
                    send_json(
                        &mut stream,
                        201,
                        &obj(vec![
                            ("agent", agent.to_json()),
                            ("agent_token", JsonValue::String(agent_token)),
                            (
                                "signing_pubkey_hex",
                                JsonValue::String(state.trust_pki.active_signing_pubkey_hex()),
                            ),
                            (
                                "root_pubkey_hex",
                                JsonValue::String(state.trust_pki.root_pubkey_hex().to_string()),
                            ),
                        ]),
                    );
                }
                Err(e) => {
                    state
                        .audit
                        .record("anonymous", "agent.enroll", &hostname, "denied", &e);
                    send_json(
                        &mut stream,
                        401,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        ("GET", "/api/v1/agents") => {
            host_meta_api::handle_list_agents(&mut stream, &state);
        }
        ("GET", "/api/v1/hosts/metadata/export.csv") => {
            host_meta_api::handle_export_csv(&mut stream, &state);
        }
        ("POST", "/api/v1/hosts/metadata/import.csv") => {
            host_meta_api::handle_import_csv(&mut stream, &body, &admin_actor, &state);
        }
        // --- Jobs & Canary/Bulk Wave Rollout Campaigns ---
        ("GET", "/api/v1/jobs") => match state.jobs.list() {
            Ok(list) => send_json(
                &mut stream,
                200,
                &JsonValue::Array(list.into_iter().map(|v| v.to_json()).collect()),
            ),
            Err(e) => send_json(
                &mut stream,
                410,
                &obj(vec![("error", JsonValue::String(e))]),
            ),
        },
        ("POST", "/api/v1/jobs") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };
            let scan_id = v.get_str("scan_id");
            let agent_id = v.get_str("agent_id");
            let hostname = v.get_str("hostname");
            let action = v.get_str("action");
            let packages = v.get_string_vec("packages");
            let restart_policy = v.get_str("restart_policy");
            let dry_run = v.get_bool("dry_run");
            let force = v.get_bool("force");

            let resolved_scan = state.scans.read().ok().and_then(|m| {
                if !scan_id.is_empty() {
                    m.get(&scan_id).cloned()
                } else {
                    m.values().find(|s| s.hostname == hostname).cloned()
                }
            });

            if action == "remove" && !force {
                if let Some(ref scan) = resolved_scan {
                    let summary = state.matcher.read().unwrap().analyze(scan);
                    let g = build_dependency_graph(scan, &summary);
                    let rem = analyze_removal_impact(&g, scan, &packages);
                    if !rem.protected_conflicts.is_empty() {
                        let msg = format!(
                            "보호 패키지({:?}) 제거가 차단되었습니다. 강제 실행이 필요하면 force=true를 명시하세요.",
                            rem.protected_conflicts
                        );
                        state.audit.record(
                            &admin_actor,
                            "job.remove.create",
                            &scan.hostname,
                            "blocked",
                            &msg,
                        );
                        send_json(
                            &mut stream,
                            400,
                            &obj(vec![("error", JsonValue::String(msg))]),
                        );
                        return;
                    }
                }
            }

            let target_host = if !hostname.is_empty() {
                hostname
            } else if let Some(ref s) = resolved_scan {
                s.hostname.clone()
            } else {
                scan_id.clone()
            };

            let target_agent = if !agent_id.is_empty() {
                agent_id
            } else {
                state
                    .auth
                    .list_agents()
                    .into_iter()
                    .find(|a| !a.revoked && a.hostname == target_host)
                    .map(|a| a.agent_id)
                    .unwrap_or_else(|| target_host.clone())
            };

            let effective_scan_id = if !scan_id.is_empty() {
                scan_id
            } else {
                resolved_scan.map(|s| s.scan_id).unwrap_or_default()
            };

            match state.jobs.enqueue_ext(
                &effective_scan_id,
                "",
                0,
                &target_agent,
                &target_host,
                &action,
                packages.clone(),
                &restart_policy,
                dry_run,
                force,
                &admin_actor,
            ) {
                Ok(job) => {
                    state.audit.record(
                        &admin_actor,
                        &format!("job.{}.create", action),
                        &job.hostname,
                        "ok",
                        &format!(
                            "job_id={}, agent_id={}, dry_run={}, policy={}, pkgs={:?}",
                            job.job_id, job.agent_id, dry_run, job.restart_policy, packages
                        ),
                    );
                    send_json(&mut stream, 201, &job.to_json());
                }
                Err(e) => {
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        ("GET", "/api/v1/campaigns") => match state.rollouts.list() {
            Ok(list) => send_json(
                &mut stream,
                200,
                &JsonValue::Array(list.into_iter().map(|v| v.to_json()).collect()),
            ),
            Err(e) => send_json(
                &mut stream,
                410,
                &obj(vec![("error", JsonValue::String(e))]),
            ),
        },
        ("POST", "/api/v1/campaigns") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };
            let name = v.get_str("name");
            let scan_ids = v.get_string_vec("scan_ids");
            let packages = v.get_string_vec("packages");
            let restart_policy = v.get_str("restart_policy");
            let dry_run = v.get_bool("dry_run");
            let auto_advance = v.get_bool("auto_advance");
            let bulk_wave_size = (v.get_f64("bulk_wave_size") as usize).max(2);

            match state.create_rollout_from_scans(
                &admin_actor,
                &name,
                &scan_ids,
                packages,
                &restart_policy,
                dry_run,
                auto_advance,
                bulk_wave_size,
            ) {
                Ok((camp, wave0)) => send_json(
                    &mut stream,
                    201,
                    &obj(vec![
                        ("campaign", camp.to_json()),
                        (
                            "dispatched_jobs",
                            JsonValue::Array(wave0.into_iter().map(|j| j.to_json()).collect()),
                        ),
                    ]),
                ),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("GET", "/api/v1/audit") => {
            let (valid, total) = state.audit.verify_chain();
            let entries: Vec<JsonValue> = state
                .audit
                .list(250)
                .into_iter()
                .map(|e| e.to_json())
                .collect();
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("chain_valid", JsonValue::Bool(valid)),
                    ("total_entries", JsonValue::Number(total as f64)),
                    ("entries", JsonValue::Array(entries)),
                ]),
            );
        }
        _ if path.starts_with("/api/v1/repocache/sources/") => {
            handle_repocache_source_action(
                &mut stream,
                method,
                path,
                &body_str,
                &admin_actor,
                &state,
            );
        }
        _ if path.starts_with("/api/v1/admins/") => {
            handle_admin_action(&mut stream, method, path, &admin_actor, &state);
        }
        _ if path.starts_with("/api/v1/scans/") => {
            handle_scan_action(&mut stream, method, path, &body_str, &admin_actor, &state);
        }
        _ if path.starts_with("/api/v1/agents/") => {
            handle_agent_action(
                &mut stream,
                method,
                path,
                &query,
                &body,
                &body_str,
                &bearer_token,
                scan_agent.as_ref(),
                &admin_actor,
                &state,
            );
        }
        _ if path.starts_with("/api/v1/secdb/jobs/") => {
            handle_secdb_job_action(&mut stream, method, path, &body_str, &admin_actor, &state);
        }
        _ if path.starts_with("/api/v1/jobs/") => {
            handle_job_action(
                &mut stream,
                method,
                path,
                &body_str,
                &bearer_token,
                &admin_actor,
                &state,
            );
        }
        _ if path.starts_with("/api/v1/campaigns/") => {
            handle_campaign_action(&mut stream, method, path, &admin_actor, &state);
        }
        ("POST", "/api/v1/stream/batch") => {
            stream_delivery::handle_stream_batch(
                &mut stream,
                &body,
                &state.stream_gateway,
                state
                    .limits
                    .write_time
                    .max(std::time::Duration::from_secs(30)),
            );
        }
        ("GET", p) if p.starts_with("/api/v1/blobs/sha256/") => {
            let sha_param = p.trim_start_matches("/api/v1/blobs/sha256/");
            stream_delivery::handle_blob_get(
                &mut stream,
                sha_param,
                req_headers.get("range").map(String::as_str),
                &state.stream_gateway,
                state
                    .limits
                    .write_time
                    .max(std::time::Duration::from_secs(30)),
            );
        }
        _ if path.starts_with("/api/v1/trust/") => {
            trust_pki_api::handle_trust_route(
                &mut stream,
                method,
                path,
                &body,
                &admin_actor,
                &state,
            );
        }
        _ if path.starts_with("/api/v1/mirror-ops/") => {
            mirror_ops_api::handle_mirror_ops_route(
                &mut stream,
                method,
                path,
                &query,
                &body,
                &admin_actor,
                &state,
            );
        }
        _ if path.starts_with("/api/v1/node-ops/") => {
            node_ops_api::handle_node_ops_route(
                &mut stream,
                method,
                path,
                &query,
                &req_headers,
                &body,
                scan_agent.as_ref(),
                &admin_actor,
                &state,
            );
        }
        _ if path.starts_with("/api/v1/vulns/") => {
            vuln_review_api::handle_vulns_route(
                &mut stream,
                method,
                path,
                &query,
                &body,
                &admin_actor,
                &state,
            );
        }
        _ if path.starts_with("/api/v1/planner/") => {
            patch_planner::handle_planner_route(
                &mut stream,
                method,
                path,
                &query,
                &body,
                &admin_actor,
                &state,
            );
        }
        _ => {
            send_json(
                &mut stream,
                404,
                &obj(vec![("error", JsonValue::String("not found".to_string()))]),
            );
        }
    }
}

/// `/api/v1/secdb/jobs/{id}` (상태), `.../log` (로그 전문), `.../artifacts/{name}`
/// (산출물 내려받기), `DELETE .../{id}` (끝난 작업 정리)를 처리한다.
fn handle_secdb_job_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body_str: &str,
    admin_actor: &str,
    state: &Arc<AppState>,
) {
    let trimmed = path
        .trim_start_matches("/api/v1/secdb/jobs/")
        .trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    match (method, parts.as_slice()) {
        ("GET", [job_id]) => match state.secdb_jobs.get_json(job_id) {
            Some(job) => send_json(stream, 200, &job),
            None => send_json(
                stream,
                404,
                &obj(vec![(
                    "error",
                    JsonValue::String("찾을 수 없는 작업 번호입니다.".to_string()),
                )]),
            ),
        },
        ("GET", [job_id, "log"]) => match state.secdb_jobs.log_text(job_id) {
            Some(text) => send_response(
                stream,
                200,
                "text/plain; charset=utf-8",
                text.as_bytes(),
                None,
            ),
            None => send_json(
                stream,
                404,
                &obj(vec![(
                    "error",
                    JsonValue::String("작업 로그를 찾을 수 없습니다.".to_string()),
                )]),
            ),
        },
        ("GET", [job_id, "artifacts", name]) => {
            let Some(artifact) = state.secdb_jobs.artifact_path(job_id, name) else {
                send_json(
                    stream,
                    404,
                    &obj(vec![(
                        "error",
                        JsonValue::String("내려받을 산출물을 찾을 수 없습니다.".to_string()),
                    )]),
                );
                return;
            };
            let Ok(meta) = fs::metadata(&artifact) else {
                send_json(
                    stream,
                    404,
                    &obj(vec![(
                        "error",
                        JsonValue::String("내려받을 산출물을 찾을 수 없습니다.".to_string()),
                    )]),
                );
                return;
            };
            let Ok(file) = fs::File::open(&artifact) else {
                send_json(
                    stream,
                    404,
                    &obj(vec![(
                        "error",
                        JsonValue::String("내려받을 산출물을 찾을 수 없습니다.".to_string()),
                    )]),
                );
                return;
            };
            state.audit.record(
                admin_actor,
                "secdb.job.artifact",
                "secdb",
                "ok",
                &format!("job_id={}, name={}, bytes={}", job_id, name, meta.len()),
            );
            send_file(
                stream,
                file,
                meta.len(),
                "application/octet-stream",
                &format!("attachment; filename=\"{name}\""),
            );
        }
        ("POST", [job_id, "cancel"]) => match state.secdb_jobs.cancel_job(job_id) {
            Ok(job) => {
                state.audit.record(
                    admin_actor,
                    "secdb.job.cancel",
                    "secdb",
                    "ok",
                    &format!("job_id={job_id}"),
                );
                send_json(stream, 200, &job);
            }
            Err(message) => {
                let status = if message.contains("찾을 수 없는") {
                    404
                } else {
                    400
                };
                state
                    .audit
                    .record(admin_actor, "secdb.job.cancel", "secdb", "denied", &message);
                send_json(
                    stream,
                    status,
                    &obj(vec![("error", JsonValue::String(message))]),
                );
            }
        },
        ("POST", [job_id, "publish"]) => {
            let requested = json::parse(body_str)
                .ok()
                .map(|v| v.get_str("artifact"))
                .filter(|s| !s.is_empty());
            let (artifact_path, artifact_name) = match state
                .secdb_jobs
                .publishable_artifact(job_id, requested.as_deref())
            {
                Ok(found) => found,
                Err(message) => {
                    let status = if message.contains("찾을 수 없는") {
                        404
                    } else {
                        400
                    };
                    state.audit.record(
                        admin_actor,
                        "secdb.job.publish",
                        "secdb",
                        "denied",
                        &message,
                    );
                    send_json(
                        stream,
                        status,
                        &obj(vec![("error", JsonValue::String(message))]),
                    );
                    return;
                }
            };
            let base = artifact_name
                .strip_suffix(".sqlite.zst")
                .or_else(|| artifact_name.strip_suffix(".sqlite"))
                .or_else(|| artifact_name.strip_suffix(".json"))
                .unwrap_or(&artifact_name);
            let package_name = format!("{base}.secdb");
            let package_path = artifact_path.with_file_name(&package_name);
            match state.sign_and_publish_artifact(&artifact_path, &package_path) {
                Ok(((version, backend, count, digest, _), sequence, package_bytes)) => {
                    state
                        .secdb_jobs
                        .register_artifact(job_id, &package_name, package_bytes);
                    state.audit.record(
                        admin_actor,
                        "secdb.job.publish",
                        "secdb",
                        "ok",
                        &format!(
                            "job_id={}, artifact={}, package={}, seq={}, sha256={}",
                            job_id,
                            artifact_name,
                            package_name,
                            sequence,
                            &digest[..16.min(digest.len())]
                        ),
                    );
                    let rescan = vuln_review_api::reanalyze_all_inventories(
                        state,
                        admin_actor,
                        "secdb.job.publish",
                    );
                    send_json(
                        stream,
                        200,
                        &obj(vec![
                            ("status", JsonValue::String("published".to_string())),
                            ("version", JsonValue::String(version)),
                            ("backend", JsonValue::String(backend)),
                            ("advisory_count", JsonValue::Number(count as f64)),
                            ("active", JsonValue::String(digest)),
                            ("sequence_number", JsonValue::Number(sequence as f64)),
                            ("source_artifact", JsonValue::String(artifact_name)),
                            ("package_artifact", JsonValue::String(package_name)),
                            (
                                "reanalyzed_hosts",
                                JsonValue::Number(
                                    rescan["reanalyzed_hosts"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "total_findings",
                                JsonValue::Number(
                                    rescan["total_findings"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "kev_findings",
                                JsonValue::Number(
                                    rescan["kev_findings"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                            (
                                "rescan_ms",
                                JsonValue::Number(
                                    rescan["elapsed_ms"].as_u64().unwrap_or(0) as f64,
                                ),
                            ),
                        ]),
                    );
                }
                Err(e) => e.respond(stream, state, admin_actor, "secdb.job.publish"),
            }
        }
        ("DELETE", [job_id]) => match state.secdb_jobs.delete_job(job_id) {
            Ok(()) => {
                state.audit.record(
                    admin_actor,
                    "secdb.job.delete",
                    "secdb",
                    "ok",
                    &format!("job_id={}", job_id),
                );
                send_json(
                    stream,
                    200,
                    &obj(vec![("status", JsonValue::String("deleted".to_string()))]),
                );
            }
            Err(message) => {
                let status = if message.contains("찾을 수 없는") {
                    404
                } else {
                    400
                };
                state
                    .audit
                    .record(admin_actor, "secdb.job.delete", "secdb", "denied", &message);
                send_json(
                    stream,
                    status,
                    &obj(vec![("error", JsonValue::String(message))]),
                );
            }
        },
        _ => send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("invalid secdb job endpoint".to_string()),
            )]),
        ),
    }
}

fn handle_repocache_source_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body_str: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path
        .trim_start_matches("/api/v1/repocache/sources/")
        .trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() > 2 || parts[0].is_empty() {
        send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("invalid repo source endpoint".to_string()),
            )]),
        );
        return;
    }
    let repo_id = percent_decode(parts[0]);
    if StorageName::new(&repo_id).is_err() {
        send_error(stream, 400, "invalid repository name");
        return;
    }
    let action = if parts.len() > 1 { parts[1] } else { "" };

    if (method == "DELETE" && action.is_empty()) || (method == "POST" && action == "remove") {
        if let Err(e) = state.repocache.remove_source(&repo_id) {
            send_error(stream, 400, &e);
            return;
        }
        {
            let mut cfg = state.repo_config.write().unwrap();
            let mut updated = cfg.clone();
            updated.remove_repo(&repo_id);
            if updated.save(&state.repo_config_path).is_err() {
                send_error(stream, 500, "could not save repository configuration");
                return;
            }
            *cfg = updated;
        }

        state.audit.record(
            admin_actor,
            "repocache.source.remove",
            &repo_id,
            "ok",
            "removed from config and repocache.sqlite",
        );
        send_json(stream, 200, &state.get_repo_config_view());
        return;
    }

    if method == "POST" && action == "toggle" {
        let v = json::parse(body_str).unwrap_or(JsonValue::Null);
        let enabled = v.get_bool("enabled");
        {
            let mut cfg = state.repo_config.write().unwrap();
            cfg.set_enabled(&repo_id, enabled);
            let _ = cfg.save(&state.repo_config_path);
        }
        let _ = state.repocache.set_source_enabled(&repo_id, enabled);
        state.audit.record(
            admin_actor,
            "repocache.source.toggle",
            &repo_id,
            "ok",
            &format!("enabled={}", enabled),
        );
        send_json(stream, 200, &state.get_repo_config_view());
        return;
    }

    send_json(
        stream,
        404,
        &obj(vec![(
            "error",
            JsonValue::String("unknown repo source action".to_string()),
        )]),
    );
}

fn classify_pkg_file_kind(path: &str) -> &'static str {
    let p = path.trim();
    if p.contains("/systemd/system/")
        && (p.ends_with(".service") || p.ends_with(".socket") || p.ends_with(".timer"))
    {
        "service"
    } else if p.starts_with("/usr/bin/")
        || p.starts_with("/usr/sbin/")
        || p.starts_with("/bin/")
        || p.starts_with("/sbin/")
        || p.starts_with("/usr/libexec/")
    {
        "executable"
    } else if p.starts_with("/etc/") {
        "config"
    } else if p.contains(".so") {
        "library"
    } else {
        "file"
    }
}

fn enrich_package_detail_with_files(
    state: &AppState,
    res: &mut JsonValue,
    agent_id_opt: Option<&str>,
) {
    let pkg_name = res.get_str("name");
    let pkg_sha = res.get_str("pkg_sha256");
    let download_url = res.get_str("download_url");
    let mut files: Vec<String> = Vec::new();
    let mut source = "repocache_primary".to_string();

    // 1. Try live host rpmdb snapshot first if agent_id is given (exact installed files on that host!)
    if let Some(aid) = agent_id_opt {
        if let Some(snap) = state.snapshots.latest_for_agent(aid) {
            if let Some(pkgs) = patch_planner::read_agent_rpmdb_package_files(&state.scan_dir, &snap)
            {
                let mut set = std::collections::BTreeSet::new();
                for p in pkgs {
                    if p.name == pkg_name {
                        for f in p.files {
                            set.insert(f);
                        }
                    }
                }
                if !set.is_empty() {
                    files = set.into_iter().collect();
                    source = format!("host_rpmdb ({aid})");
                }
            }
        }
    }

    // 2. Fallback: read full RPM header directly from local NAS CAS pool or local repo file
    if files.is_empty() {
        let sha_low = pkg_sha.trim().to_ascii_lowercase();
        let mut candidate_rpm: Option<PathBuf> = None;
        if sha_low.len() == 64 && sha_low.bytes().all(|b| b.is_ascii_hexdigit()) {
            let cas = state
                .stream_gateway
                .mirror_root()
                .join("pool")
                .join("sha256")
                .join(&sha_low[..2])
                .join(format!("{sha_low}.rpm"));
            if cas.is_file() {
                candidate_rpm = Some(cas);
            }
        }
        if candidate_rpm.is_none()
            && !download_url.starts_with("http://")
            && !download_url.starts_with("https://")
        {
            let p = PathBuf::from(download_url.strip_prefix("file://").unwrap_or(&download_url));
            if p.is_file() {
                candidate_rpm = Some(p);
            }
        }
        if let Some(rpm_path) = candidate_rpm {
            if let Some(rpm_files) = patch_planner::read_rpm_file_paths_from_disk(&rpm_path) {
                if !rpm_files.is_empty() {
                    files = rpm_files;
                    source = "nas_rpm_header".to_string();
                }
            }
        }
    }

    // 3. Fallback: repocache primary file paths already in JSON
    if files.is_empty() {
        if let Some(arr) = res.get("files").and_then(|v| v.as_array()) {
            files = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
        }
    }

    let mut executables: Vec<String> = Vec::new();
    let mut configs: Vec<String> = Vec::new();
    let mut services: Vec<String> = Vec::new();
    let mut libraries: Vec<String> = Vec::new();
    let mut other_files: Vec<String> = Vec::new();
    for f in &files {
        match classify_pkg_file_kind(f) {
            "executable" => executables.push(f.clone()),
            "config" => configs.push(f.clone()),
            "service" => services.push(f.clone()),
            "library" => libraries.push(f.clone()),
            _ => other_files.push(f.clone()),
        }
    }
    let files_total = files.len();
    let capped_all: Vec<String> = files.into_iter().take(400).collect();

    if let JsonValue::Object(map) = res {
        map.insert("files_source".to_string(), JsonValue::String(source));
        map.insert(
            "files_total".to_string(),
            JsonValue::Number(files_total as f64),
        );
        map.insert(
            "executables".to_string(),
            str_array(&executables.into_iter().take(120).collect::<Vec<_>>()),
        );
        map.insert(
            "config_files".to_string(),
            str_array(&configs.into_iter().take(120).collect::<Vec<_>>()),
        );
        map.insert(
            "service_files".to_string(),
            str_array(&services.into_iter().take(60).collect::<Vec<_>>()),
        );
        map.insert(
            "library_files".to_string(),
            str_array(&libraries.into_iter().take(120).collect::<Vec<_>>()),
        );
        map.insert("all_files".to_string(), str_array(&capped_all));
    }
}

fn handle_repocache_file_owners(
    stream: &mut TcpStream,
    state: &AppState,
    path_q: &str,
    arch: &str,
    os_version: Option<&str>,
    agent_id_opt: Option<&str>,
    limit: usize,
) {
    let q = path_q.trim();
    if q.is_empty() {
        send_json(
            stream,
            200,
            &obj(vec![
                ("query", JsonValue::String(String::new())),
                ("total", JsonValue::Number(0.0)),
                ("matches", JsonValue::Array(Vec::new())),
            ]),
        );
        return;
    }

    let mut combined: Vec<JsonValue> = Vec::new();
    let mut seen: std::collections::BTreeSet<(String, String, String)> =
        std::collections::BTreeSet::new();

    // 1. Live host rpmdb lookup (exact `rpm -qf` across ALL files on the selected host!)
    if let Some(aid) = agent_id_opt {
        if let Some(snap) = state.snapshots.latest_for_agent(aid) {
            if let Some(pkgs) = patch_planner::read_agent_rpmdb_package_files(&state.scan_dir, &snap)
            {
                let q_low = q.to_ascii_lowercase();
                let mut host_hits: Vec<(u8, String, String, String, String)> = Vec::new();
                for p in pkgs {
                    for f in p.files {
                        let f_low = f.to_ascii_lowercase();
                        let rank = if f == q {
                            Some(0)
                        } else if f.ends_with(&format!("/{q}")) {
                            Some(1)
                        } else if f_low.contains(&q_low) {
                            Some(2)
                        } else {
                            None
                        };
                        if let Some(rk) = rank {
                            host_hits.push((rk, f, p.name.clone(), p.evr.clone(), p.arch.clone()));
                        }
                    }
                }
                host_hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.len().cmp(&b.1.len())));
                for (_, fp, pname, evr, parch) in host_hits.into_iter().take(limit) {
                    if seen.insert((fp.clone(), pname.clone(), "host_rpmdb".to_string())) {
                        combined.push(obj(vec![
                            ("file_path", JsonValue::String(fp.clone())),
                            (
                                "kind",
                                JsonValue::String(classify_pkg_file_kind(&fp).to_string()),
                            ),
                            ("name", JsonValue::String(pname.clone())),
                            ("evr", JsonValue::String(evr.clone())),
                            ("arch", JsonValue::String(parch.clone())),
                            (
                                "repo_id",
                                JsonValue::String(format!("호스트 설치됨 ({aid})")),
                            ),
                            ("nevra", JsonValue::String(format!("{pname}-{evr}.{parch}"))),
                            ("source", JsonValue::String("host_rpmdb".to_string())),
                            ("agent_id", JsonValue::String(aid.to_string())),
                        ]));
                    }
                }
            }
        }
    }

    // 2. Repository catalog lookup across all enabled mirrors
    if let Ok(repo_res) = state
        .repocache
        .query_file_owners(q, arch, os_version, limit)
    {
        if let Some(arr) = repo_res.get("matches").and_then(|v| v.as_array()) {
            for item in arr {
                if combined.len() >= limit {
                    break;
                }
                let fp = item.get_str("file_path");
                let pn = item.get_str("name");
                if seen.insert((fp, pn, "repocache".to_string())) {
                    combined.push(item.clone());
                }
            }
        }
    }

    send_json(
        stream,
        200,
        &obj(vec![
            ("query", JsonValue::String(q.to_string())),
            ("total", JsonValue::Number(combined.len() as f64)),
            ("matches", JsonValue::Array(combined)),
        ]),
    );
}

fn validate_mirror_root(state: &AppState, requested: &str) -> Result<PathBuf, String> {
    let trimmed = requested.trim();
    let candidate = if trimmed.is_empty() {
        state.mirror_root.clone().ok_or_else(|| {
            "mirror_root is required (or configure RHEL_MIRROR_ROOT / --mirror-root)".to_string()
        })?
    } else {
        let p = Path::new(trimmed);
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("mirror_root must not contain parent directory traversal".to_string());
        }
        p.to_path_buf()
    };

    let meta = fs::symlink_metadata(&candidate)
        .map_err(|e| format!("mirror_root {}: {}", candidate.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked mirror_root {}",
            candidate.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "mirror_root {} is not a directory",
            candidate.display()
        ));
    }
    let canon_candidate = candidate
        .canonicalize()
        .map_err(|e| format!("canonicalize mirror_root {}: {}", candidate.display(), e))?;

    let mut allowed: Vec<&PathBuf> = Vec::new();
    if let Some(ref mr) = state.mirror_root {
        allowed.push(mr);
    }
    for r in &state.allowed_mirror_roots {
        allowed.push(r);
    }
    for root in allowed {
        let Ok(rmeta) = fs::symlink_metadata(root) else {
            continue;
        };
        if rmeta.file_type().is_symlink() || !rmeta.is_dir() {
            continue;
        }
        if let Ok(canon_root) = root.canonicalize() {
            if canon_candidate == canon_root || canon_candidate.starts_with(&canon_root) {
                return Ok(canon_candidate);
            }
        }
    }
    Err(format!(
        "mirror_root {} is outside allowed mirror roots",
        candidate.display()
    ))
}

fn handle_repocache_mirror_discover(
    stream: &mut TcpStream,
    body_str: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let v = if body_str.trim().is_empty() {
        obj(vec![])
    } else {
        match json::parse(body_str) {
            Ok(val) => val,
            Err(_) => {
                send_error(stream, 400, "invalid json");
                return;
            }
        }
    };
    let mirror_root_req = v.get_str("mirror_root");
    let mirror_path = match validate_mirror_root(state, &mirror_root_req) {
        Ok(p) => p,
        Err(e) => {
            state.audit.record(
                admin_actor,
                "repocache.mirror.discover",
                &mirror_root_req,
                "denied",
                &e,
            );
            send_error(stream, 400, &e);
            return;
        }
    };
    let discovered = match discover_local_mirror_repos(&mirror_path) {
        Ok(list) => list,
        Err(e) => {
            send_error(stream, 400, &e);
            return;
        }
    };
    let existing_map: BTreeMap<String, bool> = {
        let cfg = state.repo_config.read().unwrap();
        cfg.repositories
            .iter()
            .map(|r| (r.repo_id.clone(), r.enabled))
            .collect()
    };
    let repos_json: Vec<JsonValue> = discovered
        .iter()
        .map(|r| {
            let mut j = r.to_json();
            if let JsonValue::Object(ref mut map) = j {
                let already = existing_map.contains_key(&r.repo_id);
                map.insert("already_registered".to_string(), JsonValue::Bool(already));
                map.insert(
                    "enabled".to_string(),
                    JsonValue::Bool(*existing_map.get(&r.repo_id).unwrap_or(&false)),
                );
            }
            j
        })
        .collect();
    send_json(
        stream,
        200,
        &obj(vec![
            (
                "mirror_root",
                JsonValue::String(mirror_path.to_string_lossy().to_string()),
            ),
            (
                "discovered_count",
                JsonValue::Number(discovered.len() as f64),
            ),
            ("discovered_repos", JsonValue::Array(repos_json)),
        ]),
    );
}

fn handle_repocache_mirror_import(
    stream: &mut TcpStream,
    body_str: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let v = if body_str.trim().is_empty() {
        obj(vec![])
    } else {
        match json::parse(body_str) {
            Ok(val) => val,
            Err(_) => {
                send_error(stream, 400, "invalid json");
                return;
            }
        }
    };
    let only = v.get_string_vec("only");
    for id in &only {
        if StorageName::new(id).is_err() {
            send_error(stream, 400, "invalid repository name in only filter");
            return;
        }
    }
    let enable = v
        .get("enable")
        .or_else(|| v.get("enabled"))
        .and_then(|b| b.as_bool())
        .unwrap_or(true);
    let sync = v.get_bool("sync");
    let mirror_root_req = v.get_str("mirror_root");

    let mirror_path = match validate_mirror_root(state, &mirror_root_req) {
        Ok(p) => p,
        Err(e) => {
            state.audit.record(
                admin_actor,
                "repocache.mirror.import",
                &mirror_root_req,
                "denied",
                &e,
            );
            send_error(stream, 400, &e);
            return;
        }
    };

    let discovered = match discover_local_mirror_repos(&mirror_path) {
        Ok(list) => list,
        Err(e) => {
            state.audit.record(
                admin_actor,
                "repocache.mirror.import",
                &mirror_path.to_string_lossy(),
                "failed",
                &e,
            );
            send_error(stream, 400, &e);
            return;
        }
    };

    let only_set: std::collections::BTreeSet<String> = only.into_iter().collect();
    let selected: Vec<_> = discovered
        .iter()
        .filter(|r| only_set.is_empty() || only_set.contains(&r.repo_id))
        .cloned()
        .collect();

    let (settings, total_repos) = {
        let mut cfg = state.repo_config.write().unwrap();
        let mut updated = cfg.clone();
        for item in &selected {
            updated.upsert_repo(item.to_entry_config(enable));
        }
        if let Err(e) = updated.save(&state.repo_config_path) {
            state.audit.record(
                admin_actor,
                "repocache.mirror.import",
                &mirror_path.to_string_lossy(),
                "failed",
                &e,
            );
            send_error(stream, 500, "could not save repository configuration");
            return;
        }
        let s = updated.settings.clone();
        let cnt = updated.repositories.len();
        *cfg = updated;
        (s, cnt)
    };

    let sync_result = if sync && !selected.is_empty() {
        let specs: Vec<RepoSourceSpec> = selected
            .iter()
            .map(|r| RepoSourceSpec {
                repo_id: r.repo_id.clone(),
                source_url: r.source_url.clone(),
                priority: r.priority,
                enabled: enable,
            })
            .collect();
        match state
            .repocache
            .sync_sources_with_settings(&specs, &settings, false)
        {
            Ok(res) => res,
            Err(e) => {
                state.audit.record(
                    admin_actor,
                    "repocache.mirror.import",
                    &mirror_path.to_string_lossy(),
                    "failed",
                    &e,
                );
                send_error(stream, 400, &e);
                return;
            }
        }
    } else {
        JsonValue::Null
    };

    state.audit.record(
        admin_actor,
        "repocache.mirror.import",
        &mirror_path.to_string_lossy(),
        "ok",
        &format!(
            "discovered={}, imported={}, enabled={}, sync={}",
            discovered.len(),
            selected.len(),
            enable,
            sync
        ),
    );

    let imported_json: Vec<JsonValue> = selected
        .iter()
        .map(|r| {
            let mut j = r.to_json();
            if let JsonValue::Object(ref mut map) = j {
                map.insert("enabled".to_string(), JsonValue::Bool(enable));
            }
            j
        })
        .collect();

    send_json(
        stream,
        200,
        &obj(vec![
            (
                "mirror_root",
                JsonValue::String(mirror_path.to_string_lossy().to_string()),
            ),
            (
                "discovered_count",
                JsonValue::Number(discovered.len() as f64),
            ),
            ("imported_count", JsonValue::Number(selected.len() as f64)),
            ("enabled", JsonValue::Bool(enable)),
            ("synced", JsonValue::Bool(sync)),
            ("imported_repos", JsonValue::Array(imported_json)),
            ("sync_result", sync_result),
            ("repositories_total", JsonValue::Number(total_repos as f64)),
        ]),
    );
}

fn handle_admin_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/admins/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() == 2 && method == "POST" && parts[1] == "deactivate" {
        match state.admins.deactivate_admin(parts[0]) {
            Ok(adm) => {
                state.audit.record(
                    admin_actor,
                    "admin.deactivate",
                    &adm.username,
                    "ok",
                    &format!("admin_id={}", adm.admin_id),
                );
                send_json(stream, 200, &adm.to_json());
            }
            Err(e) => send_json(stream, 404, &obj(vec![("error", JsonValue::String(e))])),
        }
    } else {
        send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("unknown admin endpoint".to_string()),
            )]),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_agent_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
    body_bytes: &[u8],
    body_str: &str,
    bearer_token: &str,
    scan_agent: Option<&AgentRecord>,
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/agents/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.is_empty() || parts[0].is_empty() {
        send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("invalid agent endpoint".to_string()),
            )]),
        );
        return;
    }
    let agent_id = parts[0];
    let action = if parts.len() > 1 {
        parts[1..].join("/")
    } else {
        String::new()
    };

    if (method == "DELETE" && action.is_empty()) || (method == "POST" && action == "remove") {
        let remove_scans = query
            .get("remove_scans")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);
        match state.auth.remove_agent(agent_id) {
            Ok(removed) => {
                let _ = state.host_meta.remove_agent(agent_id);
                if let Ok(mut cache) = state.fleet_summary_cache.write() {
                    cache.remove(agent_id);
                }
                if remove_scans {
                    if let Ok(retired) = state.snapshots.remove_for_agent(agent_id) {
                        agent_snapshots::remove_agent_artifacts(
                            &state.scan_dir,
                            agent_id,
                            &retired,
                        );
                    }
                    if let Ok(mut guard) = state.scans.write() {
                        let to_del: Vec<String> = guard
                            .values()
                            .filter(|s| s.hostname == removed.hostname)
                            .map(|s| s.scan_id.clone())
                            .collect();
                        for sid in to_del {
                            if state.records.remove(&sid).is_err() {
                                send_error(stream, 500, "could not remove scan");
                                return;
                            }
                            guard.remove(&sid);
                        }
                    }
                }
                state.audit.record(
                    admin_actor,
                    "host.remove",
                    &removed.hostname,
                    "ok",
                    &format!(
                        "agent_id={}, remove_scans={}",
                        removed.agent_id, remove_scans
                    ),
                );
                send_json(
                    stream,
                    200,
                    &obj(vec![
                        ("removed", JsonValue::Bool(true)),
                        ("agent", removed.to_json()),
                    ]),
                );
            }
            Err(e) => send_json(stream, 404, &obj(vec![("error", JsonValue::String(e))])),
        }
        return;
    }

    match (method, action.as_str()) {
        ("POST", "snapshot") => {
            agent_snapshots::handle_agent_snapshot_upload(
                stream,
                agent_id,
                body_bytes,
                scan_agent,
                admin_actor,
                state,
            );
        }
        ("POST", "heartbeat") => {
            agent_snapshots::handle_agent_heartbeat(stream, agent_id, body_str, scan_agent, state);
        }
        ("GET", "snapshot") => {
            agent_snapshots::handle_get_agent_snapshot(stream, agent_id, state);
        }
        ("GET", "snapshots") => {
            agent_snapshots::handle_get_agent_snapshots_history(stream, agent_id, state);
        }
        ("GET", "profile") => {
            host_meta_api::handle_get_profile(stream, agent_id, state);
        }
        ("GET", "metadata") => {
            host_meta_api::handle_get_metadata(stream, agent_id, state);
        }
        ("PUT" | "POST", "metadata") => {
            host_meta_api::handle_put_metadata(stream, agent_id, body_bytes, admin_actor, state);
        }
        ("POST", "revoke") => match state.auth.revoke_agent(agent_id) {
            Ok(agt) => {
                state.audit.record(
                    admin_actor,
                    "agent.revoke",
                    &agt.hostname,
                    "ok",
                    &format!("agent_id={}", agt.agent_id),
                );
                send_json(stream, 200, &agt.to_json());
            }
            Err(e) => send_json(stream, 404, &obj(vec![("error", JsonValue::String(e))])),
        },
        ("POST", "assign-admin") => {
            let v = json::parse(body_str).unwrap_or(JsonValue::Null);
            let admin_username = v.get_str("admin_username");
            match state.assign_admin_everywhere(Some(agent_id), None, None, &admin_username) {
                Ok(canonical) => {
                    let agt: Option<AgentRecord> = state.auth.get_agent(agent_id);
                    let host = agt
                        .as_ref()
                        .map(|a| a.hostname.clone())
                        .unwrap_or_else(|| agent_id.to_string());
                    state.audit.record(
                        admin_actor,
                        "host.assign_admin",
                        &host,
                        "ok",
                        &format!("agent_id={}, assigned_admin={}", agent_id, canonical),
                    );
                    send_json(
                        stream,
                        200,
                        &agt.map(|a| a.to_json()).unwrap_or_else(|| {
                            obj(vec![("assigned_admin", JsonValue::String(canonical))])
                        }),
                    );
                }
                Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("GET", "jobs/next") => {
            if !bearer_token.is_empty() && state.auth.verify_bearer(bearer_token).is_none() {
                send_json(
                    stream,
                    401,
                    &obj(vec![(
                        "error",
                        JsonValue::String("unauthorized".to_string()),
                    )]),
                );
                return;
            }
            send_json(
                stream,
                410,
                &obj(vec![(
                    "error",
                    JsonValue::String(
                        "unsigned job dispatch retired; use the authenticated node endpoint".into(),
                    ),
                )]),
            );
        }
        _ => send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("unknown agent action".to_string()),
            )]),
        ),
    }
}

fn handle_job_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body_str: &str,
    bearer_token: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/jobs/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() != 2 || method != "POST" {
        send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("unknown job action".to_string()),
            )]),
        );
        return;
    }

    let job_id = parts[0];
    match parts[1] {
        "bundle" => {
            if !bearer_token.is_empty()
                && state.auth.verify_bearer(bearer_token).is_none()
                && state.admins.verify_api_key(bearer_token).is_none()
            {
                send_json(
                    stream,
                    401,
                    &obj(vec![(
                        "error",
                        JsonValue::String("unauthorized".to_string()),
                    )]),
                );
                return;
            }
            match state.build_bundle_for_job(job_id) {
                Ok((job, bytes, rpm_count)) => {
                    state.audit.record(
                        &format!("agent:{}", job.agent_id),
                        "job.bundle.fetch",
                        &job.hostname,
                        "ok",
                        &format!(
                            "job_id={}, rpms={}, bytes={}",
                            job.job_id,
                            rpm_count,
                            bytes.len()
                        ),
                    );
                    let cd = format!("attachment; filename=\"job-{}.tar.gz\"", job.job_id);
                    send_response(stream, 200, "application/gzip", &bytes, Some(&cd));
                }
                Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        "report" => {
            let actor = if !bearer_token.is_empty() {
                state
                    .auth
                    .verify_bearer(bearer_token)
                    .map(|a| format!("agent:{}", a.agent_id))
                    .unwrap_or_else(|| "agent:unknown".to_string())
            } else {
                "agent:cli".to_string()
            };
            let Ok(v) = json::parse(body_str) else {
                send_json(
                    stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("invalid json".to_string()),
                    )]),
                );
                return;
            };
            let status = v.get_str("status");
            let exit_code = v.get_f64("exit_code") as i32;
            let result_log = v.get_str("result_log");
            let pending_services = v.get_string_vec("pending_services");
            let verification = v
                .get("verification")
                .filter(|x| !matches!(x, JsonValue::Null))
                .map(PatchVerificationReport::from_json);

            match state.process_job_report(
                &actor,
                job_id,
                &status,
                exit_code,
                &result_log,
                verification,
                pending_services,
            ) {
                Ok((job, camp)) => send_json(
                    stream,
                    200,
                    &obj(vec![
                        ("job", job.to_json()),
                        (
                            "campaign",
                            camp.map(|c| c.to_json()).unwrap_or(JsonValue::Null),
                        ),
                    ]),
                ),
                Err(e) => send_json(stream, 404, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        "simulate-agent" => {
            let v = json::parse(body_str).unwrap_or(JsonValue::Null);
            let sim_root = v
                .get("simulate_root")
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            match state.simulate_agent_execution(admin_actor, job_id, sim_root) {
                Ok((job, camp)) => send_json(
                    stream,
                    200,
                    &obj(vec![
                        ("job", job.to_json()),
                        (
                            "campaign",
                            camp.map(|c| c.to_json()).unwrap_or(JsonValue::Null),
                        ),
                    ]),
                ),
                Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        _ => send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("unknown job action".to_string()),
            )]),
        ),
    }
}

fn handle_campaign_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path
        .trim_start_matches("/api/v1/campaigns/")
        .trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() != 2 || method != "POST" {
        send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("invalid campaign action".to_string()),
            )]),
        );
        return;
    }
    let cid = parts[0];
    match parts[1] {
        "advance" => match state.rollouts.advance_next_wave(&state.jobs, cid) {
            Ok((camp, new_jobs)) => {
                state.audit.record(
                    admin_actor,
                    "campaign.advance",
                    cid,
                    "ok",
                    &format!(
                        "advanced_to_wave={}/{}, dispatched={}",
                        camp.current_wave,
                        camp.total_waves,
                        new_jobs.len()
                    ),
                );
                send_json(
                    stream,
                    200,
                    &obj(vec![
                        ("campaign", camp.to_json()),
                        (
                            "dispatched_jobs",
                            JsonValue::Array(new_jobs.into_iter().map(|j| j.to_json()).collect()),
                        ),
                    ]),
                );
            }
            Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
        },
        "pause" => match state.rollouts.set_pause_state(cid, true) {
            Ok(camp) => {
                state.audit.record(
                    admin_actor,
                    "campaign.pause",
                    cid,
                    "ok",
                    "paused by operator",
                );
                send_json(stream, 200, &camp.to_json());
            }
            Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
        },
        "resume" => match state.rollouts.set_pause_state(cid, false) {
            Ok(camp) => {
                state.audit.record(
                    admin_actor,
                    "campaign.resume",
                    cid,
                    "ok",
                    "resumed by operator",
                );
                send_json(stream, 200, &camp.to_json());
            }
            Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
        },
        _ => send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("unknown campaign action".to_string()),
            )]),
        ),
    }
}

fn handle_scan_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body_str: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/scans/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.is_empty() || parts[0].is_empty() {
        send_json(
            stream,
            404,
            &obj(vec![(
                "error",
                JsonValue::String("invalid endpoint".to_string()),
            )]),
        );
        return;
    }
    let scan_id = parts[0];
    let action = if parts.len() > 1 {
        parts[1..].join("/")
    } else {
        String::new()
    };

    if (method == "DELETE" && action.is_empty()) || (method == "POST" && action == "remove") {
        let removed = {
            let mut scans = state.scans.write().unwrap();
            if scans.contains_key(scan_id) && state.records.remove(scan_id).is_err() {
                send_error(stream, 500, "could not remove scan");
                return;
            }
            scans.remove(scan_id)
        };
        match removed {
            Some(scan) => {
                state.audit.record(
                    admin_actor,
                    "scan.remove",
                    &scan.hostname,
                    "ok",
                    &format!("scan_id={}", scan_id),
                );
                send_json(
                    stream,
                    200,
                    &obj(vec![
                        ("removed", JsonValue::Bool(true)),
                        ("scan_id", JsonValue::String(scan_id.to_string())),
                        ("hostname", JsonValue::String(scan.hostname)),
                    ]),
                );
            }
            None => send_json(
                stream,
                404,
                &obj(vec![(
                    "error",
                    JsonValue::String(format!("scan not found: {}", scan_id)),
                )]),
            ),
        }
        return;
    }

    if method == "POST" && action == "assign-admin" {
        let v = json::parse(body_str).unwrap_or(JsonValue::Null);
        let admin_username = v.get_str("admin_username");
        match state.assign_admin_everywhere(None, Some(scan_id), None, &admin_username) {
            Ok(canonical) => {
                let scan = state
                    .scans
                    .read()
                    .ok()
                    .and_then(|m| m.get(scan_id).cloned());
                let host = scan
                    .as_ref()
                    .map(|s| s.hostname.clone())
                    .unwrap_or_else(|| scan_id.to_string());
                state.audit.record(
                    admin_actor,
                    "scan.assign_admin",
                    &host,
                    "ok",
                    &format!("scan_id={}, assigned_admin={}", scan_id, canonical),
                );
                send_json(
                    stream,
                    200,
                    &obj(vec![
                        ("scan_id", JsonValue::String(scan_id.to_string())),
                        ("assigned_admin", JsonValue::String(canonical)),
                    ]),
                );
            }
            Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
        }
        return;
    }

    let scan = match state
        .scans
        .read()
        .ok()
        .and_then(|m| m.get(scan_id).cloned())
    {
        Some(s) => s,
        None => {
            send_json(
                stream,
                404,
                &obj(vec![(
                    "error",
                    JsonValue::String(format!("scan not found: {}", scan_id)),
                )]),
            );
            return;
        }
    };

    match (method, action.as_str()) {
        ("GET", "summary") | ("POST", "reanalyze") => {
            let summary = state.matcher.read().unwrap().analyze(&scan);
            if action == "reanalyze" {
                state.audit.record(
                    admin_actor,
                    "scan.reanalyze",
                    &scan.hostname,
                    "ok",
                    &format!(
                        "vuln={}, kev={}",
                        summary.vulnerable_packages, summary.kev_count
                    ),
                );
            }
            send_json(stream, 200, &summary.to_json(true));
        }
        ("GET", "graph") => {
            let summary = state.matcher.read().unwrap().analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            send_json(stream, 200, &g.to_json());
        }
        ("GET", "unused") => {
            let summary = state.matcher.read().unwrap().analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            let unused = find_unused_leaf_packages(&g, &scan);
            send_json(
                stream,
                200,
                &JsonValue::Array(unused.into_iter().map(|u| u.to_json()).collect()),
            );
        }
        ("POST", "impact") => {
            let pkgs = parse_packages_array(body_str);
            let summary = state.matcher.read().unwrap().analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            let imp = analyze_impact(&g, &scan, &pkgs);
            send_json(stream, 200, &imp.to_json());
        }
        ("POST", "removal-impact") => {
            let pkgs = parse_packages_array(body_str);
            let summary = state.matcher.read().unwrap().analyze(&scan);
            let g = build_dependency_graph(&scan, &summary);
            let rem = analyze_removal_impact(&g, &scan, &pkgs);
            send_json(stream, 200, &rem.to_json());
        }
        ("POST", "bundle/plan") => {
            let pkgs = parse_packages_array(body_str);
            let settings = state.repo_config.read().unwrap().settings.clone();
            match state.repocache.plan_host_bundle_with_mirror(
                &scan,
                &pkgs,
                false,
                &settings,
                Some(state.stream_gateway.mirror_root()),
            ) {
                Ok(plan) => send_json(stream, 200, &plan.to_json()),
                Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "bundle/download") => {
            let pkgs = parse_packages_array(body_str);
            let settings = state.repo_config.read().unwrap().settings.clone();
            let plan = match state.repocache.plan_host_bundle_with_mirror(
                &scan,
                &pkgs,
                true,
                &settings,
                Some(state.stream_gateway.mirror_root()),
            ) {
                Ok(p) => p,
                Err(e) => {
                    send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                    return;
                }
            };
            if plan.resolved_items.is_empty() {
                send_json(
                    stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String(
                            "no upgradable packages resolved from repocache.sqlite".to_string(),
                        ),
                    )]),
                );
                return;
            }
            match build_tar_gz_from_plan(&plan) {
                Ok(bytes) => {
                    state.audit.record(
                        admin_actor,
                        "bundle.download",
                        &scan.hostname,
                        "ok",
                        &format!("rpms={}, bytes={}", plan.resolved_items.len(), bytes.len()),
                    );
                    let cd = format!(
                        "attachment; filename=\"rhel-patch-{}.tar.gz\"",
                        scan.hostname
                    );
                    send_response(stream, 200, "application/gzip", &bytes, Some(&cd));
                }
                Err(e) => {
                    send_json(stream, 500, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        _ => {
            send_json(
                stream,
                404,
                &obj(vec![(
                    "error",
                    JsonValue::String(format!("unknown action: {}", action)),
                )]),
            );
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_packages_array(body: &str) -> Vec<String> {
    json::parse(body)
        .ok()
        .map(|v| v.get_string_vec("packages"))
        .unwrap_or_default()
}

fn send_error(stream: &mut TcpStream, status: u16, message: &str) {
    send_json(
        stream,
        status,
        &obj(vec![("error", JsonValue::String(message.into()))]),
    );
}

fn send_json(stream: &mut TcpStream, status: u16, val: &JsonValue) {
    let payload = val.to_json_string();
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        payload.as_bytes(),
        None,
    );
}

/// 작업 산출물처럼 큰 파일을 메모리에 올리지 않고 통신 소켓으로 흘려 보낸다.
fn send_file(
    stream: &mut TcpStream,
    mut file: fs::File,
    len: u64,
    content_type: &str,
    content_disposition: &str,
) {
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\nContent-Disposition: {}\r\nConnection: close\r\n\r\n",
        content_type, len, content_disposition
    );
    let Ok(mut stream) = http_limits::ResponseWriter::new(stream) else {
        return;
    };
    if stream.write_all(header.as_bytes()).is_err() {
        return;
    }
    let mut remaining = len;
    let mut buffer = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = buffer.len().min(remaining as usize);
        match file.read(&mut buffer[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buffer[..n]).is_err() {
                    return;
                }
                remaining -= n as u64;
            }
            Err(_) => return,
        }
    }
}

fn send_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    content_disposition: Option<&str>,
) {
    send_response_with_cookie(
        stream,
        status,
        content_type,
        body,
        content_disposition,
        None,
    );
}

fn send_response_with_cookie(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    content_disposition: Option<&str>,
    set_cookie: Option<&str>,
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        413 => "Payload Too Large",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        416 => "Range Not Satisfiable",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Admin-User, X-Filename, X-SHA256, X-SecDB-Manifest\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    header.push_str("X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n");
    if let Some(cd) = content_disposition {
        header.push_str(&format!("Content-Disposition: {}\r\n", cd));
    }
    if let Some(cookie) = set_cookie {
        header.push_str(&format!("Set-Cookie: {}\r\n", cookie));
    }
    header.push_str("\r\n");
    let Ok(mut stream) = http_limits::ResponseWriter::new(stream) else {
        return;
    };
    if stream.write_all(header.as_bytes()).is_err() {
        return;
    }
    let _ = stream.write_all(body);
}

#[cfg(test)]
mod tests {
    mod host_meta;
    mod maintenance_http;
    mod patch_planner;
    mod secdb_operations;
    mod stream_node_ops;
    mod trust_fixture;
    mod vuln_review;
    use super::*;
    use std::path::Path;

    struct FixtureVerifier(String);

    impl SecDbVerifier for FixtureVerifier {
        fn verify(
            &self,
            artifact: &[u8],
            manifest: &str,
            previous: &rhel_crypto::BundleHistory,
        ) -> Result<rhel_crypto::BundleHistory, maintenance::SignatureError> {
            if manifest == "fixture" && self.0 == sha256_hex(artifact) {
                Ok(previous.clone())
            } else {
                Err(match manifest {
                    "expired" => maintenance::SignatureError::Expired,
                    "unknown" => maintenance::SignatureError::UnknownKey,
                    "malformed" => maintenance::SignatureError::Malformed,
                    _ => maintenance::SignatureError::Invalid,
                })
            }
        }
    }

    /// 시험용 가짜 빌더. --output 다음 경로에 파일을 만들고, 같은 폴더에 fail-next
    /// 표지가 있으면 실패 종료한다. 외부 네트워크는 전혀 쓰지 않는다.
    fn fixture_builder(tmp: &Path) -> PathBuf {
        let path = tmp.join("fake-rhel-secdb");
        fs::write(
            &path,
            concat!(
                "#!/bin/sh\n",
                "out=\nprev=\n",
                "for a in \"$@\"; do if [ \"$prev\" = \"--output\" ]; then out=$a; fi; prev=$a; done\n",
                "echo '[1/1] fake step'\n",
                "if [ -f \"$(dirname \"$0\")/fail-next\" ]; then rm -f \"$(dirname \"$0\")/fail-next\"; echo 'boom' >&2; exit 4; fi\n",
                "if [ -n \"$out\" ]; then printf 'fake-data' > \"$out\"; printf 'deadbeef' > \"$out.sha256\"; fi\n",
                "echo 'fake builder done' >&2\n",
                "exit 0\n",
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
        }
        path
    }

    fn make_test_state(tmp: &Path) -> AppState {
        let root = Path::new("../..");
        let secdb_file = tmp.join("sample.json");
        fs::copy(root.join("data/sec-db/rhel9-sec-db.json"), &secdb_file).unwrap();
        let repo_dir = root.join("data/repos");
        let matcher = Matcher::load_from_file(&secdb_file).expect("load sec-db");
        let scan_dir = tmp.join("scans");
        fs::create_dir_all(&scan_dir).unwrap();

        let cfg_path = tmp.join("config/repos.json");
        let repo_cfg = RepoServerConfig::load_or_init(&cfg_path, Some(&repo_dir)).unwrap();
        let upd_path = tmp.join("config/updater.json");
        let upd_cfg = UpdaterConfig::load_or_init(&upd_path).unwrap();

        let repocache = RepoCacheStore::open(tmp.join("repocache")).unwrap();
        let local_specs: Vec<RepoSourceSpec> = repo_cfg
            .to_sync_specs(true, &[])
            .into_iter()
            .filter(|s| !s.source_url.starts_with("http"))
            .collect();
        repocache
            .sync_sources_with_settings(&local_specs, &repo_cfg.settings, false)
            .expect("sync sample repos into repocache.sqlite");

        let mut scans = BTreeMap::new();
        load_scans_from_dir(&root.join("data/samples").to_string_lossy(), &mut scans);

        let control_bundle = ControlWebBundle::open(tmp.join("state/control-web.sqlite")).unwrap();
        let node_ops_signer =
            stream_delivery::NodeOpsSigner::load_or_create(&tmp.join("state/node-ops-signing.key"))
                .unwrap();
        let trust_pki = trust_pki::TrustPki::load_or_create(
            &tmp.join("state"),
            &tmp.join("state/node-ops-signing.key"),
            &tmp.join("mirror"),
        )
        .unwrap();
        let stream_gateway = stream_delivery::StreamGateway::new(
            tmp.join("mirror"),
            tmp.join("state/blob-cache"),
            stream_delivery::DEFAULT_CACHE_MAX_BYTES,
            0,
        )
        .unwrap();

        AppState {
            limits: http_limits::Limits::default(),
            scans: RwLock::new(scans),
            matcher: RwLock::new(matcher),
            secdb_source: secdb_file.clone(),
            secdb_import_dir: tmp.to_owned(),
            secdb_path: RwLock::new(secdb_file.to_string_lossy().to_string()),
            secdb_sha256: RwLock::new(String::new()),
            repo_dir: RwLock::new(repo_dir.to_string_lossy().to_string()),
            mirror_root: None,
            allowed_mirror_roots: Vec::new(),
            repo_config: RwLock::new(repo_cfg),
            repo_config_path: cfg_path,
            updater_config: RwLock::new(upd_cfg),
            updater_config_path: upd_path,
            last_update_check: RwLock::new(None),
            repocache,
            maintenance: Credentials::new("", "", ""),
            web_auth: web_auth::WebAuth::new("", ""),
            trust_dir: None,
            secdb_signing_key: None,
            secdb_verifier: None,
            admins: control_bundle.admins,
            auth: control_bundle.auth,
            snapshots: control_bundle.snapshots,
            node_ops: control_bundle.node_ops,
            vuln_review: control_bundle.vuln_review,
            host_meta: control_bundle.host_meta,
            patch_policy: control_bundle.patch_policy,
            fleet_summary_cache: RwLock::new(HashMap::new()),
            node_ops_signer,
            trust_pki,
            stream_gateway,
            jobs: JobQueue::new(),
            secdb_jobs: SecDbJobRunner::new(fixture_builder(tmp), tmp.join("secdb-jobs")),
            rollouts: RolloutManager::new(),
            audit: AuditLog::open(tmp.join("audit.jsonl")),
            records: scan_storage::ScanStorage::open(&scan_dir).unwrap(),
            agent_bin_dir: None,
            scan_dir,
            state_dir: tmp.to_path_buf(),
            addr: "127.0.0.1:0".to_string(),
            deployment_mode: "combined".to_string(),
            tls_enabled: false,
            pid_file: tmp.join("rhel-sec-server.pid"),
            log_file: tmp.join("rhel-sec-server.log"),
            privilege: current_privilege_status(false),
        }
    }

    #[test]
    fn test_full_rust_pipeline_and_dynamic_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = make_test_state(tmp.path());
        let root = Path::new("../..");
        let secdb_file = root.join("data/sec-db/rhel9-sec-db.json");

        let actual_sha = sha256_hex(&fs::read(&secdb_file).unwrap());
        state.secdb_verifier = Some(Box::new(FixtureVerifier(actual_sha.clone())));
        let (ver, kind, cnt, _) = state
            .reload_secdb(None, Some(&actual_sha), "fixture")
            .expect("hot reload secdb");
        assert!(!ver.is_empty());
        assert_eq!(kind, "json");
        assert!(cnt >= 5);
        assert!(state
            .reload_secdb(None, Some("badhash"), "fixture")
            .is_err());

        let (repos, pkg_cnt) = state.reload_repos(None, None).expect("hot reload repos");
        assert!(repos.contains(&"BaseOS".to_string()));
        assert!(pkg_cnt >= 10);

        let sys_view = state.get_system_status_view();
        assert!(sys_view.get("privilege").unwrap().get_bool("is_non_root"));
    }

    #[test]
    fn test_sqlite_zst_secdb_upload_and_multi_repo_repomd_gz_integration() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use rhel_secdb_core::archive::compress_to_zst_and_remove;
        use rhel_secdb_core::db::{finalize_for_archive, init_schema, open_connection};

        let tmp = tempfile::tempdir().unwrap();
        let mut state = make_test_state(tmp.path());

        let raw_sqlite = tmp.path().join("secdb.sqlite");
        {
            let conn = open_connection(&raw_sqlite, true).unwrap();
            init_schema(&conn).unwrap();
            conn.execute_batch(
                "INSERT INTO packages (pkg_id, nevra, name, epoch, version, release, arch, repo_id) VALUES
                   (1, 'openssl-libs-1:3.0.7-27.el9_4.x86_64', 'openssl-libs', '1', '3.0.7', '27.el9_4', 'x86_64', 'BaseOS'),
                   (2, 'openssh-server-0:8.7p1-38.el9_4.1.x86_64', 'openssh-server', '0', '8.7p1', '38.el9_4.1', 'x86_64', 'BaseOS'),
                   (3, 'nginx-1:1.22.1-5.el9_4.x86_64', 'nginx', '1', '1.22.1', '5.el9_4', 'x86_64', 'AppStream');
                 INSERT INTO pkg_dependencies (src_pkg_id, dst_pkg_id, via_cap_name) VALUES
                   (2, 1, 'libcrypto.so.3()(64bit)'),
                   (3, 1, 'libssl.so.3()(64bit)');
                 INSERT INTO cves VALUES
                   ('CVE-2024-6387', 8.1, '', 'CWE-362', 'Critical', '2024-07-02'),
                   ('CVE-2024-0727', 7.5, '', 'CWE-476', 'Important', '2024-05-14');
                 INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id) VALUES
                   ('CVE-2024-6387', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'openssh-server', '', 'fixed', 'openssh-server-0:8.7p1-38.el9_4.1.x86_64', 'RHSA-2024:4312'),
                   ('CVE-2024-0727', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'openssl-libs', '', 'fixed', 'openssl-libs-1:3.0.7-27.el9_4.x86_64', 'RHSA-2024:2890');
                 INSERT INTO sync_meta VALUES ('csaf', '2026-11-30T08:00:00Z', 'changes.csv', '2026-11-30T08:00:00Z');",
            )
            .unwrap();
            finalize_for_archive(&conn).unwrap();
        }
        let zst_path = tmp.path().join("secdb.sqlite.zst");
        compress_to_zst_and_remove(&raw_sqlite, &zst_path, 3).unwrap();
        let zst_bytes = fs::read(&zst_path).unwrap();
        let zst_sha = sha256_hex(&zst_bytes);

        *state.secdb_path.write().unwrap() = tmp
            .path()
            .join("active.sqlite.zst")
            .to_string_lossy()
            .to_string();

        state.secdb_verifier = Some(Box::new(FixtureVerifier(zst_sha.clone())));
        state.maintenance = Credentials::new("fixture-reload", "", "");
        let state = Arc::new(state);
        let (code, body) = maintenance_http::response(
            &state,
            "POST",
            "/api/v1/secdb/upload",
            "Authorization: Bearer fixture-reload\r\nX-SecDB-Manifest: fixture\r\n",
            &zst_bytes,
        );
        assert_eq!(code, 200);
        let published = json::parse(&body).unwrap();
        assert_eq!(published.get_str("secdb_backend"), "sqlite.zst");
        assert_eq!(published.get_f64("advisory_count"), 2.0);
        let (code, body) = maintenance_http::response(
            &state,
            "GET",
            "/api/v1/secdb/blast-radius?cve=CVE-2024-0727",
            "",
            b"",
        );
        assert_eq!(code, 200);
        let br = json::parse(&body).unwrap();
        assert_eq!(br.get_f64("total_impacted") as usize, 2);

        let write_gz_repo = |name: &str, body_xml: &str| -> PathBuf {
            let rdir = tmp.path().join(name);
            let repodata = rdir.join("repodata");
            fs::create_dir_all(&repodata).unwrap();
            let full_xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">{}</metadata>",
                body_xml
            );
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(full_xml.as_bytes()).unwrap();
            let gz_bytes = enc.finish().unwrap();
            let digest = sha256_hex(&gz_bytes);
            let fname = format!("{}-primary.xml.gz", &digest[..12]);
            fs::write(repodata.join(&fname), &gz_bytes).unwrap();
            let repomd = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd xmlns=\"http://linux.duke.edu/metadata/repo\"><data type=\"primary\"><checksum type=\"sha256\">{}</checksum><location href=\"repodata/{}\"/></data></repomd>",
                digest, fname
            );
            fs::write(repodata.join("repomd.xml"), repomd).unwrap();
            rdir
        };

        let baseos = write_gz_repo(
            "BaseOS",
            "<package type=\"rpm\"><name>openssl-libs</name><arch>x86_64</arch><version epoch=\"1\" ver=\"3.0.7\" rel=\"27.el9_4\"/><format><rpm:provides><rpm:entry name=\"libssl.so.3()(64bit)\"/></rpm:provides><rpm:requires/></format></package>",
        );
        let appstream = write_gz_repo(
            "AppStream",
            "<package type=\"rpm\"><name>nginx</name><arch>x86_64</arch><version epoch=\"1\" ver=\"1.22.1\" rel=\"5.el9_4\"/><format><rpm:provides><rpm:entry name=\"nginx\"/></rpm:provides><rpm:requires><rpm:entry name=\"libssl.so.3()(64bit)\"/></rpm:requires></format></package>",
        );
        let (merged_repos, merged_cnt) = state
            .reload_repos(
                None,
                Some(&[("BaseOS".into(), baseos), ("AppStream".into(), appstream)]),
            )
            .unwrap();
        assert!(merged_repos.contains(&"BaseOS".to_string()));
        assert!(merged_repos.contains(&"AppStream".to_string()));
        assert!(merged_cnt >= 2);
    }

    #[test]
    fn test_host_lifecycle_rejects_unsigned_campaign_and_preserves_audit() {
        let tmp = tempfile::tempdir().unwrap();
        let state = make_test_state(tmp.path());

        let (adm, adm_key) = state
            .admins
            .create_admin("infra-ops", "Infra Operator", "infra@local", "operator")
            .expect("create admin");
        assert!(state.admins.verify_api_key(&adm_key).is_some());
        state.audit.record(
            "admin:ziozzang",
            "admin.create",
            &adm.username,
            "ok",
            "test",
        );

        let template_scan = state
            .scans
            .read()
            .unwrap()
            .values()
            .find(|s| s.hostname.contains("web01"))
            .cloned()
            .expect("sample web01 scan");

        let mut scan_ids = Vec::new();
        let mut agent_ids = Vec::new();
        for host in ["prod-web01", "prod-web02", "prod-web03"] {
            let mut hs = template_scan.clone();
            hs.hostname = host.to_string();
            hs.scan_id = format!("scan-{}", host);
            state
                .scans
                .write()
                .unwrap()
                .insert(hs.scan_id.clone(), hs.clone());

            let (agt, _tok) = state
                .auth
                .register_host_direct(
                    host,
                    &hs.os_name,
                    &hs.os_version,
                    &hs.arch,
                    hs.meta.clone(),
                    "ziozzang",
                    true,
                )
                .expect("register host");
            scan_ids.push(hs.scan_id);
            agent_ids.push(agt.agent_id);
        }

        let assigned = state
            .assign_admin_everywhere(Some(&agent_ids[0]), Some(&scan_ids[0]), None, "infra-ops")
            .expect("assign admin");
        assert_eq!(assigned, "infra-ops");
        assert_eq!(
            state.auth.get_agent(&agent_ids[0]).unwrap().assigned_admin,
            "infra-ops"
        );
        assert_eq!(
            state
                .scans
                .read()
                .unwrap()
                .get(&scan_ids[0])
                .unwrap()
                .meta
                .assigned_admin,
            "infra-ops"
        );

        let pre_vuln = state
            .matcher
            .read()
            .unwrap()
            .analyze(state.scans.read().unwrap().get(&scan_ids[0]).unwrap())
            .vulnerable_packages;
        assert!(pre_vuln >= 2);

        let error = state
            .create_rollout_from_scans(
                "admin:infra-ops",
                "OpenSSH + OpenSSL KEV Patch",
                &scan_ids,
                vec!["openssh-server".into(), "openssl-libs".into()],
                "affected-services",
                false,
                false,
                2,
            )
            .unwrap_err();
        assert!(error.contains("unsigned campaigns are disabled"));
        let removed_agt = state.auth.remove_agent(&agent_ids[2]).expect("remove host");
        assert_eq!(removed_agt.hostname, "prod-web03");
        assert!(state.auth.get_agent(&agent_ids[2]).is_none());

        let (chain_valid, entries_cnt) = state.audit.verify_chain();
        assert!(chain_valid, "SHA-256 audit hash chain must be 100% valid");
        assert!(entries_cnt >= 1);
    }

    #[test]
    fn secdb_jobs_restore_interrupted_work_and_continue_numbering() {
        let tmp = tempfile::tempdir().unwrap();
        // 서버가 작업 중에 재시작한 상황: 실행 중이던 작업 기록이 폴더에 남아 있다.
        let jobs_dir = tmp.path().join("secdb-jobs");
        let interrupted = jobs_dir.join("sj-000001");
        fs::create_dir_all(&interrupted).unwrap();
        fs::write(
            interrupted.join("job.json"),
            r#"{"job_id":"sj-000001","kind":"build_all","params":{},"command":["rhel-secdb","build-all"],"status":"running","created_at":1,"started_at":1,"finished_at":0,"exit_code":null,"error":"","artifacts":[],"created_by":"service:reload","sync_source":""}"#,
        )
        .unwrap();
        fs::write(
            interrupted.join("runner.log"),
            "[runner] 작업 시작\n[1/4] 진행 중\n",
        )
        .unwrap();

        let mut state = make_test_state(tmp.path());
        state.maintenance = Credentials::new("fixture-reload", "", "");
        let state = Arc::new(state);
        state
            .secdb_jobs
            .enqueue(
                &state,
                "service:reload",
                &json::parse(r#"{"kind":"collect","feed":"kev"}"#).unwrap(),
            )
            .expect("enqueue after restart");
        let (code, body) = maintenance_http::response(
            &state,
            "GET",
            "/api/v1/secdb/jobs",
            "Authorization: Bearer fixture-reload\r\n",
            b"",
        );
        assert_eq!(code, 200);
        let list = json::parse(&body).unwrap();
        let items = list.as_array().unwrap();
        assert_eq!(items.len(), 2);
        // 중단된 작업은 실패로 표시되고 로그 꼬리가 따라온다.
        let restored = items
            .iter()
            .find(|j| j.get_str("job_id") == "sj-000001")
            .unwrap();
        assert_eq!(restored.get_str("status"), "failed");
        assert!(restored.get_str("error").contains("중단"));
        assert!(restored
            .get("log_tail")
            .and_then(|t| t.as_array())
            .unwrap()
            .iter()
            .any(|l| l.as_str().unwrap().contains("진행 중")));
        // 새 작업 번호는 이어서 매겨진다.
        let fresh = items
            .iter()
            .find(|j| j.get_str("job_id") == "sj-000002")
            .unwrap();
        assert_eq!(fresh.get_str("kind"), "collect");
        assert!(matches!(
            fresh.get_str("status").as_str(),
            "queued" | "running" | "succeeded"
        ));
    }
}
