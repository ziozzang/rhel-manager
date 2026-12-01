mod lifecycle;
mod updater;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
use rhel_control::jobs::JobQueue;
use rhel_control::rollout::{RolloutCampaign, RolloutManager};
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{AgentRecord, HostScan, PackageJob, PatchVerificationReport, TargetMeta};
use rhel_core::sha256::sha256_hex;
use rhel_graph::{
    analyze_impact, analyze_removal_impact, build_dependency_graph, find_unused_leaf_packages,
};
use rhel_repocache::config::{RepoConnectionSettings, RepoEntryConfig, RepoServerConfig};
use rhel_repocache::sync::RepoSourceSpec;
use rhel_repocache::RepoCacheStore;
use rhel_rpmdb::parse_rpmdb_sqlite_bytes;
use rhel_secdb::Matcher;
use updater::{
    apply_update_to_binary, check_for_updates, rollback_binary, UpdateCheckResult, UpdaterConfig,
    CURRENT_SERVER_VERSION, DEFAULT_UPDATER_CONFIG_PATH,
};

const INDEX_HTML: &str = include_str!("../../../web/index.html");

struct AppState {
    scans: RwLock<BTreeMap<String, HostScan>>,
    matcher: RwLock<Matcher>,
    secdb_path: RwLock<String>,
    secdb_sha256: RwLock<String>,
    repo_dir: RwLock<String>,
    repo_config: RwLock<RepoServerConfig>,
    repo_config_path: PathBuf,
    updater_config: RwLock<UpdaterConfig>,
    updater_config_path: PathBuf,
    last_update_check: RwLock<Option<UpdateCheckResult>>,
    repocache: RepoCacheStore,
    reload_token: String,
    admins: AdminStore,
    auth: AuthStore,
    jobs: JobQueue,
    rollouts: RolloutManager,
    audit: AuditLog,
    scan_dir: PathBuf,
    addr: String,
    pid_file: PathBuf,
    log_file: PathBuf,
    privilege: PrivilegeStatus,
    raw_startup_args: Vec<String>,
}

impl AppState {
    fn resolve_admin_actor(
        &self,
        bearer_token: &str,
        headers: &BTreeMap<String, String>,
    ) -> String {
        if !bearer_token.is_empty() {
            if let Some(adm) = self.admins.verify_api_key(bearer_token) {
                return format!("admin:{}", adm.username);
            }
        }
        if let Some(uname) = headers.get("x-admin-user").filter(|s| !s.trim().is_empty()) {
            if let Some(adm) = self.admins.find_active_admin(uname) {
                return format!("admin:{}", adm.username);
            }
            return format!("admin:{}", uname.trim());
        }
        "admin:ziozzang".to_string()
    }

    fn reload_secdb(
        &self,
        new_path: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<(String, String, usize, String), String> {
        let target_path = match new_path.filter(|s| !s.trim().is_empty()) {
            Some(p) => p.trim().to_string(),
            None => self.secdb_path.read().unwrap().clone(),
        };

        let raw_bytes =
            fs::read(&target_path).map_err(|e| format!("read sec-db {}: {}", target_path, e))?;
        let actual_sha = sha256_hex(&raw_bytes);
        if let Some(exp) = expected_sha256.filter(|s| !s.trim().is_empty()) {
            if !actual_sha.eq_ignore_ascii_case(exp.trim()) {
                return Err(format!(
                    "sec-db sha256 mismatch: expected {}, got {}",
                    exp.trim(),
                    actual_sha
                ));
            }
        }

        let new_matcher = Matcher::load_from_file(&target_path)?;
        let version = new_matcher.version.clone();
        let kind = new_matcher.backend_kind.clone();
        let adv_count = new_matcher.advisory_count;

        *self.matcher.write().unwrap() = new_matcher;
        *self.secdb_path.write().unwrap() = target_path;
        *self.secdb_sha256.write().unwrap() = actual_sha.clone();
        Ok((version, kind, adv_count, actual_sha))
    }

    fn upload_and_reload_secdb(
        &self,
        raw_bytes: &[u8],
        filename_hint: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<(String, String, usize, String, String), String> {
        if raw_bytes.is_empty() {
            return Err("empty sec-db payload".to_string());
        }
        let actual_sha = sha256_hex(raw_bytes);
        if let Some(exp) = expected_sha256.filter(|s| !s.trim().is_empty()) {
            if !actual_sha.eq_ignore_ascii_case(exp.trim()) {
                return Err(format!(
                    "uploaded sec-db sha256 mismatch: expected {}, got {}",
                    exp.trim(),
                    actual_sha
                ));
            }
        }

        let ext = if raw_bytes.len() >= 4 && raw_bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
            "sqlite.zst"
        } else if raw_bytes.starts_with(b"SQLite format 3") {
            "sqlite"
        } else {
            "json"
        };

        let safe_fname = filename_hint
            .and_then(|f| Path::new(f).file_name())
            .map(|f| f.to_string_lossy().to_string())
            .filter(|f| !f.is_empty() && !f.contains(".."))
            .unwrap_or_else(|| format!("uploaded-secdb-{}.{}", unix_now(), ext));

        let current_path = PathBuf::from(self.secdb_path.read().unwrap().clone());
        let dest_dir = current_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.scan_dir.clone());
        let _ = fs::create_dir_all(&dest_dir);

        let dest_path = dest_dir.join(&safe_fname);
        let tmp_path = dest_dir.join(format!(".{}.tmp", safe_fname));
        fs::write(&tmp_path, raw_bytes).map_err(|e| format!("write temp sec-db: {}", e))?;
        fs::rename(&tmp_path, &dest_path).map_err(|e| format!("atomic rename sec-db: {}", e))?;

        let dest_str = dest_path.to_string_lossy().to_string();
        let (ver, kind, cnt, sha) = self.reload_secdb(Some(&dest_str), Some(&actual_sha))?;
        Ok((ver, kind, cnt, sha, dest_str))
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

        obj(vec![
            (
                "config_path",
                JsonValue::String(self.repo_config_path.to_string_lossy().to_string()),
            ),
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
                    let _ = fs::write(
                        self.scan_dir.join(format!("{}.json", scan.scan_id)),
                        scan.to_json().to_json_pretty(),
                    );
                }
            }
            if !target_hostname.is_empty() {
                for scan in scans.values_mut() {
                    if scan.hostname == target_hostname {
                        scan.meta.assigned_admin = canonical.clone();
                        let _ = fs::write(
                            self.scan_dir.join(format!("{}.json", scan.scan_id)),
                            scan.to_json().to_json_pretty(),
                        );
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
            .get(job_id)
            .ok_or_else(|| format!("job not found: {}", job_id))?;
        let scan = self.find_scan_for_job(&job).ok_or_else(|| {
            format!(
                "host scan not found for job {} ({})",
                job.job_id, job.hostname
            )
        })?;

        let settings = self.repo_config.read().unwrap().settings.clone();
        let plan = self
            .repocache
            .plan_host_bundle(&scan, &job.packages, true, &settings)?;
        let rpm_count = plan.resolved_items.len();
        let bytes = build_tar_gz_from_plan(&plan)?;
        Ok((job, bytes, rpm_count))
    }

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
                if let Some(existing_job) = self.jobs.get(job_id) {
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
        if let Some((camp, auto_dispatched)) = self.rollouts.on_job_reported(&self.jobs, &job) {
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
            .get(job_id)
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
            let summary = self.matcher.read().unwrap().analyze(&new_scan);
            outcome.verification.post_vuln_count = summary.vulnerable_packages as i32;
            let _ = fs::write(
                self.scan_dir.join(format!("{}.json", new_scan.scan_id)),
                new_scan.to_json().to_json_pretty(),
            );
            if let Ok(mut guard) = self.scans.write() {
                guard.insert(new_scan.scan_id.clone(), new_scan);
            }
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
    let mut addr = "0.0.0.0:8080".to_string();
    let mut secdb_path = "data/sec-db/rhel9-sec-db.json".to_string();
    let mut repo_dir = "data/repos".to_string();
    let mut repo_config_path =
        env::var("RHEL_REPO_CONFIG").unwrap_or_else(|_| "data/config/repos.json".to_string());
    let mut updater_config_path =
        env::var("RHEL_UPDATER_CONFIG").unwrap_or_else(|_| DEFAULT_UPDATER_CONFIG_PATH.to_string());
    let mut repocache_dir = "data/repocache".to_string();
    let mut scan_dir = "data/uploads".to_string();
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
                    if updater_cfg.auto_apply_on_startup || cli_auto_update {
                        if let Ok(exe) = env::current_exe() {
                            match apply_update_to_binary(&updater_cfg, &chk, &exe) {
                                Ok(applied) => {
                                    println!(
                                        "[updater] applied binary upgrade -> {} (sha256={}...)",
                                        applied.new_version,
                                        &applied.sha256[..12.min(applied.sha256.len())]
                                    );
                                }
                                Err(e) => {
                                    eprintln!(
                                        "[updater] warning: startup auto-apply skipped: {}",
                                        e
                                    );
                                }
                            }
                        }
                    }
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
    let writable_dirs = [
        Path::new(&repocache_dir),
        Path::new(&scan_dir),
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

    let secdb_sha = fs::read(&secdb_path)
        .map(|b| sha256_hex(&b))
        .unwrap_or_default();
    let matcher = Matcher::load_from_file(&secdb_path).unwrap_or_else(|e| {
        eprintln!("[server] failed to load sec-db: {}", e);
        std::process::exit(1);
    });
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

    let _ = fs::create_dir_all(&scan_dir);
    let mut scans = BTreeMap::new();
    load_scans_from_dir(&scan_dir, &mut scans);

    if scans.is_empty() {
        if !seed_sample.is_empty() {
            load_single_scan(&seed_sample, &mut scans);
        } else {
            load_scans_from_dir(&seed_dir, &mut scans);
        }
    }

    let admins = AdminStore::new_with_defaults();
    let auth = AuthStore::new();
    for s in scans.values_mut() {
        if s.meta.assigned_admin.is_empty() {
            s.meta.assigned_admin = "ziozzang".to_string();
        }
        let _ = admins.assign_host(&s.hostname, &s.meta.assigned_admin);
        if s.meta.target_type == "host" {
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

    let state = Arc::new(AppState {
        scans: RwLock::new(scans),
        matcher: RwLock::new(matcher),
        secdb_path: RwLock::new(secdb_path),
        secdb_sha256: RwLock::new(secdb_sha),
        repo_dir: RwLock::new(repo_dir),
        repo_config: RwLock::new(repo_cfg),
        repo_config_path: PathBuf::from(&repo_config_path),
        updater_config: RwLock::new(updater_cfg),
        updater_config_path: PathBuf::from(&updater_config_path),
        last_update_check: RwLock::new(initial_update_check),
        repocache,
        reload_token,
        admins,
        auth,
        jobs: JobQueue::new(),
        rollouts: RolloutManager::new(),
        audit,
        scan_dir: PathBuf::from(scan_dir),
        addr: addr.clone(),
        pid_file: pid_path.clone(),
        log_file: log_path,
        privilege,
        raw_startup_args: args,
    });

    let listener = bind_with_retry(&addr, DEFAULT_BIND_RETRY_MS).unwrap_or_else(|e| {
        eprintln!("[server] {}", e);
        std::process::exit(1);
    });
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

    for stream in listener.incoming().flatten() {
        let st = Arc::clone(&state);
        thread::spawn(move || {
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
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        load_single_scan(&p.to_string_lossy(), scans);
    }
}

fn percent_decode(s: &str) -> String {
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
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_path = parts[1];
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let query = parse_query_params(raw_path);

    let mut content_len: usize = 0;
    let mut bearer_token = String::new();
    let mut req_headers: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val_trim = v.trim().to_string();
            if key_lower == "content-length" {
                content_len = val_trim.parse().unwrap_or(0);
            } else if key_lower == "authorization" {
                if let Some(tok) = val_trim.strip_prefix("Bearer ") {
                    bearer_token = tok.trim().to_string();
                }
            }
            req_headers.insert(key_lower, val_trim);
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }
    let body_str = String::from_utf8_lossy(&body);

    if method == "OPTIONS" {
        send_response(&mut stream, 204, "text/plain", &[], None);
        return;
    }

    let admin_actor = state.resolve_admin_actor(&bearer_token, &req_headers);

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
                None,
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
                    db_size_bytes: 0,
                },
            );
            let secdb_path = state.secdb_path.read().unwrap().clone();
            let secdb_sha = state.secdb_sha256.read().unwrap().clone();
            let repo_dir = state.repo_dir.read().unwrap().clone();
            let upd_mode = state.updater_config.read().unwrap().mode.clone();
            let live_priv = current_privilege_status(state.privilege.dropped_from_root);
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
                ("pid", JsonValue::Number(std::process::id() as f64)),
                ("euid", JsonValue::Number(live_priv.euid as f64)),
                ("is_non_root", JsonValue::Bool(live_priv.is_non_root)),
                (
                    "session_detached",
                    JsonValue::Bool(live_priv.session_detached),
                ),
                (
                    "pid_file",
                    JsonValue::String(state.pid_file.to_string_lossy().to_string()),
                ),
                ("update_mode", JsonValue::String(upd_mode)),
                ("secdb_version", JsonValue::String(matcher.version.clone())),
                (
                    "secdb_backend",
                    JsonValue::String(matcher.backend_kind.clone()),
                ),
                ("secdb_path", JsonValue::String(secdb_path)),
                ("secdb_sha256", JsonValue::String(secdb_sha)),
                (
                    "advisory_count",
                    JsonValue::Number(matcher.advisory_count as f64),
                ),
                ("repo_dir", JsonValue::String(repo_dir)),
                (
                    "repo_config_path",
                    JsonValue::String(state.repo_config_path.to_string_lossy().to_string()),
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
                    JsonValue::Number(state.rollouts.list().len() as f64),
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
                if next.github_token == "********"
                    || (next.github_token.is_empty() && payload.get("github_token").is_none())
                {
                    next.github_token = prev_tok;
                }
                if payload.get_bool("clear_github_token") {
                    next.github_token.clear();
                }
                *cfg = next;
                cfg.save(&state.updater_config_path)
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
        ("POST", "/api/v1/system/update/apply") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let restart_after = v
                .get("restart_daemon")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let cfg = state.updater_config.read().unwrap().clone();
            let chk = match check_for_updates(&cfg, CURRENT_SERVER_VERSION, false) {
                Ok(c) => c,
                Err(e) => {
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                    return;
                }
            };
            if !chk.update_available && !v.get_bool("force") {
                send_json(
                    &mut stream,
                    200,
                    &obj(vec![
                        ("status", JsonValue::String("up_to_date".to_string())),
                        (
                            "current_version",
                            JsonValue::String(chk.current_version.clone()),
                        ),
                        (
                            "latest_version",
                            JsonValue::String(chk.latest_version.clone()),
                        ),
                    ]),
                );
                return;
            }
            let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("rhel-sec-server"));
            match apply_update_to_binary(&cfg, &chk, &exe) {
                Ok(applied) => {
                    state.audit.record(
                        &admin_actor,
                        "system.update.apply",
                        &applied.new_version,
                        "ok",
                        &format!(
                            "from={} to={} sha256={} restart={}",
                            applied.previous_version,
                            applied.new_version,
                            &applied.sha256[..16.min(applied.sha256.len())],
                            restart_after
                        ),
                    );
                    let mut resp = applied.to_json();
                    if restart_after {
                        let exe_clone = exe.clone();
                        let startup_args = state.raw_startup_args.clone();
                        let pid_f = state.pid_file.clone();
                        let log_f = state.log_file.clone();
                        thread::spawn(move || {
                            thread::sleep(Duration::from_millis(250));
                            let mut cmd_args: Vec<String> =
                                startup_args.into_iter().skip(1).collect();
                            cmd_args.retain(|a| a != "--no-replace" && a != "--strict-bind");
                            cmd_args.push("--restart".to_string());
                            cmd_args.push("--pid-file".to_string());
                            cmd_args.push(pid_f.to_string_lossy().to_string());
                            cmd_args.push("--log-file".to_string());
                            cmd_args.push(log_f.to_string_lossy().to_string());
                            let _ = std::process::Command::new(exe_clone).args(cmd_args).spawn();
                        });
                        resp = obj(vec![
                            ("update", resp),
                            ("restart_scheduled", JsonValue::Bool(true)),
                        ]);
                    }
                    send_json(&mut stream, 200, &resp);
                }
                Err(e) => {
                    state.audit.record(
                        &admin_actor,
                        "system.update.apply",
                        &chk.latest_version,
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
        ("POST", "/api/v1/system/update/rollback") => {
            let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("rhel-sec-server"));
            match rollback_binary(&exe) {
                Ok(res) => {
                    state.audit.record(
                        &admin_actor,
                        "system.update.rollback",
                        &exe.to_string_lossy(),
                        "ok",
                        "rolled back to .prev binary",
                    );
                    send_json(&mut stream, 200, &res);
                }
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        // --- External Sec-DB Reload & Direct Push Upload ---
        ("POST", "/api/v1/secdb/reload") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                state.audit.record(
                    "webhook",
                    "secdb.reload",
                    "secdb",
                    "denied",
                    "invalid reload token",
                );
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![(
                        "error",
                        JsonValue::String("unauthorized reload token".to_string()),
                    )]),
                );
                return;
            }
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

            match state.reload_secdb(new_path, exp_sha) {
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
                    send_json(
                        &mut stream,
                        200,
                        &obj(vec![
                            ("status", JsonValue::String("reloaded".to_string())),
                            ("secdb_version", JsonValue::String(ver)),
                            ("secdb_backend", JsonValue::String(kind)),
                            ("advisory_count", JsonValue::Number(cnt as f64)),
                            ("sha256", JsonValue::String(sha)),
                        ]),
                    );
                }
                Err(e) => {
                    state
                        .audit
                        .record(&admin_actor, "secdb.reload", "secdb", "failed", &e);
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
                    );
                }
            }
        }
        ("POST", "/api/v1/secdb/upload") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                state.audit.record(
                    "webhook",
                    "secdb.upload",
                    "secdb",
                    "denied",
                    "invalid reload token",
                );
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![(
                        "error",
                        JsonValue::String("unauthorized reload token".to_string()),
                    )]),
                );
                return;
            }
            let fname = req_headers
                .get("x-filename")
                .or_else(|| query.get("filename"))
                .map(|s| s.as_str());
            let exp_sha = req_headers
                .get("x-sha256")
                .or_else(|| query.get("sha256"))
                .map(|s| s.as_str());

            match state.upload_and_reload_secdb(&body, fname, exp_sha) {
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
                        ]),
                    );
                }
                Err(e) => {
                    state
                        .audit
                        .record(&admin_actor, "secdb.upload", "secdb", "failed", &e);
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![("error", JsonValue::String(e))]),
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

            let save_res = {
                let mut cfg = state.repo_config.write().unwrap();
                if let Some(sv) = v.get("settings") {
                    cfg.settings = RepoConnectionSettings::from_json(sv);
                } else if !v.get_str("default_base_url").is_empty()
                    || v.get("timeout_secs").is_some()
                {
                    cfg.settings = RepoConnectionSettings::from_json(&v);
                }

                if let Some(rv) = v.get("repository") {
                    if let Some(entry) = RepoEntryConfig::from_json(rv) {
                        cfg.upsert_repo(entry);
                    }
                }
                if let Some(arr) = v.get("repositories").and_then(|a| a.as_array()) {
                    let replace_all = v.get_bool("replace_repositories");
                    if replace_all {
                        cfg.repositories.clear();
                    }
                    for item in arr {
                        if let Some(entry) = RepoEntryConfig::from_json(item) {
                            cfg.upsert_repo(entry);
                        }
                    }
                }
                cfg.save(&state.repo_config_path)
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
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![(
                        "error",
                        JsonValue::String("unauthorized reload token".to_string()),
                    )]),
                );
                return;
            }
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
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![(
                        "error",
                        JsonValue::String("unauthorized reload token".to_string()),
                    )]),
                );
                return;
            }
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let force = v.get_bool("force");
            let persist = v.get("persist").and_then(|b| b.as_bool()).unwrap_or(true);
            let repo_ids = v.get_string_vec("repo_ids");

            let explicit_entries: Vec<RepoEntryConfig> = v
                .get("sources")
                .and_then(|a| a.as_array())
                .map(|arr| arr.iter().filter_map(RepoEntryConfig::from_json).collect())
                .unwrap_or_default();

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
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100);
            match state.repocache.search_packages(q, repo, arch, limit) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String(e))]),
                ),
            }
        }
        ("POST", "/api/v1/repocache/plan") => {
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
            let actor = if !bearer_token.is_empty() {
                if let Some(agt) = state.auth.verify_bearer(&bearer_token) {
                    format!("agent:{}", agt.agent_id)
                } else if let Some(adm) = state.admins.verify_api_key(&bearer_token) {
                    format!("admin:{}", adm.username)
                } else {
                    state.audit.record(
                        "anonymous",
                        "scan.upload",
                        "unknown",
                        "denied",
                        "invalid or revoked bearer token",
                    );
                    send_json(
                        &mut stream,
                        401,
                        &obj(vec![(
                            "error",
                            JsonValue::String("invalid or revoked token".to_string()),
                        )]),
                    );
                    return;
                }
            } else {
                "ui/cli".to_string()
            };

            match json::parse(&body_str).and_then(|v| HostScan::from_json(&v)) {
                Ok(mut scan) => {
                    let ts = unix_now();
                    if scan.scanned_at.is_empty() {
                        scan.scanned_at = format!("{}", ts);
                    }
                    if scan.scan_id.is_empty() {
                        scan.scan_id = format!("{}-{}", scan.hostname, ts);
                    }
                    if scan.meta.assigned_admin.is_empty() {
                        scan.meta.assigned_admin = state.admins.get_assigned_admin(&scan.hostname);
                    } else {
                        let _ = state
                            .admins
                            .assign_host(&scan.hostname, &scan.meta.assigned_admin);
                    }

                    let persist_path = state.scan_dir.join(format!("{}.json", scan.scan_id));
                    let _ = fs::write(persist_path, scan.to_json().to_json_pretty());
                    let summary = state.matcher.read().unwrap().analyze(&scan);
                    state.audit.record(
                        &actor,
                        "scan.upload",
                        &scan.hostname,
                        "ok",
                        &format!(
                            "type={}, pkgs={}, vuln={}, kev={}, admin={}",
                            scan.meta.target_type,
                            summary.total_packages,
                            summary.vulnerable_packages,
                            summary.kev_count,
                            scan.meta.assigned_admin
                        ),
                    );
                    if let Ok(mut guard) = state.scans.write() {
                        guard.insert(scan.scan_id.clone(), scan);
                    }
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
            let actor = if !bearer_token.is_empty() {
                match state.auth.verify_bearer(&bearer_token) {
                    Some(agt) => format!("agent:{}", agt.agent_id),
                    None => {
                        state.audit.record(
                            "anonymous",
                            "rpmdb.upload",
                            "unknown",
                            "denied",
                            "invalid or revoked bearer token",
                        );
                        send_json(
                            &mut stream,
                            401,
                            &obj(vec![(
                                "error",
                                JsonValue::String("invalid or revoked agent token".to_string()),
                            )]),
                        );
                        return;
                    }
                }
            } else {
                "ui/cli".to_string()
            };

            match parse_rpmdb_sqlite_bytes(&body) {
                Ok(packages) => {
                    let ts = unix_now();
                    let hostname = req_headers
                        .get("x-hostname")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("rhel-rpmdb-{}", ts));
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

                    let scan_id = format!("{}-rpmdb-{}", hostname, ts);
                    let _ = fs::write(
                        state.scan_dir.join(format!("{}.rpmdb.sqlite", scan_id)),
                        &body,
                    );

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
                            ..Default::default()
                        },
                        packages,
                        services: Vec::new(),
                    };
                    let _ = fs::write(
                        state.scan_dir.join(format!("{}.json", scan_id)),
                        scan.to_json().to_json_pretty(),
                    );
                    let summary = state.matcher.read().unwrap().analyze(&scan);
                    state.audit.record(
                        &actor,
                        "rpmdb.upload",
                        &hostname,
                        "ok",
                        &format!(
                            "raw_bytes={}, pkgs={}, vuln={}, kev={}",
                            body.len(),
                            summary.total_packages,
                            summary.vulnerable_packages,
                            summary.kev_count
                        ),
                    );
                    if let Ok(mut guard) = state.scans.write() {
                        guard.insert(scan_id, scan);
                    }
                    send_json(&mut stream, 201, &summary.to_json(true));
                }
                Err(e) => {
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
            let ttl = v.get_f64("ttl_secs") as u64;
            let ttl = if ttl == 0 { 3600 } else { ttl };
            let max_uses = v.get_f64("max_uses") as u32;
            let max_uses = if max_uses == 0 { 5 } else { max_uses };

            let (token, expires_at) = state.auth.create_enrollment_token_with_admin(
                &label,
                ttl,
                max_uses,
                &default_admin,
            );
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
            let mut meta = v.get("meta").map(TargetMeta::from_json).unwrap_or_default();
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
            let root_capable = v.get_bool("root_capable");
            let meta = v.get("meta").map(TargetMeta::from_json).unwrap_or_default();

            match state.auth.enroll_agent_ext(
                &enroll_tok,
                &hostname,
                &os_name,
                &os_version,
                &arch,
                meta,
                root_capable,
            ) {
                Ok((agent, agent_token)) => {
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
            let list: Vec<JsonValue> = state
                .auth
                .list_agents()
                .into_iter()
                .map(|a| a.to_json())
                .collect();
            send_json(&mut stream, 200, &JsonValue::Array(list));
        }
        // --- Jobs & Canary/Bulk Wave Rollout Campaigns ---
        ("GET", "/api/v1/jobs") => {
            let list: Vec<JsonValue> = state.jobs.list().into_iter().map(|j| j.to_json()).collect();
            send_json(&mut stream, 200, &JsonValue::Array(list));
        }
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
        ("GET", "/api/v1/campaigns") => {
            let list: Vec<JsonValue> = state
                .rollouts
                .list()
                .into_iter()
                .map(|c| c.to_json())
                .collect();
            send_json(&mut stream, 200, &JsonValue::Array(list));
        }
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
                &body_str,
                &bearer_token,
                &admin_actor,
                &state,
            );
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
        _ => {
            send_json(
                &mut stream,
                404,
                &obj(vec![("error", JsonValue::String("not found".to_string()))]),
            );
        }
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
    if parts.is_empty() || parts[0].is_empty() {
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
    let action = if parts.len() > 1 { parts[1] } else { "" };

    if (method == "DELETE" && action.is_empty()) || (method == "POST" && action == "remove") {
        {
            let mut cfg = state.repo_config.write().unwrap();
            cfg.remove_repo(&repo_id);
            let _ = cfg.save(&state.repo_config_path);
        }
        let _ = state.repocache.remove_source(&repo_id);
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
    body_str: &str,
    bearer_token: &str,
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
            .map(|v| v == "true")
            .unwrap_or(false);
        match state.auth.remove_agent(agent_id) {
            Ok(removed) => {
                if remove_scans {
                    if let Ok(mut guard) = state.scans.write() {
                        let to_del: Vec<String> = guard
                            .values()
                            .filter(|s| s.hostname == removed.hostname)
                            .map(|s| s.scan_id.clone())
                            .collect();
                        for sid in to_del {
                            guard.remove(&sid);
                            let _ = fs::remove_file(state.scan_dir.join(format!("{}.json", sid)));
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
            match state.jobs.poll_next(agent_id) {
                Some(job) => send_json(stream, 200, &job.to_json()),
                None => send_response(stream, 204, "application/json", &[], None),
            }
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
        let removed = state.scans.write().ok().and_then(|mut m| m.remove(scan_id));
        match removed {
            Some(scan) => {
                let _ = fs::remove_file(state.scan_dir.join(format!("{}.json", scan_id)));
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
            match state
                .repocache
                .plan_host_bundle(&scan, &pkgs, false, &settings)
            {
                Ok(plan) => send_json(stream, 200, &plan.to_json()),
                Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "bundle/download") => {
            let pkgs = parse_packages_array(body_str);
            let settings = state.repo_config.read().unwrap().settings.clone();
            let plan = match state
                .repocache
                .plan_host_bundle(&scan, &pkgs, true, &settings)
            {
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

fn send_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    content_disposition: Option<&str>,
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Admin-User, X-Filename, X-SHA256\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    if let Some(cd) = content_disposition {
        header.push_str(&format!("Content-Disposition: {}\r\n", cd));
    }
    header.push_str("\r\n");
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn make_test_state(tmp: &Path) -> AppState {
        let root = Path::new("../..");
        let secdb_file = root.join("data/sec-db/rhel9-sec-db.json");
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

        AppState {
            scans: RwLock::new(scans),
            matcher: RwLock::new(matcher),
            secdb_path: RwLock::new(secdb_file.to_string_lossy().to_string()),
            secdb_sha256: RwLock::new(String::new()),
            repo_dir: RwLock::new(repo_dir.to_string_lossy().to_string()),
            repo_config: RwLock::new(repo_cfg),
            repo_config_path: cfg_path,
            updater_config: RwLock::new(upd_cfg),
            updater_config_path: upd_path,
            last_update_check: RwLock::new(None),
            repocache,
            reload_token: String::new(),
            admins: AdminStore::new_with_defaults(),
            auth: AuthStore::new(),
            jobs: JobQueue::new(),
            rollouts: RolloutManager::new(),
            audit: AuditLog::open(tmp.join("audit.jsonl")),
            scan_dir,
            addr: "127.0.0.1:0".to_string(),
            pid_file: tmp.join("rhel-sec-server.pid"),
            log_file: tmp.join("rhel-sec-server.log"),
            privilege: current_privilege_status(false),
            raw_startup_args: vec!["rhel-sec-server".to_string()],
        }
    }

    #[test]
    fn test_full_rust_pipeline_and_dynamic_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let state = make_test_state(tmp.path());
        let root = Path::new("../..");
        let secdb_file = root.join("data/sec-db/rhel9-sec-db.json");

        let actual_sha = sha256_hex(&fs::read(&secdb_file).unwrap());
        let (ver, kind, cnt, _) = state
            .reload_secdb(None, Some(&actual_sha))
            .expect("hot reload secdb");
        assert!(!ver.is_empty());
        assert_eq!(kind, "json");
        assert!(cnt >= 5);
        assert!(state.reload_secdb(None, Some("badhash")).is_err());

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
        let state = make_test_state(tmp.path());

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

        let (_, kind, cnt, _, _) = state
            .upload_and_reload_secdb(
                &zst_bytes,
                Some("external-rhel9.sqlite.zst"),
                Some(&zst_sha),
            )
            .expect("upload and hot-reload external .sqlite.zst");
        assert_eq!(kind, "sqlite.zst");
        assert_eq!(cnt, 2);

        let br = state
            .matcher
            .read()
            .unwrap()
            .repo_blast_radius(None, Some("CVE-2024-0727"), None)
            .expect("blast radius");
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
    fn test_e2e_host_lifecycle_admin_assign_canary_verify_bulk_wave_and_audit() {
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

        let (camp, wave0_jobs) = state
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
            .expect("create rollout campaign");
        assert_eq!(camp.status, "canary_running");
        assert_eq!(wave0_jobs.len(), 1);
        assert_eq!(wave0_jobs[0].hostname, "prod-web01");

        let (canary_job, camp_after_canary) = state
            .simulate_agent_execution("admin:infra-ops", &wave0_jobs[0].job_id, true)
            .expect("execute canary patch");
        assert_eq!(canary_job.status, "succeeded");
        let ver = canary_job
            .verification
            .expect("verification report present");
        assert!(ver.is_root);
        assert!(ver.bundle_sha256_ok);
        assert!(ver.dry_run_ok);
        assert!(ver.applied_ok);
        assert!(ver.rpmdb_verified);
        assert!(ver.services_healthy);
        assert!((ver.post_vuln_count as usize) < pre_vuln);

        let camp_after_canary = camp_after_canary.expect("campaign state returned");
        assert_eq!(camp_after_canary.status, "canary_verified");

        let (camp_w1, wave1_jobs) = state
            .rollouts
            .advance_next_wave(&state.jobs, &camp.campaign_id)
            .expect("advance to bulk wave 1");
        assert_eq!(camp_w1.status, "wave_running");
        assert_eq!(wave1_jobs.len(), 2);

        for wjob in &wave1_jobs {
            let (done_job, _) = state
                .simulate_agent_execution("admin:infra-ops", &wjob.job_id, true)
                .expect("execute bulk wave host");
            assert_eq!(done_job.status, "succeeded");
        }

        let final_camp = state.rollouts.get(&camp.campaign_id).unwrap();
        assert_eq!(final_camp.status, "completed");
        assert_eq!(
            final_camp
                .targets
                .iter()
                .filter(|t| t.status == "succeeded")
                .count(),
            3
        );

        let removed_agt = state.auth.remove_agent(&agent_ids[2]).expect("remove host");
        assert_eq!(removed_agt.hostname, "prod-web03");
        assert!(state.auth.get_agent(&agent_ids[2]).is_none());

        let (chain_valid, entries_cnt) = state.audit.verify_chain();
        assert!(chain_valid, "SHA-256 audit hash chain must be 100% valid");
        assert!(entries_cnt >= 6);
    }
}
