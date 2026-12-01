mod dynrepo_distro;
mod lifecycle;
mod secdb_ops;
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

use dynrepo_distro::{analyze_distro_upgrade, DynamicRepoManager, DynamicRepoRule};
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
use rhel_core::model::{
    AgentRecord, ExternalPatchItem, HostScan, PackageJob, PatchVerificationReport, TargetMeta,
};
use rhel_core::sha256::sha256_hex;
use rhel_deepscan::{run_deep_scan, DeepScanOptions};
use rhel_graph::{
    analyze_impact, analyze_removal_impact, build_dependency_graph, find_unused_leaf_packages,
};
use rhel_repocache::config::{
    infer_repo_id_and_name, normalize_repo_base_url, parse_yum_repo_ini, RepoConnectionSettings,
    RepoEntryConfig, RepoServerConfig,
};
use rhel_repocache::mirror::{list_mirrored_directories, MirrorOptions};
use rhel_repocache::sync::{fetch_yum_repo_text, RepoSourceSpec};
use rhel_repocache::RepoCacheStore;
use rhel_rpmdb::parse_rpmdb_sqlite_bytes;
use rhel_secdb::Matcher;
use secdb_ops::{RepoMirrorManager, SecDbBuildManager, SecDbBuildRequest};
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
    secdb_builder: SecDbBuildManager,
    repo_dir: RwLock<String>,
    repo_config: RwLock<RepoServerConfig>,
    repo_config_path: PathBuf,
    updater_config: RwLock<UpdaterConfig>,
    updater_config_path: PathBuf,
    last_update_check: RwLock<Option<UpdateCheckResult>>,
    repocache: RepoCacheStore,
    repo_mirror: RepoMirrorManager,
    mirrors_dir: PathBuf,
    dynrepo: DynamicRepoManager,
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

    fn secdb_dir(&self) -> PathBuf {
        let current_path = PathBuf::from(self.secdb_path.read().unwrap().clone());
        current_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("data/sec-db"))
    }

    fn local_repodata_dirs_for_secdb_build(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = self
            .repocache
            .enabled_cached_repo_dirs()
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        let rdir = PathBuf::from(self.repo_dir.read().unwrap().clone());
        if let Ok(entries) = fs::read_dir(&rdir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.join("repodata").is_dir() && !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
        dirs
    }

    #[allow(clippy::type_complexity)]
    fn import_secdb(
        &self,
        raw_bytes: &[u8],
        filename_hint: Option<&str>,
        expected_sha256: Option<&str>,
        activate: bool,
    ) -> Result<(
        String,
        String,
        String,
        u64,
        bool,
        String,
        String,
        usize,
        bool,
    ), String> {
        let secdb_dir = self.secdb_dir();
        let outcome =
            secdb_ops::import_secdb_package(&secdb_dir, raw_bytes, filename_hint, expected_sha256)?;
        let secdb_ops::ImportedSecDbOutcome {
            filename,
            saved_path,
            sha256,
            size_bytes,
            was_bundle,
            secdb_version,
            secdb_backend,
            advisory_count,
            matcher,
        } = outcome;
        if activate {
            *self.matcher.write().unwrap() = matcher;
            *self.secdb_path.write().unwrap() = saved_path.clone();
            *self.secdb_sha256.write().unwrap() = sha256.clone();
            Ok((
                filename,
                saved_path,
                sha256,
                size_bytes,
                was_bundle,
                secdb_version,
                secdb_backend,
                advisory_count,
                true,
            ))
        } else {
            Ok((
                filename,
                saved_path,
                sha256,
                size_bytes,
                was_bundle,
                secdb_version,
                secdb_backend,
                advisory_count,
                false,
            ))
        }
    }

    fn upload_and_reload_secdb(
        &self,
        raw_bytes: &[u8],
        filename_hint: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> Result<(String, String, usize, String, String), String> {
        let (_, saved_path, sha256, _, _, ver, kind, cnt, _) =
            self.import_secdb(raw_bytes, filename_hint, expected_sha256, true)?;
        Ok((ver, kind, cnt, sha256, saved_path))
    }

    fn resolve_scan_optional(&self, scan_id_or_host: &str) -> Option<HostScan> {
        let key = scan_id_or_host.trim();
        if key.is_empty() {
            return None;
        }
        let scans = self.scans.read().ok()?;
        scans
            .get(key)
            .cloned()
            .or_else(|| scans.values().find(|s| s.hostname == key).cloned())
    }

    fn register_mirrored_local_repo(
        &self,
        repo_id: &str,
        dest_dir: &Path,
        priority: i32,
    ) -> Result<String, String> {
        let local_id = if repo_id.starts_with("local-") {
            repo_id.to_string()
        } else {
            format!("local-{}", repo_id)
        };
        let dest_str = dest_dir.to_string_lossy().to_string();
        let settings = {
            let mut cfg = self.repo_config.write().unwrap();
            cfg.upsert_repo(RepoEntryConfig::new(
                local_id.clone(),
                format!("Local Mirror ({})", repo_id),
                dest_str.clone(),
                priority,
                true,
            ));
            let _ = cfg.save(&self.repo_config_path);
            cfg.settings.clone()
        };
        let spec = RepoSourceSpec {
            repo_id: local_id.clone(),
            source_url: dest_str,
            priority,
            enabled: true,
        };
        self.repocache
            .sync_sources_with_settings(&[spec], &settings, false)?;
        self.dynrepo.invalidate_cache();
        Ok(local_id)
    }

    /// Incrementally synchronizes configured & local repository metadata directly into
    /// the normalized SQLite catalog (`repocache.sqlite`) without holding raw XML in RAM.
    fn reload_repos(
        &self,
        new_dir: Option<&str>,
        explicit_sources: Option<&[(String, PathBuf)]>,
        sync_remote: bool,
    ) -> Result<(Vec<String>, usize, Vec<JsonValue>), String> {
        let settings = self.repo_config.read().unwrap().settings.clone();

        let specs: Vec<RepoSourceSpec> = if let Some(srcs) = explicit_sources.filter(|s| !s.is_empty()) {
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
                            cfg.upsert_repo(
                                RepoEntryConfig::new(
                                    name.clone(),
                                    format!("Local {} Repository", name),
                                    p.to_string_lossy().to_string(),
                                    prio,
                                    true,
                                )
                                .with_meta("local", ""),
                            );
                        }
                    }
                }
            }

            for r in &cfg.repositories {
                let _ = self.repocache.set_source_enabled(&r.repo_id, r.enabled);
            }

            cfg.to_sync_specs(true, &[])
                .into_iter()
                .filter(|s| {
                    let is_http = s.source_url.contains("://");
                    !is_http || sync_remote || cfg.settings.auto_sync_on_startup
                })
                .collect()
        };

        let mut failed_repos = Vec::new();
        if !specs.is_empty() {
            let sync_res = self
                .repocache
                .sync_sources_with_settings(&specs, &settings, false)?;
            if let Some(arr) = sync_res.get("failed_repos").and_then(|a| a.as_array()) {
                failed_repos = arr.to_vec();
            }
        }
        self.dynrepo.invalidate_cache();

        let stats = self.repocache.catalog_stats()?;
        Ok((stats.enabled_repos, stats.total_packages, failed_repos))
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
                ("category", JsonValue::String(r.category.clone())),
                ("gpgkey", JsonValue::String(r.gpgkey.clone())),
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
        let scan = self
            .find_scan_for_job(&job)
            .ok_or_else(|| format!("host scan not found for job {} ({})", job.job_id, job.hostname))?;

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
                        ver.post_vuln_count = (summary.vulnerable_packages
                            + summary.vulnerable_artifacts
                            + summary.vulnerable_runtimes)
                            as i32;
                    }
                }
            }
        }

        let job = self
            .jobs
            .report_result_ext(job_id, status, exit_code, result_log, verification.clone())?;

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
                job.verification.as_ref().map(|v| v.rpmdb_verified).unwrap_or(false),
                job.verification.as_ref().map(|v| v.post_vuln_count).unwrap_or(-1)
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

        let mut outcome = execute_patch_job(
            &job,
            bundle_bytes.as_deref(),
            baseline.as_ref(),
            &cfg,
        );

        if let Some(mut new_scan) = outcome.updated_scan.take() {
            if !job.scan_id.is_empty() {
                new_scan.scan_id = job.scan_id.clone();
            }
            let summary = self.matcher.read().unwrap().analyze(&new_scan);
            outcome.verification.post_vuln_count = (summary.vulnerable_packages
                + summary.vulnerable_artifacts
                + summary.vulnerable_runtimes)
                as i32;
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
                camp.targets.first().map(|t| t.hostname.as_str()).unwrap_or("-"),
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
    let mut updater_config_path = env::var("RHEL_UPDATER_CONFIG")
        .unwrap_or_else(|_| DEFAULT_UPDATER_CONFIG_PATH.to_string());
    let mut repocache_dir = "data/repocache".to_string();
    let mut mirrors_dir = "data/mirrors".to_string();
    let mut dynrepo_config_path =
        env::var("RHEL_DYNREPO_CONFIG").unwrap_or_else(|_| "data/config/dynamic_repos.json".to_string());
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

    // Direct CLI external repo query/sync/probe + Auto-Bundler + Directory Mirror flags
    let mut cli_repo_probe = String::new();
    let mut cli_repo_sync = String::new();
    let mut cli_repo_query = String::new();
    let mut cli_repo_filter = String::new();
    let mut cli_bundle_pkg = String::new();
    let mut cli_bundle_arch = "x86_64".to_string();
    let mut cli_bundle_mode = String::new();
    let mut cli_bundle_scan = String::new();
    let mut cli_bundle_out = String::new();
    let mut cli_repo_mirror = String::new();
    let mut cli_mirror_dest = String::new();
    let mut cli_mirror_arch = "x86_64".to_string();
    let mut cli_mirror_pkgs = String::new();
    let mut cli_mirror_metadata_only = false;
    let mut cli_mirror_register = false;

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
            "--mirrors-dir" if i + 1 < args.len() => {
                mirrors_dir = args[i + 1].clone();
                i += 2;
            }
            "--dynrepo-config" if i + 1 < args.len() => {
                dynrepo_config_path = args[i + 1].clone();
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
            "--bundle-pkg" if i + 1 < args.len() => {
                cli_bundle_pkg = args[i + 1].clone();
                i += 2;
            }
            "--bundle-arch" if i + 1 < args.len() => {
                cli_bundle_arch = args[i + 1].clone();
                i += 2;
            }
            "--bundle-mode" if i + 1 < args.len() => {
                cli_bundle_mode = args[i + 1].clone();
                i += 2;
            }
            "--bundle-scan" if i + 1 < args.len() => {
                cli_bundle_scan = args[i + 1].clone();
                i += 2;
            }
            "--bundle-out" if i + 1 < args.len() => {
                cli_bundle_out = args[i + 1].clone();
                i += 2;
            }
            "--repo-mirror" if i + 1 < args.len() => {
                cli_repo_mirror = args[i + 1].clone();
                i += 2;
            }
            "--mirror-dest" if i + 1 < args.len() => {
                cli_mirror_dest = args[i + 1].clone();
                i += 2;
            }
            "--mirror-arch" if i + 1 < args.len() => {
                cli_mirror_arch = args[i + 1].clone();
                i += 2;
            }
            "--mirror-pkgs" if i + 1 < args.len() => {
                cli_mirror_pkgs = args[i + 1].clone();
                i += 2;
            }
            "--mirror-metadata-only" => {
                cli_mirror_metadata_only = true;
                i += 1;
            }
            "--mirror-register" => {
                cli_mirror_register = true;
                i += 1;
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
        let chk =
            match check_for_updates(&updater_cfg, CURRENT_SERVER_VERSION, skip_update_check) {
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
                let was_running = detect_existing_server(&pid_path, &addr)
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
                                    ("replaced_pid", was_running.map(|p| JsonValue::Number(p as f64)).unwrap_or(JsonValue::Null)),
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

    let repo_cfg = RepoServerConfig::load_or_init(
        Path::new(&repo_config_path),
        Some(Path::new(&repo_dir)),
    )
    .unwrap_or_else(|e| {
        eprintln!("[server] warning: repo config load failed ({}), using defaults", e);
        RepoServerConfig::default_with_local_and_presets(Some(Path::new(&repo_dir)))
    });

    // 5. Execute one-shot CLI repo probe / sync / query / auto-bundle / mirror without disturbing any running HTTP server
    if !cli_repo_probe.is_empty()
        || !cli_repo_sync.is_empty()
        || !cli_repo_query.is_empty()
        || !cli_bundle_pkg.is_empty()
        || !cli_repo_mirror.is_empty()
    {
        let mut repo_cfg_mut = repo_cfg;
        let repocache = RepoCacheStore::open(&repocache_dir).unwrap_or_else(|e| {
            eprintln!("[server] failed to open repocache {}: {}", repocache_dir, e);
            std::process::exit(1);
        });
        if !cli_repo_probe.is_empty() {
            let raw_url = repo_cfg_mut
                .repositories
                .iter()
                .find(|r| r.repo_id == cli_repo_probe)
                .map(|r| r.source_url.clone())
                .unwrap_or_else(|| cli_repo_probe.clone());
            let resolved = repo_cfg_mut.resolve_url(&raw_url);
            match repocache.probe(&resolved, &repo_cfg_mut.settings) {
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
            let specs = repo_cfg_mut.to_sync_specs(filter_ids.is_empty(), &filter_ids);
            match repocache.sync_sources_with_settings(&specs, &repo_cfg_mut.settings, false) {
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
        if !cli_bundle_pkg.is_empty() {
            if repocache.catalog_stats().map(|s| s.total_packages).unwrap_or(0) == 0 {
                let local_specs: Vec<RepoSourceSpec> = repo_cfg_mut
                    .to_sync_specs(true, &[])
                    .into_iter()
                    .filter(|s| !s.source_url.starts_with("http"))
                    .collect();
                let _ = repocache.sync_sources_with_settings(&local_specs, &repo_cfg_mut.settings, false);
            }
            let pkgs: Vec<String> = cli_bundle_pkg
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let baseline_scan = if !cli_bundle_scan.is_empty() {
                let mut map = BTreeMap::new();
                if Path::new(&cli_bundle_scan).is_file() {
                    load_single_scan(&cli_bundle_scan, &mut map);
                    map.into_values().next()
                } else {
                    load_scans_from_dir(&scan_dir, &mut map);
                    load_scans_from_dir(&seed_dir, &mut map);
                    map.get(&cli_bundle_scan)
                        .cloned()
                        .or_else(|| map.values().find(|s| s.hostname == cli_bundle_scan).cloned())
                }
            } else {
                None
            };
            let materialize = !cli_bundle_out.is_empty();
            let mode_opt = if !cli_bundle_mode.is_empty() {
                Some(cli_bundle_mode.as_str())
            } else if baseline_scan.is_none() {
                Some("addon_only")
            } else {
                None
            };
            match repocache.plan_auto_bundle_with_mode(
                &pkgs,
                &cli_bundle_arch,
                baseline_scan.as_ref(),
                mode_opt,
                materialize,
                &repo_cfg_mut.settings,
            ) {
                Ok((plan, summary)) => {
                    if !cli_bundle_out.is_empty() {
                        match build_tar_gz_from_plan(&plan) {
                            Ok(bytes) => {
                                if let Some(parent) = Path::new(&cli_bundle_out)
                                    .parent()
                                    .filter(|p| !p.as_os_str().is_empty())
                                {
                                    let _ = fs::create_dir_all(parent);
                                }
                                if let Err(e) = fs::write(&cli_bundle_out, &bytes) {
                                    eprintln!("[bundle-pkg] write {} failed: {}", cli_bundle_out, e);
                                    std::process::exit(1);
                                }
                                println!(
                                    "{}",
                                    obj(vec![
                                        ("status", JsonValue::String("bundle_written".to_string())),
                                        ("output_path", JsonValue::String(cli_bundle_out.clone())),
                                        ("bundle_bytes", JsonValue::Number(bytes.len() as f64)),
                                        ("bundle_sha256", JsonValue::String(sha256_hex(&bytes))),
                                        ("summary", summary),
                                    ])
                                    .to_json_pretty()
                                );
                            }
                            Err(e) => {
                                eprintln!("[bundle-pkg] archive build failed: {}", e);
                                std::process::exit(1);
                            }
                        }
                    } else {
                        println!("{}", summary.to_json_pretty());
                    }
                }
                Err(e) => {
                    eprintln!("[bundle-pkg] failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        if !cli_repo_mirror.is_empty() {
            let (repo_id, raw_url, prio) = match repo_cfg_mut
                .repositories
                .iter()
                .find(|r| r.repo_id == cli_repo_mirror)
            {
                Some(r) => (r.repo_id.clone(), r.source_url.clone(), r.priority),
                None => {
                    let rid = if !cli_repo_filter.is_empty() {
                        cli_repo_filter.clone()
                    } else {
                        Path::new(cli_repo_mirror.trim_end_matches('/'))
                            .file_name()
                            .and_then(|s| s.to_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("custom-mirror")
                            .to_string()
                    };
                    (rid, cli_repo_mirror.clone(), 40)
                }
            };
            let resolved_url = repo_cfg_mut.resolve_url(&raw_url);
            let dest_dir = if !cli_mirror_dest.is_empty() {
                PathBuf::from(&cli_mirror_dest)
            } else {
                PathBuf::from(&mirrors_dir).join(&repo_id)
            };
            let pkg_filter: Vec<String> = cli_mirror_pkgs
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let opts = MirrorOptions {
                repo_id: repo_id.clone(),
                source_url: resolved_url,
                dest_dir: dest_dir.clone(),
                arch_filter: cli_mirror_arch.clone(),
                package_filter: pkg_filter,
                include_deps: true,
                metadata_only: cli_mirror_metadata_only,
                skip_existing: true,
                max_packages: 0,
            };
            match repocache.mirror_to_directory(&opts, prio, &repo_cfg_mut.settings, |_| {}) {
                Ok(summary) => {
                    if cli_mirror_register {
                        let local_id = format!("local-{}", repo_id);
                        repo_cfg_mut.upsert_repo(RepoEntryConfig::new(
                            local_id.clone(),
                            format!("Local Mirror ({})", repo_id),
                            dest_dir.to_string_lossy().to_string(),
                            prio.saturating_sub(1).max(5),
                            true,
                        ));
                        let _ = repo_cfg_mut.save(Path::new(&repo_config_path));
                        let _ = repocache.sync_sources_with_settings(
                            &[RepoSourceSpec {
                                repo_id: local_id,
                                source_url: dest_dir.to_string_lossy().to_string(),
                                priority: prio.saturating_sub(1).max(5),
                                enabled: true,
                            }],
                            &repo_cfg_mut.settings,
                            false,
                        );
                    }
                    println!("{}", summary.to_json().to_json_pretty());
                }
                Err(e) => {
                    eprintln!("[repo-mirror] failed: {}", e);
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
                                    eprintln!("[updater] warning: startup auto-apply skipped: {}", e);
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
    let privilege =
        enforce_non_root_in_current_process(&run_user, allow_root, &writable_dirs).unwrap_or_else(
            |e| {
                eprintln!("[security] {}", e);
                std::process::exit(1);
            },
        );

    let repocache = RepoCacheStore::open(&repocache_dir).unwrap_or_else(|e| {
        eprintln!("[server] failed to open repocache {}: {}", repocache_dir, e);
        std::process::exit(1);
    });

    let secdb_sha = fs::read(&secdb_path).map(|b| sha256_hex(&b)).unwrap_or_default();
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

    let _ = fs::create_dir_all(&mirrors_dir);
    let dynrepo = DynamicRepoManager::open(PathBuf::from(&dynrepo_config_path));
    let state = Arc::new(AppState {
        scans: RwLock::new(scans),
        matcher: RwLock::new(matcher),
        secdb_path: RwLock::new(secdb_path),
        secdb_sha256: RwLock::new(secdb_sha),
        secdb_builder: SecDbBuildManager::new(),
        repo_dir: RwLock::new(repo_dir),
        repo_config: RwLock::new(repo_cfg),
        repo_config_path: PathBuf::from(&repo_config_path),
        updater_config: RwLock::new(updater_cfg),
        updater_config_path: PathBuf::from(&updater_config_path),
        last_update_check: RwLock::new(initial_update_check),
        repocache,
        repo_mirror: RepoMirrorManager::new(),
        mirrors_dir: PathBuf::from(&mirrors_dir),
        dynrepo,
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
    let (pid_rec, _pid_guard) =
        write_pid_file(&pid_path, &addr, CURRENT_SERVER_VERSION).unwrap_or_else(|e| {
            eprintln!("[server] failed to write pid file {}: {}", pid_path.display(), e);
            std::process::exit(1);
        });

    let _ = state.reload_repos(None, None, false);
    {
        let rstats = state.repocache.catalog_stats().unwrap_or(rhel_repocache::query::RepoCatalogStats {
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

fn parse_scan_or_spdx(val: &JsonValue) -> Result<HostScan, String> {
    if val.get_str("spdxVersion").starts_with("SPDX-") {
        rhel_core::spdx::from_spdx_json(val)
    } else {
        HostScan::from_json(val)
    }
}

fn load_single_scan(path: &str, scans: &mut BTreeMap<String, HostScan>) {
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(val) = json::parse(&raw) {
            if let Ok(mut sample) = parse_scan_or_spdx(&val) {
                if sample.scan_id.is_empty() {
                    sample.scan_id = format!("{}-sample", sample.hostname);
                }
                scans.insert(sample.scan_id.clone(), sample);
            }
        }
    }
}

fn load_scans_from_dir(dir: &str, scans: &mut BTreeMap<String, HostScan>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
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
            let rstats = state.repocache.catalog_stats().unwrap_or(rhel_repocache::query::RepoCatalogStats {
                enabled_repos: Vec::new(),
                total_packages: 0,
                capability_count: 0,
                resolved_edges: 0,
                missing_deps: 0,
                db_size_bytes: 0,
            });
            let secdb_path = state.secdb_path.read().unwrap().clone();
            let secdb_sha = state.secdb_sha256.read().unwrap().clone();
            let repo_dir = state.repo_dir.read().unwrap().clone();
            let upd_mode = state.updater_config.read().unwrap().mode.clone();
            let live_priv = current_privilege_status(state.privilege.dropped_from_root);
            let agents = state.auth.list_agents();
            let reboot_pending = agents.iter().filter(|a| !a.revoked && a.reboot_required).count();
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
                ("secdb_backend", JsonValue::String(matcher.backend_kind.clone())),
                ("secdb_path", JsonValue::String(secdb_path)),
                ("secdb_sha256", JsonValue::String(secdb_sha)),
                ("advisory_count", JsonValue::Number(matcher.advisory_count as f64)),
                ("repo_dir", JsonValue::String(repo_dir)),
                (
                    "repo_config_path",
                    JsonValue::String(state.repo_config_path.to_string_lossy().to_string()),
                ),
                ("repo_engine", JsonValue::String("sqlite-v2".to_string())),
                ("repos", str_array(&rstats.enabled_repos)),
                ("repo_packages", JsonValue::Number(rstats.total_packages as f64)),
                ("repo_capabilities", JsonValue::Number(rstats.capability_count as f64)),
                ("repo_resolved_edges", JsonValue::Number(rstats.resolved_edges as f64)),
                ("repocache_sqlite_bytes", JsonValue::Number(rstats.db_size_bytes as f64)),
                ("loaded_scans", JsonValue::Number(scan_cnt as f64)),
                ("enrolled_agents", JsonValue::Number(agents.len() as f64)),
                ("reboot_required_hosts", JsonValue::Number(reboot_pending as f64)),
                ("admins_count", JsonValue::Number(state.admins.list_admins().len() as f64)),
                ("campaigns_count", JsonValue::Number(state.rollouts.list().len() as f64)),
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
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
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
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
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
                    state
                        .audit
                        .record(&admin_actor, "system.update.check", &cfg.mode, "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("POST", "/api/v1/system/update/apply") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let restart_after = v.get("restart_daemon").and_then(|b| b.as_bool()).unwrap_or(false);
            let cfg = state.updater_config.read().unwrap().clone();
            let chk = match check_for_updates(&cfg, CURRENT_SERVER_VERSION, false) {
                Ok(c) => c,
                Err(e) => {
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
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
                            let mut cmd_args: Vec<String> = startup_args.into_iter().skip(1).collect();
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
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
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
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        // --- Sec-DB Studio: Probe / Build / Export / Air-Gapped Import / Catalog / Reload ---
        ("POST", "/api/v1/secdb/probe") => {
            let mut v = json::parse(&body_str).unwrap_or_else(|_| obj(Vec::new()));
            if v.get("proxy_url").is_none() {
                let settings = state.repo_config.read().unwrap().settings.clone();
                if let JsonValue::Object(ref mut m) = v {
                    if !settings.proxy_url.is_empty() {
                        m.insert("proxy_url".to_string(), JsonValue::String(settings.proxy_url));
                    }
                    if !m.contains_key("verify_tls") {
                        m.insert("verify_tls".to_string(), JsonValue::Bool(settings.verify_tls));
                    }
                }
            }
            let res = secdb_ops::probe_secdb_feeds(&v);
            state.audit.record(
                &admin_actor,
                "secdb.probe",
                "redhat-csaf",
                if res.get_bool("online_reachable") { "ok" } else { "offline" },
                &format!("hint={}", res.get_str("environment_hint")),
            );
            send_json(&mut stream, 200, &res);
        }
        ("GET", "/api/v1/secdb/catalog") => {
            let secdb_dir = state.secdb_dir();
            let active = state.secdb_path.read().unwrap().clone();
            let mut cat = secdb_ops::list_secdb_catalog(&secdb_dir, &active);
            let matcher = state.matcher.read().unwrap();
            if let JsonValue::Object(ref mut m) = cat {
                m.insert(
                    "active_version".to_string(),
                    JsonValue::String(matcher.version.clone()),
                );
                m.insert(
                    "active_backend".to_string(),
                    JsonValue::String(matcher.backend_kind.clone()),
                );
                m.insert(
                    "active_advisories".to_string(),
                    JsonValue::Number(matcher.advisory_count as f64),
                );
                m.insert("multi_source_stats".to_string(), matcher.multi_source_stats());
                m.insert("build_job".to_string(), state.secdb_builder.snapshot());
            }
            send_json(&mut stream, 200, &cat);
        }
        ("GET", "/api/v1/secdb/build/status") => {
            send_json(&mut stream, 200, &state.secdb_builder.snapshot());
        }
        ("POST", "/api/v1/secdb/build") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
                );
                return;
            }
            let v = json::parse(&body_str).unwrap_or_else(|_| obj(Vec::new()));
            let mut req = SecDbBuildRequest::from_json(&v);
            if req.proxy_url.is_empty() {
                let settings = state.repo_config.read().unwrap().settings.clone();
                if !settings.proxy_url.is_empty() {
                    req.proxy_url = settings.proxy_url;
                }
                if v.get("verify_tls").is_none() {
                    req.verify_tls = settings.verify_tls;
                }
            }
            let secdb_dir = state.secdb_dir();
            let local_dirs = state.local_repodata_dirs_for_secdb_build();
            let blocking = v.get_bool("blocking");

            if blocking {
                match secdb_ops::run_secdb_pipeline_blocking(&secdb_dir, &local_dirs, &req) {
                    Ok((out_path, sha, sz, cves, vulns, pkgs)) => {
                        let out_str = out_path.to_string_lossy().to_string();
                        let mut activated = false;
                        if req.auto_activate && state.reload_secdb(Some(&out_str), Some(&sha)).is_ok() {
                            activated = true;
                        }
                        state.audit.record(
                            &admin_actor,
                            &format!("secdb.{}", req.mode),
                            &req.output_filename,
                            "ok",
                            &format!(
                                "bytes={}, cves={}, vulns={}, pkgs={}, activated={}",
                                sz, cves, vulns, pkgs, activated
                            ),
                        );
                        send_json(
                            &mut stream,
                            200,
                            &obj(vec![
                                ("status", JsonValue::String("succeeded".to_string())),
                                ("mode", JsonValue::String(req.mode)),
                                ("output_path", JsonValue::String(out_str)),
                                ("sha256", JsonValue::String(sha)),
                                ("size_bytes", JsonValue::Number(sz as f64)),
                                ("cves_count", JsonValue::Number(cves as f64)),
                                ("vuln_rows_count", JsonValue::Number(vulns as f64)),
                                ("packages_count", JsonValue::Number(pkgs as f64)),
                                ("activated", JsonValue::Bool(activated)),
                            ]),
                        );
                    }
                    Err(e) => {
                        state.audit.record(&admin_actor, "secdb.build", &req.output_filename, "failed", &e);
                        send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                    }
                }
                return;
            }

            let st_bg = Arc::clone(&state);
            let actor_bg = admin_actor.clone();
            let mode_bg = req.mode.clone();
            let fname_bg = req.output_filename.clone();
            match state.secdb_builder.start_job(
                secdb_dir,
                local_dirs,
                req,
                move |out_path, sha, do_activate| {
                    let out_str = out_path.to_string_lossy().to_string();
                    if do_activate {
                        let (ver, kind, cnt, _) = st_bg.reload_secdb(Some(&out_str), Some(sha))?;
                        st_bg.audit.record(
                            &actor_bg,
                            &format!("secdb.{}.activate", mode_bg),
                            &ver,
                            "ok",
                            &format!("file={}, backend={}, entries={}", fname_bg, kind, cnt),
                        );
                    } else {
                        st_bg.audit.record(
                            &actor_bg,
                            &format!("secdb.{}", mode_bg),
                            &fname_bg,
                            "ok",
                            &format!("sha256={}", &sha[..16.min(sha.len())]),
                        );
                    }
                    Ok(())
                },
            ) {
                Ok(snap) => send_json(&mut stream, 202, &snap),
                Err(e) => send_json(&mut stream, 409, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("GET", "/api/v1/secdb/export") => {
            let secdb_dir = state.secdb_dir();
            let active = state.secdb_path.read().unwrap().clone();
            let file_param = query.get("file").map(|s| s.as_str());
            let fmt = query.get("format").map(|s| s.as_str()).unwrap_or("bundle");
            match secdb_ops::export_secdb_package(&secdb_dir, &active, file_param, fmt) {
                Ok((dl_name, ctype, bytes, sha)) => {
                    state.audit.record(
                        &admin_actor,
                        "secdb.export",
                        &dl_name,
                        "ok",
                        &format!("format={}, bytes={}, sha256={}", fmt, bytes.len(), &sha[..16.min(sha.len())]),
                    );
                    let cd = format!("attachment; filename=\"{}\"", dl_name);
                    send_response(&mut stream, 200, ctype, &bytes, Some(&cd));
                }
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "/api/v1/secdb/import") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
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
            let activate = query
                .get("activate")
                .map(|s| s != "false" && s != "0")
                .unwrap_or(true);

            match state.import_secdb(&body, fname, exp_sha, activate) {
                Ok((filename, saved_path, sha256, size_bytes, was_bundle, ver, kind, cnt, activated)) => {
                    state.audit.record(
                        &admin_actor,
                        "secdb.import",
                        &filename,
                        "ok",
                        &format!(
                            "bundle={}, bytes={}, backend={}, entries={}, activated={}, sha256={}",
                            was_bundle,
                            size_bytes,
                            kind,
                            cnt,
                            activated,
                            &sha256[..16.min(sha256.len())]
                        ),
                    );
                    send_json(
                        &mut stream,
                        200,
                        &obj(vec![
                            ("status", JsonValue::String("imported".to_string())),
                            ("filename", JsonValue::String(filename)),
                            ("saved_path", JsonValue::String(saved_path)),
                            ("sha256", JsonValue::String(sha256)),
                            ("size_bytes", JsonValue::Number(size_bytes as f64)),
                            ("was_bundle", JsonValue::Bool(was_bundle)),
                            ("activated", JsonValue::Bool(activated)),
                            ("secdb_version", JsonValue::String(ver)),
                            ("secdb_backend", JsonValue::String(kind)),
                            ("advisory_count", JsonValue::Number(cnt as f64)),
                        ]),
                    );
                }
                Err(e) => {
                    state.audit.record(&admin_actor, "secdb.import", "secdb", "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("POST", "/api/v1/secdb/activate") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
                );
                return;
            }
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let filename = v.get_str("filename");
            let exp_sha = v.get_str("sha256");
            let secdb_dir = state.secdb_dir();
            let active = state.secdb_path.read().unwrap().clone();
            let resolved = match secdb_ops::resolve_catalog_secdb_path(
                &secdb_dir,
                &active,
                if filename.is_empty() { None } else { Some(filename.as_str()) },
            ) {
                Ok(p) => p,
                Err(e) => {
                    send_json(&mut stream, 404, &obj(vec![("error", JsonValue::String(e))]));
                    return;
                }
            };
            let target_str = resolved.to_string_lossy().to_string();
            match state.reload_secdb(
                Some(&target_str),
                if exp_sha.is_empty() { None } else { Some(exp_sha.as_str()) },
            ) {
                Ok((ver, kind, cnt, sha)) => {
                    state.audit.record(
                        &admin_actor,
                        "secdb.activate",
                        &filename,
                        "ok",
                        &format!("version={}, backend={}, entries={}", ver, kind, cnt),
                    );
                    send_json(
                        &mut stream,
                        200,
                        &obj(vec![
                            ("status", JsonValue::String("activated".to_string())),
                            ("active_path", JsonValue::String(target_str)),
                            ("secdb_version", JsonValue::String(ver)),
                            ("secdb_backend", JsonValue::String(kind)),
                            ("advisory_count", JsonValue::Number(cnt as f64)),
                            ("sha256", JsonValue::String(sha)),
                        ]),
                    );
                }
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "/api/v1/secdb/reload") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                state
                    .audit
                    .record("webhook", "secdb.reload", "secdb", "denied", "invalid reload token");
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
                );
                return;
            }
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let db_path = v.get_str("db_path");
            let expected_sha = v.get_str("sha256");
            let new_path = if db_path.is_empty() { None } else { Some(db_path.as_str()) };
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
                        &format!("backend={}, entries={}, sha256={}", kind, cnt, &sha[..16.min(sha.len())]),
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
                    state.audit.record(&admin_actor, "secdb.reload", "secdb", "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("POST", "/api/v1/secdb/upload") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                state
                    .audit
                    .record("webhook", "secdb.upload", "secdb", "denied", "invalid reload token");
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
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
                            ("status", JsonValue::String("uploaded_and_reloaded".to_string())),
                            ("secdb_version", JsonValue::String(ver)),
                            ("secdb_backend", JsonValue::String(kind)),
                            ("advisory_count", JsonValue::Number(cnt as f64)),
                            ("sha256", JsonValue::String(sha)),
                            ("saved_path", JsonValue::String(saved_path)),
                        ]),
                    );
                }
                Err(e) => {
                    state.audit.record(&admin_actor, "secdb.upload", "secdb", "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("GET", "/api/v1/secdb/blast-radius") => {
            let pkg = query.get("pkg").map(|s| s.as_str());
            let cve = query.get("cve").map(|s| s.as_str());
            let max_depth = query.get("max_depth").and_then(|s| s.parse::<usize>().ok());
            match state.matcher.read().unwrap().repo_blast_radius(pkg, cve, max_depth) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("GET", "/api/v1/secdb/multi-source-stats") => {
            let stats = state.matcher.read().unwrap().multi_source_stats();
            send_json(&mut stream, 200, &stats);
        }
        ("GET", "/api/v1/secdb/disputes") => {
            let pkg = query.get("pkg").map(|s| s.as_str());
            let min_ai = query
                .get("min_ai_score")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(200);
            match state.matcher.read().unwrap().audit_disputes(pkg, min_ai, limit) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "/api/v1/secdb/external/harvest") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
                );
                return;
            }
            let v = json::parse(&body_str).unwrap_or_else(|_| obj(Vec::new()));
            let secdb_dir = state.secdb_dir();
            let active_path = PathBuf::from(state.secdb_path.read().unwrap().clone());
            let settings = state.repo_config.read().unwrap().settings.clone();
            match secdb_ops::harvest_external_into_secdb(
                &secdb_dir,
                &active_path,
                &v,
                &settings.proxy_url,
                settings.verify_tls,
            ) {
                Ok((new_path, matcher, summary)) => {
                    let new_path_str = new_path.to_string_lossy().to_string();
                    *state.secdb_path.write().unwrap() = new_path_str.clone();
                    *state.matcher.write().unwrap() = matcher;
                    state.audit.record(
                        &admin_actor,
                        "secdb.external.harvest",
                        &new_path_str,
                        "ok",
                        &format!(
                            "advisories={}, cve_enrichments={}",
                            summary.get_f64("advisories_upserted") as usize,
                            summary.get_f64("cve_enrichments_upserted") as usize
                        ),
                    );
                    send_json(&mut stream, 200, &summary);
                }
                Err(e) => {
                    state.audit.record(
                        &admin_actor,
                        "secdb.external.harvest",
                        "external-feeds",
                        "failed",
                        &e,
                    );
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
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
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
                );
                return;
            };

            let sync_now_flag = v.get("sync_now").and_then(|b| b.as_bool());
            let mut sync_target_ids: Vec<String> = Vec::new();

            let save_res = {
                let mut cfg = state.repo_config.write().unwrap();
                if let Some(sv) = v.get("settings") {
                    cfg.settings = RepoConnectionSettings::from_json(sv);
                } else if !v.get_str("default_base_url").is_empty() || v.get("timeout_secs").is_some() {
                    cfg.settings = RepoConnectionSettings::from_json(&v);
                }

                if let Some(rv) = v.get("repository") {
                    if let Some(entry) = RepoEntryConfig::from_json(rv) {
                        if entry.enabled && sync_now_flag.unwrap_or(true) {
                            sync_target_ids.push(entry.repo_id.clone());
                        }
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
                            if entry.enabled && sync_now_flag.unwrap_or(false) {
                                sync_target_ids.push(entry.repo_id.clone());
                            }
                            cfg.upsert_repo(entry);
                        }
                    }
                }
                for r in &cfg.repositories {
                    let _ = state.repocache.set_source_enabled(&r.repo_id, r.enabled);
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

                    let mut sync_outcome: Option<JsonValue> = None;
                    let mut sync_err: Option<String> = None;
                    if !sync_target_ids.is_empty() {
                        let specs = cfg_snap.to_sync_specs(false, &sync_target_ids);
                        match state.repocache.sync_sources_with_settings(
                            &specs,
                            &cfg_snap.settings,
                            false,
                        ) {
                            Ok(res) => sync_outcome = Some(res),
                            Err(e) => sync_err = Some(e),
                        }
                    }
                    state.dynrepo.invalidate_cache();

                    let mut view = state.get_repo_config_view();
                    if let JsonValue::Object(ref mut m) = view {
                        if let Some(sr) = sync_outcome {
                            m.insert("sync_result".to_string(), sr);
                        }
                        if let Some(se) = sync_err {
                            m.insert("sync_error".to_string(), JsonValue::String(se));
                        }
                    }
                    send_json(&mut stream, 200, &view);
                }
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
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
                        JsonValue::String("source_url or registered repo_id is required".to_string()),
                    )]),
                );
                return;
            }
            let (resolved_url, settings, cfg_clone) = {
                let cfg = state.repo_config.read().unwrap();
                (cfg.resolve_url(&raw_url), cfg.settings.clone(), cfg.clone())
            };

            let is_remote = resolved_url.contains("://");
            let (probe_target, parsed_sections_json) = if resolved_url.to_ascii_lowercase().ends_with(".repo") {
                let ini_text = if is_remote {
                    match fetch_yum_repo_text(&resolved_url, &settings) {
                        Ok(t) => t,
                        Err(e) => {
                            send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e.to_string()))]));
                            return;
                        }
                    }
                } else {
                    match fs::read_to_string(&resolved_url) {
                        Ok(t) => t,
                        Err(e) => {
                            send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e.to_string()))]));
                            return;
                        }
                    }
                };
                match parse_yum_repo_ini(&ini_text, false) {
                    Ok(entries) => {
                        let target = entries
                            .iter()
                            .find(|e| e.enabled)
                            .or_else(|| entries.first())
                            .map(|e| cfg_clone.resolve_url(&e.source_url))
                            .unwrap_or_else(|| resolved_url.clone());
                        let arr = JsonValue::Array(
                            entries
                                .iter()
                                .map(|e| e.to_json(&cfg_clone.resolve_url(&e.source_url)))
                                .collect(),
                        );
                        (target, Some(arr))
                    }
                    Err(e) => {
                        send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                        return;
                    }
                }
            } else {
                (normalize_repo_base_url(&resolved_url), None)
            };

            match state.repocache.probe(&probe_target, &settings) {
                Ok(mut res) => {
                    let (sug_id, sug_name) = infer_repo_id_and_name(&probe_target);
                    if let JsonValue::Object(ref mut m) = res {
                        m.insert("normalized_url".to_string(), JsonValue::String(probe_target.clone()));
                        m.insert("suggested_repo_id".to_string(), JsonValue::String(sug_id));
                        m.insert("suggested_name".to_string(), JsonValue::String(sug_name));
                        if let Some(secs) = parsed_sections_json {
                            m.insert("parsed_repo_sections".to_string(), secs);
                        }
                    }
                    state.audit.record(
                        &admin_actor,
                        "repocache.probe",
                        &probe_target,
                        "ok",
                        &format!(
                            "latency={}ms, sha256={}",
                            res.get_f64("latency_ms") as u64,
                            &res.get_str("primary_sha256")[..16.min(res.get_str("primary_sha256").len())]
                        ),
                    );
                    send_json(&mut stream, 200, &res);
                }
                Err(e) => {
                    state
                        .audit
                        .record(&admin_actor, "repocache.probe", &probe_target, "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("POST", "/api/v1/repocache/import-repo") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let repo_url = v.get_str("repo_url").trim().to_string();
            let raw_text = v.get_str("repo_text");
            let include_debug = v.get_bool("include_debug_source");
            let sync_now = v.get("sync").and_then(|b| b.as_bool()).unwrap_or(true);

            let settings = state.repo_config.read().unwrap().settings.clone();
            let ini_body = if !raw_text.trim().is_empty() {
                raw_text
            } else if !repo_url.is_empty() {
                let resolved = state.repo_config.read().unwrap().resolve_url(&repo_url);
                if resolved.contains("://") {
                    match fetch_yum_repo_text(&resolved, &settings) {
                        Ok(t) => t,
                        Err(e) => {
                            send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e.to_string()))]));
                            return;
                        }
                    }
                } else {
                    match fs::read_to_string(&resolved) {
                        Ok(t) => t,
                        Err(e) => {
                            send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e.to_string()))]));
                            return;
                        }
                    }
                }
            } else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String("repo_url or repo_text is required".to_string()))]),
                );
                return;
            };

            let entries = match parse_yum_repo_ini(&ini_body, include_debug) {
                Ok(list) => list,
                Err(e) => {
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                    return;
                }
            };

            let mut imported_ids = Vec::new();
            let mut sync_specs = Vec::new();
            {
                let mut cfg = state.repo_config.write().unwrap();
                for e in &entries {
                    imported_ids.push(e.repo_id.clone());
                    if e.enabled {
                        sync_specs.push(RepoSourceSpec {
                            repo_id: e.repo_id.clone(),
                            source_url: cfg.resolve_url(&e.source_url),
                            priority: e.priority,
                            enabled: true,
                        });
                    }
                    cfg.upsert_repo(e.clone());
                }
                let _ = cfg.save(&state.repo_config_path);
            }

            let sync_res = if sync_now && !sync_specs.is_empty() {
                match state
                    .repocache
                    .sync_sources_with_settings(&sync_specs, &settings, false)
                {
                    Ok(sr) => sr,
                    Err(e) => obj(vec![("sync_error", JsonValue::String(e))]),
                }
            } else {
                JsonValue::Null
            };
            state.dynrepo.invalidate_cache();

            state.audit.record(
                &admin_actor,
                "repocache.import_ini",
                &imported_ids.join(","),
                "ok",
                &format!("imported={} sync={}", imported_ids.len(), sync_now),
            );
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("imported_repo_ids", str_array(&imported_ids)),
                    ("sync_result", sync_res),
                    ("config", state.get_repo_config_view()),
                ]),
            );
        }
        ("POST", "/api/v1/repocache/ensure-presets") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let filter_ids = v.get_string_vec("preset_ids");
            let enabled = v.get_bool("enabled");
            let added = {
                let mut cfg = state.repo_config.write().unwrap();
                let cnt = cfg.ensure_presets(&filter_ids, enabled);
                let _ = cfg.save(&state.repo_config_path);
                cnt
            };
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("added_presets", JsonValue::Number(added as f64)),
                    ("config", state.get_repo_config_view()),
                ]),
            );
        }
        ("POST", "/api/v1/repos/reload") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
                );
                return;
            }
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let rdir = v.get_str("repo_dir");
            let new_dir = if rdir.is_empty() { None } else { Some(rdir.as_str()) };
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

            match state.reload_repos(new_dir, src_slice, true) {
                Ok((repos, pkg_cnt, failed_repos)) => {
                    state.audit.record(
                        &admin_actor,
                        "repos.reload",
                        "repos",
                        "ok",
                        &format!(
                            "repos={:?}, packages={}, failed={}",
                            repos,
                            pkg_cnt,
                            failed_repos.len()
                        ),
                    );
                    send_json(
                        &mut stream,
                        200,
                        &obj(vec![
                            ("status", JsonValue::String("reloaded".to_string())),
                            ("repos", str_array(&repos)),
                            ("repo_packages", JsonValue::Number(pkg_cnt as f64)),
                            ("failed_repos", JsonValue::Array(failed_repos)),
                        ]),
                    );
                }
                Err(e) => {
                    state.audit.record(&admin_actor, "repos.reload", "repos", "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("POST", "/api/v1/repos/resolve-deps") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let pkgs = v.get_string_vec("packages");
            let arch = v.get_str("arch");
            match state.repocache.plan(&pkgs, &arch) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("GET", "/api/v1/repocache/sources") => match state.repocache.list_sources() {
            Ok(res) => send_json(&mut stream, 200, &res),
            Err(e) => send_json(&mut stream, 500, &obj(vec![("error", JsonValue::String(e))])),
        },
        ("POST", "/api/v1/repocache/sync") => {
            if !state.reload_token.is_empty() && bearer_token != state.reload_token {
                send_json(
                    &mut stream,
                    401,
                    &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
                );
                return;
            }
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let force = v.get_bool("force");
            let persist = v.get("persist").and_then(|b| b.as_bool()).unwrap_or(true);
            let repo_ids = v.get_string_vec("repo_ids");

            let raw_explicit_entries: Vec<RepoEntryConfig> = v
                .get("sources")
                .and_then(|a| a.as_array())
                .map(|arr| arr.iter().filter_map(RepoEntryConfig::from_json).collect())
                .unwrap_or_default();

            let cur_settings = state.repo_config.read().unwrap().settings.clone();
            let mut explicit_entries = Vec::new();
            for entry in raw_explicit_entries {
                let resolved_check = state.repo_config.read().unwrap().resolve_url(&entry.source_url);
                if resolved_check.to_ascii_lowercase().ends_with(".repo") {
                    let ini_res = if resolved_check.contains("://") {
                        fetch_yum_repo_text(&resolved_check, &cur_settings).map_err(|e| e.to_string())
                    } else {
                        fs::read_to_string(&resolved_check).map_err(|e| e.to_string())
                    };
                    match ini_res.and_then(|txt| parse_yum_repo_ini(&txt, false)) {
                        Ok(parsed) => explicit_entries.extend(parsed),
                        Err(e) => {
                            send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                            return;
                        }
                    }
                } else {
                    explicit_entries.push(entry);
                }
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
                        .filter(|e| e.enabled)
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
                    state.dynrepo.invalidate_cache();
                    let failed_cnt = res
                        .get("failed_repos")
                        .and_then(|a| a.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    state.audit.record(
                        &admin_actor,
                        "repocache.sync",
                        "repocache.sqlite",
                        if failed_cnt == 0 { "ok" } else { "partial" },
                        &format!("sources={}, failed={}, force={}", specs.len(), failed_cnt, force),
                    );
                    send_json(&mut stream, 200, &res);
                }
                Err(e) => {
                    state
                        .audit
                        .record(&admin_actor, "repocache.sync", "repocache.sqlite", "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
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
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "/api/v1/repocache/plan") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let pkgs = v.get_string_vec("packages");
            let arch = v.get_str("arch");
            match state.repocache.plan(&pkgs, &arch) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("GET", "/api/v1/repocache/graph") | ("POST", "/api/v1/repocache/graph") => {
            let v = if method == "POST" && !body_str.trim().is_empty() {
                json::parse(&body_str).unwrap_or(JsonValue::Null)
            } else {
                JsonValue::Null
            };
            let mut pkgs = v.get_string_vec("packages");
            if pkgs.is_empty() {
                let raw = {
                    let s = v.get_str("packages_csv");
                    if !s.is_empty() {
                        s
                    } else {
                        query
                            .get("pkg")
                            .or_else(|| query.get("packages"))
                            .cloned()
                            .unwrap_or_default()
                    }
                };
                pkgs = raw
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if pkgs.is_empty() {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("조회할 패키지명(packages)을 하나 이상 지정하세요.".to_string()),
                    )]),
                );
                return;
            }
            let arch = {
                let a = v.get_str("arch");
                if !a.is_empty() {
                    a
                } else {
                    query
                        .get("arch")
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "x86_64".to_string())
                }
            };
            let scan_id = {
                let s = v.get_str("scan_id");
                if !s.is_empty() {
                    s
                } else {
                    query.get("scan_id").cloned().unwrap_or_default()
                }
            };
            let baseline_scan = if !scan_id.is_empty() {
                state.resolve_scan_optional(&scan_id)
            } else {
                None
            };
            let include_base_os = if v.get("include_base_os").is_some() {
                v.get_bool("include_base_os")
            } else {
                query
                    .get("include_base_os")
                    .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false)
            };
            let max_depth = {
                let d = v.get_f64("max_depth") as usize;
                if d > 0 {
                    d
                } else {
                    query
                        .get("max_depth")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(4)
                }
            };
            match state.repocache.repo_graph(
                &pkgs,
                &arch,
                baseline_scan.as_ref(),
                include_base_os,
                max_depth,
            ) {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        // --- Uninstalled / Arbitrary Package Auto-Bundler (`foo` + transitive deps -> `.tar.gz`) ---
        ("POST", "/api/v1/bundler/plan") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let mut pkgs = v.get_string_vec("packages");
            if pkgs.is_empty() {
                let raw = v.get_str("packages_csv");
                pkgs = raw
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            let arch = {
                let a = v.get_str("arch");
                if a.is_empty() { "x86_64".to_string() } else { a }
            };
            let mode = v.get_str("mode");
            let scan_id = v.get_str("scan_id");
            let baseline_scan = if mode == "host_delta" && !scan_id.is_empty() {
                state.resolve_scan_optional(&scan_id)
            } else {
                None
            };
            let eff_mode = if mode.trim().is_empty() {
                if baseline_scan.is_some() {
                    Some("host_delta")
                } else {
                    Some("addon_only")
                }
            } else {
                Some(mode.as_str())
            };
            let materialize = v.get_bool("materialize");
            let settings = state.repo_config.read().unwrap().settings.clone();
            match state.repocache.plan_auto_bundle_with_mode(
                &pkgs,
                &arch,
                baseline_scan.as_ref(),
                eff_mode,
                materialize,
                &settings,
            ) {
                Ok((_plan, summary)) => send_json(&mut stream, 200, &summary),
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "/api/v1/bundler/download") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let mut pkgs = v.get_string_vec("packages");
            if pkgs.is_empty() {
                let raw = v.get_str("packages_csv");
                pkgs = raw
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            let arch = {
                let a = v.get_str("arch");
                if a.is_empty() { "x86_64".to_string() } else { a }
            };
            let mode = v.get_str("mode");
            let scan_id = v.get_str("scan_id");
            let baseline_scan = if mode == "host_delta" && !scan_id.is_empty() {
                state.resolve_scan_optional(&scan_id)
            } else {
                None
            };
            let eff_mode = if mode.trim().is_empty() {
                if baseline_scan.is_some() {
                    Some("host_delta")
                } else {
                    Some("addon_only")
                }
            } else {
                Some(mode.as_str())
            };
            let settings = state.repo_config.read().unwrap().settings.clone();
            let (plan, summary) = match state.repocache.plan_auto_bundle_with_mode(
                &pkgs,
                &arch,
                baseline_scan.as_ref(),
                eff_mode,
                true,
                &settings,
            ) {
                Ok(r) => r,
                Err(e) => {
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                    return;
                }
            };
            if plan.resolved_items.is_empty() {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String(
                            "수집할 신규/업데이트 RPM이 없습니다 (선택 호스트에 이미 최신 버전이 모두 설치됨). '고속 애드온 번들' 또는 '전체 풀 클로저' 모드를 선택하세요."
                                .to_string(),
                        ),
                    )]),
                );
                return;
            }
            let archive_t0 = std::time::Instant::now();
            match build_tar_gz_from_plan(&plan) {
                Ok(bytes) => {
                    let archive_ms = archive_t0.elapsed().as_millis() as u64;
                    let first_pkg = pkgs
                        .first()
                        .map(|s| {
                            s.chars()
                                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                                .collect::<String>()
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "custom".to_string());
                    let fname = if pkgs.len() > 1 {
                        format!("pkg-bundle-{}-plus{}-{}.tar.gz", first_pkg, pkgs.len() - 1, arch)
                    } else {
                        format!("pkg-bundle-{}-{}.tar.gz", first_pkg, arch)
                    };
                    state.audit.record(
                        &admin_actor,
                        "bundler.auto.download",
                        &fname,
                        "ok",
                        &format!(
                            "mode={}, requested={:?}, rpms={}, bytes={}, resolve_ms={}, dl_ms={}, tar_ms={}",
                            summary.get_str("mode"),
                            pkgs,
                            plan.resolved_items.len(),
                            bytes.len(),
                            summary.get_f64("resolve_ms") as u64,
                            summary.get_f64("download_ms") as u64,
                            archive_ms
                        ),
                    );
                    let cd = format!("attachment; filename=\"{}\"", fname);
                    send_response(&mut stream, 200, "application/gzip", &bytes, Some(&cd));
                }
                Err(e) => send_json(&mut stream, 500, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        // --- External-to-Local Directory Mirroring Endpoints ---
        ("GET", "/api/v1/repocache/mirrors") => {
            let items = list_mirrored_directories(&state.mirrors_dir);
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    (
                        "mirrors_dir",
                        JsonValue::String(state.mirrors_dir.to_string_lossy().to_string()),
                    ),
                    ("items", items),
                    ("job", state.repo_mirror.snapshot()),
                ]),
            );
        }
        ("GET", "/api/v1/repocache/mirror/status") => {
            send_json(&mut stream, 200, &state.repo_mirror.snapshot());
        }
        ("POST", "/api/v1/repocache/mirror") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let raw_repo_id = v.get_str("repo_id");
            let raw_url_in = v.get_str("source_url");

            let (repo_id, resolved_url, prio, settings) = {
                let cfg = state.repo_config.read().unwrap();
                let found = cfg
                    .repositories
                    .iter()
                    .find(|r| !raw_repo_id.is_empty() && r.repo_id == raw_repo_id);
                let raw_u = if !raw_url_in.trim().is_empty() {
                    raw_url_in.trim().to_string()
                } else if let Some(r) = found {
                    r.source_url.clone()
                } else {
                    String::new()
                };
                let rid = if !raw_repo_id.trim().is_empty() {
                    raw_repo_id
                        .trim()
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.'))
                        .collect::<String>()
                } else {
                    Path::new(raw_u.trim_end_matches('/'))
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("custom-mirror")
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.'))
                        .collect::<String>()
                };
                let p = found.map(|r| r.priority).unwrap_or(40);
                (rid, cfg.resolve_url(&raw_u), p, cfg.settings.clone())
            };

            if resolved_url.trim().is_empty() || repo_id.is_empty() {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![(
                        "error",
                        JsonValue::String("미러링할 repo_id 또는 외부 source_url을 지정하세요.".to_string()),
                    )]),
                );
                return;
            }

            let dest_raw = v.get_str("dest_dir");
            let dest_dir = if dest_raw.trim().is_empty() {
                state.mirrors_dir.join(&repo_id)
            } else {
                let clean = dest_raw.trim();
                if clean.contains("..") {
                    send_json(
                        &mut stream,
                        400,
                        &obj(vec![(
                            "error",
                            JsonValue::String("dest_dir에 상위 경로(..)는 허용되지 않습니다.".to_string()),
                        )]),
                    );
                    return;
                }
                PathBuf::from(clean)
            };

            let mut pkg_filter = v.get_string_vec("package_filter");
            if pkg_filter.is_empty() {
                let csv = v.get_str("package_filter_csv");
                pkg_filter = csv
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            let arch_filter = {
                let a = v.get_str("arch_filter");
                if a.trim().is_empty() { "x86_64".to_string() } else { a.trim().to_string() }
            };
            let include_deps = v
                .get("include_dependencies")
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            let metadata_only = v.get_bool("metadata_only");
            let skip_existing = v
                .get("skip_existing")
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            let max_packages = v.get_f64("max_packages").max(0.0) as usize;
            let register_local = v
                .get("register_local_repo")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let blocking = v.get_bool("blocking");

            let opts = MirrorOptions {
                repo_id: repo_id.clone(),
                source_url: resolved_url.clone(),
                dest_dir: dest_dir.clone(),
                arch_filter,
                package_filter: pkg_filter,
                include_deps,
                metadata_only,
                skip_existing,
                max_packages,
            };

            if blocking {
                match state.repocache.mirror_to_directory(&opts, prio, &settings, |_| {}) {
                    Ok(summary) => {
                        let mut reg_id = String::new();
                        if register_local {
                            if let Ok(lid) = state.register_mirrored_local_repo(
                                &repo_id,
                                &dest_dir,
                                prio.saturating_sub(1).max(5),
                            ) {
                                reg_id = lid;
                            }
                        }
                        state.audit.record(
                            &admin_actor,
                            "repocache.mirror",
                            &repo_id,
                            "ok",
                            &format!(
                                "dest={}, total_rpms={}, downloaded={}, skipped={}, bytes={}, local_repo={}",
                                summary.dest_dir,
                                summary.total_rpms,
                                summary.downloaded_rpms,
                                summary.skipped_existing_rpms,
                                summary.bytes_written,
                                reg_id
                            ),
                        );
                        let mut out = summary.to_json();
                        if let JsonValue::Object(ref mut m) = out {
                            m.insert("registered_local_repo".to_string(), JsonValue::String(reg_id));
                        }
                        send_json(&mut stream, 200, &out);
                    }
                    Err(e) => {
                        state.audit.record(&admin_actor, "repocache.mirror", &repo_id, "failed", &e);
                        send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                    }
                }
                return;
            }

            let st_bg = Arc::clone(&state);
            let actor_bg = admin_actor.clone();
            match state.repo_mirror.start_mirror(opts, settings, move |m_opts, m_set, prog_arc| {
                let summary = st_bg.repocache.mirror_to_directory(
                    &m_opts,
                    prio,
                    &m_set,
                    |p| secdb_ops::update_mirror_progress(&prog_arc, p),
                )?;
                let mut reg_id = String::new();
                if register_local {
                    reg_id = st_bg.register_mirrored_local_repo(
                        &m_opts.repo_id,
                        &m_opts.dest_dir,
                        prio.saturating_sub(1).max(5),
                    )?;
                }
                st_bg.dynrepo.invalidate_cache();
                st_bg.audit.record(
                    &actor_bg,
                    "repocache.mirror",
                    &m_opts.repo_id,
                    "ok",
                    &format!(
                        "dest={}, rpms={}, downloaded={}, skipped={}, local_repo={}",
                        summary.dest_dir,
                        summary.total_rpms,
                        summary.downloaded_rpms,
                        summary.skipped_existing_rpms,
                        reg_id
                    ),
                );
                Ok((summary, reg_id))
            }) {
                Ok(snap) => send_json(&mut stream, 202, &snap),
                Err(e) => send_json(&mut stream, 409, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        // --- Dynamic Per-IP / Per-Hostname Virtual Repo Policy & Preview Endpoints ---
        ("GET", "/api/v1/dynrepo/config") => {
            send_json(&mut stream, 200, &state.dynrepo.get_config_view());
        }
        ("POST", "/api/v1/dynrepo/rules") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
                );
                return;
            };
            if let Some(fb) = v.get("fallback_to_enabled_repos").and_then(|b| b.as_bool()) {
                let _ = state.dynrepo.update_fallback(fb);
            }
            let rule_node = v.get("rule").unwrap_or(&v);
            if let Some(rule) = DynamicRepoRule::from_json(rule_node) {
                let rid = rule.rule_id.clone();
                match state.dynrepo.upsert_rule(rule) {
                    Ok(view) => {
                        state.audit.record(
                            &admin_actor,
                            "dynrepo.rule.upsert",
                            &rid,
                            "ok",
                            "updated dynamic IP/hostname repo rule",
                        );
                        send_json(&mut stream, 200, &view);
                    }
                    Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
                }
            } else {
                send_json(&mut stream, 200, &state.dynrepo.get_config_view());
            }
        }
        ("POST", "/api/v1/dynrepo/preview") => {
            let v = json::parse(&body_str).unwrap_or_else(|_| obj(Vec::new()));
            let sim_ip = {
                let ip = v.get_str("client_ip");
                if !ip.trim().is_empty() {
                    ip
                } else {
                    extract_client_ip(&stream, &req_headers, &query)
                }
            };
            let sim_host = v.get_str("hostname");
            let arch = {
                let a = v.get_str("arch");
                if a.trim().is_empty() { "x86_64".to_string() } else { a }
            };
            let host_hdr = req_headers
                .get("host")
                .cloned()
                .unwrap_or_else(|| state.addr.clone());
            let base_url = format!("http://{}", host_hdr);
            let agents = state.auth.list_agents();
            let scans = state.scans.read().unwrap().clone();
            let ctx = state.dynrepo.build_client_context(
                &sim_ip,
                if sim_host.trim().is_empty() { None } else { Some(sim_host.as_str()) },
                &agents,
                &scans,
            );
            match state
                .dynrepo
                .preview_client_repodata(&state.repocache, &ctx, &arch, &base_url)
            {
                Ok(res) => send_json(&mut stream, 200, &res),
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        // --- Distro Upgrade Readiness & Dynamic Upgrade Channel Binding ---
        ("POST", "/api/v1/distro-upgrade/analyze") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let scan_id = v.get_str("scan_id");
            let Some(scan) = state.resolve_scan_optional(&scan_id).or_else(|| {
                state.scans.read().ok().and_then(|m| m.values().next().cloned())
            }) else {
                send_json(
                    &mut stream,
                    404,
                    &obj(vec![(
                        "error",
                        JsonValue::String("분석할 호스트 스캔을 찾을 수 없습니다.".to_string()),
                    )]),
                );
                return;
            };
            let target_release = v.get_str("target_release");
            let mut target_repos = v.get_string_vec("target_repos");
            if target_repos.is_empty() {
                let csv = v.get_str("target_repos_csv");
                target_repos = csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            match analyze_distro_upgrade(&state.repocache, &scan, &target_release, &target_repos) {
                Ok(res) => {
                    state.audit.record(
                        &admin_actor,
                        "distro.upgrade.analyze",
                        &scan.hostname,
                        "ok",
                        &format!(
                            "{} -> {}, ready={}, inhibitors={}",
                            scan.os_version,
                            res.get_str("target_release"),
                            res.get_bool("ready_to_proceed"),
                            res.get_f64("inhibitors_count") as usize
                        ),
                    );
                    send_json(&mut stream, 200, &res);
                }
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "/api/v1/distro-upgrade/bind-channel") => {
            let v = json::parse(&body_str).unwrap_or(JsonValue::Null);
            let scan_id = v.get_str("scan_id");
            let Some(scan) = state.resolve_scan_optional(&scan_id) else {
                send_json(
                    &mut stream,
                    404,
                    &obj(vec![("error", JsonValue::String("대상 호스트를 찾을 수 없습니다.".to_string()))]),
                );
                return;
            };
            let target_release = {
                let r = v.get_str("target_release");
                if r.is_empty() { "9.5".to_string() } else { r }
            };
            let mut target_repos = v.get_string_vec("target_repos");
            if target_repos.is_empty() {
                let csv = v.get_str("target_repos_csv");
                target_repos = csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if target_repos.is_empty() {
                target_repos = state
                    .repocache
                    .catalog_stats()
                    .map(|s| s.enabled_repos)
                    .unwrap_or_default();
            }
            let clean_host: String = scan
                .hostname
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
                .collect();
            let rule_id = format!("upgrade-{}", clean_host);
            let cidrs: Vec<String> = scan
                .meta
                .ip_addrs
                .iter()
                .map(|ip| format!("{}/32", ip.trim()))
                .collect();
            let rule = DynamicRepoRule {
                rule_id: rule_id.clone(),
                name: format!("{} Distro Upgrade 채널 ({} -> {})", scan.hostname, scan.os_version, target_release),
                priority: 5,
                enabled: true,
                cidrs,
                host_globs: vec![scan.hostname.clone()],
                tags: Vec::new(),
                repo_ids: target_repos.clone(),
                package_allowlist: Vec::new(),
                package_blocklist: Vec::new(),
                target_releasever: target_release.clone(),
                description: format!(
                    "Distro Upgrade 전용 최우선 동적 리포 바인딩 (타겟 릴리스 {}, 리포 {:?})",
                    target_release, target_repos
                ),
            };
            match state.dynrepo.upsert_rule(rule) {
                Ok(cfg_view) => {
                    state.audit.record(
                        &admin_actor,
                        "distro.upgrade.bind_channel",
                        &scan.hostname,
                        "ok",
                        &format!("rule_id={}, target_release={}, repos={:?}", rule_id, target_release, target_repos),
                    );
                    send_json(
                        &mut stream,
                        200,
                        &obj(vec![
                            ("status", JsonValue::String("bound".to_string())),
                            ("rule_id", JsonValue::String(rule_id)),
                            ("hostname", JsonValue::String(scan.hostname)),
                            ("target_release", JsonValue::String(target_release)),
                            ("dynrepo", cfg_view),
                        ]),
                    );
                }
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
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
                Err(e) => send_json(&mut stream, 500, &obj(vec![("error", JsonValue::String(e))])),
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
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
                );
                return;
            };
            let username = v.get_str("username");
            let display_name = v.get_str("display_name");
            let email = v.get_str("email");
            let role = v.get_str("role");
            match state.admins.create_admin(&username, &display_name, &email, &role) {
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
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        // --- Unified Host & Container Fleet Overview + Scans Inventory ---
        ("GET", "/api/v1/fleet/overview") => {
            let matcher = state.matcher.read().unwrap();
            let scans_guard = state.scans.read().unwrap();
            let mut hosts_count = 0usize;
            let mut containers_count = 0usize;
            let mut total_runtimes = 0usize;
            let mut total_artifacts = 0usize;
            let mut os_dist: BTreeMap<String, usize> = BTreeMap::new();
            let mut vuln_pkg_targets: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut targets = Vec::with_capacity(scans_guard.len());

            for scan in scans_guard.values() {
                let is_container = scan.meta.target_type == "container" || !scan.meta.image_ref.is_empty();
                if is_container {
                    containers_count += 1;
                } else {
                    hosts_count += 1;
                }
                total_runtimes += scan.runtimes.len();
                total_artifacts += scan.artifacts.len();
                *os_dist.entry(format!("{} {}", scan.os_name, scan.os_version)).or_insert(0) += 1;

                let sum = matcher.analyze(scan);
                for f in &sum.findings {
                    vuln_pkg_targets
                        .entry(f.package_name.clone())
                        .or_default()
                        .push(scan.hostname.clone());
                }

                let rt_labels: Vec<String> = scan
                    .runtimes
                    .iter()
                    .map(|r| format!("{} {}", r.runtime_type, r.version))
                    .collect();
                targets.push(obj(vec![
                    ("scan_id", JsonValue::String(scan.scan_id.clone())),
                    ("hostname", JsonValue::String(scan.hostname.clone())),
                    (
                        "target_type",
                        JsonValue::String(if is_container { "container" } else { "host" }.to_string()),
                    ),
                    ("os_name", JsonValue::String(scan.os_name.clone())),
                    ("os_version", JsonValue::String(scan.os_version.clone())),
                    ("arch", JsonValue::String(scan.arch.clone())),
                    ("kernel", JsonValue::String(scan.kernel.clone())),
                    ("image_ref", JsonValue::String(scan.meta.image_ref.clone())),
                    ("container_id", JsonValue::String(scan.meta.container_id.clone())),
                    ("ip_addrs", str_array(&scan.meta.ip_addrs)),
                    ("tags", str_array(&scan.meta.tags)),
                    ("assigned_admin", JsonValue::String(scan.meta.assigned_admin.clone())),
                    ("services_count", JsonValue::Number(scan.services.len() as f64)),
                    ("runtimes_count", JsonValue::Number(scan.runtimes.len() as f64)),
                    ("artifacts_count", JsonValue::Number(scan.artifacts.len() as f64)),
                    ("runtimes", str_array(&rt_labels)),
                    ("total_packages", JsonValue::Number(sum.total_packages as f64)),
                    ("vulnerable_packages", JsonValue::Number(sum.vulnerable_packages as f64)),
                    ("kev_count", JsonValue::Number(sum.kev_count as f64)),
                    ("critical_count", JsonValue::Number(sum.critical_count as f64)),
                    ("important_count", JsonValue::Number(sum.important_count as f64)),
                ]));
            }

            let shared_vulns: Vec<JsonValue> = vuln_pkg_targets
                .into_iter()
                .filter(|(_, hosts)| hosts.len() >= 2)
                .map(|(pkg, hosts)| {
                    obj(vec![
                        ("package_name", JsonValue::String(pkg)),
                        ("affected_targets", str_array(&hosts)),
                        ("count", JsonValue::Number(hosts.len() as f64)),
                    ])
                })
                .collect();
            let os_arr: Vec<JsonValue> = os_dist
                .into_iter()
                .map(|(label, cnt)| obj(vec![("os", JsonValue::String(label)), ("count", JsonValue::Number(cnt as f64))]))
                .collect();

            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("total_targets", JsonValue::Number(targets.len() as f64)),
                    ("hosts_count", JsonValue::Number(hosts_count as f64)),
                    ("containers_count", JsonValue::Number(containers_count as f64)),
                    ("total_runtimes", JsonValue::Number(total_runtimes as f64)),
                    ("total_artifacts", JsonValue::Number(total_artifacts as f64)),
                    ("os_distribution", JsonValue::Array(os_arr)),
                    ("shared_vulnerable_packages", JsonValue::Array(shared_vulns)),
                    ("targets", JsonValue::Array(targets)),
                ]),
            );
        }
        ("GET", "/api/v1/scans") => {
            let matcher = state.matcher.read().unwrap();
            let list: Vec<JsonValue> = state
                .scans
                .read()
                .map(|m| m.values().map(|scan| matcher.analyze(scan).to_json(false)).collect())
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

            match json::parse(&body_str).and_then(|v| parse_scan_or_spdx(&v)) {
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
                        let _ = state.admins.assign_host(&scan.hostname, &scan.meta.assigned_admin);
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
                            "type={}, pkgs={}, vuln={}, artifacts={}, vuln_artifacts={}, runtimes={}, kev={}, admin={}",
                            scan.meta.target_type,
                            summary.total_packages,
                            summary.vulnerable_packages,
                            summary.total_artifacts,
                            summary.vulnerable_artifacts,
                            summary.total_runtimes,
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
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("GET", "/api/v1/artifacts/search") => {
            let q = query.get("q").cloned().unwrap_or_default().to_ascii_lowercase();
            let eco = query.get("ecosystem").cloned().unwrap_or_default().to_ascii_lowercase();
            let host_filter = query.get("hostname").cloned().unwrap_or_default().to_ascii_lowercase();
            let mut matched_artifacts = Vec::new();
            let mut matched_runtimes = Vec::new();
            if let Ok(guard) = state.scans.read() {
                for scan in guard.values() {
                    if !host_filter.is_empty() && !scan.hostname.to_ascii_lowercase().contains(&host_filter) {
                        continue;
                    }
                    for art in &scan.artifacts {
                        if !eco.is_empty() && art.ecosystem.to_ascii_lowercase() != eco {
                            continue;
                        }
                        if !q.is_empty() {
                            let hay = format!(
                                "{} {} {} {} {} {}",
                                art.ecosystem, art.name, art.version, art.purl, art.location, art.parent_binary
                            )
                            .to_ascii_lowercase();
                            if !hay.contains(&q) {
                                continue;
                            }
                        }
                        let mut j = art.to_json();
                        if let JsonValue::Object(ref mut m) = j {
                            m.insert("scan_id".to_string(), JsonValue::String(scan.scan_id.clone()));
                            m.insert("hostname".to_string(), JsonValue::String(scan.hostname.clone()));
                        }
                        matched_artifacts.push(j);
                    }
                    for rt in &scan.runtimes {
                        if !eco.is_empty()
                            && eco != "runtime"
                            && rt.runtime_type.to_ascii_lowercase() != eco
                        {
                            continue;
                        }
                        if !q.is_empty() {
                            let hay = format!(
                                "{} {} {} {} {}",
                                rt.runtime_type, rt.version, rt.vendor, rt.manager, rt.install_path
                            )
                            .to_ascii_lowercase();
                            if !hay.contains(&q) {
                                continue;
                            }
                        }
                        let mut j = rt.to_json();
                        if let JsonValue::Object(ref mut m) = j {
                            m.insert("scan_id".to_string(), JsonValue::String(scan.scan_id.clone()));
                            m.insert("hostname".to_string(), JsonValue::String(scan.hostname.clone()));
                        }
                        matched_runtimes.push(j);
                    }
                }
            }
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("artifact_count", JsonValue::Number(matched_artifacts.len() as f64)),
                    ("runtime_count", JsonValue::Number(matched_runtimes.len() as f64)),
                    ("artifacts", JsonValue::Array(matched_artifacts)),
                    ("runtimes", JsonValue::Array(matched_runtimes)),
                ]),
            );
        }
        ("POST", "/api/v1/deepscan/inspect") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
                );
                return;
            };
            let mut raw_paths = v.get_string_vec("paths");
            let single = v.get_str("path");
            if !single.is_empty() {
                raw_paths.push(single);
            }
            let paths: Vec<PathBuf> = raw_paths
                .into_iter()
                .filter(|p| !p.trim().is_empty())
                .map(PathBuf::from)
                .collect();
            if paths.is_empty() {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String("paths or path is required".to_string()))]),
                );
                return;
            }
            let search_q = v.get_str("search_query");
            let eco_f = v.get_str("ecosystem");
            let probe_rt = v.get_bool("probe_runtimes");
            let ds = run_deep_scan(&DeepScanOptions {
                paths,
                probe_live_commands: probe_rt,
                search_query: search_q,
                ecosystem_filter: eco_f,
                ..Default::default()
            });
            let temp_scan = HostScan {
                scan_id: "deepscan-inspect".to_string(),
                hostname: "local-inspect".to_string(),
                os_name: "RHEL".to_string(),
                os_version: "9".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                artifacts: ds.artifacts.clone(),
                runtimes: ds.runtimes.clone(),
                ..Default::default()
            };
            let summary = state.matcher.read().unwrap().analyze(&temp_scan);
            send_json(
                &mut stream,
                200,
                &obj(vec![
                    ("scanned_files", JsonValue::Number(ds.scanned_files as f64)),
                    ("scanned_binaries", JsonValue::Number(ds.scanned_binaries as f64)),
                    ("scanned_archives", JsonValue::Number(ds.scanned_archives as f64)),
                    ("total_artifacts", JsonValue::Number(ds.artifacts.len() as f64)),
                    ("vulnerable_artifacts", JsonValue::Number(summary.vulnerable_artifacts as f64)),
                    ("total_runtimes", JsonValue::Number(ds.runtimes.len() as f64)),
                    ("vulnerable_runtimes", JsonValue::Number(summary.vulnerable_runtimes as f64)),
                    ("artifacts", JsonValue::Array(ds.artifacts.iter().map(|a| a.to_json()).collect())),
                    ("runtimes", JsonValue::Array(ds.runtimes.iter().map(|r| r.to_json()).collect())),
                    ("findings", JsonValue::Array(summary.findings.iter().map(|f| f.to_json()).collect())),
                ]),
            );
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
                    let _ = fs::write(state.scan_dir.join(format!("{}.rpmdb.sqlite", scan_id)), &body);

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
                        ..Default::default()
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
                    state.audit.record(&actor, "rpmdb.upload", "unknown", "failed", &e);
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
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

            let (token, expires_at) = state
                .auth
                .create_enrollment_token_with_admin(&label, ttl, max_uses, &default_admin);
            state.audit.record(
                &admin_actor,
                "token.enrollment.create",
                &label,
                "ok",
                &format!("ttl={}s, max_uses={}, default_admin={}", ttl, max_uses, default_admin),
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
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
                );
                return;
            };
            let hostname = v.get_str("hostname");
            let os_name = v.get_str("os_name");
            let os_version = v.get_str("os_version");
            let arch = v.get_str("arch");
            let assigned_admin = v.get_str("assigned_admin");
            let root_capable = v.get("root_capable").and_then(|b| b.as_bool()).unwrap_or(true);
            let mut meta = v.get("meta").map(TargetMeta::from_json).unwrap_or_default();
            let ip_list = v.get_string_vec("ip_addrs");
            if !ip_list.is_empty() {
                meta.ip_addrs = ip_list;
            }
            let tags_list = v.get_string_vec("tags");
            if !tags_list.is_empty() {
                meta.tags = tags_list;
            }

            if !assigned_admin.is_empty() && state.admins.find_active_admin(&assigned_admin).is_none() {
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
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "/api/v1/agents/enroll") => {
            let Ok(v) = json::parse(&body_str) else {
                send_json(
                    &mut stream,
                    400,
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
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
                    send_json(&mut stream, 401, &obj(vec![("error", JsonValue::String(e))]));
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
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
                );
                return;
            };
            let scan_id = v.get_str("scan_id");
            let agent_id = v.get_str("agent_id");
            let hostname = v.get_str("hostname");
            let action = v.get_str("action");
            let packages = v.get_string_vec("packages");
            let search_paths = v.get_string_vec("search_paths");
            let search_query = v.get_str("search_query");
            let external_patches: Vec<ExternalPatchItem> = v
                .get("external_patches")
                .and_then(|a| a.as_array())
                .map(|arr| arr.iter().map(ExternalPatchItem::from_json).collect())
                .unwrap_or_default();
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
                        send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(msg))]));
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

            match state.jobs.enqueue_full(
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
                search_paths.clone(),
                search_query.clone(),
                external_patches.clone(),
            ) {
                Ok(job) => {
                    state.audit.record(
                        &admin_actor,
                        &format!("job.{}.create", action),
                        &job.hostname,
                        "ok",
                        &format!(
                            "job_id={}, agent_id={}, dry_run={}, policy={}, pkgs={:?}, ext_patches={}, search_paths={:?}",
                            job.job_id,
                            job.agent_id,
                            dry_run,
                            job.restart_policy,
                            packages,
                            external_patches.len(),
                            search_paths
                        ),
                    );
                    send_json(&mut stream, 201, &job.to_json());
                }
                Err(e) => {
                    send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))]));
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
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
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
                Err(e) => send_json(&mut stream, 400, &obj(vec![("error", JsonValue::String(e))])),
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
        _ if path.starts_with("/repo/dynamic/") || path.starts_with("/repo/by-host/") => {
            handle_dynamic_repo_serving(&mut stream, method, path, &query, &req_headers, &state);
        }
        _ if path.starts_with("/api/v1/dynrepo/rules/") => {
            handle_dynrepo_rule_action(&mut stream, method, path, &admin_actor, &state);
        }
        _ if path.starts_with("/api/v1/secdb/catalog/") => {
            handle_secdb_catalog_action(&mut stream, method, path, &bearer_token, &admin_actor, &state);
        }
        _ if path.starts_with("/api/v1/repocache/sources/") => {
            handle_repocache_source_action(&mut stream, method, path, &body_str, &admin_actor, &state);
        }
        _ if path.starts_with("/api/v1/admins/") => {
            handle_admin_action(&mut stream, method, path, &admin_actor, &state);
        }
        _ if path.starts_with("/api/v1/scans/") => {
            handle_scan_action(&mut stream, method, path, &query, &body_str, &admin_actor, &state);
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
            &obj(vec![("error", JsonValue::String("invalid repo source endpoint".to_string()))]),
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
        &obj(vec![("error", JsonValue::String("unknown repo source action".to_string()))]),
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
            &obj(vec![("error", JsonValue::String("unknown admin endpoint".to_string()))]),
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
            &obj(vec![("error", JsonValue::String("invalid agent endpoint".to_string()))]),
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
        let remove_scans = query.get("remove_scans").map(|v| v == "true").unwrap_or(false);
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
                    &format!("agent_id={}, remove_scans={}", removed.agent_id, remove_scans),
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
                    &obj(vec![("error", JsonValue::String("unauthorized".to_string()))]),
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
            &obj(vec![("error", JsonValue::String("unknown agent action".to_string()))]),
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
            &obj(vec![("error", JsonValue::String("unknown job action".to_string()))]),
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
                    &obj(vec![("error", JsonValue::String("unauthorized".to_string()))]),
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
                        &format!("job_id={}, rpms={}, bytes={}", job.job_id, rpm_count, bytes.len()),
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
                    &obj(vec![("error", JsonValue::String("invalid json".to_string()))]),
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
            let sim_root = v.get("simulate_root").and_then(|b| b.as_bool()).unwrap_or(true);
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
            &obj(vec![("error", JsonValue::String("unknown job action".to_string()))]),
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
    let trimmed = path.trim_start_matches("/api/v1/campaigns/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() != 2 || method != "POST" {
        send_json(
            stream,
            404,
            &obj(vec![("error", JsonValue::String("invalid campaign action".to_string()))]),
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
                state.audit.record(admin_actor, "campaign.pause", cid, "ok", "paused by operator");
                send_json(stream, 200, &camp.to_json());
            }
            Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
        },
        "resume" => match state.rollouts.set_pause_state(cid, false) {
            Ok(camp) => {
                state
                    .audit
                    .record(admin_actor, "campaign.resume", cid, "ok", "resumed by operator");
                send_json(stream, 200, &camp.to_json());
            }
            Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
        },
        _ => send_json(
            stream,
            404,
            &obj(vec![("error", JsonValue::String("unknown campaign action".to_string()))]),
        ),
    }
}

fn handle_scan_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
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
            &obj(vec![("error", JsonValue::String("invalid endpoint".to_string()))]),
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
                &obj(vec![("error", JsonValue::String(format!("scan not found: {}", scan_id)))]),
            ),
        }
        return;
    }

    if method == "POST" && action == "assign-admin" {
        let v = json::parse(body_str).unwrap_or(JsonValue::Null);
        let admin_username = v.get_str("admin_username");
        match state.assign_admin_everywhere(None, Some(scan_id), None, &admin_username) {
            Ok(canonical) => {
                let scan = state.scans.read().ok().and_then(|m| m.get(scan_id).cloned());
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

    let scan = match state.scans.read().ok().and_then(|m| m.get(scan_id).cloned()) {
        Some(s) => s,
        None => {
            send_json(
                stream,
                404,
                &obj(vec![("error", JsonValue::String(format!("scan not found: {}", scan_id)))]),
            );
            return;
        }
    };

    match (method, action.as_str()) {
        ("GET", "") | ("GET", "raw") => {
            send_json(stream, 200, &scan.to_json());
        }
        ("GET", "artifacts") => {
            let q = query.get("q").cloned().unwrap_or_default().to_ascii_lowercase();
            let eco = query.get("ecosystem").cloned().unwrap_or_default().to_ascii_lowercase();
            let artifacts: Vec<JsonValue> = scan
                .artifacts
                .iter()
                .filter(|a| {
                    if !eco.is_empty() && a.ecosystem.to_ascii_lowercase() != eco {
                        return false;
                    }
                    if !q.is_empty() {
                        let hay = format!(
                            "{} {} {} {} {} {}",
                            a.ecosystem, a.name, a.version, a.purl, a.location, a.parent_binary
                        )
                        .to_ascii_lowercase();
                        if !hay.contains(&q) {
                            return false;
                        }
                    }
                    true
                })
                .map(|a| a.to_json())
                .collect();
            let runtimes: Vec<JsonValue> = scan
                .runtimes
                .iter()
                .filter(|r| {
                    if !eco.is_empty()
                        && eco != "runtime"
                        && r.runtime_type.to_ascii_lowercase() != eco
                    {
                        return false;
                    }
                    if !q.is_empty() {
                        let hay = format!(
                            "{} {} {} {} {}",
                            r.runtime_type, r.version, r.vendor, r.manager, r.install_path
                        )
                        .to_ascii_lowercase();
                        if !hay.contains(&q) {
                            return false;
                        }
                    }
                    true
                })
                .map(|r| r.to_json())
                .collect();
            send_json(
                stream,
                200,
                &obj(vec![
                    ("scan_id", JsonValue::String(scan.scan_id.clone())),
                    ("hostname", JsonValue::String(scan.hostname.clone())),
                    ("artifact_count", JsonValue::Number(artifacts.len() as f64)),
                    ("runtime_count", JsonValue::Number(runtimes.len() as f64)),
                    ("artifacts", JsonValue::Array(artifacts)),
                    ("runtimes", JsonValue::Array(runtimes)),
                ]),
            );
        }
        ("GET", "summary") | ("POST", "reanalyze") => {
            let summary = state.matcher.read().unwrap().analyze(&scan);
            if action == "reanalyze" {
                state.audit.record(
                    admin_actor,
                    "scan.reanalyze",
                    &scan.hostname,
                    "ok",
                    &format!(
                        "vuln_pkgs={}, vuln_artifacts={}, vuln_runtimes={}, kev={}",
                        summary.vulnerable_packages,
                        summary.vulnerable_artifacts,
                        summary.vulnerable_runtimes,
                        summary.kev_count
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
        ("GET", "metadata-topology") => {
            let summary = state.matcher.read().unwrap().analyze(&scan);
            let topo = rhel_core::spdx::build_system_metadata_view(&scan, &summary);
            send_json(stream, 200, &topo);
        }
        ("GET", "sbom") => {
            let spdx = rhel_core::spdx::to_syft_spdx_json(&scan);
            let bytes = spdx.to_json_pretty().into_bytes();
            let clean_name: String = scan
                .hostname
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '-' })
                .collect();
            state.audit.record(
                admin_actor,
                "scan.sbom.export",
                &scan.hostname,
                "ok",
                &format!("format=SPDX-2.3, pkgs={}, artifacts={}", scan.packages.len(), scan.artifacts.len()),
            );
            let cd = format!("attachment; filename=\"{}.spdx.json\"", clean_name);
            send_response(stream, 200, "application/spdx+json; charset=utf-8", &bytes, Some(&cd));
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
            match state.repocache.plan_host_bundle(&scan, &pkgs, false, &settings) {
                Ok(plan) => send_json(stream, 200, &plan.to_json()),
                Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        ("POST", "bundle/download") => {
            let pkgs = parse_packages_array(body_str);
            let settings = state.repo_config.read().unwrap().settings.clone();
            let plan = match state.repocache.plan_host_bundle(&scan, &pkgs, true, &settings) {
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
                    let cd = format!("attachment; filename=\"rhel-patch-{}.tar.gz\"", scan.hostname);
                    send_response(stream, 200, "application/gzip", &bytes, Some(&cd));
                }
                Err(e) => {
                    send_json(stream, 500, &obj(vec![("error", JsonValue::String(e))]));
                }
            }
        }
        ("GET", "disputes") => {
            let min_ai = query
                .get("min_ai_score")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            let summary = state.matcher.read().unwrap().analyze(&scan);
            let disputed_findings: Vec<JsonValue> = summary
                .findings
                .iter()
                .filter(|f| {
                    (!f.dispute_status.is_empty() || f.ai_exploitability >= min_ai.max(60.0))
                        && f.ai_exploitability >= min_ai
                })
                .map(|f| f.to_json())
                .collect();
            send_json(
                stream,
                200,
                &obj(vec![
                    ("scan_id", JsonValue::String(scan.scan_id.clone())),
                    ("hostname", JsonValue::String(scan.hostname.clone())),
                    ("disputed_count", JsonValue::Number(summary.disputed_count as f64)),
                    (
                        "ai_exploitable_count",
                        JsonValue::Number(summary.ai_exploitable_count as f64),
                    ),
                    ("items", JsonValue::Array(disputed_findings)),
                ]),
            );
        }
        ("POST", "osv-enrich") => {
            let v = json::parse(body_str).unwrap_or_else(|_| obj(Vec::new()));
            let api_base = v.get_str("osv_api_base");
            let secdb_dir = state.secdb_dir();
            let active_path = PathBuf::from(state.secdb_path.read().unwrap().clone());
            let settings = state.repo_config.read().unwrap().settings.clone();
            match secdb_ops::enrich_scan_via_osv_live(
                &secdb_dir,
                &active_path,
                &scan,
                &api_base,
                &settings.proxy_url,
                settings.verify_tls,
            ) {
                Ok((new_path, maybe_matcher, enrich_info)) => {
                    if let Some(m) = maybe_matcher {
                        *state.secdb_path.write().unwrap() =
                            new_path.to_string_lossy().to_string();
                        *state.matcher.write().unwrap() = m;
                    }
                    let summary = state.matcher.read().unwrap().analyze(&scan);
                    state.audit.record(
                        admin_actor,
                        "scan.osv_enrich",
                        &scan.hostname,
                        "ok",
                        &format!(
                            "vulns={}, artifacts={}, disputed={}",
                            summary.vulnerable_packages,
                            summary.vulnerable_artifacts,
                            summary.disputed_count
                        ),
                    );
                    send_json(
                        stream,
                        200,
                        &obj(vec![
                            ("osv_enrichment", enrich_info),
                            ("summary", summary.to_json(true)),
                        ]),
                    );
                }
                Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
            }
        }
        _ => {
            send_json(
                stream,
                404,
                &obj(vec![("error", JsonValue::String(format!("unknown action: {}", action)))]),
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

fn extract_client_ip(
    stream: &TcpStream,
    headers: &BTreeMap<String, String>,
    query: &BTreeMap<String, String>,
) -> String {
    if let Some(ip) = query.get("client_ip").filter(|s| !s.trim().is_empty()) {
        return ip.trim().to_string();
    }
    if let Some(ip) = headers.get("x-client-ip").filter(|s| !s.trim().is_empty()) {
        return ip.trim().to_string();
    }
    if let Some(xff) = headers.get("x-forwarded-for").filter(|s| !s.trim().is_empty()) {
        if let Some(first) = xff.split(',').next() {
            return first.trim().to_string();
        }
    }
    stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string())
}

fn handle_dynamic_repo_serving(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
    headers: &BTreeMap<String, String>,
    state: &AppState,
) {
    if method != "GET" && method != "HEAD" {
        send_json(
            stream,
            400,
            &obj(vec![("error", JsonValue::String("GET/HEAD only".to_string()))]),
        );
        return;
    }

    let (path_host_hint, tail) = if let Some(rest) = path.strip_prefix("/repo/by-host/") {
        let mut segs = rest.splitn(2, '/');
        let h = percent_decode(segs.next().unwrap_or(""));
        let t = segs.next().unwrap_or("");
        (Some(h), t)
    } else if let Some(rest) = path.strip_prefix("/repo/dynamic/") {
        (None, rest)
    } else {
        (None, "")
    };

    let mut segs = tail.splitn(2, '/');
    let arch = segs.next().unwrap_or("x86_64");
    let resource = segs.next().unwrap_or("");

    let header_host_hint = path_host_hint
        .or_else(|| query.get("hostname").cloned())
        .or_else(|| headers.get("x-host-name").cloned());
    let client_ip = extract_client_ip(stream, headers, query);

    let agents = state.auth.list_agents();
    let scans = state.scans.read().unwrap().clone();
    let ctx = state.dynrepo.build_client_context(
        &client_ip,
        header_host_hint.as_deref(),
        &agents,
        &scans,
    );
    let default_repos = state
        .repocache
        .catalog_stats()
        .map(|s| s.enabled_repos)
        .unwrap_or_default();

    let policy = match state.dynrepo.resolve_policy(&ctx, &default_repos) {
        Ok(p) => p,
        Err(e) => {
            send_json(stream, 403, &obj(vec![("error", JsonValue::String(e))]));
            return;
        }
    };

    if resource == "repodata/repomd.xml" {
        match state
            .dynrepo
            .get_or_build_repodata(&state.repocache, &policy, arch)
        {
            Ok(rd) => {
                let body = if method == "HEAD" { &[][..] } else { &rd.repomd_xml };
                send_response(stream, 200, "application/xml; charset=utf-8", body, None);
            }
            Err(e) => send_json(stream, 500, &obj(vec![("error", JsonValue::String(e))])),
        }
        return;
    }

    if let Some(rd_file) = resource.strip_prefix("repodata/") {
        match state
            .dynrepo
            .get_or_build_repodata(&state.repocache, &policy, arch)
        {
            Ok(rd) if rd_file == rd.primary_filename || rd_file == "primary.xml.gz" => {
                let body = if method == "HEAD" { &[][..] } else { &rd.primary_gz };
                send_response(stream, 200, "application/gzip", body, None);
            }
            Ok(_) => send_json(
                stream,
                404,
                &obj(vec![("error", JsonValue::String("repodata file not found".to_string()))]),
            ),
            Err(e) => send_json(stream, 500, &obj(vec![("error", JsonValue::String(e))])),
        }
        return;
    }

    if let Some(pkg_rel) = resource.strip_prefix("Packages/") {
        let mut p_segs = pkg_rel.splitn(2, '/');
        let repo_id = percent_decode(p_segs.next().unwrap_or(""));
        let rpm_fname = percent_decode(p_segs.next().unwrap_or(""));
        if !policy.repo_ids.iter().any(|r| r == &repo_id) {
            send_json(
                stream,
                403,
                &obj(vec![(
                    "error",
                    JsonValue::String(format!(
                        "repo '{}' is not authorized for policy '{}'",
                        repo_id, policy.matched_rule_id
                    )),
                )]),
            );
            return;
        }
        let settings = state.repo_config.read().unwrap().settings.clone();
        match state
            .repocache
            .materialize_rpm_for_serving(&repo_id, &rpm_fname, &settings)
        {
            Ok((local_path, _sha, _sz)) => match fs::read(&local_path) {
                Ok(bytes) => {
                    let body = if method == "HEAD" { &[][..] } else { &bytes };
                    send_response(stream, 200, "application/x-rpm", body, None);
                }
                Err(e) => send_json(
                    stream,
                    500,
                    &obj(vec![("error", JsonValue::String(format!("read rpm: {}", e)))]),
                ),
            },
            Err(e) => send_json(stream, 404, &obj(vec![("error", JsonValue::String(e))])),
        }
        return;
    }

    send_json(
        stream,
        404,
        &obj(vec![("error", JsonValue::String("unknown dynamic repo path".to_string()))]),
    );
}

fn handle_dynrepo_rule_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/dynrepo/rules/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.is_empty() || parts[0].is_empty() {
        send_json(
            stream,
            404,
            &obj(vec![("error", JsonValue::String("invalid rule_id".to_string()))]),
        );
        return;
    }
    let rule_id = percent_decode(parts[0]);
    let action = if parts.len() > 1 { parts[1] } else { "" };
    if (method == "DELETE" && action.is_empty()) || (method == "POST" && action == "delete") {
        match state.dynrepo.delete_rule(&rule_id) {
            Ok(view) => {
                state.audit.record(
                    admin_actor,
                    "dynrepo.rule.delete",
                    &rule_id,
                    "ok",
                    "deleted dynamic repo rule",
                );
                send_json(stream, 200, &view);
            }
            Err(e) => send_json(stream, 404, &obj(vec![("error", JsonValue::String(e))])),
        }
    } else {
        send_json(
            stream,
            404,
            &obj(vec![("error", JsonValue::String("unknown dynrepo rule action".to_string()))]),
        );
    }
}

fn handle_secdb_catalog_action(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    bearer_token: &str,
    admin_actor: &str,
    state: &AppState,
) {
    if !state.reload_token.is_empty() && bearer_token != state.reload_token {
        send_json(
            stream,
            401,
            &obj(vec![("error", JsonValue::String("unauthorized reload token".to_string()))]),
        );
        return;
    }
    let trimmed = path.trim_start_matches("/api/v1/secdb/catalog/").trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.is_empty() || parts[0].is_empty() {
        send_json(
            stream,
            404,
            &obj(vec![("error", JsonValue::String("invalid catalog filename".to_string()))]),
        );
        return;
    }
    let filename = percent_decode(parts[0]);
    let action = if parts.len() > 1 { parts[1] } else { "" };
    if (method == "DELETE" && action.is_empty()) || (method == "POST" && action == "delete") {
        let secdb_dir = state.secdb_dir();
        let active = state.secdb_path.read().unwrap().clone();
        match secdb_ops::delete_secdb_catalog_item(&secdb_dir, &active, &filename) {
            Ok(()) => {
                state.audit.record(
                    admin_actor,
                    "secdb.catalog.delete",
                    &filename,
                    "ok",
                    "deleted inactive sec-db artifact",
                );
                send_json(
                    stream,
                    200,
                    &secdb_ops::list_secdb_catalog(&secdb_dir, &active),
                );
            }
            Err(e) => send_json(stream, 400, &obj(vec![("error", JsonValue::String(e))])),
        }
    } else {
        send_json(
            stream,
            404,
            &obj(vec![("error", JsonValue::String("unknown secdb catalog action".to_string()))]),
        );
    }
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
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Internal Server Error",
    };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Admin-User, X-Filename, X-SHA256, X-Client-IP, X-Host-Name\r\nConnection: close\r\n",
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
        let dyn_path = tmp.join("config/dynamic_repos.json");
        let dynrepo = DynamicRepoManager::open(dyn_path);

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
            secdb_builder: SecDbBuildManager::new(),
            repo_dir: RwLock::new(repo_dir.to_string_lossy().to_string()),
            repo_config: RwLock::new(repo_cfg),
            repo_config_path: cfg_path,
            updater_config: RwLock::new(upd_cfg),
            updater_config_path: upd_path,
            last_update_check: RwLock::new(None),
            repocache,
            repo_mirror: RepoMirrorManager::new(),
            mirrors_dir: tmp.join("mirrors"),
            dynrepo,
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

        let (repos, pkg_cnt, _) = state
            .reload_repos(None, None, false)
            .expect("hot reload repos");
        assert!(repos.contains(&"BaseOS".to_string()));
        assert!(pkg_cnt >= 10);

        let sys_view = state.get_system_status_view();
        assert!(sys_view
            .get("privilege")
            .unwrap()
            .get_bool("is_non_root"));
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

        *state.secdb_path.write().unwrap() =
            tmp.path().join("active.sqlite.zst").to_string_lossy().to_string();

        let (_, kind, cnt, _, _) = state
            .upload_and_reload_secdb(&zst_bytes, Some("external-rhel9.sqlite.zst"), Some(&zst_sha))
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
        let (merged_repos, merged_cnt, _) = state
            .reload_repos(
                None,
                Some(&[("BaseOS".into(), baseos), ("AppStream".into(), appstream)]),
                false,
            )
            .unwrap();
        assert!(merged_repos.contains(&"BaseOS".to_string()));
        assert!(merged_repos.contains(&"AppStream".to_string()));
        assert!(merged_cnt >= 2);
    }

    #[test]
    fn test_custom_repo_repodata_url_zst_sync_and_fault_tolerant_reload() {
        use std::net::TcpListener;

        let tmp = tempfile::tempdir().unwrap();
        let state = make_test_state(tmp.path());

        let primary_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata packages="2">
  <package type="rpm">
    <name>containerd.io</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="1.7.23" rel="3.1.el9"/>
    <checksum type="sha256">1111111111111111111111111111111111111111111111111111111111111111</checksum>
    <summary>Industry-standard container runtime</summary>
    <size package="41234560" installed="112000000" archive="112001024"/>
    <location href="Packages/containerd.io-1.7.23-3.1.el9.x86_64.rpm"/>
    <format>
      <rpm:provides><rpm:entry name="containerd.io" flags="EQ" epoch="0" ver="1.7.23" rel="3.1.el9"/></rpm:provides>
      <rpm:requires/>
    </format>
  </package>
  <package type="rpm">
    <name>docker-ce</name>
    <arch>x86_64</arch>
    <version epoch="3" ver="27.3.1" rel="1.el9"/>
    <checksum type="sha256">2222222222222222222222222222222222222222222222222222222222222222</checksum>
    <summary>The open-source application container engine</summary>
    <size package="28123456" installed="98000000" archive="98001024"/>
    <location href="Packages/docker-ce-27.3.1-1.el9.x86_64.rpm"/>
    <format>
      <rpm:provides><rpm:entry name="docker-ce" flags="EQ" epoch="3" ver="27.3.1" rel="1.el9"/></rpm:provides>
      <rpm:requires><rpm:entry name="containerd.io" flags="GE" epoch="0" ver="1.6.24"/></rpm:requires>
    </format>
  </package>
</metadata>"#;

        let zst_bytes = zstd::encode_all(primary_xml.as_bytes(), 3).expect("zstd encode primary");
        let zst_sha = sha256_hex(&zst_bytes);
        let zst_name = format!("{}-primary.xml.zst", &zst_sha[..12]);
        let repomd_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd><revision>1730600000</revision><data type=\"primary\"><checksum type=\"sha256\">{}</checksum><size>{}</size><location href=\"repodata/{}\"/></data></repomd>",
            zst_sha,
            zst_bytes.len(),
            zst_name
        );

        let fs_repo_root = tmp.path().join("linux/centos/9/x86_64/stable");
        let fs_repodata = fs_repo_root.join("repodata");
        fs::create_dir_all(&fs_repodata).unwrap();
        fs::write(fs_repodata.join("repomd.xml"), &repomd_xml).unwrap();
        fs::write(fs_repodata.join(&zst_name), &zst_bytes).unwrap();

        let (broken_url, pasted_with_repodata) = if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
            let port = listener.local_addr().unwrap().port();
            let repomd_path = "/linux/centos/9/x86_64/stable/repodata/repomd.xml".to_string();
            let primary_path = format!("/linux/centos/9/x86_64/stable/repodata/{}", zst_name);
            let repomd_clone = repomd_xml.clone();
            let zst_clone = zst_bytes.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let mut s = stream;
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let req_path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if req_path == repomd_path {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            repomd_clone.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(repomd_clone.as_bytes());
                    } else if req_path == primary_path {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            zst_clone.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(&zst_clone);
                    } else {
                        let body = b"404 Not Found";
                        let hdr = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(body);
                    }
                }
            });
            let scheme = "http";
            let loopback = format!("{}://127.0.0.1:{}", scheme, port);
            (
                format!("{}/broken/codeready-builder/os", loopback),
                format!("{}/linux/centos/9/x86_64/stable/repodata/", loopback),
            )
        } else {
            (
                tmp.path()
                    .join("nonexistent-broken-ubi/codeready-builder/os")
                    .to_string_lossy()
                    .to_string(),
                format!("{}/", fs_repodata.to_string_lossy()),
            )
        };

        // Point repo_dir at an empty dir so reload_repos only syncs our configured repos
        let empty_local = tmp.path().join("empty_local_repos");
        fs::create_dir_all(&empty_local).unwrap();
        *state.repo_dir.write().unwrap() = empty_local.to_string_lossy().to_string();

        {
            let mut cfg = state.repo_config.write().unwrap();
            cfg.settings.auto_sync_on_startup = false;
            cfg.repositories.clear();
            cfg.upsert_repo(RepoEntryConfig::new(
                "broken-ubi",
                "Broken Sibling Repo",
                broken_url,
                35,
                true,
            ));
            let docker_entry = RepoEntryConfig::from_json(&obj(vec![(
                "source_url",
                JsonValue::String(pasted_with_repodata),
            )]))
            .unwrap();
            cfg.upsert_repo(docker_entry);
        }

        let (enabled_repos, total_pkgs, failed) = state
            .reload_repos(None, None, true)
            .expect("fault-tolerant custom repo reload");
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].get_str("repo_id"), "broken-ubi");
        assert!(
            enabled_repos
                .iter()
                .any(|r| r.contains("docker") || r.contains("stable")),
            "expected custom docker repo in {:?}",
            enabled_repos
        );
        assert!(total_pkgs >= 2);

        let found = state
            .repocache
            .search_packages("docker-ce", None, None, 10)
            .unwrap();
        assert_eq!(found.as_array().unwrap().len(), 1);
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
        state
            .audit
            .record("admin:ziozzang", "admin.create", &adm.username, "ok", "test");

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
            state.scans.read().unwrap().get(&scan_ids[0]).unwrap().meta.assigned_admin,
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
        let ver = canary_job.verification.expect("verification report present");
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
        assert_eq!(final_camp.targets.iter().filter(|t| t.status == "succeeded").count(), 3);

        let removed_agt = state.auth.remove_agent(&agent_ids[2]).expect("remove host");
        assert_eq!(removed_agt.hostname, "prod-web03");
        assert!(state.auth.get_agent(&agent_ids[2]).is_none());

        let (chain_valid, entries_cnt) = state.audit.verify_chain();
        assert!(chain_valid, "SHA-256 audit hash chain must be 100% valid");
        assert!(entries_cnt >= 6);
    }

    #[test]
    fn test_secdb_build_export_bundle_airgapped_import_and_catalog() {
        let tmp = tempfile::tempdir().unwrap();
        let state = make_test_state(tmp.path());

        let feed_dir = tmp.path().join("offline_feeds");
        let vex_dir = feed_dir.join("vex");
        let adv_dir = feed_dir.join("adv");
        fs::create_dir_all(&vex_dir).unwrap();
        fs::create_dir_all(&adv_dir).unwrap();

        let cpe_file = feed_dir.join("repo-to-cpe.json");
        fs::write(
            &cpe_file,
            r#"{"data":{"rhel-9-for-x86_64-baseos-rpms":{"cpes":["cpe:/a:redhat:enterprise_linux:9::baseos"]}}}"#,
        )
        .unwrap();

        let csaf_doc = r#"{
          "document": {
            "category": "csaf_vex",
            "title": "Red Hat VEX CVE-2025-1111",
            "tracking": {
              "id": "CVE-2025-1111",
              "current_release_date": "2025-05-01T00:00:00Z"
            },
            "aggregate_severity": { "text": "Important" }
          },
          "product_tree": {
            "branches": [
              {
                "category": "vendor",
                "name": "Red Hat",
                "branches": [
                  {
                    "category": "product_family",
                    "name": "Red Hat Enterprise Linux 9",
                    "branches": [
                      {
                        "category": "product_name",
                        "name": "Red Hat Enterprise Linux BaseOS (v. 9)",
                        "product": {
                          "name": "Red Hat Enterprise Linux BaseOS (v. 9)",
                          "product_id": "BaseOS-9",
                          "product_identification_helper": {
                            "cpe": "cpe:/a:redhat:enterprise_linux:9::baseos"
                          }
                        }
                      }
                    ]
                  },
                  {
                    "category": "product_version",
                    "name": "openssl-libs-1:3.0.7-28.el9_4.x86_64",
                    "product": {
                      "name": "openssl-libs-1:3.0.7-28.el9_4.x86_64",
                      "product_id": "openssl-libs-1:3.0.7-28.el9_4.x86_64",
                      "product_identification_helper": {
                            "purl": "pkg:rpm/redhat/openssl-libs@3.0.7-28.el9_4?arch=x86_64&epoch=1"
                      }
                    }
                  }
                ]
              }
            ],
            "relationships": [
              {
                "category": "default_component_of",
                "product_reference": "openssl-libs-1:3.0.7-28.el9_4.x86_64",
                "relates_to_product_reference": "BaseOS-9",
                "full_product_name": {
                  "name": "openssl-libs-1:3.0.7-28.el9_4.x86_64 as a component of BaseOS-9",
                  "product_id": "BaseOS-9:openssl-libs-1:3.0.7-28.el9_4.x86_64"
                }
              }
            ]
          },
          "vulnerabilities": [
            {
              "cve": "CVE-2025-1111",
              "cwe": { "id": "CWE-787", "name": "Out-of-bounds Write" },
              "scores": [
                {
                  "products": ["BaseOS-9:openssl-libs-1:3.0.7-28.el9_4.x86_64"],
                  "cvss_v3": {
                    "version": "3.1",
                    "baseScore": 8.4,
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
                  }
                }
              ],
              "product_status": {
                "fixed": ["BaseOS-9:openssl-libs-1:3.0.7-28.el9_4.x86_64"]
              },
              "remediations": [
                {
                  "category": "vendor_fix",
                  "product_ids": ["BaseOS-9:openssl-libs-1:3.0.7-28.el9_4.x86_64"],
                  "url": "urn:rhsa:RHSA-2025:9999"
                }
              ]
            }
          ]
        }"#;
        fs::write(vex_dir.join("cve-2025-1111.json"), csaf_doc).unwrap();

        let online_secdb_dir = tmp.path().join("online_secdb");
        let local_dirs = state.local_repodata_dirs_for_secdb_build();
        let build_req = SecDbBuildRequest::from_json(&obj(vec![
            ("mode", JsonValue::String("build".into())),
            (
                "output_filename",
                JsonValue::String("built-rhel9.sqlite.zst".into()),
            ),
            ("rhel_versions_csv", JsonValue::String("9".into())),
            ("repodata_mode", JsonValue::String("local_cache".into())),
            (
                "repo_cpe_url",
                JsonValue::String(cpe_file.to_string_lossy().to_string()),
            ),
            (
                "vex_base_url",
                JsonValue::String(vex_dir.to_string_lossy().to_string()),
            ),
            (
                "advisories_base_url",
                JsonValue::String(adv_dir.to_string_lossy().to_string()),
            ),
        ]));

        let (built_path, built_sha, built_sz, cves, vulns, pkgs) =
            secdb_ops::run_secdb_pipeline_blocking(&online_secdb_dir, &local_dirs, &build_req)
                .expect("offline CSAF -> sqlite.zst build");
        assert!(built_path.is_file());
        assert!(built_sz > 100);
        assert!(cves >= 1);
        assert!(vulns >= 1);
        assert!(pkgs >= 5);

        let (bundle_name, ctype, bundle_bytes, exported_inner_sha) =
            secdb_ops::export_secdb_package(
                &online_secdb_dir,
                &built_path.to_string_lossy(),
                Some("built-rhel9.sqlite.zst"),
                "bundle",
            )
            .expect("export air-gapped secdb bundle");
        assert!(bundle_name.ends_with(".tar.gz"));
        assert_eq!(ctype, "application/gzip");
        assert_eq!(exported_inner_sha, built_sha);

        let airgap_secdb_dir = tmp.path().join("airgap_secdb");
        fs::create_dir_all(&airgap_secdb_dir).unwrap();
        *state.secdb_path.write().unwrap() = airgap_secdb_dir
            .join("initial.json")
            .to_string_lossy()
            .to_string();

        let (fname, _saved, imp_sha, _sz, was_bundle, _ver, kind, adv_cnt, activated) = state
            .import_secdb(
                &bundle_bytes,
                Some(&bundle_name),
                Some(&built_sha),
                true,
            )
            .expect("import air-gapped secdb bundle");
        assert!(was_bundle);
        assert!(activated);
        assert_eq!(fname, "built-rhel9.sqlite.zst");
        assert_eq!(imp_sha, built_sha);
        assert_eq!(kind, "sqlite.zst");
        assert!(adv_cnt >= 1);

        let cat = secdb_ops::list_secdb_catalog(
            &airgap_secdb_dir,
            &state.secdb_path.read().unwrap(),
        );
        let items = cat.get("items").and_then(|a| a.as_array()).unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].get_bool("active"));
    }

    #[test]
    fn test_uninstalled_foo_auto_bundler_and_directory_mirroring() {
        let tmp = tempfile::tempdir().unwrap();
        let state = make_test_state(tmp.path());
        let settings = state.repo_config.read().unwrap().settings.clone();

        let (full_plan, full_summary) = state
            .repocache
            .plan_auto_bundle(&["nginx".to_string()], "x86_64", None, true, &settings)
            .expect("plan uninstalled foo full closure");
        assert_eq!(full_summary.get_str("mode"), "full_closure");
        assert!(full_plan.resolved_items.len() >= 2);
        assert!(full_plan.resolved_items.iter().any(|i| i.name == "nginx"));
        let tar_bytes = build_tar_gz_from_plan(&full_plan).expect("build auto-bundle tar.gz");
        assert!(tar_bytes.len() > 200);

        let (_addon_plan, addon_summary) = state
            .repocache
            .plan_auto_bundle_with_mode(
                &["nginx".to_string()],
                "x86_64",
                None,
                Some("addon_only"),
                false,
                &settings,
            )
            .expect("plan uninstalled foo fast addon_only");
        assert_eq!(addon_summary.get_str("mode"), "addon_only");

        let repo_dag = state
            .repocache
            .repo_graph(&["nginx".to_string()], "x86_64", None, false, 4)
            .expect("arbitrary uninstalled package repo dependency graph");
        assert_eq!(repo_dag.get_str("mode"), "repo_graph");
        let dag_nodes = repo_dag.get("nodes").and_then(|a| a.as_array()).unwrap();
        assert!(dag_nodes.iter().any(|n| n.get_str("name") == "nginx" && n.get_str("role") == "target"));

        let upstream_baseos = Path::new("../..").join("data/repos/BaseOS");
        let mirror_dest = state.mirrors_dir.join("BaseOS");
        let opts = MirrorOptions {
            repo_id: "BaseOS".to_string(),
            source_url: upstream_baseos.to_string_lossy().to_string(),
            dest_dir: mirror_dest.clone(),
            arch_filter: "x86_64".to_string(),
            package_filter: vec!["openssh-server".to_string()],
            include_deps: true,
            metadata_only: false,
            skip_existing: true,
            max_packages: 0,
        };
        let m1 = state
            .repocache
            .mirror_to_directory(&opts, 20, &settings, |_| {})
            .expect("initial directory mirror");
        assert!(m1.total_rpms >= 2);
        assert_eq!(m1.downloaded_rpms, m1.total_rpms);
        assert!(mirror_dest.join("repodata/repomd.xml").is_file());
        assert!(mirror_dest.join("mirror-manifest.json").is_file());
        assert!(mirror_dest.join("SHA256SUMS").is_file());

        let m2 = state
            .repocache
            .mirror_to_directory(&opts, 20, &settings, |_| {})
            .expect("incremental directory mirror");
        assert_eq!(m2.downloaded_rpms, 0);
        assert_eq!(m2.skipped_existing_rpms, m1.total_rpms);

        let local_id = state
            .register_mirrored_local_repo("BaseOS", &mirror_dest, 8)
            .expect("register mirrored local repo");
        assert_eq!(local_id, "local-BaseOS");
        let listed = list_mirrored_directories(&state.mirrors_dir);
        assert_eq!(listed.as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_dynamic_ip_hostname_repodata_gateway_and_distro_upgrade_analyzer() {
        use rhel_core::model::InstalledPackage;

        let tmp = tempfile::tempdir().unwrap();
        let state = make_test_state(tmp.path());

        let mut gpu_meta = TargetMeta::default();
        gpu_meta.ip_addrs = vec!["10.77.5.12".to_string()];
        gpu_meta.tags = vec!["gpu".to_string(), "prod".to_string()];
        state
            .auth
            .register_host_direct(
                "gpu-worker01",
                "Red Hat Enterprise Linux",
                "9.4",
                "x86_64",
                gpu_meta,
                "ziozzang",
                true,
            )
            .unwrap();

        state
            .dynrepo
            .upsert_rule(DynamicRepoRule {
                rule_id: "gpu-full".to_string(),
                name: "GPU Cluster Full Repos".to_string(),
                priority: 10,
                enabled: true,
                cidrs: vec!["10.88.0.0/16".to_string()],
                host_globs: vec!["gpu-*".to_string()],
                tags: vec!["gpu".to_string()],
                repo_ids: vec!["BaseOS".to_string(), "AppStream".to_string()],
                package_allowlist: Vec::new(),
                package_blocklist: Vec::new(),
                target_releasever: "9.4".to_string(),
                description: "GPU cluster channel".to_string(),
            })
            .unwrap();

        state
            .dynrepo
            .upsert_rule(DynamicRepoRule {
                rule_id: "db-freeze".to_string(),
                name: "DB Subnet Kernel Freeze".to_string(),
                priority: 20,
                enabled: true,
                cidrs: vec!["10.99.10.0/24".to_string()],
                host_globs: Vec::new(),
                tags: Vec::new(),
                repo_ids: vec!["BaseOS".to_string()],
                package_allowlist: Vec::new(),
                package_blocklist: vec!["kernel*".to_string()],
                target_releasever: "9.4".to_string(),
                description: "DB freeze channel".to_string(),
            })
            .unwrap();

        let agents = state.auth.list_agents();
        let scans = state.scans.read().unwrap().clone();
        let base_origin = format!("{}://local-server:8080", "http");

        let ctx_gpu = state
            .dynrepo
            .build_client_context("10.77.5.12", None, &agents, &scans);
        assert_eq!(ctx_gpu.hostname, "gpu-worker01");
        let prev_gpu = state
            .dynrepo
            .preview_client_repodata(&state.repocache, &ctx_gpu, "x86_64", &base_origin)
            .unwrap();
        assert_eq!(prev_gpu.get_str("matched_rule_id"), "gpu-full");

        let ctx_db = state
            .dynrepo
            .build_client_context("10.99.10.42", None, &agents, &scans);
        let prev_db = state
            .dynrepo
            .preview_client_repodata(&state.repocache, &ctx_db, "x86_64", &base_origin)
            .unwrap();
        assert_eq!(prev_db.get_str("matched_rule_id"), "db-freeze");
        assert!(prev_gpu.get_f64("package_count") > prev_db.get_f64("package_count"));
        assert_ne!(
            prev_gpu.get_str("primary_sha256"),
            prev_db.get_str("primary_sha256")
        );

        let mut scan = scans.values().next().unwrap().clone();
        scan.os_version = "9.4".to_string();
        let minor_rep = analyze_distro_upgrade(&state.repocache, &scan, "9.5", &[])
            .expect("minor distro upgrade analysis");
        assert_eq!(minor_rep.get_str("upgrade_kind"), "minor_inplace");

        scan.packages.push(InstalledPackage {
            name: "kmod-nvidia-latest-dkms".to_string(),
            epoch: "3".to_string(),
            version: "550.90.07".to_string(),
            release: "1.el9".to_string(),
            arch: "x86_64".to_string(),
            install_time: "1700000000".to_string(),
            provides: vec!["kmod-nvidia".to_string()],
            requires: Vec::new(),
        });
        scan.packages.push(InstalledPackage {
            name: "legacy-agent".to_string(),
            epoch: "0".to_string(),
            version: "1.0.0".to_string(),
            release: "1.el9".to_string(),
            arch: "x86_64".to_string(),
            install_time: "1700000000".to_string(),
            provides: vec!["legacy-agent".to_string()],
            requires: vec!["libssl.so.1.1()(64bit)".to_string()],
        });

        let major_rep = analyze_distro_upgrade(&state.repocache, &scan, "10.0", &[])
            .expect("major distro upgrade analysis");
        assert_eq!(major_rep.get_str("upgrade_kind"), "major_cross_release");
        assert!(!major_rep.get_bool("ready_to_proceed"));
        let inhibitors = major_rep
            .get("inhibitors")
            .and_then(|a| a.as_array())
            .unwrap();
        assert!(inhibitors
            .iter()
            .any(|i| i.get_str("code") == "KMOD_MISSING_IN_TARGET_REPO"));
        assert!(inhibitors
            .iter()
            .any(|i| i.get_str("code") == "BROKEN_THIRD_PARTY_DEPENDENCY"));
    }

    #[test]
    fn test_fleet_host_container_metadata_topology_and_spdx_sbom_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let state = make_test_state(tmp.path());
        let scans = state.scans.read().unwrap().clone();

        let host_scan = scans
            .values()
            .find(|s| s.meta.target_type == "host")
            .expect("sample host scan");
        let container_scan = scans
            .values()
            .find(|s| s.meta.target_type == "container")
            .expect("sample container scan");

        let matcher = state.matcher.read().unwrap();
        let host_sum = matcher.analyze(host_scan);
        let host_topo = rhel_core::spdx::build_system_metadata_view(host_scan, &host_sum);
        assert!(host_topo
            .get("rpm_subsystems")
            .and_then(|a| a.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false));
        assert!(host_topo
            .get("runtimes")
            .and_then(|a| a.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false));

        let spdx_doc = rhel_core::spdx::to_syft_spdx_json(container_scan);
        assert_eq!(spdx_doc.get_str("spdxVersion"), "SPDX-2.3");
        let reimported = parse_scan_or_spdx(&spdx_doc).expect("reimport Syft SPDX-2.3 JSON");
        assert_eq!(reimported.meta.target_type, "container");
        assert_eq!(reimported.packages.len(), container_scan.packages.len());
        assert_eq!(reimported.artifacts.len(), container_scan.artifacts.len());
    }

    #[test]
    fn test_e2e_deepscan_job_discovery_external_patch_and_closed_loop_verify() {
        use rhel_deepscan::jvm_jar::build_zip_archive;

        let tmp = tempfile::tempdir().unwrap();
        let state = make_test_state(tmp.path());

        let app_dir = tmp.path().join("srv/billing");
        let stage_dir = tmp.path().join("stage");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();

        // Create Uber-JAR with vulnerable nested `spring-beans-5.3.17.jar` + outdated `JDK 17.0.8` runtime
        let pom_vuln = b"groupId=org.springframework\nartifactId=spring-beans\nversion=5.3.17\n";
        let nested_vuln = build_zip_archive(&[(
            "META-INF/maven/org.springframework/spring-beans/pom.properties",
            pom_vuln.as_slice(),
            true,
        )]);
        let outer_jar = build_zip_archive(&[
            (
                "META-INF/MANIFEST.MF",
                b"Manifest-Version: 1.0\r\nImplementation-Title: billing\r\nImplementation-Version: 1.0.0\r\nImplementation-Vendor-Id: io.acme\r\n",
                true,
            ),
            ("BOOT-INF/lib/spring-beans-5.3.17.jar", &nested_vuln, false),
        ]);
        let jar_path = app_dir.join("billing.jar");
        fs::write(&jar_path, &outer_jar).unwrap();

        fs::create_dir_all(app_dir.join("jdk-17/bin")).unwrap();
        fs::create_dir_all(app_dir.join("jdk-17/jmods")).unwrap();
        fs::write(
            app_dir.join("jdk-17/release"),
            "JAVA_VERSION=\"17.0.8\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n",
        )
        .unwrap();
        fs::write(app_dir.join("jdk-17/bin/java"), b"bin").unwrap();
        fs::write(app_dir.join("jdk-17/bin/javac"), b"bin").unwrap();

        // Insert a clean host scan with 0 vulnerable RPMs so `post_vuln_count` purely tracks external/runtime findings
        let clean_scan = HostScan {
            scan_id: "ext-host-01".to_string(),
            hostname: "ext-host-01".to_string(),
            os_name: "Red Hat Enterprise Linux".to_string(),
            os_version: "9.4".to_string(),
            arch: "x86_64".to_string(),
            kernel: "5.14.0-427.el9.x86_64".to_string(),
            scanned_at: "1700000000".to_string(),
            scanner_version: "0.5.0".to_string(),
            meta: TargetMeta::default(),
            packages: Vec::new(),
            services: Vec::new(),
            artifacts: Vec::new(),
            runtimes: Vec::new(),
        };
        state
            .scans
            .write()
            .unwrap()
            .insert("ext-host-01".to_string(), clean_scan);

        // 1. Enqueue & simulate `deep-search` job via server orchestration
        let search_job = state
            .jobs
            .enqueue_full(
                "ext-host-01",
                "",
                0,
                "ext-host-01",
                "ext-host-01",
                "deep-search",
                Vec::new(),
                "none",
                false,
                false,
                "admin",
                vec![app_dir.to_string_lossy().to_string()],
                String::new(),
                Vec::new(),
            )
            .expect("enqueue deep-search");

        let (done_search, _) = state
            .simulate_agent_execution("admin", &search_job.job_id, true)
            .expect("simulate deep-search");
        assert_eq!(done_search.status, "succeeded");
        // 1 vulnerable external artifact (`spring-beans@5.3.17`) + 1 vulnerable runtime (`jdk@17.0.8`) = 2!
        assert_eq!(
            done_search.verification.as_ref().unwrap().post_vuln_count,
            2
        );

        // 2. Stage patched `spring-beans-5.3.34.jar` and dispatch `patch-external` job
        let pom_fixed = b"groupId=org.springframework\nartifactId=spring-beans\nversion=5.3.34\n";
        let nested_fixed = build_zip_archive(&[(
            "META-INF/maven/org.springframework/spring-beans/pom.properties",
            pom_fixed.as_slice(),
            true,
        )]);
        let fixed_stage_path = stage_dir.join("spring-beans-5.3.34.jar");
        fs::write(&fixed_stage_path, &nested_fixed).unwrap();
        let fixed_sha = sha256_hex(&nested_fixed);

        let patch_job = state
            .jobs
            .enqueue_full(
                "ext-host-01",
                "",
                0,
                "ext-host-01",
                "ext-host-01",
                "patch-external",
                Vec::new(),
                "none",
                false,
                false,
                "admin",
                Vec::new(),
                String::new(),
                vec![ExternalPatchItem {
                    ecosystem: "maven".to_string(),
                    name: "org.springframework:spring-beans".to_string(),
                    location: format!(
                        "{}!/BOOT-INF/lib/spring-beans-5.3.17.jar",
                        jar_path.display()
                    ),
                    target_version: "5.3.34".to_string(),
                    strategy: "jar-replace-nested".to_string(),
                    replacement_path: fixed_stage_path.to_string_lossy().to_string(),
                    expected_sha256: fixed_sha,
                }],
            )
            .expect("enqueue patch-external");

        let (done_patch, _) = state
            .simulate_agent_execution("admin", &patch_job.job_id, true)
            .expect("simulate patch-external");
        assert_eq!(done_patch.status, "succeeded");
        // `spring-beans` vulnerability eliminated (post_vuln_count drops from 2 -> 1, only JDK 17.0.8 remaining)!
        assert_eq!(done_patch.verification.as_ref().unwrap().post_vuln_count, 1);

        let (chain_ok, _) = state.audit.verify_chain();
        assert!(chain_ok);
    }
}
