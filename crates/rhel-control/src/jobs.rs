use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::{ExternalPatchItem, PackageJob, PatchVerificationReport};

pub struct JobQueue {
    jobs: Mutex<BTreeMap<String, PackageJob>>,
    seq: Mutex<u64>,
}

impl JobQueue {
    pub fn new() -> Self {
        Self {
            jobs: Mutex::new(BTreeMap::new()),
            seq: Mutex::new(1),
        }
    }

    pub fn enqueue(
        &self,
        agent_id: &str,
        hostname: &str,
        action: &str,
        packages: Vec<String>,
        dry_run: bool,
        force: bool,
        created_by: &str,
    ) -> Result<PackageJob, String> {
        self.enqueue_ext(
            "",
            "",
            0,
            agent_id,
            hostname,
            action,
            packages,
            "affected-services",
            dry_run,
            force,
            created_by,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_ext(
        &self,
        scan_id: &str,
        campaign_id: &str,
        wave_index: usize,
        agent_id: &str,
        hostname: &str,
        action: &str,
        packages: Vec<String>,
        restart_policy: &str,
        dry_run: bool,
        force: bool,
        created_by: &str,
    ) -> Result<PackageJob, String> {
        self.enqueue_full(
            scan_id,
            campaign_id,
            wave_index,
            agent_id,
            hostname,
            action,
            packages,
            restart_policy,
            dry_run,
            force,
            created_by,
            Vec::new(),
            String::new(),
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_full(
        &self,
        scan_id: &str,
        campaign_id: &str,
        wave_index: usize,
        agent_id: &str,
        hostname: &str,
        action: &str,
        packages: Vec<String>,
        restart_policy: &str,
        dry_run: bool,
        force: bool,
        created_by: &str,
        search_paths: Vec<String>,
        search_query: String,
        external_patches: Vec<ExternalPatchItem>,
    ) -> Result<PackageJob, String> {
        if !matches!(
            action,
            "upgrade" | "remove" | "restart-services" | "reboot" | "deep-search" | "patch-external"
        ) {
            return Err(
                "action must be 'upgrade', 'remove', 'restart-services', 'reboot', 'deep-search', or 'patch-external'"
                    .to_string(),
            );
        }
        if matches!(action, "upgrade" | "remove") && packages.is_empty() {
            return Err("packages list cannot be empty".to_string());
        }
        if action == "patch-external" && external_patches.is_empty() {
            return Err("external_patches list cannot be empty for 'patch-external'".to_string());
        }

        let now = unix_now();
        let id = {
            let mut s = self.seq.lock().unwrap();
            let v = *s;
            *s += 1;
            format!("job-{}-{}", now, v)
        };

        let rp = if restart_policy.trim().is_empty() {
            "affected-services".to_string()
        } else {
            restart_policy.trim().to_string()
        };

        let job = PackageJob {
            job_id: id.clone(),
            scan_id: scan_id.to_string(),
            campaign_id: campaign_id.to_string(),
            wave_index,
            agent_id: agent_id.to_string(),
            hostname: hostname.to_string(),
            action: action.to_string(),
            packages,
            restart_policy: rp,
            dry_run,
            force,
            status: "pending".to_string(),
            created_by: created_by.to_string(),
            created_at: now,
            updated_at: now,
            exit_code: 0,
            result_log: String::new(),
            verification: None,
            search_paths,
            search_query,
            external_patches,
        };

        let mut guard = self.jobs.lock().unwrap();
        guard.insert(id, job.clone());
        Ok(job)
    }

    pub fn poll_next(&self, agent_id: &str) -> Option<PackageJob> {
        let mut guard = self.jobs.lock().unwrap();
        let now = unix_now();
        for job in guard.values_mut() {
            if (job.agent_id == agent_id || job.hostname == agent_id) && job.status == "pending" {
                job.status = "running".to_string();
                job.updated_at = now;
                return Some(job.clone());
            }
        }
        None
    }

    pub fn get(&self, job_id: &str) -> Option<PackageJob> {
        self.jobs.lock().unwrap().get(job_id).cloned()
    }

    pub fn report_result(
        &self,
        job_id: &str,
        status: &str,
        exit_code: i32,
        result_log: &str,
    ) -> Result<PackageJob, String> {
        self.report_result_ext(job_id, status, exit_code, result_log, None)
    }

    pub fn report_result_ext(
        &self,
        job_id: &str,
        status: &str,
        exit_code: i32,
        result_log: &str,
        verification: Option<PatchVerificationReport>,
    ) -> Result<PackageJob, String> {
        let mut guard = self.jobs.lock().unwrap();
        let job = guard
            .get_mut(job_id)
            .ok_or_else(|| format!("job not found: {}", job_id))?;
        job.status = status.to_string();
        job.exit_code = exit_code;
        job.result_log = result_log.to_string();
        if verification.is_some() {
            job.verification = verification;
        }
        job.updated_at = unix_now();
        Ok(job.clone())
    }

    pub fn list(&self) -> Vec<PackageJob> {
        let guard = self.jobs.lock().unwrap();
        let mut list: Vec<PackageJob> = guard.values().cloned().collect();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.job_id.cmp(&a.job_id)));
        list
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
