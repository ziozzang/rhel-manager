use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::PackageJob;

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
        if action != "upgrade" && action != "remove" {
            return Err("action must be 'upgrade' or 'remove'".to_string());
        }
        if packages.is_empty() {
            return Err("packages list cannot be empty".to_string());
        }

        let now = unix_now();
        let id = {
            let mut s = self.seq.lock().unwrap();
            let v = *s;
            *s += 1;
            format!("job-{}-{}", now, v)
        };

        let job = PackageJob {
            job_id: id.clone(),
            agent_id: agent_id.to_string(),
            hostname: hostname.to_string(),
            action: action.to_string(),
            packages,
            dry_run,
            force,
            status: "pending".to_string(),
            created_by: created_by.to_string(),
            created_at: now,
            updated_at: now,
            exit_code: 0,
            result_log: String::new(),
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

    pub fn report_result(
        &self,
        job_id: &str,
        status: &str,
        exit_code: i32,
        result_log: &str,
    ) -> Result<PackageJob, String> {
        let mut guard = self.jobs.lock().unwrap();
        let job = guard
            .get_mut(job_id)
            .ok_or_else(|| format!("job not found: {}", job_id))?;
        job.status = status.to_string();
        job.exit_code = exit_code;
        job.result_log = result_log.to_string();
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
