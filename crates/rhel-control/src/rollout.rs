//! Canary (single-host verify first) -> Bulk Wave rollout state machine.
//!
//! Enforces safe progressive patch deployment:
//! 1. Wave 0 (Canary): Dispatches to exactly 1 target host first so the agent applies the patch,
//!    handles services, and runs post-patch rpmdb/CVE verification.
//! 2. Gate: Waits for manual operator approval (`auto_advance = false`) or automatically advances
//!    (`auto_advance = true`) ONLY if Wave 0 succeeded with zero failures.
//! 3. Bulk Waves (Wave 1..N): Dispatches remaining hosts in configurable wave sizes,
//!    immediately auto-pausing the campaign (`paused_on_failure`) if any host fails or fails verification.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::json::{obj, str_array, JsonValue};
use rhel_core::model::PackageJob;

use crate::jobs::JobQueue;

#[derive(Debug, Clone)]
pub struct RolloutTarget {
    pub scan_id: String,
    pub agent_id: String,
    pub hostname: String,
    pub wave_index: usize,
    pub job_id: String,
    pub status: String, // "queued_later" | "dispatched" | "succeeded" | "failed" | "verification_failed" | "blocked"
}

impl RolloutTarget {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("scan_id", JsonValue::String(self.scan_id.clone())),
            ("agent_id", JsonValue::String(self.agent_id.clone())),
            ("hostname", JsonValue::String(self.hostname.clone())),
            ("wave_index", JsonValue::Number(self.wave_index as f64)),
            ("job_id", JsonValue::String(self.job_id.clone())),
            ("status", JsonValue::String(self.status.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct RolloutCampaign {
    pub campaign_id: String,
    pub name: String,
    pub packages: Vec<String>,
    pub restart_policy: String,
    pub dry_run: bool,
    pub auto_advance: bool,
    pub current_wave: usize,
    pub total_waves: usize,
    /// "canary_running" | "canary_verified" | "wave_running" | "paused_on_failure" | "paused" | "completed"
    pub status: String,
    pub created_by: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub targets: Vec<RolloutTarget>,
}

impl RolloutCampaign {
    pub fn to_json(&self) -> JsonValue {
        let succeeded = self
            .targets
            .iter()
            .filter(|t| t.status == "succeeded")
            .count();
        let failed = self
            .targets
            .iter()
            .filter(|t| {
                matches!(
                    t.status.as_str(),
                    "failed" | "verification_failed" | "blocked"
                )
            })
            .count();
        obj(vec![
            ("campaign_id", JsonValue::String(self.campaign_id.clone())),
            ("name", JsonValue::String(self.name.clone())),
            ("packages", str_array(&self.packages)),
            (
                "restart_policy",
                JsonValue::String(self.restart_policy.clone()),
            ),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            ("auto_advance", JsonValue::Bool(self.auto_advance)),
            ("current_wave", JsonValue::Number(self.current_wave as f64)),
            ("total_waves", JsonValue::Number(self.total_waves as f64)),
            ("status", JsonValue::String(self.status.clone())),
            ("created_by", JsonValue::String(self.created_by.clone())),
            ("created_at", JsonValue::Number(self.created_at as f64)),
            ("updated_at", JsonValue::Number(self.updated_at as f64)),
            (
                "total_targets",
                JsonValue::Number(self.targets.len() as f64),
            ),
            ("succeeded_targets", JsonValue::Number(succeeded as f64)),
            ("failed_targets", JsonValue::Number(failed as f64)),
            (
                "targets",
                JsonValue::Array(self.targets.iter().map(|t| t.to_json()).collect()),
            ),
        ])
    }
}

pub struct RolloutManager {
    campaigns: Mutex<BTreeMap<String, RolloutCampaign>>,
    seq: Mutex<u64>,
}

impl RolloutManager {
    pub fn new() -> Self {
        Self {
            campaigns: Mutex::new(BTreeMap::new()),
            seq: Mutex::new(1),
        }
    }

    /// Creates a new Canary -> Bulk Wave rollout campaign and immediately dispatches Wave 0 (Canary = 1 host).
    #[allow(clippy::too_many_arguments)]
    pub fn create_campaign(
        &self,
        jobs: &JobQueue,
        name: &str,
        hosts: Vec<(String, String, String)>, // (scan_id, agent_id, hostname)
        packages: Vec<String>,
        restart_policy: &str,
        dry_run: bool,
        auto_advance: bool,
        bulk_wave_size: usize,
        created_by: &str,
    ) -> Result<(RolloutCampaign, Vec<PackageJob>), String> {
        if hosts.is_empty() {
            return Err("at least one target host is required for a rollout campaign".to_string());
        }
        if packages.is_empty() {
            return Err("packages list cannot be empty".to_string());
        }

        let now = unix_now();
        let id = {
            let mut s = self.seq.lock().unwrap();
            let v = *s;
            *s += 1;
            format!("camp-{}-{}", now, v)
        };

        let chunk = bulk_wave_size.max(1);
        let mut targets = Vec::with_capacity(hosts.len());
        // Host 0 is always Wave 0 (single-host Canary verification!)
        targets.push(RolloutTarget {
            scan_id: hosts[0].0.clone(),
            agent_id: hosts[0].1.clone(),
            hostname: hosts[0].2.clone(),
            wave_index: 0,
            job_id: String::new(),
            status: "queued_later".to_string(),
        });

        let mut total_waves = 1usize;
        for (idx, h) in hosts.iter().skip(1).enumerate() {
            let w = 1 + (idx / chunk);
            if w + 1 > total_waves {
                total_waves = w + 1;
            }
            targets.push(RolloutTarget {
                scan_id: h.0.clone(),
                agent_id: h.1.clone(),
                hostname: h.2.clone(),
                wave_index: w,
                job_id: String::new(),
                status: "queued_later".to_string(),
            });
        }

        let mut campaign = RolloutCampaign {
            campaign_id: id.clone(),
            name: if name.trim().is_empty() {
                format!("Security Patch Rollout ({})", packages.join(", "))
            } else {
                name.trim().to_string()
            },
            packages,
            restart_policy: if restart_policy.trim().is_empty() {
                "affected-services".to_string()
            } else {
                restart_policy.trim().to_string()
            },
            dry_run,
            auto_advance,
            current_wave: 0,
            total_waves,
            status: "canary_running".to_string(),
            created_by: created_by.to_string(),
            created_at: now,
            updated_at: now,
            targets,
        };

        let dispatched = dispatch_wave_jobs(&mut campaign, jobs, 0)?;

        let mut guard = self.campaigns.lock().unwrap();
        guard.insert(id, campaign.clone());
        Ok((campaign, dispatched))
    }

    /// Updates campaign progress when a job reports completion/failure.
    /// Automatically pauses on any failure, or advances to the next wave when `auto_advance` is enabled.
    pub fn on_job_reported(
        &self,
        jobs: &JobQueue,
        reported_job: &PackageJob,
    ) -> Option<(RolloutCampaign, Vec<PackageJob>)> {
        if reported_job.campaign_id.is_empty() {
            return None;
        }
        let mut guard = self.campaigns.lock().unwrap();
        let camp = guard.get_mut(&reported_job.campaign_id)?;

        for t in camp.targets.iter_mut() {
            if t.job_id == reported_job.job_id {
                t.status = reported_job.status.clone();
            }
        }
        camp.updated_at = unix_now();

        let is_failure = matches!(
            reported_job.status.as_str(),
            "failed" | "verification_failed" | "blocked"
        );
        if is_failure {
            camp.status = "paused_on_failure".to_string();
            return Some((camp.clone(), Vec::new()));
        }

        // Check if all targets in `current_wave` have succeeded
        let cur_wave = camp.current_wave;
        let all_wave_succeeded = camp
            .targets
            .iter()
            .filter(|t| t.wave_index == cur_wave)
            .all(|t| t.status == "succeeded");

        if !all_wave_succeeded {
            return Some((camp.clone(), Vec::new()));
        }

        // Last wave finished!
        if cur_wave + 1 >= camp.total_waves {
            camp.status = "completed".to_string();
            return Some((camp.clone(), Vec::new()));
        }

        // Wave 0 (Canary) finished: if manual gate (`!auto_advance`), hold at `canary_verified`
        if cur_wave == 0 && !camp.auto_advance {
            camp.status = "canary_verified".to_string();
            return Some((camp.clone(), Vec::new()));
        }

        // Auto-advance to next bulk wave
        let next_wave = cur_wave + 1;
        camp.current_wave = next_wave;
        camp.status = "wave_running".to_string();
        let new_jobs = dispatch_wave_jobs(camp, jobs, next_wave).unwrap_or_default();
        Some((camp.clone(), new_jobs))
    }

    /// Manually approves & dispatches the next wave (e.g., after operator reviews Canary verification).
    pub fn advance_next_wave(
        &self,
        jobs: &JobQueue,
        campaign_id: &str,
    ) -> Result<(RolloutCampaign, Vec<PackageJob>), String> {
        let mut guard = self.campaigns.lock().unwrap();
        let camp = guard
            .get_mut(campaign_id)
            .ok_or_else(|| format!("campaign not found: {}", campaign_id))?;

        if camp.status == "completed" {
            return Err("campaign is already completed".to_string());
        }
        let cur_wave = camp.current_wave;
        let cur_done = camp
            .targets
            .iter()
            .filter(|t| t.wave_index == cur_wave)
            .all(|t| t.status == "succeeded");
        if !cur_done {
            return Err(format!(
                "current wave {} has not finished succeeding on all hosts (status={})",
                cur_wave, camp.status
            ));
        }
        if cur_wave + 1 >= camp.total_waves {
            camp.status = "completed".to_string();
            return Ok((camp.clone(), Vec::new()));
        }

        let next_wave = cur_wave + 1;
        camp.current_wave = next_wave;
        camp.status = "wave_running".to_string();
        camp.updated_at = unix_now();
        let dispatched = dispatch_wave_jobs(camp, jobs, next_wave)?;
        Ok((camp.clone(), dispatched))
    }

    pub fn set_pause_state(
        &self,
        campaign_id: &str,
        pause: bool,
    ) -> Result<RolloutCampaign, String> {
        let mut guard = self.campaigns.lock().unwrap();
        let camp = guard
            .get_mut(campaign_id)
            .ok_or_else(|| format!("campaign not found: {}", campaign_id))?;
        if pause {
            camp.status = "paused".to_string();
        } else if camp.current_wave == 0 {
            camp.status = "canary_running".to_string();
        } else {
            camp.status = "wave_running".to_string();
        }
        camp.updated_at = unix_now();
        Ok(camp.clone())
    }

    pub fn list(&self) -> Vec<RolloutCampaign> {
        let guard = self.campaigns.lock().unwrap();
        let mut out: Vec<RolloutCampaign> = guard.values().cloned().collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        out
    }

    pub fn get(&self, campaign_id: &str) -> Option<RolloutCampaign> {
        self.campaigns.lock().unwrap().get(campaign_id).cloned()
    }
}

impl Default for RolloutManager {
    fn default() -> Self {
        Self::new()
    }
}

fn dispatch_wave_jobs(
    camp: &mut RolloutCampaign,
    jobs: &JobQueue,
    wave_idx: usize,
) -> Result<Vec<PackageJob>, String> {
    let mut created = Vec::new();
    for t in camp.targets.iter_mut().filter(|t| t.wave_index == wave_idx) {
        if !t.job_id.is_empty() {
            continue;
        }
        let j = jobs.enqueue_ext(
            &t.scan_id,
            &camp.campaign_id,
            wave_idx,
            &t.agent_id,
            &t.hostname,
            "upgrade",
            camp.packages.clone(),
            &camp.restart_policy,
            camp.dry_run,
            false,
            &camp.created_by,
        )?;
        t.job_id = j.job_id.clone();
        t.status = "dispatched".to_string();
        created.push(j);
    }
    Ok(created)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canary_gate_then_bulk_wave_and_autopause() {
        let jobs = JobQueue::new();
        let mgr = RolloutManager::new();

        let hosts = vec![
            ("scan-1".into(), "agt-1".into(), "web01".into()),
            ("scan-2".into(), "agt-2".into(), "web02".into()),
            ("scan-3".into(), "agt-3".into(), "web03".into()),
            ("scan-4".into(), "agt-4".into(), "web04".into()),
        ];

        // Manual Canary gate (`auto_advance = false`), bulk_wave_size = 2
        // -> Wave 0: [web01], Wave 1: [web02, web03], Wave 2: [web04]
        let (camp, wave0_jobs) = mgr
            .create_campaign(
                &jobs,
                "OpenSSL KEV Rollout",
                hosts,
                vec!["openssl".into()],
                "affected-services",
                false,
                false,
                2,
                "ziozzang",
            )
            .unwrap();
        assert_eq!(camp.total_waves, 3);
        assert_eq!(wave0_jobs.len(), 1);
        assert_eq!(wave0_jobs[0].hostname, "web01");

        // Canary succeeds -> pauses at `canary_verified` waiting for operator review!
        let j0 = jobs
            .report_result(&wave0_jobs[0].job_id, "succeeded", 0, "verified ok")
            .unwrap();
        let (camp_after_canary, auto_jobs) = mgr.on_job_reported(&jobs, &j0).unwrap();
        assert_eq!(camp_after_canary.status, "canary_verified");
        assert!(auto_jobs.is_empty());

        // Operator approves advancing to Bulk Wave 1 -> dispatches web02 & web03
        let (camp_w1, wave1_jobs) = mgr.advance_next_wave(&jobs, &camp.campaign_id).unwrap();
        assert_eq!(camp_w1.status, "wave_running");
        assert_eq!(wave1_jobs.len(), 2);

        // Simulate verification failure on web02 -> campaign MUST immediately auto-pause (`paused_on_failure`)!
        let j1_fail = jobs
            .report_result(
                &wave1_jobs[0].job_id,
                "verification_failed",
                1,
                "nginx failed healthcheck",
            )
            .unwrap();
        let (camp_paused, wave2_jobs) = mgr.on_job_reported(&jobs, &j1_fail).unwrap();
        assert_eq!(camp_paused.status, "paused_on_failure");
        assert!(wave2_jobs.is_empty());
    }
}
