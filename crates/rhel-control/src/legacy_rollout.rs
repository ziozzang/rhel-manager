//! DTOs and disabled unsigned campaign methods kept for existing server callers.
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

#[derive(Default)]
pub struct RolloutManager;

impl RolloutManager {
    pub fn new() -> Self {
        Self
    }
    #[allow(clippy::too_many_arguments)]
    pub fn create_campaign(
        &self,
        _jobs: &JobQueue,
        _name: &str,
        _hosts: Vec<(String, String, String)>,
        _packages: Vec<String>,
        _restart_policy: &str,
        _dry_run: bool,
        _auto_advance: bool,
        _bulk_wave_size: usize,
        _created_by: &str,
    ) -> Result<(RolloutCampaign, Vec<PackageJob>), String> {
        Err("unsigned campaigns are disabled; submit an approved host-bound plan".into())
    }
    pub fn on_job_reported(
        &self,
        _jobs: &JobQueue,
        _job: &PackageJob,
    ) -> Result<Option<(RolloutCampaign, Vec<PackageJob>)>, String> {
        Err("unsigned dispatch disabled; migrate the server adapter".into())
    }
    pub fn advance_next_wave(
        &self,
        _jobs: &JobQueue,
        _campaign_id: &str,
    ) -> Result<(RolloutCampaign, Vec<PackageJob>), String> {
        Err("unsigned campaign not found".into())
    }
    pub fn set_pause_state(
        &self,
        _campaign_id: &str,
        _pause: bool,
    ) -> Result<RolloutCampaign, String> {
        Err("unsigned campaign not found".into())
    }
    pub fn list(&self) -> Result<Vec<RolloutCampaign>, String> {
        Err("unsigned dispatch disabled; migrate the server adapter".into())
    }
    pub fn get(&self, _campaign_id: &str) -> Result<Option<RolloutCampaign>, String> {
        Err("unsigned dispatch disabled; migrate the server adapter".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_campaign_cannot_dispatch_unsigned_packages() {
        let jobs = JobQueue::new();
        let result = RolloutManager::new().create_campaign(
            &jobs,
            "legacy",
            vec![("scan".into(), "agent".into(), "host".into())],
            vec!["rpm".into()],
            "affected-services",
            false,
            false,
            1,
            "operator",
        );
        assert!(result.is_err());
        assert!(jobs.list().is_err());
    }
}
