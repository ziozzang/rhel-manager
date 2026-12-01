//! Compatibility surface for the original HTTP handlers. An unsigned request
//! cannot be converted into an executable host job.
use rhel_core::model::{PackageJob, PatchVerificationReport};

#[derive(Default)]
pub struct JobQueue;

impl JobQueue {
    pub fn new() -> Self {
        Self
    }
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        _agent_id: &str,
        _hostname: &str,
        _action: &str,
        _packages: Vec<String>,
        _dry_run: bool,
        _force: bool,
        _created_by: &str,
    ) -> Result<PackageJob, String> {
        Err("unsigned jobs are disabled; submit an approved host-bound plan".into())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_ext(
        &self,
        _scan_id: &str,
        _campaign_id: &str,
        _wave_index: usize,
        _agent_id: &str,
        _hostname: &str,
        _action: &str,
        _packages: Vec<String>,
        _restart_policy: &str,
        _dry_run: bool,
        _force: bool,
        _created_by: &str,
    ) -> Result<PackageJob, String> {
        Err("unsigned jobs are disabled; submit an approved host-bound plan".into())
    }
    pub fn poll_next(&self, _agent_id: &str) -> Result<Option<PackageJob>, String> {
        Err("unsigned dispatch disabled; migrate the server adapter".into())
    }
    pub fn get(&self, _job_id: &str) -> Result<Option<PackageJob>, String> {
        Err("unsigned dispatch disabled; migrate the server adapter".into())
    }
    pub fn report_result(
        &self,
        _job_id: &str,
        _status: &str,
        _exit_code: i32,
        _result_log: &str,
    ) -> Result<PackageJob, String> {
        Err("unsigned job not found".into())
    }
    pub fn report_result_ext(
        &self,
        _job_id: &str,
        _status: &str,
        _exit_code: i32,
        _result_log: &str,
        _verification: Option<PatchVerificationReport>,
    ) -> Result<PackageJob, String> {
        Err("unsigned job not found".into())
    }
    pub fn list(&self) -> Result<Vec<PackageJob>, String> {
        Err("unsigned dispatch disabled; migrate the server adapter".into())
    }
}
