//! Host-side entry point for signed patch plans. The collector holds no signing key.
#![forbid(unsafe_code)]

mod dnf;
mod executor;
mod plan;
mod process;
mod reconcile;
pub use reconcile::*;
pub mod socket;
pub mod system;
pub use executor::*;
pub use plan::*;

use rhel_core::model::{HostScan, PackageJob, PatchVerificationReport};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ExecutionConfig {
    /// Legacy configuration, ignored for unsigned jobs.
    pub simulate_root: bool,
    /// Path to `/var/lib/rpm/rpmdb.sqlite` on real RHEL 9/10 hosts.
    pub rpmdb_path: Option<PathBuf>,
    /// Root of procfs (`/proc` on Linux; customizable for unit tests).
    pub proc_root: PathBuf,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            simulate_root: false,
            rpmdb_path: Some(PathBuf::from("/var/lib/rpm/rpmdb.sqlite")),
            proc_root: PathBuf::from("/proc"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    /// `"succeeded"` | `"failed"` | `"verification_failed"` | `"blocked"`
    pub status: String,
    pub exit_code: i32,
    pub log: String,
    pub verification: PatchVerificationReport,
    pub updated_scan: Option<HostScan>,
    pub pending_services: Vec<String>,
}

pub fn execute_patch_job(
    job: &PackageJob,
    _bundle_tar_gz: Option<&[u8]>,
    _baseline_scan: Option<&HostScan>,
    _cfg: &ExecutionConfig,
) -> ExecutionOutcome {
    // Preserve the rejection contract for queue entries retired in PR #7.
    let (reason, status, code) = match job.action.as_str() {
        "patch-external" | "deep-search" => ("unsupported job action", "failed", 2),
        _ => ("unsigned_plan", "blocked", 13),
    };
    ExecutionOutcome {
        status: status.into(),
        exit_code: code,
        log: reason.into(),
        verification: PatchVerificationReport {
            summary: reason.into(),
            post_vuln_count: -1,
            ..Default::default()
        },
        updated_scan: None,
        pending_services: Vec::new(),
    }
}
