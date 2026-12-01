pub use crate::process::CommandResult;
use crate::{
    dnf::{read_json, Dnf},
    plan::*,
    process::run,
    system,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Local provisioning only. The importer binds snapshot_id to an immutable
/// directory and the SHA-256 of its repomd.xml after verifying the manifest.
pub struct Executor<V> {
    pub verifier: V,
    pub host_id: String,
    pub snapshot_id: String,
    pub repo: PathBuf,
    pub repomd_sha256: String,
    pub state_dir: PathBuf,
    pub timeout: Duration,
    pub protected_packages: BTreeSet<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Rejected,
    Preflight,
    Previewed,
    Applying,
    Verifying,
    Restarting,
    Completed,
    NeedsReview,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub plan_id: Option<String>,
    #[serde(default)]
    pub envelope_sha256: Option<String>,
    pub host_id: String,
    pub snapshot_id: String,
    pub status: Status,
    pub reason: String,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub transaction_id: Option<u64>,
    pub observed_hash: Option<String>,
    pub added: Vec<Change>,
    pub missing: Vec<Change>,
    pub before: Vec<Nevra>,
    pub after: Vec<Nevra>,
    pub commands: Vec<CommandResult>,
    pub pending_services: Vec<String>,
    pub restarted_services: Vec<String>,
    pub reboot_required: bool,
    pub service_scan_partial: bool,
}
impl ExecutionReport {
    fn compare(&mut self, action: &HostPatchAction, actual: &[Change]) -> bool {
        let signed: BTreeSet<_> = action.changes.iter().cloned().collect();
        let observed: BTreeSet<_> = actual.iter().cloned().collect();
        self.added = observed.difference(&signed).cloned().collect();
        self.missing = signed.difference(&observed).cloned().collect();
        let hash = preflight_hash(actual);
        let matches =
            hash == action.dnf_preflight_hash && actual.len() == signed.len() && signed == observed;
        self.observed_hash = Some(hash);
        matches
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn invalid(s: &str) -> io::Error {
    io::Error::other(s)
}
fn store(dir: &Path, name: &str, value: &ExecutionReport) -> io::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, value)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(name))?;
    File::open(dir)?.sync_all()
}
fn try_lock(file: &File) -> io::Result<bool> {
    use rustix::fs::{flock, FlockOperation};
    match flock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn trusted_dir(path: &Path, private: bool) -> io::Result<()> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err(invalid("untrusted_directory_path"));
    }
    for p in path.ancestors() {
        let meta = p.metadata()?;
        let mode = meta.mode();
        if !meta.is_dir()
            || meta.uid() != 0
            || (mode & 0o022 != 0 && (p == path || mode & 0o1000 == 0))
            || (p == path && private && mode & 0o077 != 0)
        {
            return Err(invalid("untrusted_directory_permissions"));
        }
    }
    Ok(())
}
impl<V: PlanVerifier> Executor<V> {
    fn authenticate(&self, delivery: Delivery, e: &[u8]) -> Result<PatchPlan, String> {
        if delivery == Delivery::PlainHttp {
            return Err("plaintext_transport".into());
        }
        if e.is_empty() || e.len() > MAX_FRAME {
            return Err("invalid_envelope".into());
        }
        let p = self.verifier.verify(e).map_err(|_| "signature_rejected")?;
        if p.action.host_id != self.host_id {
            return Err("wrong_host".into());
        }
        if p.snapshot_id != self.snapshot_id {
            return Err("wrong_snapshot".into());
        }
        if now() >= p.expires_at {
            return Err("expired".into());
        }
        p.validate(&self.protected_packages)?;
        Ok(p)
    }

    /// A durable Applying/Verifying/Restarting record without a running lock
    /// holder means interruption. Never infer completion from elapsed time.
    pub fn status(&self, id_value: &str) -> io::Result<Option<ExecutionReport>> {
        if !id(id_value) {
            return Err(invalid("invalid_plan_id"));
        }
        trusted_dir(&self.state_dir, true)?;
        let lock = self.lock_file()?;
        let idle = try_lock(&lock)?;
        match read_json(&self.state_dir.join(format!("result-{id_value}"))) {
            Ok(r) => return Ok(Some(r)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let mut r: ExecutionReport = match read_json(&self.state_dir.join("active")) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if r.plan_id.as_deref() != Some(id_value) {
            return Ok(None);
        }
        if idle {
            if r.status == Status::Preflight {
                r.reason = "interrupted_before_apply".into();
                r.status = Status::Rejected;
            } else {
                r.reason = format!("interrupted_during_{:?}", r.status);
                r.status = Status::NeedsReview;
            }
        }
        Ok(Some(r))
    }
    fn lock_file(&self) -> io::Result<File> {
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.state_dir.join("lock"))
    }
    pub fn execute(&self, delivery: Delivery, envelope: &[u8]) -> ExecutionReport {
        let mut r = ExecutionReport {
            plan_id: None,
            envelope_sha256: None,
            host_id: self.host_id.clone(),
            snapshot_id: self.snapshot_id.clone(),
            status: Status::Rejected,
            reason: String::new(),
            started_at: now(),
            finished_at: None,
            transaction_id: None,
            observed_hash: None,
            added: vec![],
            missing: vec![],
            before: vec![],
            after: vec![],
            commands: vec![],
            pending_services: vec![],
            restarted_services: vec![],
            reboot_required: false,
            service_scan_partial: false,
        };
        if let Err(e) = self.execute_inner(delivery, envelope, &mut r) {
            r.reason = e.to_string();
            if matches!(
                r.status,
                Status::Applying | Status::Verifying | Status::Restarting | Status::Completed
            ) {
                r.status = Status::NeedsReview;
            }
        }
        r.finished_at.get_or_insert_with(now);
        r
    }
    fn execute_inner(
        &self,
        delivery: Delivery,
        e: &[u8],
        r: &mut ExecutionReport,
    ) -> io::Result<()> {
        let p = self.authenticate(delivery, e).map_err(io::Error::other)?;
        r.plan_id = Some(p.plan_id.clone());
        r.envelope_sha256 = Some(rhel_core::sha256::sha256_hex(e));
        if !system::is_effective_root() {
            return Err(invalid("insufficient_privilege"));
        }
        trusted_dir(&self.state_dir, true)?;
        let lock = self.lock_file()?;
        if !try_lock(&lock)? {
            return Err(invalid("executor_busy"));
        }
        let result = format!("result-{}", p.plan_id);
        if self.state_dir.join(&result).try_exists()? {
            return Err(invalid("replayed_plan"));
        }
        if self.state_dir.join("active").try_exists()? {
            let active: ExecutionReport = read_json(&self.state_dir.join("active"))?;
            let previous = active
                .plan_id
                .filter(|v| id(v))
                .ok_or_else(|| invalid("invalid_active_record"))?;
            // Recover the crash window between publishing the final report and
            // unlinking the active marker. An interrupted preview made no changes.
            let finalized = match read_json::<ExecutionReport>(
                &self.state_dir.join(format!("result-{previous}")),
            ) {
                Ok(report) => {
                    report.plan_id.as_ref() == Some(&previous) && report.status == Status::Completed
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => false,
                Err(err) => return Err(err),
            };
            if active.status != Status::Preflight && !finalized {
                return Err(invalid("previous_transaction_requires_review"));
            }
        }
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| invalid("invalid_timeout"))?;
        r.status = Status::Preflight;
        store(&self.state_dir, "active", r)?;
        let result_run = self.transaction(&p, e, delivery, deadline, r);
        if let Err(err) = result_run {
            r.reason = err.to_string();
            if matches!(
                r.status,
                Status::Applying | Status::Verifying | Status::Restarting
            ) {
                r.status = Status::NeedsReview;
            } else {
                r.status = Status::Rejected;
            }
        }
        r.finished_at = Some(now());
        store(&self.state_dir, &result, r)?;
        // An uncertain package transaction blocks later work pending reconciliation.
        if r.status != Status::NeedsReview && self.state_dir.join("active").try_exists()? {
            fs::remove_file(self.state_dir.join("active"))?;
            File::open(&self.state_dir)?.sync_all()?;
        }
        Ok(())
    }

    fn transaction(
        &self,
        p: &PatchPlan,
        e: &[u8],
        delivery: Delivery,
        deadline: Instant,
        r: &mut ExecutionReport,
    ) -> io::Result<()> {
        trusted_dir(&self.repo, false)?;
        system::check_package_managers()?;
        let a = &p.action;
        let undo = if let Operation::Undo { original_plan } = &a.operation {
            let log: ExecutionReport =
                read_json(&self.state_dir.join(format!("result-{original_plan}")))?;
            if log.status != Status::Completed
                || log.host_id != self.host_id
                || log.snapshot_id != p.snapshot_id
                || log.plan_id.as_ref() != Some(original_plan)
            {
                return Err(invalid("unverified_undo_source"));
            }
            Some(
                log.transaction_id
                    .ok_or_else(|| invalid("missing_history_id"))?,
            )
        } else {
            None
        };
        let dnf = Dnf::new(
            &self.state_dir,
            &self.repo,
            &self.repomd_sha256,
            a,
            p.expires_at,
            undo,
        )?;
        dnf.call("before", deadline, &mut r.commands)?;
        r.before = dnf.read("before")?;
        dnf.call("preview", deadline, &mut r.commands)?;
        let actual = dnf.rows()?;
        if !r.compare(a, &actual) {
            return Err(invalid("preflight_mismatch"));
        }
        if a.dry_run {
            r.status = Status::Previewed;
            return Ok(());
        }
        if self.authenticate(delivery, e).map_err(io::Error::other)? != *p {
            return Err(invalid("verified_plan_changed"));
        }
        system::check_package_managers()?;
        r.status = Status::Applying;
        store(&self.state_dir, "active", r)?;
        if let Err(err) = dnf.call("apply", deadline, &mut r.commands) {
            // The guard can positively identify these refusals before it hands
            // control to DNF's mutating path. Other failures remain uncertain.
            if let Ok(reason) = dnf.read::<String>("guard-failure") {
                let rows: Vec<Change> = dnf.read("apply-rows")?;
                r.compare(a, &rows);
                r.status = Status::Rejected;
                return Err(io::Error::other(reason));
            }
            return Err(err);
        }
        r.transaction_id = Some(dnf.read("history-id")?);
        r.status = Status::Verifying;
        store(&self.state_dir, "active", r)?;
        dnf.call("after", deadline, &mut r.commands)?;
        r.after = dnf.read("after")?;
        let mut expected: BTreeSet<_> = r.before.iter().cloned().collect();
        for c in actual.iter().filter(|c| !c.kind.present()) {
            expected.remove(&c.package);
        }
        for c in actual.iter().filter(|c| c.kind.present()) {
            expected.insert(c.package.clone());
        }
        if expected != r.after.iter().cloned().collect() {
            return Err(invalid("rpmdb_mismatch"));
        }
        r.reboot_required = actual.iter().any(|c| {
            matches!(c.package.name.as_str(), "glibc" | "systemd" | "kernel")
                || c.package.name.starts_with("kernel-")
        });
        r.status = Status::Restarting;
        store(&self.state_dir, "active", r)?;
        self.services(a, deadline, r)?;
        r.status = Status::Completed;
        Ok(())
    }
    fn services(
        &self,
        a: &HostPatchAction,
        deadline: Instant,
        r: &mut ExecutionReport,
    ) -> io::Result<()> {
        let (affected, partial) = system::affected_services(deadline)?;
        r.service_scan_partial = partial;
        r.pending_services = affected.into_iter().collect();
        for name in r.pending_services.clone() {
            if !system::restart_allowed(&name, a) {
                continue;
            }
            for action in ["restart", "is-active"] {
                let result = run(
                    Command::new("/usr/bin/systemctl").args([action, "--", &name]),
                    action,
                    deadline,
                )?;
                let ok = result.exit_code == Some(0) && !result.timed_out;
                result.record(&mut r.commands);
                if !ok {
                    return Err(invalid("service_verification_failed"));
                }
            }
            r.restarted_services.push(name.clone());
            r.pending_services.retain(|n| n != &name);
            store(&self.state_dir, "active", r)?;
        }
        Ok(())
    }
}
