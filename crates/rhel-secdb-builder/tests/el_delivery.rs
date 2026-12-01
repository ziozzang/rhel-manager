//! Run in an isolated EL container with the signed fixture repository mounted at /fixture.
use anyhow::{ensure, Context, Result};
use ctl::Store;
use rhel_control::{control as ctl, rollout::Policy};
use rhel_crypto as crypto;
use rhel_crypto::Document;
use rhel_secdb_core::{db, vendor};
use rhel_trust_store::LocalPolicy;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct TestSigner(crypto::SigningKey, crypto::SignedPolicy);
impl ctl::Signer for TestSigner {
    fn sign(&self, p: &ctl::PatchPlan) -> ctl::Result<Vec<u8>> {
        let plan: crypto::PatchPlan = serde_json::from_value(serde_json::to_value(p)?)?;
        let signed = plan
            .sign(&self.0, self.1.clone())
            .map_err(|_| ctl::Error::Signing)?;
        crypto::encode(&signed).map_err(|_| ctl::Error::Signing)
    }
}
fn fresh() -> Result<crypto::SigningKey> {
    let mut key = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    Ok(crypto::SigningKey::from_bytes(&key))
}
fn pkg(version: &str) -> ctl::Nevra {
    ctl::Nevra {
        name: "rhm-exec-probe".into(),
        version: version.into(),
        epoch: 0,
        arch: "noarch".into(),
        release: "1".into(),
    }
}
fn transitions(new: ctl::ChangeKind, old: ctl::ChangeKind) -> BTreeSet<ctl::PkgTransition> {
    [
        ctl::PkgTransition {
            kind: new,
            package: pkg("2"),
        },
        ctl::PkgTransition {
            kind: old,
            package: pkg("1"),
        },
    ]
    .into()
}
#[test]
#[ignore = "needs isolated EL with the signed fixture v1 installed and /fixture and RHM_SCANNER"]
fn enrolled_host_previews_only_the_assessed_signed_upgrade() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let ms = i64::try_from(now)? * 1000;
    let valid = crypto::Validity {
        created_at: now - 1,
        expires_at: now + 1800,
    };
    let root = fresh()?;
    let plan_key = fresh()?;
    let data_key = fresh()?;
    let policy = crypto::KeyPolicy {
        generation: 1,
        validity: valid,
        active: [
            (crypto::key_id(&plan_key), crypto::Role::Plan),
            (crypto::key_id(&data_key), crypto::Role::Bundle),
        ]
        .into(),
        revoked: Default::default(),
    }
    .sign(&root)?;
    let root_hex: String = serde_json::from_value(serde_json::to_value(crypto::key_id(&root))?)?;
    fs::write(dir.path().join("root.pub"), root_hex)?;
    fs::write(dir.path().join("policy.json"), crypto::encode(&policy)?)?;
    let trust = || LocalPolicy::open(dir.path());
    let admin = "admin@example.invalid";
    let reviewer = "review@example.invalid";
    let host = "fixture-node";
    let mut control =
        ctl::SqliteStore::open(dir.path().join("control.db"), admin, ms)?.with_plan_trust(trust()?);
    control.grant(admin, reviewer, ctl::Role::Approver, ms)?;
    control.register_group(admin, "lab", admin, ctl::Window::ALWAYS, ms)?;
    let invitation =
        control.register_host(admin, host, "lab", ctl::Window::ALWAYS, ms + 60000, ms)?;
    let credential = control.enroll(invitation.expose(), ms)?;
    ensure!(control.enroll(invitation.expose(), ms).is_err());
    let dbpath = [
        "/var/lib/rpm/rpmdb.sqlite",
        "/usr/lib/sysimage/rpm/rpmdb.sqlite",
        "/var/lib/rpm/Packages",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .context("no live rpmdb")?;
    let snapshot = Command::new(std::env::var_os("RHM_SCANNER").context("RHM_SCANNER")?)
        .args(["inventory", "host", "--rpmdb", dbpath])
        .output()?;
    ensure!(
        snapshot.status.success(),
        "scanner: {}",
        String::from_utf8_lossy(&snapshot.stderr)
    );
    let inv: Value = serde_json::from_slice(&snapshot.stdout)?;
    let p = inv["rpm"]["packages"]
        .as_array()
        .context("inventory")?
        .iter()
        .find(|p| p["name"] == "rhm-exec-probe")
        .context("setup RPM missing")?;
    ensure!(p["version"] == "1" && p["arch"] == "noarch");
    let installed = format!(
        "{}-{}-{}.{}",
        p["name"].as_str().unwrap(),
        p["version"].as_str().unwrap(),
        p["release"].as_str().unwrap(),
        p["arch"].as_str().unwrap()
    );
    let inventory_digest = control.inventory(credential.expose(), &snapshot.stdout, ms)?;
    let cpe = "cpe:/o:example:el:fixture";
    let issue = "CVE-2099-10001";
    let header = json!({"schema_version":1,"schema":"rhel-manager/source-revisions/v1","publisher":"CSAF","collected_us":ms*1000,"count":1});
    let product = json!({"package":"rhm-exec-probe","cpe":cpe,"module_stream":"","arch":"noarch","status":"fixed","fixed_nevra":"rhm-exec-probe-0:2-1.noarch","action":"vendor_fix","erratum":"fixture"});
    let row = json!({"source":"CSAF","publisher":"CSAF","advisory":"fixture","modified_us":ms*1000,"withdrawn":false,"raw":"synthetic signed test advisory","facts":[{"vulnerabilities":[issue,"CVE-2099-10002"],"products":[product],"ranges":[],"metrics":[]}]});
    let raw = format!("{header}\n{row}\n");
    let path = dir.path().join("source.jsonl");
    fs::write(&path, &raw)?;
    let sign_data = |data: &str, sequence_number| -> Result<Vec<u8>> {
        Ok(crypto::encode(
            &crypto::BundleManifest {
                snapshot_id: "source-revisions-CSAF".into(),
                sequence_number,
                validity: valid,
                blobs: [(crypto::sha256(data.as_bytes()), data.len() as u64)].into(),
            }
            .sign(&data_key, policy.clone())?,
        )?)
    };
    let signed = sign_data(&raw, 1)?;
    let mut db = db::open_in_memory()?;
    let ingest = |db: &mut rusqlite::Connection, wire: &[u8]| {
        rhel_secdb_builder::import::revisions(db, &path, wire, &trust()?)
    };
    ensure!(ingest(&mut db, &signed)? == 1);
    ensure!(ingest(&mut db, &signed).is_err());
    let get = |id: &str| vendor::assess(&db, &installed, id, cpe, "");
    let finding = get(issue)?;
    ensure!(
        finding.verdict.to_string() == "VULNERABLE"
            && get("CVE-2099-10002")?.verdict.to_string() == "VULNERABLE"
    );
    ensure!(finding.compared_fix.as_deref() == Some("rhm-exec-probe-0:2-1.noarch"));
    let changes = transitions(ctl::ChangeKind::Upgrade, ctl::ChangeKind::Upgraded);
    let expected = ctl::preflight_hash(&changes);
    let target = ctl::Target {
        inventory_digest,
        action: ctl::HostPatchAction {
            host_id: host.into(),
            dnf_preflight_hash: expected.clone(),
            operation: ctl::RpmOperation::Upgrade([pkg("2")].into()),
            changes,
            restart: ctl::RestartPolicy::ReportOnly,
            services: Default::default(),
            dry_run: true,
        },
        undo_changes: transitions(ctl::ChangeKind::Downgraded, ctl::ChangeKind::Downgrade),
    };
    let campaign = "fixture";
    control.create_plan(
        admin,
        ctl::Draft {
            campaign,
            snapshot_id: "fixture",
            targets: vec![target],
            policy: Policy {
                max_per_group: 1,
                failure_percent: 25,
                bake_ms: 0,
                timeout_ms: 300000,
                manual_rings: false,
                two_person: true,
            },
            expires_ms: ms + 600000,
        },
        ms,
    )?;
    control.approve(reviewer, campaign, ms)?;
    control.sign(admin, campaign, &TestSigner(plan_key, policy.clone()), ms)?;
    let job = control.poll(credential.expose(), ms)?.context("no job")?;
    control.acknowledge(credential.expose(), &job.plan_id, job.kind, ms)?;
    let repo = Path::new("/verified-repo");
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(dir.path().join("exec"))?;
    let exec = rhel_agent_exec::Executor {
        verifier: rhel_agent_exec::LocalPlanVerifier {
            policy: trust()?,
            host: host.into(),
            snapshot: "fixture".into(),
        },
        host_id: host.into(),
        snapshot_id: "fixture".into(),
        repo: repo.into(),
        repomd_sha256: rhel_core::sha256::sha256_hex(&fs::read(repo.join("repodata/repomd.xml"))?),
        state_dir: dir.path().join("exec"),
        timeout: Duration::from_secs(120),
        protected_packages: Default::default(),
    };
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    let (mut client, server) = UnixStream::pair()?;
    let report: rhel_agent_exec::ExecutionReport = std::thread::scope(|scope| -> Result<_> {
        let worker = scope.spawn(|| rhel_agent_exec::socket::serve_connection(&exec, &server));
        client.write_all(&u32::try_from(job.envelope.len())?.to_be_bytes())?;
        client.write_all(&job.envelope)?;
        let mut len = [0; 4];
        client.read_exact(&mut len)?;
        let mut bytes = vec![0; u32::from_be_bytes(len) as usize];
        client.read_exact(&mut bytes)?;
        worker.join().unwrap()?;
        Ok(serde_json::from_slice(&bytes)?)
    })?;
    ensure!(
        report.status == rhel_agent_exec::Status::Previewed,
        "{report:?}"
    );
    ensure!(report.observed_hash.as_ref() == Some(&expected) && report.transaction_id.is_none());
    ensure!(fs::read_to_string("/usr/share/rhm-exec-probe/version")?.trim() == "1");
    let outcome = ctl::Outcome {
        verified: true,
        units_healthy: true,
        dnf_history_id: None,
        exit_code: 0,
    };
    for _ in 0..2 {
        control.report(credential.expose(), &job.plan_id, job.kind, &outcome, ms)?;
    }
    eprintln!("enrolled {host}, scanned {} packages, {issue} {}, signed DNF preview {expected}, fixture v1 retained", inv["rpm"]["packages"].as_array().unwrap().len(), finding.verdict);
    Ok(())
}
