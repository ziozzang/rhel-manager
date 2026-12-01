use rhel_agent_exec::*;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPlan {
    key_id: String,
    payload: String,
    signature: Vec<u8>,
}

struct TestKey(Ed25519KeyPair);
impl TestKey {
    fn new() -> Self {
        Self(Ed25519KeyPair::from_seed_unchecked(&[71; 32]).unwrap())
    }
    fn sign(&self, p: &PatchPlan) -> SignedPlan {
        let payload = serde_json::to_string(p).unwrap();
        SignedPlan {
            key_id: "test-key".into(),
            signature: self.0.sign(payload.as_bytes()).as_ref().to_vec(),
            payload,
        }
    }
}
impl PlanVerifier for TestKey {
    fn verify(&self, bytes: &[u8]) -> Result<PatchPlan, String> {
        let env: SignedPlan = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if env.key_id != "test-key" {
            return Err("unknown key".into());
        }
        UnparsedPublicKey::new(&ED25519, self.0.public_key())
            .verify(env.payload.as_bytes(), &env.signature)
            .map_err(|_| "bad signature")?;
        serde_json::from_str(&env.payload).map_err(|e| e.to_string())
    }
}
fn pkg(version: &str) -> Nevra {
    Nevra {
        name: "rhm-exec-probe".into(),
        epoch: 0,
        version: version.into(),
        release: "1".into(),
        arch: "noarch".into(),
    }
}
fn change(kind: Kind, version: &str) -> Change {
    Change {
        kind,
        package: pkg(version),
    }
}
fn plan(id: &str, op: Operation, changes: Vec<Change>) -> PatchPlan {
    PatchPlan {
        plan_id: id.into(),
        expires_at: 4_000_000_000,
        snapshot_id: "fixture".into(),
        action: HostPatchAction {
            host_id: "test-node".into(),
            operation: op,
            dnf_preflight_hash: preflight_hash(&changes),
            changes,
            restart: RestartPolicy::ReportOnly,
            services: vec![],
            dry_run: false,
        },
    }
}
fn install() -> PatchPlan {
    plan(
        "initial",
        Operation::Install(vec![pkg("1")]),
        vec![change(Kind::Install, "1")],
    )
}
fn upgrade(id: &str) -> PatchPlan {
    plan(
        id,
        Operation::Upgrade(vec![pkg("2")]),
        vec![change(Kind::Upgrade, "2"), change(Kind::Upgraded, "1")],
    )
}
fn downgrade() -> PatchPlan {
    plan(
        "down",
        Operation::Downgrade(vec![pkg("1")]),
        vec![change(Kind::Downgrade, "1"), change(Kind::Downgraded, "2")],
    )
}
fn exec(state: &Path, repo: PathBuf, digest: String) -> Executor<TestKey> {
    Executor {
        verifier: TestKey::new(),
        state_dir: state.into(),
        repo,
        repomd_sha256: digest,
        host_id: "test-node".into(),
        snapshot_id: "fixture".into(),
        timeout: Duration::from_secs(45),
        protected_packages: BTreeSet::new(),
    }
}
fn run(e: &Executor<TestKey>, p: &PatchPlan) -> ExecutionReport {
    e.execute(
        Delivery::ImportedBundle,
        &serde_json::to_vec(&e.verifier.sign(p)).unwrap(),
    )
}
fn success(e: &Executor<TestKey>, p: &PatchPlan) -> ExecutionReport {
    let r = run(e, p);
    assert_eq!(r.status, Status::Completed, "{r:#?}");
    assert!(r.transaction_id.is_some());
    r
}
#[test]
fn wrong_recipient_expiration_snapshot_and_malformed_target_fail_before_io() {
    let e = exec(Path::new("/missing"), "/missing".into(), String::new());
    let mut p = install();
    p.action.host_id = "other".into();
    assert_eq!(run(&e, &p).reason, "wrong_host");
    p.action.host_id = e.host_id.clone();
    p.snapshot_id = "other".into();
    assert_eq!(run(&e, &p).reason, "wrong_snapshot");
    p.snapshot_id = e.snapshot_id.clone();
    p.expires_at = 0;
    assert_eq!(run(&e, &p).reason, "expired");
    let mut p = install();
    p.action.services = vec!["*.service".into()];
    assert_eq!(run(&e, &p).reason, "invalid_plan");
    let mut p = install();
    p.action.changes[0].package.name = "--setopt".into();
    assert_eq!(run(&e, &p).reason, "invalid_plan");
}
#[test]
fn signature_transport_and_socket_boundaries() {
    let e = exec(Path::new("/missing"), "/missing".into(), String::new());
    let mut env = e.verifier.sign(&install());
    assert_eq!(
        e.execute(Delivery::PlainHttp, &serde_json::to_vec(&env).unwrap())
            .reason,
        "plaintext_transport"
    );
    env.payload.push(' ');
    let bytes = serde_json::to_vec(&env).unwrap();
    let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
    frame.extend(bytes);
    fn exchange(e: &Executor<TestKey>, frame: &[u8]) -> std::io::Result<Vec<u8>> {
        use std::{
            io::{Read, Write},
            net::Shutdown,
            os::unix::net::UnixStream,
        };
        let (mut client, server) = UnixStream::pair()?;
        client.write_all(frame)?;
        client.shutdown(Shutdown::Write)?;
        socket::serve_connection(e, &server)?;
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out)?;
        Ok(out)
    }
    let out = exchange(&e, &frame).unwrap();
    let r: ExecutionReport = serde_json::from_slice(&out[4..]).unwrap();
    assert_eq!(r.reason, "signature_rejected");
    assert!(r.commands.is_empty());
    for input in [vec![255; 4], vec![0]] {
        assert!(exchange(&e, &input).is_err());
    }
}
#[test]
fn protected_packages_are_checked_in_dependency_rows() {
    let e = exec(Path::new("/missing"), "/missing".into(), String::new());
    for name in ["kernel-core", "rpm", "dnf", "rhel-agent-exec"] {
        let mut p = install();
        let mut row = change(Kind::Remove, "1");
        row.package.name = name.into();
        p.action.changes.push(row);
        assert!(run(&e, &p).reason.starts_with("protected_package"));
    }
}
#[test]
#[ignore = "run as an unprivileged user in an EL container"]
fn insufficient_privilege() {
    let e = exec(Path::new("/missing"), "/missing".into(), String::new());
    let r = run(&e, &install());
    assert_eq!(r.reason, "insufficient_privilege");
    assert!(r.commands.is_empty());
}
#[test]
#[ignore = "mutates only a disposable EL container with a signed fixture repo"]
fn real_dnf() {
    assert!(Path::new("/run/.containerenv").exists() || Path::new("/.dockerenv").exists());
    let state = tempfile::tempdir().unwrap();
    fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let repo = PathBuf::from("/fixture");
    let digest =
        rhel_core::sha256::sha256_hex(&fs::read(repo.join("repodata/repomd.xml")).unwrap());
    let e = exec(state.path(), repo, digest);
    let oracle = |v: &str| {
        assert_eq!(
            fs::read_to_string("/usr/share/rhm-exec-probe/version")
                .unwrap()
                .trim(),
            v
        )
    };
    success(&e, &install());
    oracle("1");
    let mut env = e.verifier.sign(&upgrade("tampered"));
    env.signature[0] ^= 1;
    let r = e.execute(Delivery::LocalSocket, &serde_json::to_vec(&env).unwrap());
    assert_eq!(r.reason, "signature_rejected");
    assert!(r.commands.is_empty());
    oracle("1");
    let mut p = upgrade("mismatch");
    p.action.dnf_preflight_hash = "f".repeat(64);
    let r = run(&e, &p);
    assert_eq!(r.reason, "preflight_mismatch", "{r:#?}");
    assert!(r.transaction_id.is_none());
    oracle("1");
    let mut p = upgrade("different-set");
    p.action.changes.pop();
    p.action.dnf_preflight_hash = preflight_hash(&p.action.changes);
    let r = run(&e, &p);
    assert_eq!(r.added, vec![change(Kind::Upgraded, "1")]);
    oracle("1");
    let mut p = upgrade("preview");
    p.action.dry_run = true;
    assert_eq!(run(&e, &p).status, Status::Previewed);
    oracle("1");
    let r = success(&e, &upgrade("up"));
    oracle("2");
    assert_eq!(r.after, vec![pkg("2")]);
    assert_eq!(run(&e, &upgrade("up")).reason, "replayed_plan");
    let desired = e.verifier.sign(&upgrade("up"));
    let bytes = serde_json::to_vec(&desired).unwrap();
    let replay = e.reconcile(DesiredPlan {
        resource_version: "opaque-v2",
        delivery: Delivery::AuthenticatedTls,
        envelope: &bytes,
    });
    assert_eq!(replay.resource_version, "opaque-v2");
    assert_eq!(replay.execution.transaction_id, r.transaction_id);
    assert_eq!(replay.execution.status, Status::Completed);
    let mut changed = upgrade("up");
    changed.action.restart = RestartPolicy::ApprovalRequired;
    let bytes = serde_json::to_vec(&e.verifier.sign(&changed)).unwrap();
    assert_eq!(
        e.reconcile(DesiredPlan {
            resource_version: "v3",
            delivery: Delivery::AuthenticatedTls,
            envelope: &bytes
        })
        .execution
        .reason,
        "replayed_plan"
    );
    let down = success(&e, &downgrade());
    oracle("1");
    let p = plan(
        "undo",
        Operation::Undo {
            original_plan: "down".into(),
        },
        upgrade("x").action.changes,
    );
    let undo = success(&e, &p);
    oracle("2");
    assert_ne!(undo.transaction_id, down.transaction_id);
    assert_eq!(e.status("undo").unwrap().unwrap().status, Status::Completed);
    let lock = fs::File::open(state.path().join("lock")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let mut p = downgrade();
    p.plan_id = "busy".into();
    assert_eq!(run(&e, &p).reason, "executor_busy");
    drop(lock);
    // The same signed plan cannot make DNF install an unsigned RPM. This
    // deliberately bypasses the importer to exercise DNF's independent check.
    let unsigned_dir = tempfile::tempdir().unwrap();
    fs::set_permissions(unsigned_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let unsigned_repo = PathBuf::from("/fixture-unsigned");
    let digest = rhel_core::sha256::sha256_hex(
        &fs::read(unsigned_repo.join("repodata/repomd.xml")).unwrap(),
    );
    let unsigned = exec(unsigned_dir.path(), unsigned_repo, digest);
    let denied = run(&unsigned, &downgrade());
    assert_eq!(denied.status, Status::NeedsReview, "{denied:#?}");
    assert!(denied.commands.iter().any(|c| c.phase == "apply"
        && c.exit_code != Some(0)
        && format!("{} {}", c.stdout, c.stderr)
            .to_lowercase()
            .contains("gpg")));
    oracle("2");

    let mut interrupted = undo;
    interrupted.status = Status::Applying;
    interrupted.plan_id = Some("lost".into());
    fs::write(
        state.path().join("active"),
        serde_json::to_vec(&interrupted).unwrap(),
    )
    .unwrap();
    assert_eq!(
        e.status("lost").unwrap().unwrap().status,
        Status::NeedsReview
    );
    assert_eq!(run(&e, &p).reason, "previous_transaction_requires_review");
    oracle("2");
}

#[test]
#[ignore = "run after real_dnf in the same disposable EL container"]
fn interrupted_transaction() {
    assert!(Path::new("/run/.containerenv").exists() || Path::new("/.dockerenv").exists());
    let state = tempfile::tempdir().unwrap();
    fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let repo = PathBuf::from("/fixture");
    let digest =
        rhel_core::sha256::sha256_hex(&fs::read(repo.join("repodata/repomd.xml")).unwrap());
    let mut e = exec(state.path(), repo, digest);
    e.timeout = Duration::from_secs(6);
    fs::write(
        "/run/rhm-exec-fixture-delay",
        "hold the fixture RPM scriptlet",
    )
    .unwrap();
    let r = run(&e, &downgrade());
    fs::remove_file("/run/rhm-exec-fixture-delay").unwrap();
    assert!(
        Path::new("/run/rhm-exec-fixture-entered").exists(),
        "{r:#?}"
    );
    assert_eq!(r.status, Status::NeedsReview, "{r:#?}");
    assert!(r
        .commands
        .iter()
        .any(|c| c.phase == "apply" && !c.timed_out && c.exit_code == Some(0)));
    assert!(r.transaction_id.is_some_and(|id| id > 0), "{r:#?}");
    assert_eq!(
        fs::read_to_string("/usr/share/rhm-exec-probe/version")
            .unwrap()
            .trim(),
        "1"
    );
    assert_eq!(
        e.status("down").unwrap().unwrap().status,
        Status::NeedsReview
    );
    assert_eq!(
        run(&e, &install()).reason,
        "previous_transaction_requires_review"
    );
}
