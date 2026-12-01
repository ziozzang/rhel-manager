use rhel_control::{control::*, rollout::Policy};
use rusqlite::Connection;
use std::{
    collections::BTreeSet,
    sync::{Arc, Barrier},
};
const ROOT: &str = "admin@example.org";
const OP: &str = "op@example.org";
const APPROVER: &str = "approver@example.org";
const VIEW: &str = "view@example.org";
const C: &str = "security-release";
const START: i64 = 1000;
const EXP: i64 = 1000000;

use ed25519_dalek::{Signer as _, SigningKey};
use serde::Serialize;
const LOCAL_POLICY: &str = r#"{"test":"independent trust checkpoint"}"#;
struct Trust;
impl PlanTrust for Trust {
    fn authorize(&self, policy: &str, key: &[u8; 32], _now: u64) -> Result<()> {
        if policy == LOCAL_POLICY
            && key == SigningKey::from_bytes(&[2; 32]).verifying_key().as_bytes()
        {
            Ok(())
        } else {
            Err(Error::Signing)
        }
    }
}
struct TestSigner;
impl Signer for TestSigner {
    fn sign(&self, plan: &PatchPlan) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Wire<'a> {
            schema_version: u8,
            policy: &'a serde_json::value::RawValue,
            key_id: String,
            payload: &'a PatchPlan,
            signature: String,
        }
        let key = SigningKey::from_bytes(&[2; 32]);
        let key_id = hex::encode(key.verifying_key().as_bytes());
        let policy = serde_json::from_str(LOCAL_POLICY)?;
        let msg = serde_json::to_vec(&("rhel-manager/patch-plan/v1", &key_id, policy, plan))?;
        Ok(serde_json::to_vec(&Wire {
            schema_version: 1,
            policy,
            key_id,
            payload: plan,
            signature: hex::encode(key.sign(&msg).to_bytes()),
        })?)
    }
}
fn delivered(job: &Job, now: i64) -> PatchPlan {
    let wire: serde_json::Value = serde_json::from_slice(&job.envelope).unwrap();
    let plan: PatchPlan = serde_json::from_value(wire["payload"].clone()).unwrap();
    verify_envelope(&Trust, &job.envelope, &plan, (now / 1000) as u64).unwrap();
    plan
}
struct FailOnSecond;
impl Signer for FailOnSecond {
    fn sign(&self, p: &PatchPlan) -> Result<Vec<u8>> {
        if p.plan_id.ends_with("-1") {
            Err(Error::Signing)
        } else {
            TestSigner.sign(p)
        }
    }
}
fn policy() -> Policy {
    Policy {
        max_per_group: 2,
        failure_percent: 25,
        bake_ms: 5,
        timeout_ms: 10000,
        manual_rings: false,
        two_person: true,
    }
}
fn host(i: usize) -> String {
    format!("node-{i:04}")
}
fn setup(db: Connection, n: usize) -> (SqliteStore, Vec<Secret>, Vec<Target>) {
    let mut s = SqliteStore::from_connection(db, ROOT, 0)
        .unwrap()
        .with_plan_trust(Trust);
    for (user, role) in [
        (OP, Role::Operator),
        (APPROVER, Role::Approver),
        (VIEW, Role::Viewer),
    ] {
        s.grant(ROOT, user, role, 0).unwrap();
    }
    let mut keys = vec![];
    let mut targets = vec![];
    for i in 0..n {
        let group = format!("group-{}", i % 50);
        let h = host(i);
        if i < 50 {
            s.register_group(ROOT, &group, OP, Window::ALWAYS, 0)
                .unwrap();
        }
        let token = s
            .register_host(ROOT, &h, &group, Window::ALWAYS, 100, 0)
            .unwrap();
        let key = s.enroll(token.expose(), 1).unwrap();
        let inventory_digest = s.inventory(key.expose(), b"observed inventory", 2).unwrap();
        let pkg = Nevra {
            name: "openssl-libs".into(),
            epoch: 1,
            version: "3.2".into(),
            release: "1.el9".into(),
            arch: "x86_64".into(),
        };
        let old = Nevra {
            release: "0.el9".into(),
            ..pkg.clone()
        };
        let changes = BTreeSet::from([
            PkgTransition {
                kind: ChangeKind::Upgrade,
                package: pkg.clone(),
            },
            PkgTransition {
                kind: ChangeKind::Upgraded,
                package: old.clone(),
            },
        ]);
        let undo_changes = BTreeSet::from([
            PkgTransition {
                kind: ChangeKind::Downgrade,
                package: old,
            },
            PkgTransition {
                kind: ChangeKind::Downgraded,
                package: pkg.clone(),
            },
        ]);
        targets.push(Target {
            inventory_digest,
            action: HostPatchAction {
                host_id: h,
                dnf_preflight_hash: preflight_hash(&changes),
                operation: RpmOperation::Upgrade([pkg].into()),
                changes,
                restart: RestartPolicy::ReportOnly,
                services: BTreeSet::new(),
                dry_run: false,
            },
            undo_changes,
        });
        keys.push(key);
    }
    (s, keys, targets)
}
fn draft(targets: Vec<Target>, p: Policy) -> Draft<'static> {
    Draft {
        campaign: C,
        snapshot_id: "snapshot-42",
        targets,
        policy: p,
        expires_ms: EXP,
    }
}
fn activate(s: &mut SqliteStore, t: Vec<Target>, p: Policy) {
    s.create_plan(OP, draft(t, p), START).unwrap();
    s.approve(APPROVER, C, START).unwrap();
    s.sign(OP, C, &TestSigner, START).unwrap();
}
fn outcome(ok: bool) -> Outcome {
    Outcome {
        verified: ok,
        units_healthy: ok,
        dnf_history_id: Some(12),
        exit_code: if ok { 0 } else { 1 },
    }
}
fn run(s: &mut SqliteStore, key: &Secret, ok: bool, now: i64) -> Job {
    let job = s.poll(key.expose(), now).unwrap().unwrap();
    let p: PatchPlan = delivered(&job, now);
    assert_eq!(p.plan_id, job.plan_id);
    assert_eq!(
        p.action.dnf_preflight_hash,
        if job.kind == Kind::Apply {
            "9f8fe047b5b7a5cc22fbe0aa990def1dd67c2e32614ad486e1aa56182c919de2"
        } else {
            "7c6d12ef17e50cbad0c279b50b94452dfb7b3896ec82d856b5064142c95f8a63"
        }
    );
    if job.kind == Kind::Apply {
        s.progress(key.expose(), &job.plan_id, 35, now).unwrap();
    }
    s.report(key.expose(), &job.plan_id, job.kind, &outcome(ok), now)
        .unwrap();
    job
}
#[test]
fn two_thousand_agents_trip_and_require_fresh_approval_after_compensation() {
    let (mut s, keys, t) = setup(Connection::open_in_memory().unwrap(), 2000);
    activate(&mut s, t, policy());
    let mut now = START;
    assert!(s.poll(keys[1].expose(), now).unwrap().is_none());
    run(&mut s, &keys[0], true, now);
    s.tick(OP, C, now).unwrap();
    now += 5;
    s.tick(OP, C, now).unwrap();
    for (i, key) in keys.iter().enumerate().take(4).skip(1) {
        run(&mut s, key, i != 3, now);
    }
    assert_eq!(s.campaign_status(VIEW, C).unwrap(), ("tripped".into(), 1));
    assert!(s.poll(keys[4].expose(), now).unwrap().is_none());
    assert!(s.operate(OP, C, OperatorEvent::Resume, now).is_err());
    assert_eq!(s.host_state(VIEW, C, &host(3)).unwrap().undo, "unknown");
    assert!(s.sign_undo(OP, C, &host(3), &TestSigner, now).is_err());
    for (i, key) in keys.iter().enumerate().take(3) {
        assert_eq!(s.host_state(VIEW, C, &host(i)).unwrap().undo, "requested");
        s.sign_undo(OP, C, &host(i), &TestSigner, now).unwrap();
        let job = run(&mut s, key, true, now);
        assert_eq!(job.kind, Kind::Undo);
        assert_eq!(
            s.host_state(VIEW, C, &host(i)).unwrap().status,
            "rolled_back"
        );
        let p = delivered(&job, now);
        assert_eq!(
            p.action.operation,
            RpmOperation::Undo {
                original_plan: format!("{C}-{i}")
            }
        );
    }
    assert!(s.operate(OP, C, OperatorEvent::Resume, now).is_err());
    assert_eq!(s.campaign_status(VIEW, C).unwrap(), ("tripped".into(), 1));
    s.operate(OP, C, OperatorEvent::Abort, now).unwrap();
    assert!(s.poll(keys[4].expose(), now).unwrap().is_none());
    assert_eq!(s.replay_status(VIEW, C).unwrap(), ("aborted".into(), 1));
    assert!(s.verify_chain(ROOT, None).is_ok());
}
#[test]
fn identity_scope_approval_and_atomic_signing() {
    let (mut s, keys, t) = setup(Connection::open_in_memory().unwrap(), 3);
    let old_digest = t[0].inventory_digest.clone();
    assert!(!s.heartbeat(keys[0].expose(), &old_digest, 3).unwrap());
    assert_eq!(
        s.read_inventory(VIEW, &host(0), &old_digest).unwrap(),
        b"observed inventory"
    );
    s.grant(ROOT, "other@example.org", Role::Operator, 0)
        .unwrap();
    assert!(matches!(
        s.read_inventory("other@example.org", &host(0), &old_digest),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        s.create_plan("other@example.org", draft(t, policy()), START),
        Err(Error::Forbidden)
    ));
    let (_, _, t) = setup(Connection::open_in_memory().unwrap(), 3);
    let mut p = policy();
    p.two_person = false;
    s.require_two_people(ROOT, true, START).unwrap();
    s.create_plan(ROOT, draft(t, p), START).unwrap();
    for user in [VIEW, OP, ROOT, "unregistered@example.org"] {
        assert!(matches!(s.approve(user, C, START), Err(Error::Forbidden)));
    }
    assert!(matches!(
        s.sign(OP, C, &TestSigner, START),
        Err(Error::Conflict)
    ));
    s.approve(APPROVER, C, START).unwrap();
    assert!(matches!(
        s.sign(OP, C, &FailOnSecond, START),
        Err(Error::Signing)
    ));
    assert!(s.poll(keys[0].expose(), START).unwrap().is_none());
    s.sign(OP, C, &TestSigner, START).unwrap();
    let job = s.poll(keys[0].expose(), START).unwrap().unwrap();
    assert!(matches!(
        s.report(
            keys[1].expose(),
            &job.plan_id,
            Kind::Apply,
            &outcome(true),
            START
        ),
        Err(Error::Forbidden)
    ));
    s.progress(keys[0].expose(), &job.plan_id, 70, START)
        .unwrap();
    assert!(matches!(
        s.progress(keys[0].expose(), &job.plan_id, 20, START),
        Err(Error::Conflict)
    ));
    s.report(
        keys[0].expose(),
        &job.plan_id,
        Kind::Apply,
        &outcome(true),
        START,
    )
    .unwrap();
    s.report(
        keys[0].expose(),
        &job.plan_id,
        Kind::Apply,
        &outcome(true),
        START,
    )
    .unwrap();
    assert!(matches!(
        s.report(
            keys[0].expose(),
            &job.plan_id,
            Kind::Apply,
            &outcome(false),
            START
        ),
        Err(Error::Conflict)
    ));
    assert!(s.verify_chain(ROOT, None).is_ok());
}
#[test]
fn simultaneous_polls_across_connections_and_restart() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("fleet.db");
    let (mut s, keys, t) = setup(Connection::open(&path).unwrap(), 1);
    activate(&mut s, t, policy());
    drop(s);
    let barrier = Arc::new(Barrier::new(12));
    let threads: Vec<_> = (0..12)
        .map(|_| {
            let b = barrier.clone();
            let path = path.clone();
            let key = keys[0].expose().to_owned();
            std::thread::spawn(move || {
                let mut s = SqliteStore::open(path, ROOT, START)
                    .unwrap()
                    .with_plan_trust(Trust);
                b.wait();
                s.poll(&key, START).unwrap()
            })
        })
        .collect();
    let jobs: Vec<_> = threads
        .into_iter()
        .filter_map(|h| h.join().unwrap())
        .collect();
    assert_eq!(jobs.len(), 1);
    let mut s = SqliteStore::open(&path, "other@example.org", START).unwrap();
    assert!(s.campaign_status("other@example.org", C).is_err());
    assert!(s.poll(keys[0].expose(), START + 1).unwrap().is_none());
    s.tick(OP, C, START + policy().timeout_ms).unwrap();
    assert_eq!(s.campaign_status(ROOT, C).unwrap().0, "tripped");
    assert_eq!(s.host_state(ROOT, C, &host(0)).unwrap().status, "unknown");
    s.report(
        keys[0].expose(),
        &jobs[0].plan_id,
        Kind::Apply,
        &outcome(true),
        START + policy().timeout_ms + 1,
    )
    .unwrap();
    assert_eq!(s.host_state(ROOT, C, &host(0)).unwrap().undo, "requested");
    assert!(s
        .operate(
            OP,
            C,
            OperatorEvent::Resume,
            START + policy().timeout_ms + 1
        )
        .is_err());
}
#[test]
fn enrollment_is_single_use_expires_and_binds_host() {
    let (mut s, _, _) = setup(Connection::open_in_memory().unwrap(), 1);
    let h = s
        .register_host(ROOT, "two", "group-0", Window::ALWAYS, 100, 3)
        .unwrap();
    assert!(s.enroll(h.expose(), 100).is_err());
    let h = s
        .register_host(ROOT, "three", "group-0", Window::ALWAYS, 100, 3)
        .unwrap();
    let key = s.enroll(h.expose(), 4).unwrap();
    assert!(s.enroll(h.expose(), 4).is_err());
    assert!(s.inventory(h.expose(), b"snapshot", 5).is_err());
    let digest = s.inventory(key.expose(), b"snapshot", 5).unwrap();
    assert_eq!(
        s.read_inventory(VIEW, "three", &digest).unwrap(),
        b"snapshot"
    );
    assert!(s.read_inventory(VIEW, &host(0), &digest).is_err());
}
#[test]
fn windows_expiry_and_inventory_drift_block_delivery() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("fleet.db");
    let (mut s, keys, t) = setup(Connection::open(&path).unwrap(), 1);
    activate(&mut s, t, policy());
    let local = Connection::open(&path).unwrap();
    local
        .execute("UPDATE groups_ SET opens=1100,closes=2000", [])
        .unwrap();
    local
        .execute("UPDATE hosts SET opens=1200,closes=1500", [])
        .unwrap();
    for now in [START, 1100, 1500, 2000, EXP] {
        assert!(s.poll(keys[0].expose(), now).unwrap().is_none());
    }
    s.inventory(keys[0].expose(), b"changed", 1200).unwrap();
    assert!(s.poll(keys[0].expose(), 1200).unwrap().is_none());
    s.inventory(keys[0].expose(), b"observed inventory", 1201)
        .unwrap();
    let j = s.poll(keys[0].expose(), 1201).unwrap().unwrap();
    s.report(
        keys[0].expose(),
        &j.plan_id,
        Kind::Apply,
        &outcome(true),
        2000,
    )
    .unwrap();
}
#[test]
fn audit_detects_edit_deletion_reordering_truncation_and_write_failure() {
    for tamper in [
        "UPDATE audit SET detail='changed' WHERE seq=2",
        "DELETE FROM audit WHERE seq=2",
        "UPDATE audit SET seq=-2 WHERE seq=2",
        "DELETE FROM audit WHERE seq=(SELECT max(seq) FROM audit)",
    ] {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("fleet.db");
        let (s, _, _) = setup(Connection::open(&path).unwrap(), 1);
        let anchor = s.verify_chain(ROOT, None).unwrap();
        let db = Connection::open(&path).unwrap();
        assert!(matches!(
            db.execute(tamper, []),
            Err(rusqlite::Error::SqliteFailure(_, _))
        ));
        db.execute_batch("DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete;")
            .unwrap();
        db.execute(tamper, []).unwrap();
        assert!(matches!(
            s.verify_chain(ROOT, Some(&anchor)),
            Err(Error::Audit(_))
        ));
    }
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("fleet.db");
    let (mut s, _, _) = setup(Connection::open(&path).unwrap(), 1);
    let db = Connection::open(path).unwrap();
    db.execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'storage failure'); END;").unwrap();
    assert!(s
        .grant(ROOT, "extra@example.org", Role::SuperAdmin, 3)
        .is_err());
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM accounts WHERE email='extra@example.org'",
            [],
            |r| r.get::<_, u8>(0)
        )
        .unwrap(),
        0
    );
}
#[test]
fn legacy_unsigned_queue_rejects_every_action() {
    let q = rhel_control::jobs::JobQueue::new();
    for action in [
        "upgrade",
        "restart-services",
        "reboot",
        "remove",
        "deep-search",
        "patch-external",
    ] {
        assert!(q
            .enqueue(
                "agent",
                "host",
                action,
                vec!["rpm".into()],
                false,
                true,
                "admin"
            )
            .is_err());
    }
    assert!(q.poll_next("host").is_err());
}
#[test]
fn unsupported_schema_and_modified_approved_plan_fail_closed() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("fleet.db");
    let (mut s, _, t) = setup(Connection::open(&path).unwrap(), 2);
    s.create_plan(OP, draft(t, policy()), START).unwrap();
    s.approve(APPROVER, C, START).unwrap();
    let local = Connection::open(&path).unwrap();
    local
        .execute("UPDATE targets SET undo_changes='[]'", [])
        .unwrap();
    assert!(matches!(
        s.sign(OP, C, &TestSigner, START),
        Err(Error::Conflict)
    ));
    local.execute_batch("PRAGMA user_version=999").unwrap();
    assert!(matches!(
        SqliteStore::open(path, ROOT, START),
        Err(Error::Version(999))
    ));
}

#[test]
fn scoped_audit_identity_revocation_and_inventory_integrity() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("fleet.db");
    let (mut s, keys, t) = setup(Connection::open(&path).unwrap(), 1);
    let digest = &t[0].inventory_digest;
    let ip = "192.0.2.10".parse().unwrap();
    assert_eq!(
        s.request(ip, "request-123")
            .unwrap()
            .identify("Pending@Example.org", 4)
            .unwrap(),
        "pending"
    );
    assert!(matches!(
        s.read_inventory("pending@example.org", &host(0), digest),
        Err(Error::Forbidden)
    ));
    let local = Connection::open(&path).unwrap();
    let (origin, request): (String, String) = local
        .query_row(
            "SELECT origin,request FROM audit WHERE event='identify'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (origin, request),
        ("192.0.2.10".into(), "request-123".into())
    );
    assert!(s.verify_chain(ROOT, None).is_ok());
    s.revoke_host(ROOT, &host(0), 5).unwrap();
    assert!(matches!(
        s.heartbeat(keys[0].expose(), digest, 6),
        Err(Error::Unauthorized)
    ));
    std::fs::write(d.path().join("fleet.db.inventory").join(digest), b"altered").unwrap();
    assert!(matches!(
        s.read_inventory(ROOT, &host(0), digest),
        Err(Error::Invalid("inventory integrity"))
    ));
}
#[test]
fn manual_bake_health_and_pause_preserve_failures() {
    let (mut s, keys, t) = setup(Connection::open_in_memory().unwrap(), 12);
    let mut p = policy();
    p.timeout_ms = 10;
    p.manual_rings = true;
    activate(&mut s, t, p);
    assert_eq!(
        s.review(APPROVER, C, "", 3).unwrap().hosts,
        vec![host(0), host(1), host(2)]
    );
    let digest = s.review_undo(APPROVER, C, &host(0)).unwrap().0;
    run(&mut s, &keys[0], true, START);
    s.tick(OP, C, START + 1).unwrap();
    assert!(s
        .operate(OP, C, OperatorEvent::ApproveRing, START + 4)
        .is_err());
    s.tick(OP, C, START + 12).unwrap();
    assert!(s.poll(keys[1].expose(), START + 12).unwrap().is_none());
    s.heartbeat(keys[0].expose(), &digest, START + 12).unwrap();
    s.tick(OP, C, START + 12).unwrap();
    s.operate(OP, C, OperatorEvent::ApproveRing, START + 17)
        .unwrap();
    let one = s.poll(keys[1].expose(), START + 17).unwrap().unwrap();
    s.operate(OP, C, OperatorEvent::Pause, START + 17).unwrap();
    s.report(
        keys[1].expose(),
        &one.plan_id,
        Kind::Apply,
        &outcome(false),
        START + 18,
    )
    .unwrap();
    assert_eq!(s.campaign_status(ROOT, C).unwrap(), ("tripped".into(), 1));
    assert_eq!(
        s.replay_status(ROOT, C).unwrap(),
        s.campaign_status(ROOT, C).unwrap()
    );
    assert_eq!(s.pending_undos(OP, C, 10).unwrap(), vec![host(0)]);
    assert_eq!(s.host_state(VIEW, C, &host(1)).unwrap().undo, "unknown");
}

#[test]
fn crypto_v1_reference_payload_round_trips_with_the_executor_hash() {
    struct ReferenceTrust;
    impl PlanTrust for ReferenceTrust {
        fn authorize(&self, policy: &str, key: &[u8; 32], now: u64) -> Result<()> {
            if policy == include_str!("fixtures/policy-v1.json")
                && hex::encode(key)
                    == "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"
                && (10..100).contains(&now)
            {
                Ok(())
            } else {
                Err(Error::Signing)
            }
        }
    }
    let bytes = include_bytes!("fixtures/signed-plan-v1.json");
    let vector: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let plan: PatchPlan = serde_json::from_value(vector["payload"].clone()).unwrap();
    verify_envelope(&ReferenceTrust, bytes, &plan, 20).unwrap();
    assert_eq!(
        preflight_hash(&plan.action.changes),
        plan.action.dnf_preflight_hash
    );
}

#[test]
fn separate_campaigns_share_the_group_limit_and_cannot_reserve_the_same_host() {
    let (mut store, keys, mut targets) = setup(Connection::open_in_memory().unwrap(), 51);
    let other = targets.pop().unwrap();
    let first = targets.remove(0);
    let duplicate = Target {
        inventory_digest: first.inventory_digest.clone(),
        action: first.action.clone(),
        undo_changes: first.undo_changes.clone(),
    };
    let mut strict = policy();
    strict.max_per_group = 1;
    activate(&mut store, vec![first], strict);
    for (c, target) in [("second", other), ("overlap", duplicate)] {
        let mut d = draft(vec![target], policy());
        d.campaign = c;
        store.create_plan(OP, d, START).unwrap();
        store.approve(APPROVER, c, START).unwrap();
    }
    assert!(matches!(
        store.sign(OP, "overlap", &TestSigner, START),
        Err(Error::Conflict)
    ));
    store.sign(OP, "second", &TestSigner, START).unwrap();
    let first = store.poll(keys[0].expose(), START).unwrap().unwrap();
    assert!(store.poll(keys[50].expose(), START).unwrap().is_none());
    store
        .report(
            keys[0].expose(),
            &first.plan_id,
            Kind::Apply,
            &outcome(true),
            START,
        )
        .unwrap();
    assert!(store.poll(keys[50].expose(), START).unwrap().is_some());
}

#[test]
fn repeated_rejections_progress_and_inventories_are_bounded() {
    let (mut s, keys, t) = setup(Connection::open_in_memory().unwrap(), 1);
    let key = keys[0].expose();
    let before = s.verify_chain(ROOT, None).unwrap().sequence;
    for _ in 0..10 {
        assert!(s.poll("bad", 10).is_err());
        assert!(s.enroll("bad", 10).is_err());
    }
    assert_eq!(s.verify_chain(ROOT, None).unwrap().sequence, before + 1);
    assert!(s.poll("bad", 60_010).is_err());
    assert_eq!(s.verify_chain(ROOT, None).unwrap().sequence, before + 2);
    activate(&mut s, t, policy());
    let job = s.poll(key, START).unwrap().unwrap();
    s.progress(key, &job.plan_id, 41, START).unwrap();
    let before = s.verify_chain(ROOT, None).unwrap().sequence;
    s.progress(key, &job.plan_id, 41, START).unwrap();
    assert_eq!(s.verify_chain(ROOT, None).unwrap().sequence, before);
    let oldest = s.inventory(key, &[1], START - 1).unwrap();
    let obsolete = s.inventory(key, &[2], START).unwrap();
    for i in 1..64 {
        s.inventory(key, &[i], START).unwrap();
    }
    let current = s.inventory(key, &[64], START).unwrap();
    assert!(matches!(
        s.read_inventory(ROOT, &host(0), &oldest),
        Err(Error::Db(rusqlite::Error::QueryReturnedNoRows))
    ));
    assert!(s.retire_inventory(OP, &host(0), &current, START).is_err());
    assert!(s
        .retire_inventory(VIEW, &host(0), &obsolete, START)
        .is_err());
    s.retire_inventory(OP, &host(0), &obsolete, START).unwrap();
    assert!(s.read_inventory(ROOT, &host(0), &obsolete).is_err());
    s.inventory(key, &[64], START).unwrap();
}

#[test]
fn privilege_rotation_blob_repair_and_canary_replacement() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fleet.db");
    let (mut s, keys, t) = setup(Connection::open(&path).unwrap(), 2);
    let key = keys[0].expose();
    let h = host(0);
    let digest = t[0].inventory_digest.clone();
    let cas = dir.path().join("fleet.db.inventory");
    assert_eq!(
        std::fs::metadata(&cas).unwrap().permissions().mode() & 0o777,
        0o700
    );
    std::fs::write(cas.join(&digest), b"damaged").unwrap();
    s.inventory(key, b"observed inventory", 3).unwrap();
    assert_eq!(
        s.read_inventory(ROOT, &h, &digest).unwrap(),
        b"observed inventory"
    );
    assert_eq!(s.host_privilege(VIEW, &h).unwrap(), None);
    for privilege in [
        CollectorPrivilege::Root,
        CollectorPrivilege::NonRootWithCaps,
        CollectorPrivilege::NonRoot,
    ] {
        s.report_privilege(key, privilege, 3).unwrap();
        assert_eq!(
            s.host_privilege(VIEW, &h).unwrap(),
            Some((privilege, Some(3)))
        );
    }
    activate(&mut s, t, policy());
    assert!(matches!(s.tick(VIEW, C, START), Err(Error::Forbidden)));
    s.inventory(key, b"changed", START).unwrap();
    assert!(s.poll(key, START).unwrap().is_none());
    s.exclude(OP, C, &h, START).unwrap();
    assert_eq!(s.replay_status(ROOT, C).unwrap().0, "aborted");
    assert!(s.poll(keys[1].expose(), START).unwrap().is_none());
    s.revoke_host(ROOT, &h, START).unwrap();
    assert!(s.rotate_host(OP, &h, EXP, START).is_err());
    let enroll = s.rotate_host(ROOT, &h, EXP, START).unwrap();
    assert!(s.poll(key, START).is_err());
    let new = s.enroll(enroll.expose(), START).unwrap();
    assert!(s.enroll(enroll.expose(), START).is_err());
    assert_eq!(s.host_privilege(OP, &h).unwrap(), None);
    s.report_privilege(new.expose(), CollectorPrivilege::NonRoot, START)
        .unwrap();
}

#[test]
fn malformed_wrong_key_wrong_plan_and_modified_signature_never_publish() {
    fn assert_bad(mode: u8, result: Result<()>) {
        assert!(matches!(
            (mode, result),
            (0, Err(Error::Invalid("envelope format")))
                | (1, Err(Error::Invalid("signed payload")))
                | (2, Err(Error::Signing))
                | (3, Err(Error::Invalid("envelope encoding or validity")))
        ));
    }
    struct Bad(u8);
    impl Signer for Bad {
        fn sign(&self, plan: &PatchPlan) -> Result<Vec<u8>> {
            let mut p = plan.clone();
            match self.0 {
                0 => serde_json::to_vec(plan).map_err(Error::from),
                1 => {
                    p.snapshot_id.push('x');
                    TestSigner.sign(&p)
                }
                2 => {
                    let mut b = TestSigner.sign(plan)?;
                    let i = b.len() - 3;
                    b[i] = if b[i] == b'0' { b'1' } else { b'0' };
                    Ok(b)
                }
                _ => Ok(TestSigner.sign(plan)?.into_iter().chain([32]).collect()),
            }
        }
    }
    struct Distrust;
    impl PlanTrust for Distrust {
        fn authorize(&self, _: &str, _: &[u8; 32], _: u64) -> Result<()> {
            Err(Error::Signing)
        }
    }
    let (mut s, keys, t) = setup(Connection::open_in_memory().unwrap(), 11);
    s.create_plan(OP, draft(t, policy()), START).unwrap();
    s.approve(APPROVER, C, START).unwrap();
    for mode in 0..4 {
        assert_bad(mode, s.sign(OP, C, &Bad(mode), START));
        assert!(s.poll(keys[0].expose(), START).unwrap().is_none());
    }
    s = s.with_plan_trust(Distrust);
    assert!(matches!(
        s.sign(OP, C, &TestSigner, START),
        Err(Error::Signing)
    ));
    s = s.with_plan_trust(Trust);
    s.sign(OP, C, &TestSigner, START).unwrap();
    trip_after_success(&mut s, &keys, START);
    for mode in 0..4 {
        assert_bad(mode, s.sign_undo(OP, C, &host(0), &Bad(mode), EXP));
        assert!(s.poll(keys[0].expose(), EXP).unwrap().is_none());
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(32))]
    #[test]
    fn recovery_state_machine_after_expiry(delay in 0i64..5000, path in 0u8..6) {
        exercise_recovery(delay,path);
    }
}

#[test]
fn every_reconciliation_path_releases_the_reservation() {
    for path in 0..6 {
        exercise_recovery(0, path);
    }
}

fn trip_after_success(s: &mut SqliteStore, keys: &[Secret], now: i64) {
    run(s, &keys[0], true, now);
    s.tick(OP, C, now).unwrap();
    s.tick(OP, C, now + 5).unwrap();
    run(s, &keys[1], false, now + 5);
}

fn exercise_recovery(delay: i64, path: u8) {
    let (mut s, keys, t) = setup(Connection::open_in_memory().unwrap(), 11);
    let h = host(0);
    let key = keys[0].expose();
    let fresh = Target {
        inventory_digest: t[0].inventory_digest.clone(),
        action: t[0].action.clone(),
        undo_changes: t[0].undo_changes.clone(),
    };
    activate(&mut s, t, policy());
    let mut now = EXP + delay;
    if path == 0 {
        s.poll(key, EXP - 1).unwrap().unwrap();
        now += policy().timeout_ms;
        s.tick(OP, C, now).unwrap();
        assert_eq!(s.host_state(OP, C, &h).unwrap().status, "unknown");
    } else {
        trip_after_success(&mut s, &keys, EXP - 10);
        assert_eq!(s.pending_undos(OP, C, 1).unwrap(), std::slice::from_ref(&h));
        if path >= 2 {
            s.sign_undo(OP, C, &h, &TestSigner, now).unwrap();
            if path >= 3 {
                now = (now / 1000) * 1000 + 3_600_000;
                assert!(s.poll(key, now).unwrap().is_none());
                s.sign_undo(OP, C, &h, &TestSigner, now).unwrap();
                let undo = s.poll(key, now).unwrap().unwrap();
                let p = delivered(&undo, now);
                assert_eq!(p.snapshot_id, "snapshot-42");
                assert_eq!(p.validity.created_at, (now / 1000) as u64);
                let mut no_evidence = outcome(true);
                no_evidence.dnf_history_id = None;
                assert!(matches!(
                    s.report(key, &undo.plan_id, Kind::Undo, &no_evidence, now),
                    Err(Error::Invalid("transaction evidence"))
                ));
                if path == 3 {
                    s.report(key, &undo.plan_id, Kind::Undo, &outcome(false), now)
                        .unwrap();
                }
                if path == 4 {
                    now += policy().timeout_ms;
                    s.tick(OP, C, now).unwrap();
                }
                if path == 5 {
                    s.revoke_host(ROOT, &h, now).unwrap();
                }
            }
        }
    }
    assert!(s.operate(OP, C, OperatorEvent::Resume, now).is_err());
    assert!(s.resolve_host(VIEW, C, &h, "checked", now).is_err());
    assert!(s.resolve_host(OP, C, &h, " ", now).is_err());
    s.resolve_host(OP, C, &h, "executor fenced and package state checked", now)
        .unwrap();
    assert_eq!(s.host_state(OP, C, &h).unwrap().status, "resolved");
    assert!(s.resolve_host(OP, C, &h, "duplicate", now).is_err());
    if path == 5 {
        let token = s.rotate_host(ROOT, &h, now + 1000, now).unwrap();
        s.enroll(token.expose(), now).unwrap();
    }
    let mut next = draft(vec![fresh], policy());
    next.campaign = "recovery";
    next.expires_ms = (now / 1000 + 300) * 1000;
    s.create_plan(OP, next, now).unwrap();
    s.approve(APPROVER, "recovery", now).unwrap();
    s.sign(OP, "recovery", &TestSigner, now).unwrap();
    if path != 5 {
        assert_eq!(s.poll(key, now).unwrap().unwrap().campaign, "recovery");
    }
    assert!(s.verify_chain(ROOT, None).is_ok());
}

#[test]
fn historical_false_completion_is_corrected_and_v1_delivery_is_retired() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../src/control/schema.sql"))
        .unwrap();
    db.execute_batch("INSERT INTO accounts VALUES('admin@example.org','super_admin');
        INSERT INTO groups_ VALUES('g','admin@example.org',0,1000000);
        INSERT INTO hosts(id,grp,opens,closes,deadline) VALUES('h','g',0,1000000,1000);
        INSERT INTO blobs VALUES('digest',NULL);
        INSERT INTO campaigns(id,author,policy,phase,created,expires) VALUES
        ('old','admin@example.org','{}','done',0,1000000),
        ('live','admin@example.org','{}','active',0,1000000);
        INSERT INTO targets(campaign,host,ring,plan_id,plan,inventory,status,undo,undo_changes,envelope)
        VALUES('old','h',0,'old-0','{}','digest','ok','ok','[]',x'01'),
        ('live','h',0,'live-0','{}','digest','waiting','none','[]',x'01');").unwrap();
    let s = SqliteStore::from_connection(db, ROOT, 123).unwrap();
    for (campaign, phase) in [("old", "partial"), ("live", "aborted")] {
        assert_eq!(s.campaign_status(ROOT, campaign).unwrap().0, phase);
        assert_eq!(s.replay_status(ROOT, campaign).unwrap().0, phase);
    }
    assert_eq!(s.host_state(ROOT, "live", "h").unwrap().status, "excluded");
    assert_eq!(
        s.host_state(ROOT, "old", "h").unwrap().status,
        "rolled_back"
    );
}

#[test]
fn excluded_target_finishes_partial_and_all_verified_targets_finish_done() {
    for excluded in [true, false] {
        let (mut s, keys, t) = setup(Connection::open_in_memory().unwrap(), 2);
        activate(&mut s, t, policy());
        if excluded {
            s.exclude(OP, C, &host(1), START).unwrap();
        }
        run(&mut s, &keys[0], true, START);
        let mut now = START;
        for ring in 0..4 {
            if ring == 3 && !excluded {
                run(&mut s, &keys[1], true, now);
            }
            s.tick(OP, C, now).unwrap();
            now += 5;
            s.tick(OP, C, now).unwrap();
        }
        let phase = if excluded { "partial" } else { "done" };
        assert_eq!(s.campaign_status(VIEW, C).unwrap(), (phase.into(), 3));
        assert_eq!(s.replay_status(VIEW, C).unwrap(), (phase.into(), 3));
    }
}

#[test]
fn legacy_interfaces_explain_disabled_dispatch_and_require_explicit_admin() {
    use rhel_control::{
        admins::AdminStore, auth::AuthStore, jobs::JobQueue, rollout::RolloutManager,
    };
    let jobs = JobQueue::new();
    let manager = RolloutManager::new();
    for err in [
        jobs.list().unwrap_err(),
        jobs.get("j").unwrap_err(),
        jobs.poll_next("h").unwrap_err(),
        manager.list().unwrap_err(),
        manager.get("c").unwrap_err(),
    ] {
        assert!(err.contains("disabled"));
    }
    assert!(AdminStore::new_with_defaults().list_admins().is_empty());
    let one = AuthStore::new()
        .create_enrollment_token("same", 60, 1)
        .unwrap();
    let two = AuthStore::new()
        .create_enrollment_token("same", 60, 1)
        .unwrap();
    assert_ne!(one.0, two.0);
    let (mut s, _, t) = setup(Connection::open_in_memory().unwrap(), 1);
    let mut p = policy();
    p.two_person = false;
    s.create_plan(ROOT, draft(t, p), START).unwrap();
    assert!(matches!(s.approve(ROOT, C, START), Err(Error::Forbidden)));
}

#[test]
fn maintenance_interval_includes_start_and_excludes_end() {
    for (now, can_start) in [
        (START + 19, false),
        (START + 20, true),
        (START + 29, true),
        (START + 30, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("windows");
        let (mut s, keys, t) = setup(Connection::open(&path).unwrap(), 1);
        activate(&mut s, t, policy());
        Connection::open(&path).unwrap().execute_batch("UPDATE groups_ SET opens=1010,closes=1030;UPDATE hosts SET opens=1020,closes=1040;").unwrap();
        assert_eq!(s.poll(keys[0].expose(), now).unwrap().is_some(), can_start);
    }
}

#[test]
fn default_store_cannot_approve_sign_or_deliver_existing_work() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("fleet.db");
    let (mut configured, keys, t) = setup(Connection::open(&path).unwrap(), 1);
    configured
        .create_plan(OP, draft(t, policy()), START)
        .unwrap();
    let mut plain = SqliteStore::open(&path, ROOT, START).unwrap();
    assert!(matches!(
        plain.approve(APPROVER, C, START),
        Err(Error::TrustUnavailable)
    ));
    assert_eq!(plain.campaign_status(ROOT, C).unwrap().0, "draft");
    configured.approve(APPROVER, C, START).unwrap();
    assert!(matches!(
        plain.sign(OP, C, &TestSigner, START),
        Err(Error::TrustUnavailable)
    ));
    assert_eq!(plain.campaign_status(ROOT, C).unwrap().0, "approved");
    configured.sign(OP, C, &TestSigner, START).unwrap();
    assert!(matches!(
        plain.poll(keys[0].expose(), START),
        Err(Error::TrustUnavailable)
    ));
    assert_eq!(
        plain.host_state(ROOT, C, &host(0)).unwrap().status,
        "waiting"
    );
    let key = keys[0].expose();
    let job = configured.poll(key, START).unwrap().unwrap();
    configured
        .acknowledge(key, &job.plan_id, Kind::Apply, START)
        .unwrap();
    configured
        .acknowledge(key, &job.plan_id, Kind::Apply, START + 1)
        .unwrap();
    assert_eq!(
        plain.host_state(ROOT, C, &host(0)).unwrap().received,
        Some(START)
    );
}

#[test]
fn inverse_transaction_and_expiry_are_checked_before_approval() {
    let (mut s, _, mut targets) = setup(Connection::open_in_memory().unwrap(), 1);
    let mut draft = draft(std::mem::take(&mut targets), policy());
    draft.expires_ms = START + 8 * 86_400_000;
    let (mut other, _, t) = setup(Connection::open_in_memory().unwrap(), 1);
    assert!(matches!(
        s.create_plan(OP, draft, START),
        Err(Error::Invalid("draft"))
    ));
    let mut bad = crate::draft(t, policy());
    bad.targets[0].undo_changes = bad.targets[0].action.changes.clone();
    assert!(matches!(
        other.create_plan(OP, bad, START),
        Err(Error::Invalid("host transaction"))
    ));
}

#[test]
fn ten_thousand_targets_can_be_reviewed_and_approved() {
    let (mut s, _, t) = setup(Connection::open_in_memory().unwrap(), 10_000);
    s.create_plan(OP, draft(t, policy()), START).unwrap();
    s.approve(APPROVER, C, START).unwrap();
    assert_eq!(s.campaign_status(ROOT, C).unwrap().0, "approved");
}

#[test]
fn denied_requests_and_repeated_identification_are_sampled_per_identity() {
    let (mut store, keys, _) = setup(Connection::open_in_memory().unwrap(), 1);
    let start = store.verify_chain(ROOT, None).unwrap().sequence;
    for _ in 0..5 {
        store.identify("pending@example.org", START).unwrap();
        assert!(matches!(
            store.grant(VIEW, OP, Role::Viewer, START),
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            store.report(
                keys[0].expose(),
                "unassigned",
                Kind::Apply,
                &outcome(true),
                START
            ),
            Err(Error::Forbidden)
        ));
    }
    assert!(matches!(
        store.report(
            keys[0].expose(),
            &"x".repeat(4096),
            Kind::Apply,
            &outcome(true),
            START
        ),
        Err(Error::Invalid("plan ID"))
    ));
    assert_eq!(store.verify_chain(ROOT, None).unwrap().sequence, start + 3);
}

#[test]
fn external_audit_signature_binds_fleet_and_checkpoint() {
    let (store, _, _) = setup(Connection::open_in_memory().unwrap(), 1);
    let key = SigningKey::from_bytes(&[11; 32]);
    let anchor = store.verify_chain(ROOT, None).unwrap();
    let sig = key.sign(&anchor.signing_bytes("prod").unwrap()).to_bytes();
    assert_eq!(
        store
            .verify_signed_anchor(ROOT, "prod", &anchor, &sig, &key.verifying_key())
            .unwrap(),
        anchor
    );
    assert!(matches!(
        store.verify_signed_anchor(ROOT, "test", &anchor, &sig, &key.verifying_key()),
        Err(Error::Audit(_))
    ));
}

#[test]
fn dispatch_rechecks_expired_policy_for_apply_and_undo() {
    struct Deadline(u64);
    impl PlanTrust for Deadline {
        fn authorize(&self, p: &str, k: &[u8; 32], now: u64) -> Result<()> {
            if now >= self.0 {
                return Err(Error::Forbidden);
            }
            Trust.authorize(p, k, now)
        }
    }
    let (s, keys, t) = setup(Connection::open_in_memory().unwrap(), 11);
    let mut s = s.with_plan_trust(Deadline(2));
    let key = keys[0].expose();
    activate(&mut s, t, policy());
    assert!(matches!(s.poll(key, 2000), Err(Error::Forbidden)));
    s = s.with_plan_trust(Deadline(4));
    trip_after_success(&mut s, &keys, 2001);
    s.sign_undo(OP, C, &host(0), &TestSigner, 3000).unwrap();
    assert!(matches!(s.poll(key, 4000), Err(Error::Forbidden)));
    assert_eq!(s.host_state(ROOT, C, &host(0)).unwrap().undo, "ready");
}

#[test]
fn fleet_inventory_budget_and_database_file_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fleet.db");
    let (mut s, keys, targets) = setup(Connection::open(&path).unwrap(), 1);
    for suffix in ["", "-wal", "-shm"] {
        let file = dir.path().join(format!("fleet.db{suffix}"));
        assert_eq!(
            std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let db = Connection::open(&path).unwrap();
    db.execute("UPDATE inventory_usage SET total=17179869184", [])
        .unwrap();
    assert!(matches!(
        s.inventory(keys[0].expose(), b"new", START),
        Err(Error::Invalid("fleet inventory quota"))
    ));
    assert_eq!(
        s.inventory(keys[0].expose(), b"observed inventory", START)
            .unwrap(),
        targets[0].inventory_digest
    );
}

#[test]
fn kernel_pruning_cannot_be_approved_by_control() {
    let (mut store, _, mut targets) = setup(Connection::open_in_memory().unwrap(), 1);
    let target = &mut targets[0];
    let mut old = target.action.changes.first().unwrap().package.clone();
    old.name = "kernel-core".into();
    target.action.changes.insert(PkgTransition {
        kind: ChangeKind::Remove,
        package: old.clone(),
    });
    target.undo_changes.insert(PkgTransition {
        kind: ChangeKind::Install,
        package: old,
    });
    target.action.dnf_preflight_hash = preflight_hash(&target.action.changes);
    assert!(store
        .create_plan(OP, draft(targets, policy()), START)
        .is_err());
}
