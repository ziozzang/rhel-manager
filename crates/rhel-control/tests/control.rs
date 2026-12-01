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

struct TestSigner;
impl Signer for TestSigner {
    fn sign(&self, plan: &PatchPlan) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(plan)?)
    }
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
    let mut s = SqliteStore::from_connection(db, ROOT, 0).unwrap();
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
    let p: PatchPlan = serde_json::from_slice(&job.envelope).unwrap();
    assert_eq!(p.plan_id, job.plan_id);
    assert_eq!(
        p.action.dnf_preflight_hash,
        preflight_hash(&p.action.changes)
    );
    if job.kind == Kind::Apply {
        s.progress(key.expose(), &job.plan_id, 35, now).unwrap();
    }
    s.report(key.expose(), &job.plan_id, job.kind, &outcome(ok), now)
        .unwrap();
    job
}
#[test]
fn two_thousand_agents_trip_compensate_resume_and_finish_all_rings() {
    let (mut s, keys, t) = setup(Connection::open_in_memory().unwrap(), 2000);
    activate(&mut s, t, policy());
    let mut now = START;
    assert!(s.poll(keys[1].expose(), now).unwrap().is_none());
    run(&mut s, &keys[0], true, now);
    s.tick(C, now).unwrap();
    now += 5;
    s.tick(C, now).unwrap();
    for (i, key) in keys.iter().enumerate().take(4).skip(1) {
        run(&mut s, key, i != 3, now);
    }
    assert_eq!(s.campaign_status(VIEW, C).unwrap(), ("tripped".into(), 1));
    assert!(s.poll(keys[4].expose(), now).unwrap().is_none());
    assert!(s.operate(OP, C, OperatorEvent::Resume, now).is_err());
    for (i, key) in keys.iter().enumerate().take(4) {
        assert_eq!(s.host_state(VIEW, C, &host(i)).unwrap().undo, "requested");
        s.sign_undo(OP, C, &host(i), &TestSigner, now).unwrap();
        let job = run(&mut s, key, true, now);
        assert_eq!(job.kind, Kind::Undo);
        let p: PatchPlan = serde_json::from_slice(&job.envelope).unwrap();
        assert_eq!(
            p.action.operation,
            RpmOperation::Undo {
                original_plan: format!("{C}-{i}")
            }
        );
    }
    s.operate(OP, C, OperatorEvent::Resume, now).unwrap();
    let mut applied = 4;
    for (ring, limit) in [(1, 200), (2, 1000), (3, 2000)] {
        assert_eq!(s.campaign_status(VIEW, C).unwrap().1, ring);
        if limit < keys.len() {
            assert!(s.poll(keys[limit].expose(), now).unwrap().is_none())
        }
        for key in &keys[applied..limit] {
            run(&mut s, key, true, now);
        }
        applied = limit;
        s.tick(C, now).unwrap();
        now += 5;
        s.tick(C, now).unwrap();
    }
    assert_eq!(s.campaign_status(VIEW, C).unwrap(), ("done".into(), 3));
    assert_eq!(s.host_state(VIEW, C, &host(3)).unwrap().undo, "ok");
    assert!(s.verify_chain(ROOT, None).unwrap().sequence > 12000);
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
    assert!(s.sign(OP, C, &TestSigner, START).is_err());
    s.approve(APPROVER, C, START).unwrap();
    assert!(matches!(
        s.sign(OP, C, &FailOnSecond, START),
        Err(Error::Signing)
    ));
    assert!(s.poll(keys[0].expose(), START).unwrap().is_none());
    s.sign(OP, C, &TestSigner, START).unwrap();
    let job = s.poll(keys[0].expose(), START).unwrap().unwrap();
    assert!(s
        .report(
            keys[1].expose(),
            &job.plan_id,
            Kind::Apply,
            &outcome(true),
            START
        )
        .is_err());
    s.progress(keys[0].expose(), &job.plan_id, 70, START)
        .unwrap();
    assert!(s
        .progress(keys[0].expose(), &job.plan_id, 20, START)
        .is_err());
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
    assert!(s
        .report(
            keys[0].expose(),
            &job.plan_id,
            Kind::Apply,
            &outcome(false),
            START
        )
        .is_err());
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
                let mut s = SqliteStore::open(path, ROOT, START).unwrap();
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
    s.tick(C, START + policy().timeout_ms).unwrap();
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
        Connection::open(&path)
            .unwrap()
            .execute(tamper, [])
            .unwrap();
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
    assert!(q.poll_next("host").is_none());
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
    s.tick(C, START + 1).unwrap();
    assert!(s
        .operate(OP, C, OperatorEvent::ApproveRing, START + 4)
        .is_err());
    s.tick(C, START + 12).unwrap();
    assert!(s.poll(keys[1].expose(), START + 12).unwrap().is_none());
    s.heartbeat(keys[0].expose(), &digest, START + 12).unwrap();
    s.tick(C, START + 12).unwrap();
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
    assert_eq!(s.pending_undos(OP, C, 10).unwrap(), vec![host(0), host(1)]);
}

#[test]
fn crypto_v1_reference_payload_round_trips_with_the_executor_hash() {
    // Extracted from the independently signed plan vector in crypto PR #11.
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/signed-plan-payload-v1.json")).unwrap();
    let plan: PatchPlan = serde_json::from_value(vector.clone()).unwrap();
    assert_eq!(serde_json::to_value(&plan).unwrap(), vector);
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
