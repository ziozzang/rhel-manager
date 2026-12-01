use super::*;
use std::thread;
fn host(id: &str) -> HostId {
    id.to_string().try_into().unwrap()
}
fn setup(db: Connection) -> Server {
    let (ca, _) = Authority::generate("test enrollment CA", 1_799_999_000_000, 31_536_000).unwrap();
    let registry = Registry::new(db, &[7; 32]).unwrap();
    registry.activate_ca(&ca, 1000).unwrap();
    Server::new(registry, ca, 90).unwrap()
}
fn req(s: &Server, id: &str, now: i64) -> Enrollment {
    let host = host(id);
    let invite = s.invite(host.clone(), now, None).unwrap();
    assert_eq!(invite.expires, now + 86400000);
    assert_eq!(invite.token.len(), 8);
    let csr = PendingKey::generate(host.clone()).unwrap().csr().unwrap();
    Enrollment {
        host,
        token: invite.token,
        csr,
    }
}
#[test]
fn failed_attempts_expiry_single_use_and_secret_free_audit_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.db");
    let s = setup(Connection::open(&path).unwrap());
    let now = 1_800_000_000_000;
    let mut request = req(&s, "node", now);
    let token = std::mem::replace(&mut request.token, "00000000".into());
    for _ in 0..MAX_FAILURES {
        assert!(matches!(
            s.enroll_verified_tls(&request, now),
            Err(Error::Enrollment)
        ));
    }
    request.token = token.clone();
    let (ca, secret) = Authority::generate("replacement", 1_799_999_000_000, 31_536_000).unwrap();
    let der = ca.der().to_vec();
    drop(s);
    let reg = Registry::new(Connection::open(&path).unwrap(), &[7; 32]).unwrap();
    reg.activate_ca(&ca, now).unwrap();
    let s = Server::new(reg.clone(), Authority::restore(der, &secret).unwrap(), 90).unwrap();
    assert!(matches!(
        s.enroll_verified_tls(&request, now),
        Err(Error::Enrollment)
    ));
    let mut request = req(&s, "expired", now);
    assert!(matches!(
        s.enroll_verified_tls(&request, now + 86400000),
        Err(Error::Enrollment)
    ));
    request = req(&s, "once", now);
    let cert = s.enroll_verified_tls(&request, now).unwrap();
    assert!(matches!(
        s.enroll_verified_tls(&request, now),
        Err(Error::Enrollment)
    ));
    let peer = Peer {
        fingerprint: digest(&cert),
    };
    assert_eq!(s.identify(&peer, now).unwrap(), request.host);
    assert!(s.identify(&peer, now + 90000).is_err());
    let db = reg.lock().unwrap();
    let mut stmt = db
        .prepare("SELECT outcome FROM node_audit ORDER BY id")
        .unwrap();
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    for reason in [
        "invitation_locked",
        "locked_invitation",
        "expired_invitation",
        "enrolled",
        "used_invitation",
    ] {
        assert!(rows.iter().any(|v| v == reason));
    }
    assert!(!rows.join(" ").contains(&token));
}
#[test]
fn concurrent_redeemers_on_independent_connections_get_one_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("shared.db");
    let now = 1_800_000_000_000;
    let (ca, key) = Authority::generate("CA", 1_799_999_000_000, 31_536_000).unwrap();
    let registry = Registry::new(Connection::open(&path).unwrap(), &[1; 32]).unwrap();
    registry.activate_ca(&ca, now).unwrap();
    let der = ca.der().to_vec();
    let s = Server::new(registry, ca, 90).unwrap();
    let request = Arc::new(req(&s, "racing", now));
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut joins = Vec::new();
    for _ in 0..8 {
        let s = Server::new(
            Registry::new(Connection::open(&path).unwrap(), &[1; 32]).unwrap(),
            Authority::restore(der.clone(), &key).unwrap(),
            90,
        )
        .unwrap();
        let request = request.clone();
        let barrier = barrier.clone();
        joins.push(thread::spawn(move || {
            barrier.wait();
            s.enroll_verified_tls(&request, now).is_ok()
        }));
    }
    assert_eq!(
        joins
            .into_iter()
            .map(|j| j.join().unwrap())
            .filter(|ok| *ok)
            .count(),
        1
    );
}
#[test]
fn fleet_budget_caps_unknown_id_audit_and_expires() {
    let s = setup(Connection::open_in_memory().unwrap());
    let now = 1_800_000_000_000;
    let valid = req(&s, "node", now);
    let bad = Enrollment {
        host: host("unknown"),
        token: String::from("00000000"),
        csr: vec![],
    };
    for _ in 0..FLEET_FAILURES_PER_MINUTE + 20 {
        assert!(s.enroll_verified_tls(&bad, now).is_err());
    }
    assert!(s.enroll_verified_tls(&valid, now + 59000).is_ok());
    let count: u32 = s
        .registry
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM node_audit WHERE outcome='unknown_invitation'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, FLEET_FAILURES_PER_MINUTE);
    assert!(s.enroll_verified_tls(&valid, now + 60000).is_err());
}
#[test]
fn csr_is_proof_of_possession_only_and_cannot_select_privileges() {
    let s = setup(Connection::open_in_memory().unwrap());
    let now = 1_800_000_000_000;
    let mut request = req(&s, "expected", now);
    let mut p = rcgen::CertificateParams::new(vec!["other".into()]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().unwrap();
    let csr = p.serialize_request(&key).unwrap().der().to_vec();
    request.csr = csr.clone();
    *request.csr.last_mut().unwrap() ^= 1;
    assert!(s.enroll_verified_tls(&request, now).is_err());
    request.csr = csr;
    let cert = s.enroll_verified_tls(&request, now).unwrap();
    let parsed = x509(&cert).unwrap();
    assert!(!parsed.is_ca());
    assert_eq!(
        parsed
            .subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap(),
        "expected"
    );
    let eku = parsed.extended_key_usage().unwrap().unwrap();
    assert!(eku.value.client_auth && !eku.value.server_auth);
    let mut roots = PinnedRoots::new();
    roots.add(s.ca.pin(), s.ca.der()).unwrap();
    Identity::restore(request.host, key.serialized_der(), cert, now, &roots).unwrap();
}
#[test]
fn five_thousand_nodes_resume_their_own_versions_and_leases() {
    let s = setup(Connection::open_in_memory().unwrap());
    let now = 1_800_000_000_000;
    let policy = LeasePolicy::new(20, 10).unwrap();
    // Seed synthetic authenticated sessions. TLS issuance is exercised separately.
    s.registry
        .write(|tx| {
            for i in 0..5000_u32 {
                let id = host(&format!("node-{i}"));
                let mut state = NodeState {
                    host: id.clone(),
                    resource_version: 0,
                    generation: 0,
                    desired: Desired { plan_sha256: None },
                    status: Status::default(),
                };
                tx.execute("INSERT INTO node(host,state) VALUES(?,'')", [id.as_str()])?;
                record(tx, &mut state)?;
                s.register_cert(tx, &id, &i.to_be_bytes(), now)?;
            }
            Ok(())
        })
        .unwrap();
    let mut startup = std::collections::BTreeMap::new();
    for i in 0..5000_u32 {
        let id = host(&format!("node-{i}"));
        let peer = Peer {
            fingerprint: digest(&i.to_be_bytes()),
        };
        *startup
            .entry(policy.initial_delay(&id).as_secs())
            .or_insert(0_u32) += 1;
        assert!(policy.next_delay(&id, 1) <= policy.interval());
        let hash = digest(id.as_str().as_bytes());
        let desired = Desired {
            plan_sha256: Some(hash),
        };
        s.registry.set_desired(&id, desired.clone()).unwrap();
        s.handle(&peer, Request::Lease, now + 1000 * i64::from(i % 31))
            .unwrap();
        let mut cursor = WatchCursor::resume(1);
        let next = s.handle(&peer, cursor.next_request(), now + 40000).unwrap();
        cursor
            .receive(&id, next, |state| {
                assert_eq!(state.desired, desired);
                Ok(())
            })
            .unwrap();
        assert_eq!(cursor.version(), Some(2));
        assert!(matches!(
            s.handle(&peer, cursor.next_request(), now + 40000).unwrap(),
            Response::Timeout
        ));
        assert_eq!(
            policy.ready(s.registry.last_lease(&id).unwrap(), now + 40000),
            i % 31 > 10
        );
    }
    assert!(startup.values().all(|count| *count <= 200));
    let peer = Peer {
        fingerprint: digest(&0u32.to_be_bytes()),
    };
    for i in 0..HISTORY + 1 {
        s.registry
            .set_desired(
                &host("node-0"),
                Desired {
                    plan_sha256: Some(digest(&i.to_be_bytes())),
                },
            )
            .unwrap();
    }
    assert!(matches!(
        s.handle(
            &peer,
            Request::Watch {
                resource_version: 2
            },
            now
        )
        .unwrap(),
        Response::Gone
    ));
    let Response::State(current) = s.handle(&peer, Request::List, now).unwrap() else {
        panic!()
    };
    assert_eq!(current.resource_version, 2 + u64::from(HISTORY) + 1);
}

#[test]
fn durable_watch_and_lease_survive_restart_and_host_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.db");
    let now = 1_800_000_000_000;
    let (ca, key) = Authority::generate("CA", now - 100000, 86400).unwrap();
    let der = ca.der().to_vec();
    let registry = Registry::new(Connection::open(&path).unwrap(), &[9; 32]).unwrap();
    registry.activate_ca(&ca, now).unwrap();
    let s = Server::new(registry, ca, 3600).unwrap();
    let request = req(&s, "durable", now);
    let cert = s.enroll_verified_tls(&request, now).unwrap();
    let peer = Peer {
        fingerprint: digest(&cert),
    };
    s.handle(&peer, Request::Lease, now).unwrap();
    s.registry
        .set_desired(
            &request.host,
            Desired {
                plan_sha256: Some([4; 32]),
            },
        )
        .unwrap();
    drop(s);

    let registry = Registry::new(Connection::open(&path).unwrap(), &[9; 32]).unwrap();
    let s = Server::new(registry, Authority::restore(der, &key).unwrap(), 3600).unwrap();
    assert_eq!(s.registry.last_lease(&request.host).unwrap(), Some(now));
    let Response::State(event) = s
        .handle(
            &peer,
            Request::Watch {
                resource_version: 1,
            },
            now + 1000,
        )
        .unwrap()
    else {
        panic!("lost event")
    };
    assert_eq!(event.desired.plan_sha256, Some([4; 32]));
    assert!(matches!(
        s.handle(&peer, Request::Status(Status::default()), now + 1000),
        Err(Error::Conflict)
    ));
    s.registry.revoke_host(&request.host, now + 2000).unwrap();
    assert!(matches!(
        s.handle(&peer, Request::List, now + 2000),
        Err(Error::Unauthorized)
    ));
    assert_eq!(s.registry.last_lease(&request.host).unwrap(), None);
}

#[test]
fn renewal_preserves_old_identity_on_storage_failure_and_checks_the_issuing_ca() {
    let s = setup(Connection::open_in_memory().unwrap());
    let now = 1_800_000_000_000;
    let req = req(&s, "renewing", now);
    let key = PendingKey::generate(req.host.clone()).unwrap();
    let request = Enrollment {
        csr: key.csr().unwrap(),
        ..req
    };
    let cert = s.enroll_verified_tls(&request, now).unwrap();
    let mut roots = PinnedRoots::new();
    roots.add(s.ca.pin(), s.ca.der()).unwrap();
    let mut identity = key.finish(cert.clone(), now, &roots).unwrap();
    let (other, _) = Authority::generate("other", now - 100000, 86400).unwrap();
    let mut untrusted = PinnedRoots::new();
    untrusted.add(other.pin(), other.der()).unwrap();
    assert!(Identity::restore(
        request.host.clone(),
        identity.key_der(),
        cert.clone(),
        now,
        &untrusted
    )
    .is_err());
    let peer = Peer {
        fingerprint: digest(&cert),
    };
    assert!(!identity
        .maintain(now, &roots, |_| panic!(), |_| panic!())
        .unwrap());
    let renewal = identity.renew_at();
    assert!(matches!(
        identity.maintain(
            renewal,
            &roots,
            |r| s.handle(&peer, r, renewal),
            |_| Err(Error::Unavailable)
        ),
        Err(Error::Unavailable)
    ));
    assert_eq!(identity.cert_der(), cert);
    assert!(identity
        .maintain(
            renewal + 1000,
            &roots,
            |r| s.handle(&peer, r, renewal + 1000),
            |_| Ok(())
        )
        .unwrap());
    assert_ne!(identity.cert_der(), cert);
    s.identify(
        &Peer {
            fingerprint: digest(identity.cert_der()),
        },
        renewal + 1000,
    )
    .unwrap();
    assert!(s.identify(&peer, renewal + 1000).is_err());
    assert!(verify_csr(&[request.csr, vec![0]].concat()).is_err());
}

fn bootstrap_request(grant: &IssuedBootstrap, name: &str) -> Enrollment {
    let invite = grant.invitation_for(host(name));
    Enrollment {
        csr: PendingKey::generate(invite.host.clone())
            .unwrap()
            .csr()
            .unwrap(),
        host: invite.host,
        token: invite.token,
    }
}

#[test]
fn shared_token_limits_independent_writers_and_assigns_only_successful_nodes() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("shared.db");
    let now = 1_800_000_000_000;
    let (ca, secret) = Authority::generate("CA", now - 10000, 86400).unwrap();
    let registry = Registry::new(Connection::open(&path).unwrap(), &[1; 32]).unwrap();
    registry.activate_ca(&ca, now).unwrap();
    let der = ca.der().to_vec();
    let server = Server::new(registry.clone(), ca, 90).unwrap();
    let assignment = Assignment {
        group: Some("research".into()),
        labels: [("site".into(), "seoul".into())].into(),
    };
    let grant = server
        .issue_bootstrap(
            BootstrapOptions {
                max_uses: Some(3),
                assignment: assignment.clone(),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(12));
    let mut jobs = Vec::new();
    for n in 0..12 {
        let service = Server::new(
            Registry::new(Connection::open(&path).unwrap(), &[1; 32]).unwrap(),
            Authority::restore(der.clone(), &secret).unwrap(),
            90,
        )
        .unwrap();
        let req = bootstrap_request(&grant, &format!("host-{n}"));
        let barrier = barrier.clone();
        jobs.push(thread::spawn(move || {
            barrier.wait();
            match service.enroll_verified_tls(&req, now) {
                Ok(cert) => {
                    assert_eq!(
                        service
                            .identify(
                                &Peer {
                                    fingerprint: digest(&cert)
                                },
                                now
                            )
                            .unwrap(),
                        req.host
                    );
                    Some(req.host)
                }
                Err(Error::Enrollment) => None,
                Err(e) => panic!("unexpected enrollment error: {e}"),
            }
        }));
    }
    let mut hosts: Vec<_> = jobs.into_iter().filter_map(|j| j.join().unwrap()).collect();
    hosts.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    let status = registry.bootstrap_status(&grant.id).unwrap();
    assert_eq!(hosts.len(), 3);
    assert_eq!(status.remaining, Some(0));
    assert_eq!(status.hosts, hosts);
    for h in hosts {
        assert_eq!(
            registry.bootstrap_assignment(&h).unwrap().as_ref(),
            Some(&assignment)
        );
    }
    let count: i64 = registry
        .lock()
        .unwrap()
        .query_row("SELECT count(*) FROM node_cert", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 3);
    assert!(matches!(
        server.enroll_verified_tls(&bootstrap_request(&grant, "late"), now),
        Err(Error::Enrollment)
    ));
}

#[test]
fn bootstrap_expiry_policy_warnings_and_revocation() {
    let s = setup(Connection::open_in_memory().unwrap());
    let now = 1_800_000_000_000;
    let opts = || BootstrapOptions {
        expiry: Expiry::Never,
        max_uses: None,
        ..Default::default()
    };
    assert!(s.issue_bootstrap(opts(), now).is_err());
    for expiry in [Expiry::AtMillis(now), Expiry::TtlSeconds(0)] {
        assert!(s
            .issue_bootstrap(
                BootstrapOptions {
                    expiry,
                    ..Default::default()
                },
                now
            )
            .is_err());
    }
    assert!(s
        .issue_bootstrap(
            BootstrapOptions {
                max_uses: Some(0),
                ..Default::default()
            },
            now
        )
        .is_err());
    let normal = s.issue_bootstrap(Default::default(), now).unwrap();
    assert_eq!(normal.expires, Some(now + 86400000));
    assert!(normal.warnings.is_empty());
    let finite = s
        .issue_bootstrap(
            BootstrapOptions {
                expiry: Expiry::AtMillis(now + 86400001),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(finite.warnings, [BootstrapWarning::LongLived]);
    let request = bootstrap_request(&finite, "late");
    assert!(matches!(
        s.enroll_verified_tls(&request, now + 86400001),
        Err(Error::Enrollment)
    ));
    assert_eq!(
        s.registry.bootstrap_status(&finite.id).unwrap().remaining,
        Some(1)
    );
    let s = s.with_nonexpiring_bootstrap(true);
    let grant = s.issue_bootstrap(opts(), now).unwrap();
    assert_eq!(
        grant.warnings,
        [BootstrapWarning::MultipleUses, BootstrapWarning::LongLived]
    );
    let later = now + 86400001;
    for h in ["one", "two"] {
        s.enroll_verified_tls(&bootstrap_request(&grant, h), later)
            .unwrap();
    }
    s.registry.revoke_bootstrap(&grant.id, later).unwrap();
    assert!(matches!(
        s.enroll_verified_tls(&bootstrap_request(&grant, "three"), later),
        Err(Error::Enrollment)
    ));
    let status = s.registry.bootstrap_status(&grant.id).unwrap();
    assert_eq!(
        (status.expires, status.remaining, status.revoked),
        (None, None, true)
    );
    assert_eq!(status.hosts, [host("one"), host("two")]);
    for event in [
        "bootstrap_issued",
        "warning_multiple_uses",
        "warning_long_lived",
        "bootstrap_revoked",
    ] {
        let count: i64 = s
            .registry
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM node_audit WHERE outcome=?",
                [format!("{event} {}", grant.id)],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }
}

#[test]
fn shared_token_cannot_claim_reserved_names_and_locks_across_hosts() {
    let s = setup(Connection::open_in_memory().unwrap());
    let now = 1_800_000_000_000;
    let grant = s
        .issue_bootstrap(
            BootstrapOptions {
                max_uses: Some(9),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    let existing = req(&s, "existing", now);
    s.enroll_verified_tls(&existing, now).unwrap();
    let _pending = req(&s, "pending", now);
    s.registry.revoke_host(&host("blocked"), now).unwrap();
    for name in ["existing", "pending", "blocked"] {
        assert!(matches!(
            s.enroll_verified_tls(&bootstrap_request(&grant, name), now),
            Err(Error::Enrollment)
        ));
    }
    for n in 0..MAX_FAILURES {
        let mut request = bootstrap_request(&grant, &format!("wrong-{n}"));
        request.token.push('0');
        assert!(matches!(
            s.enroll_verified_tls(&request, now),
            Err(Error::Enrollment)
        ));
    }
    assert!(matches!(
        s.enroll_verified_tls(&bootstrap_request(&grant, "valid"), now),
        Err(Error::Enrollment)
    ));
    let status = s.registry.bootstrap_status(&grant.id).unwrap();
    assert!(status.locked);
    assert!(status.hosts.is_empty());
    assert_eq!(status.remaining, Some(9));
}

#[test]
fn failed_enrollment_rolls_back_and_reopened_registry_keeps_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("registry.db");
    let s = setup(Connection::open(&path).unwrap());
    let now = 1_800_000_000_000;
    let grant = s.issue_bootstrap(BootstrapOptions::default(), now).unwrap();
    let request = bootstrap_request(&grant, "retried");
    s.registry
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER refuse_member BEFORE INSERT ON bootstrap_member
         BEGIN SELECT RAISE(ABORT,'injected write failure'); END;",
        )
        .unwrap();
    assert!(matches!(
        s.enroll_verified_tls(&request, now),
        Err(Error::Database(_))
    ));
    let status = s.registry.bootstrap_status(&grant.id).unwrap();
    assert_eq!(status.remaining, Some(1));
    assert!(status.hosts.is_empty());
    let db = s.registry.lock().unwrap();
    let counts: (u32, u32) = db
        .query_row(
            "SELECT (SELECT count(*) FROM node),(SELECT count(*) FROM node_cert)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(counts, (0, 0));
    db.execute_batch("DROP TRIGGER refuse_member").unwrap();
    drop(db);
    s.enroll_verified_tls(&request, now).unwrap();
    let pending = s.issue_bootstrap(BootstrapOptions::default(), now).unwrap();
    s.registry.revoke_bootstrap(&pending.id, now).unwrap();
    drop(s);
    let s = setup(Connection::open(&path).unwrap());
    assert_eq!(
        s.registry.bootstrap_status(&grant.id).unwrap().hosts,
        [host("retried")]
    );
    assert!(matches!(
        s.enroll_verified_tls(&bootstrap_request(&pending, "another"), now),
        Err(Error::Enrollment)
    ));
}
