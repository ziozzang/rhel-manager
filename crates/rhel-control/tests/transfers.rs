use rhel_control::control::{Error, Role, SqliteStore, TransferEvent, Window};
use rhel_crypto::{sha256, Exchange, ExchangePurpose, SchemaV1};
use rusqlite::Connection;
use std::{
    path::Path,
    sync::{Arc, Barrier},
};

const ADMIN: &str = "admin@example.org";
const OP: &str = "operator@example.org";

fn exchange(id: &str, recipient: &str) -> Exchange {
    Exchange {
        exchange_id: id.into(),
        issuer: "central".into(),
        recipient: recipient.into(),
        purpose: ExchangePurpose::PatchRepository,
        artifact_format: SchemaV1,
        sequence: u64::MAX,
        length: 4,
        digest: sha256(b"data"),
    }
}

fn attempt(id: &str, parent: &str) -> TransferEvent {
    TransferEvent::Attempt {
        attempt_id: id.into(),
        operation_id: parent.into(),
    }
}

fn open(path: &Path) -> SqliteStore {
    SqliteStore::open(path, ADMIN, 1).unwrap()
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn migration_and_write_stop_preserve_old_hosts_and_committed_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(include_str!("../src/control/schema.sql"))
        .unwrap();
    db.execute_batch(include_str!("../src/control/upgrade-v2.sql"))
        .unwrap();
    db.execute_batch(include_str!("../src/control/upgrade-v3.sql"))
        .unwrap();
    db.execute_batch(
        "INSERT INTO accounts VALUES('admin@example.org','super_admin');
       INSERT INTO groups_ VALUES('legacy','admin@example.org',0,999);
       INSERT INTO hosts(id,grp,opens,closes,deadline) VALUES('old-host','legacy',0,999,100);",
    )
    .unwrap();
    let mut s = open(&path);
    assert_eq!(s.host_privilege(ADMIN, "old-host").unwrap(), None);
    assert_eq!(count(&db, "SELECT count(*) FROM transfer_events"), 0);
    let event = TransferEvent::Exchange(exchange("ex-1", "site-1"));
    let first = s.record_transfer(ADMIN, &event, 10).unwrap();
    let second = open(&path);
    s.set_transfer_writes(ADMIN, false, 11).unwrap();
    drop(s);
    for mut store in [open(&path), second] {
        assert!(matches!(
            store.record_transfer(ADMIN, &attempt("attempt-1", "ex-1"), 12),
            Err(Error::Conflict)
        ));
        assert_eq!(store.transfer(ADMIN, "ex-1").unwrap(), Some(first.clone()));
        assert_eq!(store.record_transfer(ADMIN, &event, 13).unwrap(), first);
        assert_eq!(store.host_privilege(ADMIN, "old-host").unwrap(), None);
    }
    let mut resumed = open(&path);
    resumed.set_transfer_writes(ADMIN, true, 14).unwrap();
    resumed
        .record_transfer(ADMIN, &attempt("attempt-1", "ex-1"), 15)
        .unwrap();
    assert!(resumed.verify_chain(ADMIN, None).is_ok());
}

#[test]
fn simultaneous_replays_share_the_same_audit_event_and_conflicts_do_not_change_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.sqlite");
    let mut s = open(&path);
    let barrier = Arc::new(Barrier::new(2));
    let event = TransferEvent::Exchange(exchange("ex-1", "site-1"));
    let workers: Vec<_> = (0..2)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            let path = path.clone();
            let event = event.clone();
            std::thread::spawn(move || {
                let mut db = open(&path);
                barrier.wait();
                db.record_transfer(ADMIN, &event, 10 + i).unwrap()
            })
        })
        .collect();
    let receipts: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_eq!(receipts[0], receipts[1]);
    assert_eq!(s.record_transfer(ADMIN, &event, 15).unwrap(), receipts[0]);
    for conflicting in [
        exchange("ex-1", "site-2"),
        Exchange {
            digest: sha256(b"oops"),
            ..exchange("ex-2", "site-2")
        },
    ] {
        assert!(matches!(
            s.record_transfer(ADMIN, &TransferEvent::Exchange(conflicting), 16),
            Err(Error::Conflict)
        ));
    }
    let db = Connection::open(&path).unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM transfer_events"), 1);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit WHERE event='record_transfer'"
        ),
        1
    );
    s.record_transfer(
        ADMIN,
        &TransferEvent::Exchange(exchange("ex-2", "site-2")),
        17,
    )
    .unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM transfer_releases"), 1);
    assert!(s.verify_chain(ADMIN, None).is_ok());
}

#[test]
fn storage_failure_on_either_insert_rolls_back_release_event_and_audit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.sqlite");
    let mut s = open(&path);
    let db = Connection::open(&path).unwrap();
    let event = TransferEvent::Exchange(exchange("ex-1", "site-1"));
    for table in ["audit", "transfer_events"] {
        db.execute_batch(&format!(
            "CREATE TRIGGER injected BEFORE INSERT ON {table}
            BEGIN SELECT RAISE(ABORT,'injected storage failure'); END;"
        ))
        .unwrap();
        assert!(matches!(
            s.record_transfer(ADMIN, &event, 10),
            Err(Error::Db(_))
        ));
        assert_eq!(count(&db, "SELECT count(*) FROM transfer_events"), 0);
        assert_eq!(count(&db, "SELECT count(*) FROM transfer_releases"), 0);
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM audit WHERE event='record_transfer'"
            ),
            0
        );
        db.execute_batch("DROP TRIGGER injected").unwrap();
    }
    let recorded = open(&path).record_transfer(ADMIN, &event, 11).unwrap();
    let (seq, detail): (i64, String) = db
        .query_row(
            "SELECT seq,detail FROM audit WHERE event='record_transfer'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(recorded.audit_sequence, seq);
    assert_eq!(
        detail,
        hex::encode(sha256(&serde_json::to_vec(&event).unwrap()).0)
    );
    assert!(db
        .execute("UPDATE transfer_events SET body='{}'", [])
        .is_err());
    assert!(db.execute("DELETE FROM transfer_events", []).is_err());
    assert!(db
        .execute("UPDATE transfer_releases SET digest='replacement'", [])
        .is_err());
    assert!(db.execute("DELETE FROM transfer_releases", []).is_err());
}

#[test]
fn delivery_and_attempts_follow_registered_host_scope_and_paginate_by_commit() {
    let mut s = SqliteStore::open(":memory:", ADMIN, 0).unwrap();
    s.grant(ADMIN, OP, Role::Operator, 1).unwrap();
    for (id, owner) in [("site-a", ADMIN), ("site-b", OP)] {
        s.register_group(ADMIN, id, owner, Window::ALWAYS, 1)
            .unwrap();
        s.register_host(ADMIN, id, id, Window::ALWAYS, 100, 1)
            .unwrap();
    }
    let exchange = TransferEvent::Exchange(exchange("ex", "lab"));
    s.record_transfer(OP, &exchange, 3).unwrap();
    for host in ["site-a", "site-b"] {
        let delivery = TransferEvent::HostDelivery {
            delivery_id: format!("to-{host}"),
            deployment_id: "deployment".into(),
            exchange_id: "ex".into(),
            host: host.into(),
        };
        s.record_transfer(ADMIN, &delivery, 4).unwrap();
    }
    let duplicate_target = TransferEvent::HostDelivery {
        delivery_id: "different-request-id".into(),
        deployment_id: "deployment".into(),
        exchange_id: "ex".into(),
        host: "site-a".into(),
    };
    assert!(matches!(
        s.record_transfer(ADMIN, &duplicate_target, 4),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        s.record_transfer(OP, &attempt("guess", "to-site-a"), 4),
        Err(Error::Forbidden)
    ));
    assert!(matches!(s.transfer(OP, "to-site-a"), Err(Error::Forbidden)));
    assert!(matches!(
        s.set_transfer_writes(OP, false, 5),
        Err(Error::Forbidden)
    ));
    s.record_transfer(OP, &attempt("media-1", "ex"), 5).unwrap();
    let first = s
        .record_transfer(OP, &attempt("try-1", "to-site-b"), 6)
        .unwrap();
    let retry = s
        .record_transfer(OP, &attempt("try-2", "to-site-b"), 7)
        .unwrap();
    assert_eq!(
        s.record_transfer(OP, &attempt("try-1", "to-site-b"), 8)
            .unwrap(),
        first
    );
    assert_eq!(
        s.transfer_children(OP, "to-site-b", first.audit_sequence, 1)
            .unwrap(),
        vec![(retry.audit_sequence, "try-2".into())]
    );
    let children = s.transfer_children(OP, "ex", 0, 1).unwrap();
    assert_eq!(children[0].1, "to-site-b");
    assert_eq!(
        s.transfer_children(OP, "ex", children[0].0, 10).unwrap()[0].1,
        "media-1"
    );
    assert!(s
        .record_transfer(OP, &attempt("nested", "try-1"), 9)
        .is_err());
    assert!(s
        .record_transfer(OP, &attempt("missing", "absent"), 9)
        .is_err());
    assert!(s.verify_chain(ADMIN, None).is_ok());
}
