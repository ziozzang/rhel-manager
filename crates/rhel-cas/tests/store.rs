use rhel_cas::{hash, Channel, Checkpoint, Error, Repository, StageEvidence, Store};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::Barrier,
    thread,
};

fn staged(parent: &Path, bytes: &[u8]) -> Repository {
    let mut repo = Repository::empty(parent).unwrap();
    repo.receive(&format!("Packages/{}.rpm", hash(bytes).unwrap()), bytes)
        .unwrap();
    repo
}
fn cursor(n: u64) -> Checkpoint {
    Checkpoint {
        sequence_number: n,
        created_at: 100,
    }
}
fn review(id: String) -> StageEvidence {
    StageEvidence {
        snapshot_id: id,
        operator: "reviewer".into(),
        tested_hosts: 2,
        successful_hosts: 2,
    }
}

#[test]
fn digest_paths_bind_contents_and_disallow_other_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let mut r = staged(tmp.path(), b"same");
    let path = r.files().keys().next().unwrap().clone();
    assert!(r.receive(&path, &b"same"[..]).is_err());
    for bad in [
        "../repomd.xml",
        "repodata/../modules.yaml",
        "repodata/sub/primary.xml.gz",
        "/modules.yaml",
        "install.sh",
    ] {
        assert!(r.receive(bad, &b""[..]).is_err());
    }
    let wrong = format!("Packages/{}.rpm", hash(&b"other"[..]).unwrap());
    assert!(r.receive(&wrong, &b"bad"[..]).is_err());
    assert_eq!(r.files().len(), 1);
}
#[test]
fn sealed_snapshot_survives_changes_to_staging_and_reuses_pool() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = Store::open(&tmp.path().join("cas")).unwrap();
    let mut repo = staged(tmp.path(), b"immutable");
    let name = repo.files().keys().next().unwrap().clone();
    let id = cas
        .publish(&repo, cursor(1), Channel::Dev, |_| Ok(()))
        .unwrap();
    let immutable = tmp.path().join("cas/snapshots").join(&id).join(&name);
    let pool = tmp.path().join("cas/pool").join(&repo.files()[&name]);
    assert_eq!(
        fs::metadata(&immutable).unwrap().ino(),
        fs::metadata(&pool).unwrap().ino()
    );
    assert_eq!(fs::metadata(&pool).unwrap().permissions().mode() & 0o222, 0);
    repo.receive("modules.yaml", &b"module"[..]).unwrap();
    let next = cas
        .publish(&repo, cursor(2), Channel::Dev, |_| Ok(()))
        .unwrap();
    assert_ne!(id, next);
    fs::write(repo.root().join(&name), b"changed").unwrap();
    assert_eq!(fs::read(immutable).unwrap(), b"immutable");
    assert_eq!(
        fs::metadata(cas.channels().join("dev").join(name))
            .unwrap()
            .ino(),
        fs::metadata(pool).unwrap().ino()
    );
}
#[test]
fn checked_promotions_preserve_previous_production_for_undo() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = Store::open(&tmp.path().join("cas")).unwrap();
    let a = staged(tmp.path(), b"a");
    let b = staged(tmp.path(), b"b");
    let first = cas
        .publish(&a, cursor(1), Channel::Dev, |_| Ok(()))
        .unwrap();
    assert!(cas.promote_prod(review(first.clone())).is_err());
    cas.promote_stage(&first).unwrap();
    cas.promote_prod(review(first.clone())).unwrap();
    let second = cas
        .publish(&b, cursor(2), Channel::Stage, |_| Ok(()))
        .unwrap();
    assert!(cas.promote_prod(review(first.clone())).is_err());
    let mut empty = review(second.clone());
    empty.tested_hosts = 0;
    assert!(cas.promote_prod(empty).is_err());
    cas.promote_prod(review(second.clone())).unwrap();
    cas.promote_prod(review(second.clone())).unwrap();
    for (channel, id) in [
        ("dev", &second),
        ("stage", &second),
        ("prod", &second),
        ("undo", &first),
    ] {
        assert!(cas
            .channels()
            .join(channel)
            .canonicalize()
            .unwrap()
            .ends_with(id));
    }
}
#[test]
fn failed_final_authorization_keeps_previous_cursor_and_channels() {
    let tmp = tempfile::tempdir().unwrap();
    let cas = Store::open(&tmp.path().join("cas")).unwrap();
    let first = cas
        .publish(
            &staged(tmp.path(), b"old"),
            cursor(1),
            Channel::Stage,
            |_| Ok(()),
        )
        .unwrap();
    let next = staged(tmp.path(), b"new");
    let denied = cas.publish(&next, cursor(2), Channel::Stage, |_| {
        Err(Error::Authorization("revoked".into()))
    });
    assert!(matches!(denied, Err(Error::Authorization(_))));
    assert!(cas
        .channels()
        .join("stage")
        .canonicalize()
        .unwrap()
        .ends_with(first));
    assert!(!tmp.path().join("cas/snapshots").join(next.id()).exists());
    assert_eq!(cas.checkpoint().unwrap(), cursor(1));
}
#[test]
fn concurrent_writers_can_only_commit_one_copy_of_a_sequence() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cas");
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let handles: Vec<_> = [b"a", b"b"]
            .map(|bytes| {
                scope.spawn(|| {
                    let repo = staged(tmp.path(), bytes);
                    let store = Store::open(&root).unwrap();
                    barrier.wait();
                    store.publish(&repo, cursor(1), Channel::Stage, |_| Ok(()))
                })
            })
            .into_iter()
            .collect();
        let mut outcomes = handles.into_iter().map(|h| h.join().unwrap());
        let list: Vec<_> = outcomes.by_ref().collect();
        assert_eq!(list.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            list.iter()
                .filter(|r| matches!(r, Err(Error::Sequence)))
                .count(),
            1
        );
    });
    let reopened = Store::open(&root).unwrap();
    assert_eq!(reopened.checkpoint().unwrap(), cursor(1));
}

#[test]
fn damaged_checkpoint_must_not_reset_the_replay_cursor() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(&tmp.path().join("cas")).unwrap();
    let input = staged(tmp.path(), b"stable");
    store
        .publish(&input, cursor(1), Channel::Stage, |_| Ok(()))
        .unwrap();
    let journal = store.channels().join("state.json");
    let mut data: serde_json::Value =
        serde_json::from_reader(fs::File::open(&journal).unwrap()).unwrap();
    data["schema_version"] = 2.into();
    fs::write(&journal, serde_json::to_vec(&data).unwrap()).unwrap();
    assert!(store.checkpoint().is_err());
    fs::remove_file(journal).unwrap();
    assert!(store
        .publish(&input, cursor(1), Channel::Stage, |_| Ok(()))
        .is_err());
}

#[test]
fn abrupt_writer_exit_leaves_last_complete_release_and_unlocks_retry() {
    const CHILD: &str = "RHEL_CAS_CRASH_TEST_ROOT";
    if let Some(path) = std::env::var_os(CHILD) {
        let parent = Path::new(&path);
        let cas = Store::open(&parent.join("cas")).unwrap();
        let next = staged(parent, b"next");
        let _ = cas.publish(&next, cursor(2), Channel::Stage, |_| std::process::exit(23));
        panic!("crash checkpoint was not reached");
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("cas");
    let cas = Store::open(&root).unwrap();
    let id = cas
        .publish(
            &staged(tmp.path(), b"first"),
            cursor(1),
            Channel::Stage,
            |_| Ok(()),
        )
        .unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "abrupt_writer_exit_leaves_last_complete_release_and_unlocks_retry",
        ])
        .env(CHILD, tmp.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(23));
    let reopened = Store::open(&root).unwrap();
    assert_eq!(reopened.checkpoint().unwrap(), cursor(1));
    assert!(reopened
        .channels()
        .join("stage")
        .canonicalize()
        .unwrap()
        .ends_with(id));
    let next = staged(tmp.path(), b"next");
    reopened
        .publish(&next, cursor(2), Channel::Stage, |_| Ok(()))
        .unwrap();
    assert_eq!(cas.checkpoint().unwrap(), cursor(2));
}
