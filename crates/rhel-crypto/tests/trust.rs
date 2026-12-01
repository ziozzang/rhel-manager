use proptest::prelude::*;
use rhel_crypto::*;
use std::collections::BTreeSet;

const POLICY: &[u8] = include_bytes!("vectors/policy.json");
const PLAN: &[u8] = include_bytes!("vectors/plan.json");
const BUNDLE: &[u8] = include_bytes!("vectors/bundle.json");

fn signer(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn cert() -> SignedPolicy {
    decode_policy(POLICY).unwrap()
}
fn trust() -> TrustedPolicy {
    Root::from_public(key_id(&signer(1)))
        .unwrap()
        .restore(cert())
        .unwrap()
}
fn bundle() -> Signed<BundleManifest> {
    decode_bundle(BUNDLE).unwrap()
}
fn plan() -> Signed<PatchPlan> {
    decode_plan(PLAN).unwrap()
}
fn verify(m: &Signed<BundleManifest>, trusted: &TrustedPolicy) -> Result<(), Error> {
    m.verify_bundle(trusted, 20, &BundleHistory::default())
        .map(|_| ())
}
fn checkpoint(m: &Signed<BundleManifest>, t: &TrustedPolicy) -> BundleHistory {
    let current = BundleHistory::default();
    let mut checked = m.verify_bundle(t, 20, &current).unwrap();
    checked.verify_blob(sha256(b"blob"), &b"blob"[..]).unwrap();
    checked.finish(t, 20, &current).unwrap()
}

fn resign_bundle(sequence: u64, created: u64) -> Signed<BundleManifest> {
    let mut m = bundle().payload;
    m.sequence_number = sequence;
    m.validity.created_at = created;
    m.sign(&signer(3), cert()).unwrap()
}
fn rotate() -> SignedPolicy {
    let mut policy = cert().policy;
    policy.generation += 1;
    policy.validity.created_at += 1;
    let retired = key_id(&signer(3));
    policy.active.remove(&retired);
    policy.revoked.insert(retired);
    policy.active.insert(key_id(&signer(4)), Role::Bundle);
    policy.sign(&signer(1)).unwrap()
}

#[test]
fn independent_openssl_wire_vectors_match_byte_for_byte() {
    let c = cert();
    assert_eq!(
        encode(&c.policy.clone().sign(&signer(1)).unwrap()).unwrap(),
        POLICY
    );
    let p = plan().payload.sign(&signer(2), c.clone()).unwrap();
    assert_eq!(encode(&p).unwrap(), PLAN);
    p.verify_plan(&trust(), 20, "host-1", "snap-1", &PlanHistory::default())
        .unwrap();
    let m = bundle().payload.sign(&signer(3), c).unwrap();
    assert_eq!(encode(&m).unwrap(), BUNDLE);
    verify(&m, &trust()).unwrap();
}

#[test]
fn expired_future_and_invalid_intervals_have_distinct_outcomes() {
    let m = bundle();
    let t = trust();
    let h = BundleHistory::default();
    assert!(matches!(
        m.verify_bundle(&t, 14, &h),
        Err(Error::Future("document"))
    ));
    assert!(m.verify_bundle(&t, 15, &h).is_ok());
    assert!(m.verify_bundle(&t, 89, &h).is_ok());
    assert!(matches!(
        m.verify_bundle(&t, 90, &h),
        Err(Error::Expired("document"))
    ));
    assert!(matches!(
        m.verify_bundle(&t, 100, &h),
        Err(Error::Expired("key policy"))
    ));
    let mut bad = m.payload;
    bad.validity.expires_at = bad.validity.created_at;
    let result = bad.sign(&signer(3), cert()).and_then(|b| verify(&b, &t));
    assert!(matches!(result, Err(Error::Field(_))));
}

#[test]
fn blob_membership_contents_and_read_errors() {
    let m = bundle();
    let mut checked = m
        .verify_bundle(&trust(), 20, &BundleHistory::default())
        .unwrap();
    let id = sha256(b"blob");
    assert_eq!(checked.manifest().blobs, [id].into());
    checked.verify_blob(id, &b"blob"[..]).unwrap();
    assert!(matches!(
        checked.verify_blob(id, &b"blOb"[..]),
        Err(Error::BlobDigest)
    ));
    assert!(matches!(
        checked.verify_blob(sha256(b"x"), &b"x"[..]),
        Err(Error::UnknownBlob)
    ));
    struct Broken;
    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("broken input stream"))
        }
    }
    assert!(matches!(
        checked.verify_blob(id, Broken),
        Err(Error::BlobIo(_))
    ));
}

#[test]
fn cannot_reuse_or_backdate_after_checkpoint_reload() {
    let t = trust();
    let proposed = checkpoint(&resign_bundle(5, 17), &t);
    let h: BundleHistory = serde_json::from_slice(&encode(&proposed).unwrap()).unwrap();
    for seq in [4, 5] {
        assert!(matches!(
            resign_bundle(seq, 18).verify_bundle(&t, 20, &h),
            Err(Error::Sequence)
        ));
    }
    assert!(matches!(
        resign_bundle(9, 16).verify_bundle(&t, 20, &h),
        Err(Error::TimeRollback)
    ));
    assert!(resign_bundle(9, 17).verify_bundle(&t, 20, &h).is_ok());
}

#[test]
fn rotation_is_independent_durable_and_irreversible() {
    let old = trust();
    let t = old.update(rotate(), 20).unwrap();
    let new = bundle()
        .payload
        .sign(&signer(4), t.checkpoint().clone())
        .unwrap();
    verify(&new, &t).unwrap();
    assert!(matches!(verify(&bundle(), &t), Err(Error::Revoked)));
    assert!(matches!(t.update(cert(), 20), Err(Error::PolicyRollback)));
    let mut rollback = t.checkpoint().policy.clone();
    rollback.generation += 1;
    rollback.revoked.clear();
    assert!(matches!(
        t.update(rollback.sign(&signer(1)).unwrap(), 20),
        Err(Error::RevocationRollback)
    ));
    let restored = Root::from_public(key_id(&signer(1)))
        .unwrap()
        .restore(t.checkpoint().clone())
        .unwrap();
    assert!(matches!(verify(&bundle(), &restored), Err(Error::Revoked)));
    let mut stop = restored.checkpoint().policy.clone();
    stop.generation += 1;
    stop.revoked.extend(stop.active.keys().copied());
    stop.active.clear();
    let halted = restored.update(stop.sign(&signer(1)).unwrap(), 20).unwrap();
    assert!(matches!(verify(&new, &halted), Err(Error::Revoked)));
}

#[test]
fn reject_missing_revocation_and_same_generation_fork() {
    let old = trust();
    let mut candidate = rotate().policy;
    candidate.revoked.clear();
    assert!(matches!(
        old.update(candidate.sign(&signer(1)).unwrap(), 20),
        Err(Error::RevocationRollback)
    ));
    let mut fork = rotate().policy;
    fork.generation = cert().policy.generation;
    assert!(matches!(
        old.update(fork.sign(&signer(1)).unwrap(), 20),
        Err(Error::PolicyRollback)
    ));
}

#[test]
fn broken_chains_unknown_key_and_wrong_role_fail_closed() {
    let root = Root::from_public(key_id(&signer(1))).unwrap();
    let forged = cert().policy.sign(&signer(4)).unwrap();
    assert!(matches!(
        root.restore(forged.clone()),
        Err(Error::Delegation)
    ));
    let m = bundle().payload.sign(&signer(3), forged).unwrap();
    assert!(matches!(verify(&m, &trust()), Err(Error::PolicyMismatch)));
    for (seed, role) in [(2, true), (4, false)] {
        let m = bundle().payload.sign(&signer(seed), cert()).unwrap();
        let result = verify(&m, &trust());
        assert!(matches!(
            (role, result),
            (true, Err(Error::Role)) | (false, Err(Error::UnknownKey))
        ));
    }
    assert!(Root::from_public(Bytes([0; 32])).is_err());
    let mut bad = cert().policy;
    bad.active.insert(key_id(&signer(1)), Role::Bundle);
    assert!(matches!(
        root.restore(bad.sign(&signer(1)).unwrap()),
        Err(Error::Field(_))
    ));
}

#[test]
fn plan_requires_host_snapshot_preflight_and_single_claim() {
    let p = plan();
    let t = trust();
    let mut h = PlanHistory::default();
    assert!(matches!(
        p.verify_plan(&t, 20, "host-2", "snap-1", &h),
        Err(Error::Host)
    ));
    assert!(matches!(
        p.verify_plan(&t, 20, "host-1", "snap-2", &h),
        Err(Error::Snapshot)
    ));
    assert!(matches!(
        p.claim_plan(&t, 20, "host-1", "snap-1", sha256(b"other"), &mut h),
        Err(Error::Preflight)
    ));
    let digest = p.payload.action.dnf_preflight_hash;
    assert!(matches!(
        p.claim_plan(&t, 90, "host-1", "snap-1", digest, &mut h),
        Err(Error::Expired(_))
    ));
    assert_eq!(h, PlanHistory::default());
    p.claim_plan(&t, 20, "host-1", "snap-1", digest, &mut h)
        .unwrap();
    let restored = serde_json::from_slice(&encode(&h).unwrap()).unwrap();
    assert!(matches!(
        p.verify_plan(&t, 20, "host-1", "snap-1", &restored),
        Err(Error::PlanReplay)
    ));
    let mut prior = p.payload;
    prior.plan_id = "other".into();
    prior.validity.created_at -= 1;
    let signed = prior.sign(&signer(2), cert()).unwrap();
    assert!(matches!(
        signed.verify_plan(&t, 20, "host-1", "snap-1", &restored),
        Err(Error::TimeRollback)
    ));
}

#[test]
fn tampered_preflight_and_unsigned_extensions_are_rejected() {
    let mut p = plan();
    p.payload.action.dnf_preflight_hash = sha256(b"changed");
    assert!(matches!(
        p.verify_plan(&trust(), 20, "host-1", "snap-1", &PlanHistory::default()),
        Err(Error::Signature)
    ));
    let text = std::str::from_utf8(PLAN).unwrap();
    for bytes in [
        text.replace("\"action\":{", "\"action\":{\"command\":\"date\","),
        text.replace("\"plan_id\":", "\"plan_id\":\"other\",\"plan_id\":"),
        text.replace("example.service\"", "example.service\",\"example.service\""),
        format!("{text}\n"),
    ] {
        assert!(decode_plan(bytes.as_bytes()).is_err());
    }
    assert!(matches!(
        decode_bundle(&vec![0; MAX_WIRE_BYTES + 1]),
        Err(Error::Size)
    ));
    assert!(decode_plan(
        text.replace("\"schema_version\":1", "\"schema_version\":2")
            .as_bytes()
    )
    .is_err());
    let mut unsafe_plan = plan().payload;
    unsafe_plan.action.services = BTreeSet::from(["../example.service".into()]);
    assert!(unsafe_plan.sign(&signer(2), cert()).is_err());
}

#[test]
fn build_injected_root_matches_provisioned_bytes() {
    match option_env!("RHEL_CRYPTO_ROOT_PUBLIC_KEY") {
        Some(hex_key) => {
            let mut bytes = [0; 32];
            hex::decode_to_slice(hex_key, &mut bytes).unwrap();
            let root = Root::embedded().unwrap();
            assert_eq!(root.restore(cert()).is_ok(), bytes == key_id(&signer(1)).0);
        }
        None => assert!(matches!(Root::embedded(), Err(Error::MissingRoot))),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn any_changed_signature_bit_is_rejected(bit in 0..512usize) {
        let mut m = bundle();
        m.signature.0[bit / 8] ^= 1 << (bit % 8);
        prop_assert!(matches!(verify(&m, &trust()), Err(Error::Signature)));
    }
    #[test]
    fn unsigned_sequence_changes_never_verify(seq in 2u64..=u64::MAX) {
        let mut m = bundle();
        m.payload.sequence_number = seq;
        prop_assert!(matches!(verify(&m, &trust()), Err(Error::Signature)));
    }
    #[test]
    fn arbitrary_bytes_and_canonical_roundtrips(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(v) = decode_bundle(&bytes) { prop_assert_eq!(encode(&v).unwrap(), &bytes[..]); }
        if let Ok(v) = decode_plan(&bytes) { prop_assert_eq!(encode(&v).unwrap(), &bytes[..]); }
        if let Ok(v) = decode_policy(&bytes) { prop_assert_eq!(encode(&v).unwrap(), &bytes[..]); }
    }
}

#[test]
fn new_offline_root_requires_independent_reprovisioning_and_keeps_replay_history() {
    let old_root = Root::from_public(key_id(&signer(1))).unwrap();
    let new_root = Root::from_public(key_id(&signer(5))).unwrap();
    assert!(matches!(new_root.restore(cert()), Err(Error::Delegation)));
    let mut replacement = rotate().policy;
    replacement.revoked.insert(key_id(&signer(2)));
    replacement.active.remove(&key_id(&signer(2)));
    let replacement = replacement.sign(&signer(5)).unwrap();
    assert!(matches!(
        old_root.restore(replacement.clone()),
        Err(Error::Delegation)
    ));
    let new = new_root.restore(replacement.clone()).unwrap();
    let old_history = checkpoint(&bundle(), &trust());
    let signed = bundle()
        .payload
        .sign(&signer(4), replacement.clone())
        .unwrap();
    assert!(matches!(
        signed.verify_bundle(&new, 20, &old_history),
        Err(Error::Sequence)
    ));
    let next = resign_bundle(2, 15)
        .payload
        .sign(&signer(4), replacement)
        .unwrap();
    assert!(next.verify_bundle(&new, 20, &old_history).is_ok());
}

#[test]
fn unchanged_online_key_cannot_use_superseded_policy_even_before_expiry() {
    let t = trust();
    let rotated = t.update(rotate(), 20).unwrap();
    let mut h = PlanHistory::default();
    let p = plan();
    p.verify_plan(&t, 20, "host-1", "snap-1", &h).unwrap();
    assert!(matches!(
        p.claim_plan(
            &rotated,
            21,
            "host-1",
            "snap-1",
            p.payload.action.dnf_preflight_hash,
            &mut h
        ),
        Err(Error::PolicyMismatch)
    ));
    assert_eq!(h, PlanHistory::default());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn accepted_checkpoints_follow_signed_sequence_and_time_order(first_seq in 1..=10u64, second_seq in 1..=12u64,
                                                                  first_time in 12..=18u64, second_time in 12..=18u64) {
        let t = trust();
        let first = resign_bundle(first_seq, first_time);
        let checkpoint = checkpoint(&first, &t);
        let second = resign_bundle(second_seq, second_time);
        let accepted = second.verify_bundle(&t, 20, &checkpoint).is_ok();
        prop_assert_eq!(accepted, second_seq > first_seq && second_time >= first_time);
    }
}

#[test]
fn publication_rechecks_all_blobs_time_revocation_and_competing_imports() {
    let m = bundle();
    let t = trust();
    let h = BundleHistory::default();
    let stage = || m.verify_bundle(&t, 20, &h).unwrap();
    let full = || {
        let mut checked = stage();
        checked.verify_blob(sha256(b"blob"), &b"blob"[..]).unwrap();
        checked
    };
    assert!(matches!(
        stage().finish(&t, 20, &h),
        Err(Error::MissingBlobs(1))
    ));
    assert!(matches!(full().finish(&t, 90, &h), Err(Error::Expired(_))));
    assert!(matches!(
        full().finish(&t.update(rotate(), 20).unwrap(), 20, &h),
        Err(Error::Revoked)
    ));
    let competed = full().finish(&t, 20, &h).unwrap();
    assert!(matches!(
        full().finish(&t, 20, &competed),
        Err(Error::Sequence)
    ));
}

#[test]
fn rejects_unusable_plans_key_metadata_and_oversize_encodings() {
    let mut p = plan().payload;
    p.plan_id.clear();
    assert!(matches!(p.validate_fields(), Err(Error::Field(_))));
    let mut p = plan().payload;
    p.action.operation = RpmOperation::Undo {
        original_plan: "old".into(),
    };
    assert!(p.validate_fields().is_ok());
    p.action.operation = RpmOperation::Undo {
        original_plan: p.plan_id.clone(),
    };
    assert!(p.validate_fields().is_err());
    p.action.operation = RpmOperation::Upgrade(BTreeSet::new());
    assert!(p.validate_fields().is_err());
    p.action.changes.clear();
    assert!(p.validate_fields().is_err());
    let mut m = bundle().payload;
    m.sequence_number = 0;
    assert!(m.validate_fields().is_err());
    let mut invalid = cert().policy;
    invalid.generation = 0;
    let root = Root::from_public(key_id(&signer(1))).unwrap();
    assert!(matches!(
        root.restore(invalid.sign(&signer(1)).unwrap()),
        Err(Error::Field(_))
    ));
    let mut m = bundle().payload;
    m.validity.created_at = 9;
    assert!(matches!(
        verify(&m.sign(&signer(3), cert()).unwrap(), &trust()),
        Err(Error::Field(_))
    ));
    assert!(matches!(
        encode(&"a".repeat(MAX_WIRE_BYTES)),
        Err(Error::Size)
    ));
}
