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
fn plan_body() -> PatchPlan {
    plan()
        .verify_plan(&trust(), 20, "host-1", "snap-1", &PlanHistory::default())
        .unwrap()
        .plan()
        .clone()
}
fn bundle_body() -> BundleManifest {
    bundle()
        .verify_bundle(&trust(), 20, &BundleHistory::default())
        .unwrap()
        .manifest()
        .clone()
}
fn edit_wire<T: serde::Serialize>(value: &T, old: &str, new: &str) -> Vec<u8> {
    let wire = String::from_utf8(encode(value).unwrap()).unwrap();
    assert!(wire.contains(old));
    wire.replace(old, new).into_bytes()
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
    let mut m = bundle_body();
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
    for (bytes, fixture) in [
        (
            c.policy.signing_bytes().unwrap(),
            include_str!("vectors/policy.hex"),
        ),
        (
            plan_body().signing_bytes(key_id(&signer(2)), &c).unwrap(),
            include_str!("vectors/plan.hex"),
        ),
        (
            bundle_body().signing_bytes(key_id(&signer(3)), &c).unwrap(),
            include_str!("vectors/bundle.hex"),
        ),
    ] {
        assert_eq!(hex::encode(bytes), fixture.trim_end());
    }
    assert_eq!(
        encode(&c.policy.clone().sign(&signer(1)).unwrap()).unwrap(),
        POLICY
    );
    let p = plan_body().sign(&signer(2), c.clone()).unwrap();
    assert_eq!(encode(&p).unwrap(), PLAN);
    p.verify_plan(&trust(), 20, "host-1", "snap-1", &PlanHistory::default())
        .unwrap();
    let m = bundle_body().sign(&signer(3), c).unwrap();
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
    let mut bad = bundle_body();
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
    assert_eq!(checked.manifest().blobs, [(id, 4)].into());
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
    let new = bundle_body()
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
    let m = bundle_body().sign(&signer(3), forged).unwrap();
    assert!(matches!(verify(&m, &trust()), Err(Error::PolicyMismatch)));
    for (seed, role) in [(2, true), (4, false)] {
        let m = bundle_body().sign(&signer(seed), cert()).unwrap();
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
    let digest = plan_body().action.dnf_preflight_hash;
    assert!(matches!(
        p.claim_plan(&t, 90, "host-1", "snap-1", digest, &mut h),
        Err(Error::Expired(_))
    ));
    assert_eq!(h, PlanHistory::default());
    p.claim_plan(&t, 20, "host-1", "snap-1", digest, &mut h)
        .unwrap();
    let restored = PlanHistory::restore(&encode(&h).unwrap()).unwrap();
    assert!(matches!(
        p.verify_plan(&t, 20, "host-1", "snap-1", &restored),
        Err(Error::PlanReplay)
    ));
    let mut prior = plan_body();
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
    let p = decode_plan(&edit_wire(&plan(), "40295f7c", "50295f7c")).unwrap();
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
    let mut unsafe_plan = plan_body();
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
        let m = decode_bundle(&edit_wire(&bundle(),"\"sequence_number\":1",&format!("\"sequence_number\":{seq}"))).unwrap();
        prop_assert!(matches!(verify(&m, &trust()), Err(Error::Signature)));
    }
    #[test]
    fn canonical_signed_roundtrips(id in "[a-z0-9]{1,32}", size in 0..=MAX_BLOB_BYTES, sequence in 1..=u64::MAX, preview in any::<bool>()) {
        let mut payload = plan_body();
        payload.plan_id = id;
        payload.action.dry_run = preview;
        let p = payload.sign(&signer(2),cert()).unwrap();
        let bytes = encode(&p).unwrap();
        prop_assert_eq!(encode(&decode_plan(&bytes).unwrap()).unwrap(),bytes);
        let mut m = bundle_body();
        m.sequence_number=sequence;
        m.blobs.insert(sha256(b"blob"),size);
        let bytes=encode(&m.sign(&signer(3),cert()).unwrap()).unwrap();
        prop_assert_eq!(encode(&decode_bundle(&bytes).unwrap()).unwrap(),bytes);
        let mut policy = cert().policy;
        policy.generation = sequence;
        let bytes = encode(&policy.sign(&signer(1)).unwrap()).unwrap();
        prop_assert_eq!(encode(&decode_policy(&bytes).unwrap()).unwrap(),bytes);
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
    let signed = bundle_body().sign(&signer(4), replacement.clone()).unwrap();
    assert!(matches!(
        signed.verify_bundle(&new, 20, &old_history),
        Err(Error::Sequence)
    ));
    let mut next = bundle_body();
    next.sequence_number = 2;
    let next = next.sign(&signer(4), replacement).unwrap();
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
            plan_body().action.dnf_preflight_hash,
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
    let mut p = plan_body();
    p.plan_id.clear();
    assert!(matches!(p.validate_fields(), Err(Error::Field(_))));
    let mut p = plan_body();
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
    let mut m = bundle_body();
    m.sequence_number = 0;
    assert!(m.validate_fields().is_err());
    let mut invalid = cert().policy;
    invalid.generation = 0;
    let root = Root::from_public(key_id(&signer(1))).unwrap();
    assert!(matches!(
        root.restore(invalid.sign(&signer(1)).unwrap()),
        Err(Error::Field(_))
    ));
    let mut m = bundle_body();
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

// Create a correctly signed envelope without calling the producer's field checks.
fn raw_bundle(m: &BundleManifest, domain: &str) -> Signed<BundleManifest> {
    use ed25519_dalek::Signer;
    #[derive(serde::Serialize)]
    struct Wire<'a> {
        schema_version: SchemaV1,
        policy: SignedPolicy,
        key_id: KeyId,
        payload: &'a BundleManifest,
        signature: Bytes<64>,
    }
    let key = signer(3);
    let id = key_id(&key);
    let policy = cert();
    let sig = key.sign(&encode(&(domain, id, &policy, m)).unwrap());
    decode_bundle(
        &encode(&Wire {
            schema_version: SchemaV1,
            policy,
            key_id: id,
            payload: m,
            signature: Bytes(sig.to_bytes()),
        })
        .unwrap(),
    )
    .unwrap()
}

#[test]
fn preview_only_claim_is_rejected_without_changing_history() {
    let mut p = plan_body();
    p.action.dry_run = true;
    let hash = p.action.dnf_preflight_hash;
    let p = p.sign(&signer(2), cert()).unwrap();
    let mut h = PlanHistory::default();
    let t = trust();
    assert!(
        p.verify_plan(&t, 20, "host-1", "snap-1", &h)
            .unwrap()
            .plan()
            .action
            .dry_run
    );
    assert!(matches!(
        p.claim_plan(&t, 20, "host-1", "snap-1", hash, &mut h),
        Err(Error::DryRunOnly)
    ));
    assert_eq!(h, PlanHistory::default());
}

#[test]
fn signed_inventory_bounds_reads_counts_and_total_bytes() {
    use std::io::Read;
    let b = bundle();
    let t = trust();
    let h = BundleHistory::default();
    let mut staged = b.verify_bundle(&t, 20, &h).unwrap();
    let id = sha256(b"blob");
    staged.verify_blob(id, &b"blob"[..]).unwrap();
    let mut stream = std::io::repeat(0).take(100);
    assert!(matches!(
        staged.verify_blob(id, &mut stream),
        Err(Error::BlobSize)
    ));
    assert_eq!(stream.limit(), 95);
    assert!(matches!(
        staged.verify_blob(id, &b"blo"[..]),
        Err(Error::BlobSize)
    ));
    assert!(matches!(
        staged.finish(&t, 20, &h),
        Err(Error::MissingBlobs(1))
    ));
    let tampered = decode_bundle(&edit_wire(
        &b,
        &format!("{}\":4", hex::encode(id.0)),
        &format!("{}\":5", hex::encode(id.0)),
    ))
    .unwrap();
    assert!(matches!(verify(&tampered, &t), Err(Error::Signature)));
    let mut body = bundle_body();
    body.blobs.insert(id, u64::MAX);
    assert!(matches!(
        verify(&raw_bundle(&body, BundleManifest::DOMAIN), &t),
        Err(Error::BlobSize)
    ));
    body.blobs = (0..MAX_BUNDLE_BYTES / MAX_BLOB_BYTES)
        .map(|i| (sha256(&i.to_le_bytes()), MAX_BLOB_BYTES))
        .collect();
    assert!(body.validate_fields().is_ok());
    body.blobs.insert(id, 1);
    assert!(matches!(body.validate_fields(), Err(Error::BlobSize)));
    body.blobs = (0..=MAX_BLOBS)
        .map(|i| (sha256(&i.to_le_bytes()), 0))
        .collect();
    assert!(matches!(body.validate_fields(), Err(Error::BlobSize)));
}

#[test]
fn validity_bounds_apply_to_received_signatures_and_policy_updates() {
    let t = trust();
    let mut m = bundle_body();
    for length in [0, MAX_DOCUMENT_SECONDS + 1] {
        m.validity.expires_at = m.validity.created_at + length;
        assert!(matches!(
            verify(&raw_bundle(&m, BundleManifest::DOMAIN), &t),
            Err(Error::Field(_))
        ));
    }
    m.validity.expires_at = m.validity.created_at + MAX_DOCUMENT_SECONDS;
    verify(&raw_bundle(&m, BundleManifest::DOMAIN), &t).unwrap();
    let mut p = rotate().policy;
    p.validity.expires_at = p.validity.created_at + MAX_POLICY_SECONDS + 1;
    assert!(matches!(
        t.update(p.sign(&signer(1)).unwrap(), 20),
        Err(Error::Field(_))
    ));
    let mut p = rotate().policy;
    p.validity.expires_at = 20;
    assert!(matches!(
        t.update(p.sign(&signer(1)).unwrap(), 20),
        Err(Error::Expired("key policy"))
    ));
    let mut p = rotate().policy;
    p.validity.created_at = 9;
    assert!(matches!(
        t.update(p.sign(&signer(1)).unwrap(), 20),
        Err(Error::PolicyRollback)
    ));
    let mut p = rotate().policy;
    p.active.insert(key_id(&signer(2)), Role::Bundle);
    assert!(matches!(
        t.update(p.sign(&signer(1)).unwrap(), 20),
        Err(Error::RevocationRollback)
    ));
}

#[test]
fn plan_role_and_document_domains_are_independent() {
    let p = plan_body().sign(&signer(3), cert()).unwrap();
    assert!(matches!(
        p.verify_plan(&trust(), 20, "host-1", "snap-1", &PlanHistory::default()),
        Err(Error::Role)
    ));
    assert!(matches!(
        verify(&raw_bundle(&bundle_body(), PatchPlan::DOMAIN), &trust()),
        Err(Error::Signature)
    ));
}

#[test]
fn transaction_targets_hash_and_completed_undo_are_bound() {
    let t = trust();
    let p = plan_body();
    let hash = dnf_preflight_hash(&p.action.changes);
    assert_eq!(hash, p.action.dnf_preflight_hash);
    let mut invalid = p.clone();
    let mut change = invalid.action.changes.pop_first().unwrap();
    change.kind = ChangeKind::Remove;
    invalid.action.changes.insert(change);
    assert!(matches!(invalid.validate_fields(), Err(Error::Preflight)));
    invalid.action.dnf_preflight_hash = dnf_preflight_hash(&invalid.action.changes);
    assert!(matches!(
        invalid.validate_fields(),
        Err(Error::Field("target missing from transaction"))
    ));
    let mut undo = p.clone();
    undo.action.operation = RpmOperation::Undo {
        original_plan: p.plan_id.clone(),
    };
    undo.plan_id = "undo-1".into();
    let undo = undo.sign(&signer(2), cert()).unwrap();
    let signed = p.sign(&signer(2), cert()).unwrap();
    let mut h = PlanHistory::default();
    let can_undo = |h: &PlanHistory| undo.verify_plan(&t, 20, "host-1", "snap-1", h).map(|_| ());
    assert!(matches!(can_undo(&h), Err(Error::UnknownUndo)));
    let claim = signed
        .claim_plan(&t, 20, "host-1", "snap-1", hash, &mut h)
        .unwrap();
    assert!(matches!(can_undo(&h), Err(Error::UnknownUndo)));
    h.mark_completed(claim).unwrap();
    let restored = PlanHistory::restore(&encode(&h).unwrap()).unwrap();
    can_undo(&restored).unwrap();
}

#[test]
fn journal_capacity_preserves_old_ids_including_after_reload() {
    let history = |count: usize| {
        let ids: BTreeSet<_> = (0..count).map(|i| format!("prior-{i}")).collect();
        format!(
            "{{\"schema_version\":1,\"consumed\":{},\"created_at\":12}}",
            serde_json::to_string(&ids).unwrap()
        )
    };
    let mut full = PlanHistory::restore(history(MAX_PLAN_IDS).as_bytes()).unwrap();
    let before = full.clone();
    let p = plan();
    assert!(matches!(
        p.claim_plan(
            &trust(),
            20,
            "host-1",
            "snap-1",
            plan_body().action.dnf_preflight_hash,
            &mut full
        ),
        Err(Error::JournalFull)
    ));
    assert_eq!(full, before);
    assert!(PlanHistory::restore(history(MAX_PLAN_IDS + 1).as_bytes()).is_err());
    assert!(matches!(
        PlanHistory::restore(&vec![0; MAX_WIRE_BYTES + 1]),
        Err(Error::Size)
    ));
}

#[test]
fn rfc8032_section_7_1_empty_message() {
    use ed25519_dalek::Signer;
    let seed =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
    let key = SigningKey::from_bytes(&seed.try_into().unwrap());
    assert_eq!(
        hex::encode(key_id(&key).0),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let signature = key.sign(b"");
    assert_eq!(
        hex::encode(signature.to_bytes()),
        concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
    );
    key.verifying_key().verify_strict(b"", &signature).unwrap();
}

#[test]
fn completed_time_bound_ids_can_be_retired_without_allowing_replay() {
    let mut ids: BTreeSet<_> = (1..MAX_PLAN_IDS).map(|i| format!("legacy-{i}")).collect();
    ids.insert("14@old".into());
    let bytes = format!(
        "{{\"schema_version\":1,\"consumed\":{},\"completed\":[\"14@old\"],\"created_at\":14}}",
        serde_json::to_string(&ids).unwrap()
    );
    let mut h = PlanHistory::restore(bytes.as_bytes()).unwrap();
    let t = trust();
    let mut p = plan_body();
    p.plan_id = "15@current".into();
    let sig = p.clone().sign(&signer(2), cert()).unwrap();
    let claim = sig
        .claim_plan(
            &t,
            20,
            "host-1",
            "snap-1",
            p.action.dnf_preflight_hash,
            &mut h,
        )
        .unwrap();
    h.mark_completed(claim).unwrap();
    let restored = PlanHistory::restore(&encode(&h).unwrap()).unwrap();
    p.plan_id = "14@old".into();
    assert!(p.clone().sign(&signer(2), cert()).is_err());
    p.validity.created_at = 14;
    assert!(matches!(
        p.sign(&signer(2), cert())
            .unwrap()
            .verify_plan(&t, 20, "host-1", "snap-1", &restored),
        Err(Error::TimeRollback)
    ));
}

#[test]
fn repeated_policy_install_is_idempotent_and_overlapping_keys_are_rejected() {
    let current = trust();
    assert_eq!(
        current.update(cert(), 20).unwrap().checkpoint(),
        current.checkpoint()
    );
    let mut p = cert().policy;
    p.revoked.insert(key_id(&signer(2)));
    assert!(matches!(
        Root::from_public(key_id(&signer(1)))
            .unwrap()
            .restore(p.sign(&signer(1)).unwrap()),
        Err(Error::Field(_))
    ));
}

#[test]
fn malformed_plan_identifiers_packages_and_oversized_sets_are_rejected() {
    let base = plan_body();
    for invalid in [
        "01@x".to_owned(),
        format!("15@{}", "a".repeat(255)),
        "a".repeat(256),
    ] {
        let mut p = base.clone();
        p.plan_id = invalid;
        assert!(p.validate_fields().is_err());
    }
    let mut p = base.clone();
    p.snapshot_id.clear();
    assert!(p.validate_fields().is_err());
    let mut p = base.clone();
    p.action.host_id.clear();
    assert!(p.validate_fields().is_err());
    let valid_change = base.action.changes.first().unwrap();
    for field in ["name", "arch", "version", "release"] {
        let mut change = valid_change.clone();
        let pkg = &mut change.package;
        match field {
            "name" => pkg.name.clear(),
            "arch" => pkg.arch.clear(),
            "version" => pkg.version.clear(),
            _ => pkg.release.clear(),
        }
        let mut p = base.clone();
        p.action.changes = [change.clone()].into();
        assert!(p.validate_fields().is_err());
        p.action.changes = base.action.changes.clone();
        p.action.operation = RpmOperation::Install([change.package].into());
        assert!(p.validate_fields().is_err());
    }
    let mut p = base.clone();
    p.action.changes = (0..2049)
        .map(|n| {
            let mut change = valid_change.clone();
            change.package.epoch = n;
            change
        })
        .collect();
    assert!(p.validate_fields().is_err());
    let many = p.action.changes.iter().map(|c| c.package.clone()).collect();
    p.action.changes = base.action.changes.clone();
    p.action.operation = RpmOperation::Downgrade(many);
    assert!(p.validate_fields().is_err());
    let mut p = base.clone();
    p.action.services = (0..257).map(|n| format!("unit-{n}.service")).collect();
    assert!(p.validate_fields().is_err());
    for (id, valid) in [("15@old", true), ("bad@old", false)] {
        let mut p = base.clone();
        p.action.operation = RpmOperation::Undo {
            original_plan: id.into(),
        };
        assert_eq!(p.validate_fields().is_ok(), valid);
    }
}

#[test]
fn restored_journal_membership_and_signed_document_boundaries() {
    for wire in [
        r#"{"schema_version":1,"consumed":[],"completed":["missing"],"created_at":12}"#,
        r#"{"schema_version":1,"consumed":["13@future"],"created_at":12}"#,
    ] {
        assert!(PlanHistory::restore(wire.as_bytes()).is_err());
    }
    let signed = plan();
    let t = trust();
    let mut first = PlanHistory::default();
    let claim = signed
        .claim_plan(
            &t,
            20,
            "host-1",
            "snap-1",
            plan_body().action.dnf_preflight_hash,
            &mut first,
        )
        .unwrap();
    assert!(matches!(
        PlanHistory::default().mark_completed(claim),
        Err(Error::UnknownUndo)
    ));
    let mut p = plan_body();
    p.validity.created_at = 9;
    assert!(matches!(
        p.sign(&signer(2), cert())
            .unwrap()
            .verify_plan(&t, 20, "host-1", "snap-1", &first),
        Err(Error::Field(_))
    ));
    let mut m = bundle_body();
    m.snapshot_id.clear();
    assert!(matches!(
        verify(&raw_bundle(&m, BundleManifest::DOMAIN), &t),
        Err(Error::Field(_))
    ));
    let mut spaced = BUNDLE.to_vec();
    spaced.push(b' ');
    assert!(matches!(decode_bundle(&spaced), Err(Error::Encoding)));
    assert!(encode(&String::from("short")).is_ok());
}
