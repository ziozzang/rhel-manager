use rhel_crypto::*;

const ORIGINAL: &[u8] = include_bytes!("vectors/bundle.json");
const LEGACY_POLICY: &[u8] = include_bytes!("vectors/policy.json");

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn cover() -> ExchangeCover {
    ExchangeCover {
        exchange: Exchange {
            exchange_id: "exchange-1".into(),
            issuer: "central".into(),
            recipient: "site-1".into(),
            purpose: ExchangePurpose::PatchRepository,
            artifact_format: SchemaV1,
            sequence: 8,
            length: ORIGINAL.len() as u64,
            digest: sha256(ORIGINAL),
        },
        validity: Validity {
            created_at: 15,
            expires_at: 80,
        },
    }
}

fn policy() -> SignedPolicy {
    KeyPolicy {
        generation: 1,
        validity: Validity {
            created_at: 10,
            expires_at: 100,
        },
        active: [
            (key_id(&key(5)), Role::Exchange),
            (key_id(&key(6)), Role::Bundle),
        ]
        .into(),
        revoked: Default::default(),
    }
    .sign(&key(4))
    .unwrap()
}

fn verify<'a>(
    s: &'a Signed<ExchangeCover>,
    policy: &TrustedPolicy,
    time: u64,
    original: &[u8],
) -> Result<&'a Exchange, Error> {
    s.verify_exchange(
        policy,
        time,
        "central",
        "site-1",
        ExchangePurpose::PatchRepository,
        original,
    )
}

#[test]
fn two_environments_read_same_cover_then_check_original_under_its_own_policy() {
    let p = policy();
    let signed = cover().sign(&key(5), p.clone()).unwrap();
    let media = encode(&signed).unwrap();
    let root = Root::from_public(key_id(&key(4))).unwrap();
    let sender = root.restore(p.clone()).unwrap();
    let receiver = root
        .restore(decode_policy(&encode(&p).unwrap()).unwrap())
        .unwrap();
    let received = decode_exchange(&media).unwrap();
    assert_eq!(
        verify(&signed, &sender, 20, ORIGINAL).unwrap(),
        verify(&received, &receiver, 21, ORIGINAL).unwrap()
    );
    assert!(decode_bundle(&media).is_err());
    let original_trust = Root::from_public(key_id(&key(1)))
        .unwrap()
        .restore(decode_policy(LEGACY_POLICY).unwrap())
        .unwrap();
    let original = decode_bundle(ORIGINAL).unwrap();
    assert_eq!(encode(&original).unwrap(), ORIGINAL);
    let history = BundleHistory::default();
    let mut checked = original
        .verify_bundle(&original_trust, 21, &history)
        .unwrap();
    checked.verify_blob(sha256(b"blob"), &b"blob"[..]).unwrap();
    checked.finish(&original_trust, 21, &history).unwrap();
}

#[test]
fn a_valid_cover_leaves_a_bad_inner_signature_for_the_original_importer_to_reject() {
    let mut inner = decode_bundle(ORIGINAL).unwrap();
    inner.signature.0[0] ^= 1;
    let bytes = encode(&inner).unwrap();
    let mut outer = cover();
    outer.exchange.digest = sha256(&bytes);
    outer.exchange.length = bytes.len() as u64;
    let p = policy();
    let trusted = Root::from_public(key_id(&key(4)))
        .unwrap()
        .restore(p.clone())
        .unwrap();
    let signed = outer.sign(&key(5), p).unwrap();
    verify(&signed, &trusted, 20, &bytes).unwrap();
    let original_trust = Root::from_public(key_id(&key(1)))
        .unwrap()
        .restore(decode_policy(LEGACY_POLICY).unwrap())
        .unwrap();
    assert!(matches!(
        decode_bundle(&bytes).unwrap().verify_bundle(
            &original_trust,
            20,
            &BundleHistory::default()
        ),
        Err(Error::Signature)
    ));
}

#[test]
fn route_format_purpose_and_bytes_are_bound() {
    let p = policy();
    let trust = Root::from_public(key_id(&key(4)))
        .unwrap()
        .restore(p.clone())
        .unwrap();
    let signed = cover().sign(&key(5), p).unwrap();
    for (issuer, recipient, purpose) in [
        ("central", "site-2", ExchangePurpose::PatchRepository),
        ("other", "site-1", ExchangePurpose::PatchRepository),
        ("central", "site-1", ExchangePurpose::SecurityDatabase),
    ] {
        assert!(matches!(
            signed.verify_exchange(&trust, 20, issuer, recipient, purpose, ORIGINAL),
            Err(Error::Field(_))
        ));
    }
    let wire = String::from_utf8(encode(&signed).unwrap()).unwrap();
    for (before, after) in [
        ("site-1", "site-2"),
        ("central", "other"),
        ("patch_repository", "security_database"),
        ("exchange-1", "exchange-2"),
        ("\"sequence\":8", "\"sequence\":9"),
    ] {
        assert!(wire.contains(before));
        let edited = decode_exchange(wire.replace(before, after).as_bytes()).unwrap();
        assert!(matches!(
            verify(&edited, &trust, 20, ORIGINAL),
            Err(Error::Signature)
        ));
    }
    assert!(decode_exchange(
        wire.replace("\"artifact_format\":1", "\"artifact_format\":2")
            .as_bytes()
    )
    .is_err());
    assert!(decode_exchange(wire.replace("patch_repository", "unknown").as_bytes()).is_err());
    let mut wrong = ORIGINAL.to_vec();
    wrong[0] ^= 1;
    assert!(matches!(
        verify(&signed, &trust, 20, &wrong),
        Err(Error::BlobDigest)
    ));
    for wrong in [&ORIGINAL[1..], &[ORIGINAL, b"x"].concat()[..]] {
        assert!(matches!(
            verify(&signed, &trust, 20, wrong),
            Err(Error::BlobSize)
        ));
    }
}

#[test]
fn expired_revoked_and_wrong_role_are_rejected() {
    let p = policy();
    let root = Root::from_public(key_id(&key(4))).unwrap();
    let trust = root.restore(p.clone()).unwrap();
    let signed = cover().sign(&key(5), p.clone()).unwrap();
    assert!(matches!(
        verify(&signed, &trust, 80, ORIGINAL),
        Err(Error::Expired("document"))
    ));
    assert!(matches!(
        verify(&signed, &trust, 14, ORIGINAL),
        Err(Error::Future("document"))
    ));
    let wrong = cover().sign(&key(6), p.clone()).unwrap();
    assert!(matches!(
        verify(&wrong, &trust, 20, ORIGINAL),
        Err(Error::Role)
    ));
    let mut next = p.policy;
    next.generation += 1;
    next.active.remove(&key_id(&key(5)));
    next.revoked.insert(key_id(&key(5)));
    let revoked = trust.update(next.sign(&key(4)).unwrap(), 20).unwrap();
    assert!(matches!(
        verify(&signed, &revoked, 20, ORIGINAL),
        Err(Error::Revoked)
    ));
}
