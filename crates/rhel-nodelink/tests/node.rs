use proptest::prelude::*;
use rhel_nodelink::*;
fn host() -> HostId {
    "node-a".to_owned().try_into().unwrap()
}
fn state(rv: u64) -> Response {
    Response::State(NodeState {
        host: host(),
        resource_version: rv,
        generation: 0,
        desired: Desired { plan_sha256: None },
        status: Status::default(),
    })
}
#[test]
fn watch_checkpoints_after_apply_and_rejects_gaps() {
    let mut cursor = WatchCursor::default();
    assert!(matches!(cursor.next_request(), Request::List));
    cursor.receive(&host(), state(9), |_| Ok(())).unwrap();
    assert!(cursor
        .receive(&host(), state(10), |_| Err(Error::Conflict))
        .is_err());
    assert_eq!(cursor.version(), Some(9));
    assert!(cursor.receive(&host(), state(11), |_| Ok(())).is_err());
    assert!(cursor
        .receive(&"other".to_owned().try_into().unwrap(), state(10), |_| Ok(
            ()
        ))
        .is_err());
    cursor.receive(&host(), state(10), |_| Ok(())).unwrap();
    cursor
        .receive(&host(), Response::Gone, |_| panic!())
        .unwrap();
    assert!(matches!(cursor.next_request(), Request::List));
    cursor.receive(&host(), state(1000), |_| Ok(())).unwrap();
}
#[test]
fn bounded_strict_wire() {
    assert!(matches!(
        decode::<Request>(&vec![0; MAX_MESSAGE + 1]),
        Err(Error::TooLarge)
    ));
    for input in [
        r#"{"watch":{"resourceVersion":2,"host":"other"}}"#,
        r#"{"exec":{"path":"x"}}"#,
        r#"{"watch":{"resourceVersion":1,"resourceVersion":2}}"#,
    ] {
        let envelope = format!(r#"{{"schema_version":1,"payload":{input}}}"#);
        assert!(decode::<Request>(envelope.as_bytes()).is_err());
    }
    assert!(matches!(
        decode::<Request>(br#"{"schema_version":2,"payload":"list"}"#),
        Err(Error::Invalid("schema_version"))
    ));
    assert!(matches!(
        decode::<Request>(&encode(&Request::Lease).unwrap()).unwrap(),
        Request::Lease
    ));
    for id in ["-x", "x-", "foo.bar", "A", ""] {
        assert!(HostId::try_from(id.to_owned()).is_err());
    }
    assert!(PinnedRoots::default().bootstrap().is_err());
    assert!(ca_pin(&vec![0; MAX_DER + 1]).is_err());
}
#[test]
fn retry_jitter_is_bounded_and_resets_on_success() {
    let mut c = WatchCursor::resume(3);
    for i in 0..80 {
        let ms = c.retry_delay().unwrap().as_millis();
        let hi = (250u128 << i.min(12)).min(900_000);
        assert!((hi / 2..=hi).contains(&ms));
    }
    c.receive(&host(), Response::Timeout, |_| Ok(())).unwrap();
    assert!(c.retry_delay().unwrap().as_millis() <= 250);
}
proptest! {
    #[test]
    fn wire_parsers_are_total(bytes in proptest::collection::vec(any::<u8>(),0..4096)) {
        let _ = decode::<Enrollment>(&bytes);
        let _ = decode::<Request>(&bytes);
        let _ = decode::<Response>(&bytes);
        let _ = ca_pin(&bytes);
    }
    #[test]
    fn lease_boundary(last in any::<i64>(), now in any::<i64>(), interval in 1..=u32::MAX, grace in any::<u32>()) {
        let p=LeasePolicy::new(interval,grace).unwrap();
        let age=i128::from(now)-i128::from(last);
        prop_assert_eq!(p.ready(Some(last),now),age>=0 && age<(i128::from(interval)+i128::from(grace))*1000);
        prop_assert!(!p.ready(None,now));
    }
}

#[test]
fn ca_pin_matches_openssl_spki_digest() {
    let der = include_bytes!("../fuzz/seeds/ca.der");
    assert_eq!(
        ca_pin(der).unwrap(),
        "sha256:f2c000dedd52a151fcf2db2b88fa4c32d4dd6fd90779b742e5fa631dc32410ce"
    );
    let mut trailing = der.to_vec();
    trailing.push(0);
    assert!(ca_pin(&trailing).is_err());
}
proptest! {
    #[test]
    fn resumed_events_are_applied_in_order(start in 1..1_000_000u64, count in 1..64u64, fail_at in 0..64u64) {
        let mut cursor = WatchCursor::resume(start);
        for offset in 1..=count {
            let version = start + offset;
            if offset == fail_at {
                prop_assert!(cursor.receive(&host(), state(version), |_| Err(Error::Conflict)).is_err());
                prop_assert_eq!(cursor.version(), Some(version-1));
            }
            cursor.receive(&host(), state(version), |_| Ok(())).unwrap();
            prop_assert_eq!(cursor.version(),Some(version));
        }
    }
}
