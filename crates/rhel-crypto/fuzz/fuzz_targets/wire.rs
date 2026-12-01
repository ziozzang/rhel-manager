#![no_main]
use libfuzzer_sys::fuzz_target;
use rhel_crypto::{
    decode_bundle, decode_plan, decode_policy, key_id, BundleHistory, PlanHistory, Root,
    SigningKey, TrustedPolicy,
};
use std::sync::OnceLock;

fuzz_target!(|bytes: &[u8]| {
    static TRUST: OnceLock<TrustedPolicy> = OnceLock::new();
    let root = || Root::from_public(key_id(&SigningKey::from_bytes(&[1; 32]))).unwrap();
    let trust = TRUST.get_or_init(|| {
        root()
            .restore(decode_policy(include_bytes!("../../tests/vectors/policy.json")).unwrap())
            .unwrap()
    });
    let _ = PlanHistory::restore(bytes);
    if let Ok(p) = decode_plan(bytes) {
        let _ = p.verify_plan(trust, 20, "host-1", "snap-1", &PlanHistory::default());
    }
    if let Ok(m) = decode_bundle(bytes) {
        let _ = m.verify_bundle(trust, 20, &BundleHistory::default());
    }
    if let Ok(policy) = decode_policy(bytes) {
        let _ = trust.update(policy, 20);
    }
});
