use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use rhel_mirror_policy::Evr;
use std::process::{Command, Stdio};

fn evr(raw: &str) -> Evr {
    raw.to_owned().try_into().unwrap()
}

proptest! {
    #[test]
    fn ordering_is_transitive(a in "[a-zA-Z0-9._~^+]{1,24}", b in "[a-zA-Z0-9._~^+]{1,24}", c in "[a-zA-Z0-9._~^+]{1,24}") {
        let (a,b,c) = (evr(&a),evr(&b),evr(&c));
        prop_assert_eq!(a.compare(&b),b.compare(&a).reverse());
        if !a.compare(&b).is_gt() && !b.compare(&c).is_gt() {
            prop_assert!(!a.compare(&c).is_gt());
        }
    }
}

#[test]
fn differential_against_rpm() {
    let edges = [
        "0",
        "00",
        "1",
        "1.",
        "1.0",
        "1.0~rc1",
        "1.0^git1",
        "1.0.1",
        "1.0-~rc",
        "1.0-^post",
        "0:1.0-1",
        "1:0-1",
        "1.α",
        "1.β",
        "1.a",
        "1.999999999999999999999999999999999999999999999",
    ];
    let mut pairs = Vec::new();
    for a in edges {
        for b in edges {
            pairs.push((a.to_string(), b.to_string()));
        }
    }
    let mut runner = TestRunner::deterministic();
    let text = "[0-9a-zA-Z~^+._]{1,24}";
    let arbitrary = (text, text, 0..4u32, 0..4u32, 0..4u32);
    for _ in 0..50_000 {
        let (a, b, ea, eb, mode) = arbitrary.new_tree(&mut runner).unwrap().current();
        pairs.push(match mode {
            0 => (format!("{ea}:{a}-1"), format!("{eb}:{b}-1")),
            1 => (format!("2:4-{a}"), format!("2:4-{b}")),
            2 => (a.clone(), format!("{a}{b}")),
            _ => (a, b),
        });
    }
    let oracle = r#"
import json, rpm, sys
def label(raw):
    e, colon, vr = raw.partition(':')
    v, dash, r = (vr if colon else e).partition('-')
    return (e if colon else '0', v, r if dash else None)
json.dump([rpm.labelCompare(label(a),label(b)) for a,b in json.load(sys.stdin)],sys.stdout)
"#;
    let mut proc = Command::new("/usr/bin/python3")
        .args(["-I", "-c", oracle])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(proc.stdin.take().unwrap(), &pairs).unwrap();
    let result = proc.wait_with_output().unwrap();
    assert!(result.status.success(), "requires python3-rpm");
    let expected: Vec<i32> = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(pairs.len(), expected.len());
    for ((a, b), sign) in pairs.into_iter().zip(expected) {
        assert_eq!(evr(&a).compare(&evr(&b)), sign.cmp(&0), "{a:?} vs {b:?}");
    }
}
