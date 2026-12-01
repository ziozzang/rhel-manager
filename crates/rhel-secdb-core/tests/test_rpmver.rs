use rhel_secdb_core::rpmver::{
    check_evr_match, evr_compare, label_compare, parse_nevra, rpmvercmp,
};
use std::cmp::Ordering;

#[test]
fn test_rpmvercmp_numeric_vs_lexicographic() {
    assert_eq!(rpmvercmp("1.0-10.el9", "1.0-2.el9"), Ordering::Greater);
    assert_eq!(
        label_compare(("0", "1.0", "10.el9"), ("0", "1.0", "2.el9")),
        Ordering::Greater
    );
    assert_eq!(rpmvercmp("001.0", "1.0"), Ordering::Equal);
    assert_eq!(rpmvercmp("1.0.1", "1.0.a"), Ordering::Greater);
}

#[test]
fn test_rpmvercmp_epoch_precedence() {
    assert_eq!(
        label_compare(("1", "1.0", "1.el9"), ("0", "9.9", "99.el9")),
        Ordering::Greater
    );
    assert_eq!(
        label_compare(("", "3.0.7", "27.el9_4"), ("0", "3.0.7", "27.el9_4")),
        Ordering::Equal
    );
    assert_eq!(
        evr_compare("1:3.0.7-27.el9_4", "0:3.0.8-1.el9"),
        Ordering::Greater
    );
}

#[test]
fn test_rpmvercmp_tilde_prerelease() {
    assert_eq!(rpmvercmp("1.0~rc1", "1.0"), Ordering::Less);
    assert_eq!(rpmvercmp("1.0~beta1", "1.0~rc1"), Ordering::Less);
    assert_eq!(rpmvercmp("1.0~rc1", "1.0~rc1"), Ordering::Equal);
    assert_eq!(rpmvercmp("1.0~", "1.0"), Ordering::Less);
}

#[test]
fn test_rpmvercmp_caret_postrelease() {
    assert_eq!(rpmvercmp("1.0^20240101", "1.0"), Ordering::Greater);
    assert_eq!(rpmvercmp("1.0^20240101", "1.0.1"), Ordering::Less);
    assert_eq!(rpmvercmp("1.0~rc1", "1.0^20240101"), Ordering::Less);
    assert_eq!(
        rpmvercmp("1.0^20240101gitabc", "1.0^20240102gitdef"),
        Ordering::Less
    );
}

#[test]
fn test_parse_nevra_and_evr_match() {
    let n = parse_nevra("openssl-1:3.0.7-27.el9_4.x86_64").expect("valid nevra");
    assert_eq!(n.name, "openssl");
    assert_eq!(n.epoch, "1");
    assert_eq!(n.version, "3.0.7");
    assert_eq!(n.release, "27.el9_4");
    assert_eq!(n.arch, "x86_64");

    let n2 = parse_nevra("glibc-2.34-100.el9_4.2.x86_64.rpm").expect("valid nevra with .rpm");
    assert_eq!(n2.name, "glibc");
    assert_eq!(n2.epoch, "0");
    assert_eq!(n2.version, "2.34");
    assert_eq!(n2.release, "100.el9_4.2");
    assert_eq!(n2.arch, "x86_64");

    assert!(check_evr_match(
        "1:3.0.7-27.el9_4",
        Some("GE"),
        "1:3.0.7-20.el9"
    ));
    assert!(!check_evr_match(
        "1:3.0.7-19.el9",
        Some("GE"),
        "1:3.0.7-20.el9"
    ));
    assert!(check_evr_match("0:2.34-100.el9", Some("GE"), "0:2.34"));
    assert!(check_evr_match("", None, ""));
}

#[test]
fn empty_release_precedes_a_numbered_release() {
    assert_eq!(
        label_compare(("", "01.0", ""), ("0", "1.0", "")),
        Ordering::Equal
    );
    assert_eq!(
        label_compare(("0", "1.0", ""), ("0", "1.0", "1")),
        Ordering::Less
    );
}
