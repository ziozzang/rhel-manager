use proptest::prelude::*;
use rhel_core::rpmver::*;
use std::cmp::Ordering::{Equal, Greater, Less};

#[test]
fn upstream_vectors() -> Result<(), Box<dyn std::error::Error>> {
    // VER-T01 / VER-02. rpm/tests/rpmvercmp.at at 7c4768a, including 12 dnl rows.
    let fixture = include_str!("fixtures/rpmvercmp.tsv");
    assert_eq!(fixture.lines().count(), 103);
    for row in fixture.lines() {
        let mut fields = row.split('\t');
        let a = fields.next().ok_or("missing left")?;
        let b = fields.next().ok_or("missing right")?;
        assert_eq!(
            rpmvercmp(a, b) as i8,
            fields.next().ok_or("missing result")?.parse::<i8>()?,
            "{row}"
        );
    }
    Ok(())
}

#[test]
fn segment_edges() {
    // VER-03. VER-T02 separators, VER-T03 segment kind, VER-T04 zeros,
    // VER-T05 long numbers, VER-T06 tilde/caret, VER-T07 non-ASCII.
    for (a, b, want) in [
        ("1.0.", "1.0", Equal),
        ("1.0-", "1.0", Equal),
        ("+", "_", Equal),
        ("1.a", "1.1", Less),
        ("a", "1", Less),
        ("0", "00", Equal),
        ("1.0", "1.00", Equal),
        ("1.0", "1", Greater),
        ("1.0~", "1.0", Less),
        ("1.0~~", "1.0~", Less),
        ("1.0^", "1.0", Greater),
        ("1.0~rc1^git1", "1.0~rc1", Greater),
        ("1.1.α", "1.1.β", Equal),
        ("1.1.αα", "1.1.α", Equal),
        ("", "^", Less),
        ("^~", "^", Less),
        ("A", "a", Less),
    ] {
        assert_eq!(rpmvercmp(a, b), want, "{a} vs {b}");
    }
    let a = "9".repeat(45);
    assert_eq!(rpmvercmp(&a, &format!("1{}", "0".repeat(45))), Less);
    assert_eq!(rpmvercmp(&format!("{}8", "9".repeat(44)), &a), Less);
}

#[test]
fn sort_and_range_semantics() -> Result<(), EpochError> {
    // VER-07. VER-T08 EVR order, VER-T09 release-less ranges, VER-T10 epochs.
    assert_eq!(evr_compare("1.0", "1.0-1"), Less);
    assert_eq!(evr_compare("1.0", "1.0-~"), Less);
    for (flag, want) in [(">=", true), ("=", true), ("<", false)] {
        assert_eq!(check_evr_match("1.0-1", Some(flag), "1.0"), want);
    }
    assert!(check_evr_match("1:1.0", Some(">="), "2.0"));
    assert!(ranges_overlap("1", Sense::Equal, "1-2", Sense::Less)?);
    assert!(!ranges_overlap("1", Sense::Greater, "1", Sense::Less)?);
    for missing in [None, Some(""), Some("(none)")] {
        assert_eq!(parse_epoch(missing)?, 0);
    }
    for s in ["-1", "+1", "1x", "4294967296", " "] {
        assert!(parse_epoch(Some(s)).is_err(), "{s}");
    }
    assert_eq!(parse_epoch(Some("4294967295"))?, u32::MAX);
    assert_eq!(parse_evr("abc:1"), Err(EpochError::Invalid));
    assert!(parse_nevra("pkg-4294967296:1-2").is_none());
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100_000))]
    // VER-T12 / VER-05: independent triples, including equivalences and pre/post releases.
    #[test]
    fn segment_order_axioms(a in "[a-zA-Z0-9._+~^-]{0,24}",b in "[a-zA-Z0-9._+~^-]{0,24}",c in "[a-zA-Z0-9._+~^-]{0,24}"){
        let ab=rpmvercmp(&a,&b);
        let bc=rpmvercmp(&b,&c);
        let ac=rpmvercmp(&a,&c);
        prop_assert_eq!(rpmvercmp(&a,&a),Equal);
        prop_assert_eq!(ab,rpmvercmp(&b,&a).reverse());
        if ab!=Greater && bc!=Greater {prop_assert!(ac!=Greater);}
        if ab!=Less && bc!=Less {prop_assert!(ac!=Less);}
    }
}
