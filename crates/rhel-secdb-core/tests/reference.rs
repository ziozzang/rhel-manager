use rhel_secdb_core::{
    cvss::cvss_roundup,
    db::open_in_memory,
    evidence::{record, Facts, Metric, Revision, Source},
    vendor::{assess, Product, Status},
};
use std::collections::{BTreeMap, BTreeSet};

fn revision<'a>(source: Source, id: &'a str, raw: &'a [u8]) -> Revision<'a> {
    Revision {
        source,
        advisory: id,
        vulnerability: id,
        raw,
        modified_us: 1,
        collected_us: 2,
        withdrawn: false,
    }
}

#[test]
fn ubi9_vendor_verdicts_survive_external_evidence() {
    let mut conn = open_in_memory().unwrap();
    let mut docs = BTreeMap::<_, Facts>::new();
    let mut expected = BTreeSet::new();
    for line in include_str!("data/ubi9.tsv").lines() {
        let columns: Vec<_> = line.split('\t').collect();
        let [cve, name, cpe, installed, status, fix, verdict] = columns.as_slice() else {
            panic!("bad fixture")
        };
        let status = match *status {
            "fixed" => Status::Fixed,
            "known_not_affected" => Status::NotAffected,
            _ => panic!("bad status"),
        };
        docs.entry(*cve).or_default().products.push(Product {
            package: name.to_string(),
            cpe: cpe.to_string(),
            module_stream: String::new(),
            arch: (!fix.is_empty()).then(|| "x86_64".into()),
            status,
            action: None,
            fixed_nevra: (!fix.is_empty()).then(|| fix.to_string()),
            erratum: None,
        });
        expected.insert((*cve, *installed, *cpe, *verdict));
    }
    assert_eq!(docs.len(), 6);
    assert_eq!(expected.len(), 12);
    for (id, facts) in docs {
        record(
            &mut conn,
            revision(Source::Csaf, id, include_bytes!("data/ubi9.tsv")),
            facts,
        )
        .unwrap();
    }
    for with_external in [false, true] {
        if with_external {
            for (id, score) in [
                ("CVE-2024-3094", "0.308320000"),
                ("CVE-2023-4911", "0.637690000"),
                ("CVE-2023-38545", "0.179570000"),
                ("CVE-2023-0464", "0.061550000"),
                ("CVE-2022-3786", "0.037180000"),
                ("CVE-2022-3602", "0.770690000"),
            ] {
                record(
                    &mut conn,
                    revision(Source::Epss, id, score.as_bytes()),
                    Facts {
                        metrics: vec![Metric {
                            kind: "EPSS".into(),
                            value: Some(score.into()),
                            vector: None,
                            version: None,
                            issuer: Some("FIRST".into()),
                        }],
                        ..Facts::default()
                    },
                )
                .unwrap();
            }
            record(
                &mut conn,
                revision(Source::Kev, "CVE-2023-4911", b"2026.11.30"),
                Facts::default(),
            )
            .unwrap();
            record(
                &mut conn,
                revision(Source::Nvd, "CVE-2024-3094", b"upstream evidence"),
                Facts {
                    metrics: vec![Metric {
                        kind: "CVSS".into(),
                        value: Some("10.0".into()),
                        vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H".into()),
                        version: Some("3.1".into()),
                        issuer: None,
                    }],
                    ..Facts::default()
                },
            )
            .unwrap();
        }
        for &(cve, installed, cpe, wanted) in &expected {
            let verdict = assess(&conn, installed, cve, cpe, "").unwrap();
            assert_eq!(verdict.verdict.to_string(), wanted, "{installed}, {cve}");
            assert!(verdict.available_fix.is_none());
        }
    }
}

// FIRST CVSS v3.1 Examples §§3–4. Compute the unrounded inputs from their
// published base metrics, independently of the library's Roundup.
#[test]
fn first_v31_example_vectors() {
    // CVE-2014-3566 AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N
    let impact = 6.42 * 0.22;
    assert_eq!(
        cvss_roundup(impact + 8.22 * 0.85 * 0.44 * 0.85 * 0.62),
        Some(3.1)
    );
    // CVE-2013-0375 AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N
    let isc: f64 = 1.0 - 0.78 * 0.78;
    let impact = 7.52 * (isc - 0.029) - 3.25 * (isc - 0.02).powi(15);
    assert_eq!(
        cvss_roundup(1.08 * (impact + 8.22 * 0.85 * 0.77 * 0.68 * 0.85)),
        Some(6.4)
    );
    assert_eq!(cvss_roundup(4.000000000000001), Some(4.0));
    assert_eq!(cvss_roundup(4.000006), Some(4.1));
    for invalid in [-1.0, 10.1, f64::NAN, f64::INFINITY] {
        assert!(cvss_roundup(invalid).is_none());
    }
}
