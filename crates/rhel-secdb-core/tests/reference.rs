use rhel_secdb_core::{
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
    check_inventory(false);
}

#[test]
#[ignore = "requires a UBI 9 image with the vulnerable curl packages installed"]
fn installed_ubi9_packages_are_vulnerable() {
    check_inventory(true);
}

fn check_inventory(live: bool) {
    let mut conn = open_in_memory().unwrap();
    let mut inventory = BTreeMap::<_, BTreeSet<_>>::new();
    let mut expected = BTreeSet::new();
    let mut projected = BTreeSet::new();
    for line in include_str!("data/ubi9.tsv").lines() {
        let columns: Vec<_> = line.split('\t').collect();
        let [cve, name, cpe, installed, status, fix, verdict] = columns.as_slice() else {
            panic!("bad inventory")
        };
        inventory.entry(*cve).or_default().insert((*name, *cpe));
        projected.insert((
            cve.to_string(),
            name.to_string(),
            cpe.to_string(),
            status.to_string(),
            fix.to_string(),
        ));
        expected.insert((*cve, *installed, *cpe, *verdict));
    }
    let mut actual = BTreeSet::new();
    for (cve, targets) in inventory {
        let compressed: &[u8] = match cve {
            "CVE-2022-3602" => include_bytes!("data/cve-2022-3602.json.zst"),
            "CVE-2022-3786" => include_bytes!("data/cve-2022-3786.json.zst"),
            "CVE-2023-0464" => include_bytes!("data/cve-2023-0464.json.zst"),
            "CVE-2023-38545" => include_bytes!("data/cve-2023-38545.json.zst"),
            "CVE-2023-4911" => include_bytes!("data/cve-2023-4911.json.zst"),
            "CVE-2024-3094" => include_bytes!("data/cve-2024-3094.json.zst"),
            _ => panic!("missing CSAF fixture"),
        };
        let raw = zstd::decode_all(compressed).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let vuln = doc["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["cve"] == cve)
            .unwrap();
        let tree = &doc["product_tree"];
        let mut cpes = BTreeMap::new();
        collect_cpes(tree, &mut cpes);
        let mut facts = Facts::default();
        for rel in tree["relationships"].as_array().unwrap() {
            let Some(cpe) = cpes.get(rel["relates_to_product_reference"].as_str().unwrap()) else {
                continue;
            };
            let id = &rel["full_product_name"]["product_id"];
            let component = rel["product_reference"].as_str().unwrap();
            for (name, area) in &targets {
                if area != cpe {
                    continue;
                }
                let (status, fix) = if component == *name {
                    ("known_not_affected", None)
                } else if rhel_secdb_core::rpmver::parse_nevra(component)
                    .is_some_and(|p| p.name == *name && p.arch == "x86_64")
                {
                    ("fixed", Some(component))
                } else {
                    continue;
                };
                if !vuln["product_status"][status]
                    .as_array()
                    .is_some_and(|ids| ids.contains(id))
                {
                    continue;
                }
                actual.insert((
                    cve.to_owned(),
                    name.to_string(),
                    area.to_string(),
                    status.to_owned(),
                    fix.unwrap_or("").to_owned(),
                ));
                let remediation = vuln["remediations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|r| {
                        r["category"] == "vendor_fix"
                            && r["product_ids"]
                                .as_array()
                                .is_some_and(|ids| ids.contains(id))
                    });
                facts.products.push(Product {
                    package: name.to_string(),
                    cpe: area.to_string(),
                    module_stream: String::new(),
                    arch: fix.map(|_| "x86_64".into()),
                    status: if fix.is_some() {
                        Status::Fixed
                    } else {
                        Status::NotAffected
                    },
                    action: remediation
                        .and_then(|r| r["category"].as_str())
                        .map(str::to_owned),
                    fixed_nevra: fix.map(str::to_owned),
                    erratum: remediation
                        .and_then(|r| r["url"].as_str()?.rsplit('/').next())
                        .map(str::to_owned),
                });
            }
        }
        record(&mut conn, revision(Source::Csaf, cve, &raw), facts).unwrap();
    }
    assert_eq!(actual, projected);
    assert_eq!(expected.len(), 16);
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
        // Red Hat lists this exact 9.2 EUS binary in RHSA-2023:5763.
        // Comparing it with the higher 9.3 fix would incorrectly flag it.
        let binary = "curl-minimal-0:7.76.1-23.el9_2.4.x86_64";
        let branch = assess(
            &conn,
            binary,
            "CVE-2023-38545",
            "cpe:/o:redhat:enterprise_linux:9::baseos",
            "",
        )
        .unwrap();
        assert_eq!(branch.verdict.to_string(), "FIXED");
        assert_eq!(branch.compared_fix.as_deref(), Some(binary));
        assert!(branch
            .evidence
            .iter()
            .any(|e| e.product.fixed_nevra.as_deref() == Some(binary)
                && e.product.erratum.as_deref() == Some("RHSA-2023:5763")
                && e.product.action.as_deref() == Some("vendor_fix")));
        if live {
            for package in ["curl-minimal", "libcurl-minimal"] {
                let output = std::process::Command::new("rpm")
                    .args([
                        "-q",
                        package,
                        "--qf",
                        "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}",
                    ])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                let nevra = std::str::from_utf8(&output.stdout).unwrap();
                let cve = "CVE-2023-38545";
                let cpe = "cpe:/o:redhat:enterprise_linux:9::baseos";
                assert!(expected.contains(&(cve, nevra, cpe, "VULNERABLE")));
                let result = assess(&conn, nevra, cve, cpe, "").unwrap();
                assert_eq!(result.verdict.to_string(), "VULNERABLE");
                assert!(result.available_fix.is_some());
                println!("{nevra} {cve} {}", result.verdict);
            }
        }
        for &(cve, installed, cpe, wanted) in &expected {
            let verdict = assess(&conn, installed, cve, cpe, "").unwrap();
            assert_eq!(verdict.verdict.to_string(), wanted, "{installed}, {cve}");
            assert_eq!(verdict.available_fix.is_some(), wanted == "VULNERABLE");
        }
    }
}

fn collect_cpes<'a>(node: &'a serde_json::Value, result: &mut BTreeMap<&'a str, &'a str>) {
    let p = &node["product"];
    if let Some(cpe) = p["product_identification_helper"]["cpe"].as_str() {
        result.insert(p["product_id"].as_str().unwrap(), cpe);
    }
    if let Some(children) = node["branches"].as_array() {
        for child in children {
            collect_cpes(child, result);
        }
    }
}

#[test]
fn base_scores_match_recorded_first_calculators() {
    let cases = include_str!("data/first_scores.tsv");
    assert_eq!(cases.lines().count(), 130);
    for row in cases.lines() {
        let (vector, score) = row.split_once('\t').unwrap();
        assert_eq!(
            rhel_secdb_core::cvss::base_score(vector).unwrap(),
            score.parse::<f64>().unwrap(),
            "{vector}"
        );
    }
    let base = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N";
    assert_eq!(
        rhel_secdb_core::cvss::base_score(&format!("{base}/E:F/MPR:N")).unwrap(),
        6.4
    );
    for extra in ["E:Q", "AV:L", "RC:CC"] {
        assert!(rhel_secdb_core::cvss::base_score(&format!("{base}/{extra}")).is_err());
    }
}

/// Run explicitly on RPM distributions. Re-read the fixture inventory using the
/// system librpm as an independent oracle for both the comparator and verdict.
#[test]
#[ignore = "requires RPM Python bindings; run explicitly on all three RPM distributions"]
fn system_librpm() {
    use rhel_secdb_core::rpmver::{label_compare, parse_nevra};
    let py = if std::path::Path::new("/usr/libexec/platform-python").exists() {
        "/usr/libexec/platform-python"
    } else {
        "/usr/bin/python3"
    };
    let fixtures = include_str!("data/ubi9.tsv").lines().filter_map(|line| {
        let cols: Vec<_> = line.split('\t').collect();
        (cols[4] == "fixed").then(|| (cols[3], cols[5], Some(cols[6] == "VULNERABLE")))
    });
    let boundaries = [
        ("p-1:1-1.x86_64", "p-0:99-9.x86_64", None),
        ("p-0:01.0-01.x86_64", "p-0:1.0-1.x86_64", None),
        ("p-0:1~rc1-1.x86_64", "p-0:1-1.x86_64", None),
        ("p-0:1^git-1.x86_64", "p-0:1.1-1.x86_64", None),
    ];
    for (installed, fixed, vulnerable) in fixtures.chain(boundaries) {
        let a = parse_nevra(installed).unwrap();
        let b = parse_nevra(fixed).unwrap();
        let output=std::process::Command::new(py).args(["-c",
            "import rpm,sys; print(rpm.labelCompare(tuple(sys.argv[1:4]),tuple(sys.argv[4:7])))",
            &a.epoch,&a.version,&a.release,&b.epoch,&b.version,&b.release]).output().unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        let oracle = std::str::from_utf8(&output.stdout)
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap()
            .cmp(&0);
        assert_eq!(
            label_compare(
                (&a.epoch, &a.version, &a.release),
                (&b.epoch, &b.version, &b.release)
            ),
            oracle
        );
        if let Some(want) = vulnerable {
            assert_eq!(oracle.is_lt(), want);
        }
    }
}
