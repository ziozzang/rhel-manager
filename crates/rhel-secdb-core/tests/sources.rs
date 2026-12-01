use proptest::prelude::*;
use rhel_secdb_core::{
    db::{init_schema, open_in_memory, SCHEMA_SQL},
    evidence::{current, detail, record, Facts, Metric, RecordOutcome, Revision, Source},
    query::{check_package_cve, Verdict},
    unmanaged::{self, ArtifactRange, Constraint, Ecosystem, Endpoint, Match},
    vendor::{self, Product, Status},
};
use rusqlite::Connection;

fn revision(source: Source, time: i64, withdrawn: bool) -> Revision<'static> {
    Revision {
        source,
        advisory: "notice",
        vulnerability: "CVE",
        modified_us: time,
        collected_us: 100,
        withdrawn,
        raw: b"original bytes",
    }
}
fn metric(value: &str) -> Metric {
    Metric {
        kind: "CVSS".into(),
        value: Some(value.into()),
        version: Some("4.0".into()),
        vector: Some("CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N".into()),
        issuer: Some("issuer".into()),
    }
}
fn score(value: &str) -> Facts {
    Facts {
        metrics: vec![metric(value)],
        ..Default::default()
    }
}
fn product(status: Status) -> Product {
    Product {
        package: "pkg".into(),
        cpe: "cpe:/a:vendor:product".into(),
        module_stream: "app:18".into(),
        arch: Some("x86_64".into()),
        status,
        action: None,
        fixed_nevra: (status == Status::Fixed).then(|| "pkg-1:2.0-1.x86_64".into()),
        erratum: None,
    }
}
fn vendor_fact(p: Product) -> Facts {
    Facts {
        products: vec![p],
        ..Default::default()
    }
}
fn range(eco: Ecosystem, pkg: &str, c: Constraint) -> ArtifactRange {
    ArtifactRange {
        ecosystem: eco,
        package: pkg.into(),
        constraint: c,
    }
}
fn bound(v: &str, inclusive: bool) -> Option<Endpoint> {
    Some(Endpoint {
        version: v.into(),
        inclusive,
    })
}
fn interval(lower: Option<Endpoint>, upper: Option<Endpoint>) -> Constraint {
    Constraint::Interval { lower, upper }
}

#[test]
fn product_evr_name_scope_and_arch_are_required() {
    let mut db = open_in_memory().unwrap();
    let p = product(Status::Fixed);
    record(
        &mut db,
        revision(Source::Csaf, 1, false),
        vendor_fact(p.clone()),
    )
    .unwrap();
    for (installed, cpe, stream, verdict) in [
        (
            "pkg-0:99-20.x86_64",
            p.cpe.as_str(),
            "app:18",
            Verdict::Vulnerable,
        ),
        (
            "pkg-1:2.0-1.x86_64",
            p.cpe.as_str(),
            "app:18",
            Verdict::Fixed,
        ),
        (
            "pkg-1:2.0-1.i686",
            p.cpe.as_str(),
            "app:18",
            Verdict::Unknown,
        ),
        (
            "pkg-0:1-1.noarch",
            p.cpe.as_str(),
            "app:18",
            Verdict::Unknown,
        ),
        ("pkg-0:1-1.x86_64", "other", "app:18", Verdict::Unknown),
        (
            "pkg-0:1-1.x86_64",
            p.cpe.as_str(),
            "app:20",
            Verdict::Unknown,
        ),
        (
            "pkg-tools-0:1-1.x86_64",
            p.cpe.as_str(),
            "app:18",
            Verdict::Unknown,
        ),
    ] {
        let result = vendor::assess(&db, installed, "CVE", cpe, stream).unwrap();
        assert_eq!(
            result.available_fix.is_some(),
            verdict == Verdict::Vulnerable
        );
        assert_eq!(result.verdict, verdict);
    }
    for malformed in [
        "pkg-:1-1.x86_64",
        "pkg-bad:1-1.x86_64",
        "pkg-99:1:2-1.x86_64",
        "pkg-4294967296:1-1.x86_64",
        "pkg-1-1.el9",
        "pkg-1-1.src",
        "pkg-1-1.weird",
        "pkg-1:-1.x86_64",
        "pkg-1:-.x86_64",
    ] {
        assert!(
            vendor::assess(&db, malformed, "CVE", &p.cpe, "app:18").is_err(),
            "{malformed}"
        );
    }
    for invalid in ["different-0:2-1.x86_64", "pkg-0:2-1.i686", "pkg-0:2-1"] {
        let mut bad = p.clone();
        bad.fixed_nevra = Some(invalid.into());
        assert!(record(&mut db, revision(Source::Csaf, 2, false), vendor_fact(bad)).is_err());
    }
    assert!(record(&mut db, revision(Source::Nvd, 2, false), vendor_fact(p)).is_err());
}

#[test]
fn product_status_and_remediation_are_independent() {
    let mut db = open_in_memory().unwrap();
    let cases = [
        (Status::KnownAffected, Some("wont_fix"), Verdict::Vulnerable),
        (
            Status::KnownAffected,
            Some("none_available"),
            Verdict::Vulnerable,
        ),
        (Status::NotAffected, None, Verdict::NotAffected),
        (
            Status::UnderInvestigation,
            Some("none_available"),
            Verdict::UnderInvestigation,
        ),
    ];
    for (i, (status, action, verdict)) in cases.into_iter().enumerate() {
        let mut p = product(status);
        p.action = action.map(str::to_owned);
        p.arch = None;
        record(
            &mut db,
            revision(Source::Csaf, i as i64, false),
            vendor_fact(p.clone()),
        )
        .unwrap();
        let result = vendor::assess(&db, "pkg-1-1.i686", "CVE", &p.cpe, "app:18").unwrap();
        assert_eq!(result.evidence.len(), 1);
        assert_eq!(result.evidence[0].product, p);
        assert_eq!(result.verdict, verdict);
        assert!(result.available_fix.is_none());
    }
}

#[test]
fn old_archive_uses_matching_binary_only_and_tombstone_suppresses_it() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(SCHEMA_SQL).unwrap();
    conn.execute_batch(
        "INSERT INTO cves(cve_id) VALUES ('CVE');
    INSERT INTO vuln_status(cve_id,cpe,pkg_name,status,fixed_nevra)
    VALUES ('CVE','cpe','pkg','fixed','pkg-2-1.i686'), ('CVE','cpe','pkg','fixed','invalid'),
    ('CVE','cpe','pkg','fixed','wrong-2-1.x86_64');",
    )
    .unwrap();
    let r = check_package_cve(&conn, "pkg-1-1.x86_64", Some("CVE"), Some("cpe"), Some("")).unwrap();
    assert_eq!(r[0].verdict, Verdict::Unknown);
    assert!(unmanaged::assess(&conn, Ecosystem::Npm, "a", "1.0.0")
        .unwrap()
        .is_empty());
    assert_eq!(
        vendor::assess(&conn, "pkg-1-1.i686", "CVE", "cpe", "")
            .unwrap()
            .verdict,
        Verdict::Vulnerable
    );
    init_schema(&conn).unwrap();
    init_schema(&conn).unwrap();
    record(&mut conn, revision(Source::Csaf, 3, true), Facts::default()).unwrap();
    assert_eq!(
        vendor::assess(&conn, "pkg-1-1.i686", "CVE", "cpe", "")
            .unwrap()
            .verdict,
        Verdict::Unknown
    );
}

#[test]
fn source_scores_receipts_and_conflicting_revisions_remain_auditable() {
    let mut db = open_in_memory().unwrap();
    for source in [
        Source::Kev,
        Source::Epss,
        Source::Nvd,
        Source::Ghsa,
        Source::Osv,
    ] {
        assert_eq!(
            record(&mut db, revision(source, 1, false), score("9.00")).unwrap(),
            RecordOutcome::Recorded
        );
        let corrected = revision(source, 2, false);
        record(&mut db, corrected, score("2.10")).unwrap();
        let mut duplicate = revision(source, 2, false);
        duplicate.collected_us += 9;
        assert_eq!(
            record(&mut db, duplicate, score("2.10")).unwrap(),
            RecordOutcome::Repeated
        );
    }
    let citations = current(&db, "CVE").unwrap();
    assert_eq!(citations.len(), 5);
    for c in citations {
        let d = detail(&db, c.id).unwrap();
        assert!(!c.conflicting && !c.withdrawn);
        assert_eq!(d.raw, b"original bytes");
        assert_eq!(d.collected_us, [100, 109]);
        assert_eq!(d.metrics, [metric("2.10")]);
    }
    let mut clash = revision(Source::Nvd, 2, false);
    clash.raw = b"changed at same time";
    assert_eq!(
        record(&mut db, clash, score("3.70")).unwrap(),
        RecordOutcome::ConflictingRevision
    );
    assert_eq!(
        current(&db, "CVE")
            .unwrap()
            .iter()
            .filter(|c| c.conflicting)
            .count(),
        2
    );
}

#[test]
fn unmanaged_ecosystems_respect_native_order_boundaries_and_identity() {
    let mut db = open_in_memory().unwrap();
    let samples = [
        (Ecosystem::Npm, "lodash", "4.17.21", "4.17.20", "4.17.21"),
        (
            Ecosystem::Pypi,
            "Cool_Pkg",
            "1!2.0",
            "1!2.0rc1",
            "1!2.0.post1",
        ),
        (Ecosystem::Maven, "g:a", "2.0", "2.0-rc1", "2.0-sp1"),
        (
            Ecosystem::Go,
            "host/Case/mod",
            "v1.3",
            "v1.3.0-0.20220101010101-abcdefabcdef",
            "v1.3.0+incompatible",
        ),
        (
            Ecosystem::Cargo,
            "crate",
            "2.0.0",
            "2.0.0-alpha.2",
            "2.0.0+linux",
        ),
    ];
    let mut ranges = Vec::new();
    for (eco, pkg, high, _, _) in samples {
        ranges.push(range(eco, pkg, interval(None, bound(high, false))));
    }
    for v in ["1.0.0", "3.0.0"] {
        ranges.push(range(
            Ecosystem::Npm,
            "explicit",
            Constraint::Exact(v.into()),
        ));
    }
    ranges.push(range(
        Ecosystem::Npm,
        "open",
        interval(bound("4.0.0", false), None),
    ));
    ranges.push(range(
        Ecosystem::Npm,
        "open2",
        interval(bound("4.0.0", true), bound("5.0.0", true)),
    ));
    ranges.push(range(
        Ecosystem::Go,
        "example.org/mod",
        Constraint::Git {
            repo: "https://example.org/mod".into(),
            events: "[]".into(),
        },
    ));
    record(
        &mut db,
        revision(Source::Osv, 1, false),
        Facts {
            ranges,
            ..Default::default()
        },
    )
    .unwrap();
    for (eco, pkg, _, yes, no) in samples {
        let q = if eco == Ecosystem::Pypi {
            "cool.pkg"
        } else {
            pkg
        };
        assert_eq!(
            unmanaged::assess(&db, eco, q, yes)
                .unwrap()
                .into_values()
                .collect::<Vec<_>>(),
            [Match::Affected]
        );
        assert!(unmanaged::assess(&db, eco, q, no).unwrap().is_empty());
    }
    for (pkg, v, expected) in [
        ("explicit", "1.0.0", true),
        ("explicit", "2.0.0", false),
        ("explicit", "3.0.0", true),
        ("open", "4.0.0", false),
        ("open", "9.0.0", true),
        ("open2", "4.0.0", true),
        ("open2", "5.0.0", true),
    ] {
        assert_eq!(
            !unmanaged::assess(&db, Ecosystem::Npm, pkg, v)
                .unwrap()
                .is_empty(),
            expected
        );
    }
    assert!(
        unmanaged::assess(&db, Ecosystem::Cargo, "lodash", "4.17.20")
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        unmanaged::assess(&db, Ecosystem::Go, "example.org/mod", "v1.0.0")
            .unwrap()
            .into_values()
            .next(),
        Some(Match::NeedsCommitGraph)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn correction_and_withdrawal_are_independent_of_delivery_order(
        ordering in any::<[u16;5]>(), lower in 0u16..500, higher in 501u16..1000, remove in any::<bool>()
    ){
        let mut db=open_in_memory().unwrap();
        let mut permutation=[0usize,1,2,3,4];permutation.sort_by_key(|i|ordering[*i]);
        for i in permutation {
            let stamp=[1,2,1,3,2][i];
            let value=if stamp==1 {higher}else{lower};
            let mut f=score(&value.to_string());
            f.ranges.push(range(Ecosystem::Npm,"pkg",Constraint::Exact("1.0.0".into())));
            for source in [Source::Osv,Source::Ghsa] {
                record(&mut db,revision(source,stamp,remove && stamp==3),f.clone()).unwrap();
            }
            record(&mut db,revision(Source::Kev,stamp,remove && stamp==3),Facts::default()).unwrap();
        }
        let citations=current(&db,"CVE").unwrap();prop_assert_eq!(citations.len(),3);
        for c in citations{
            prop_assert_eq!(c.modified_us,3);prop_assert_eq!(c.withdrawn,remove);prop_assert!(!c.conflicting);
            if c.source!="KEV" {prop_assert_eq!(detail(&db,c.id).unwrap().metrics,vec![metric(&lower.to_string())]);}
        }
        prop_assert_eq!(unmanaged::assess(&db,Ecosystem::Npm,"pkg","1.0.0").unwrap().len(),if remove{0}else{2});
    }
}

#[test]
fn legacy_entry_point_cannot_resurrect_a_withdrawn_or_conflicting_fix() {
    for reverse in [true, false] {
        let mut db = open_in_memory().unwrap();
        db.execute_batch(
            "INSERT INTO cves(cve_id) VALUES ('CVE');
          INSERT INTO vuln_status(cve_id,cpe,pkg_name,module_stream,status,fixed_nevra)
          VALUES ('CVE','cpe:/a:vendor:product','pkg','app:18','fixed','pkg-99-1.x86_64')",
        )
        .unwrap();
        let fix = product(Status::Fixed);
        let order = if reverse {
            [Status::Fixed, Status::NotAffected]
        } else {
            [Status::NotAffected, Status::Fixed]
        };
        for (i, status) in order.into_iter().enumerate() {
            record(
                &mut db,
                revision(Source::Csaf, 1, false),
                vendor_fact(product(status)),
            )
            .unwrap();
            let rows = check_package_cve(
                &db,
                "pkg-1-1.x86_64",
                Some("CVE"),
                Some(&fix.cpe),
                Some("app:18"),
            )
            .unwrap();
            if i == 0 {
                assert_eq!(rows.len(), 1);
                assert_ne!(rows[0].fixed_nevra, "pkg-99-1.x86_64");
                assert_eq!(
                    check_package_cve(&db, "pkg-1-1.x86_64", None, None, None).unwrap()[0].verdict,
                    Verdict::Unknown
                );
            } else {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].verdict, Verdict::Unknown);
                assert_eq!(
                    vendor::assess(&db, "pkg-1-1.x86_64", "CVE", &fix.cpe, "app:18")
                        .unwrap()
                        .verdict,
                    Verdict::Unknown
                );
            }
        }
        record(&mut db, revision(Source::Csaf, 3, true), Facts::default()).unwrap();
        assert!(check_package_cve(&db, "pkg-1-1.x86_64", None, None, None)
            .unwrap()
            .is_empty());
    }
}

#[test]
fn later_complete_statement_drops_omitted_ranges_and_replaced_products() {
    let mut db = open_in_memory().unwrap();
    let mut p = product(Status::Fixed);
    let cpe = p.cpe.clone();
    record(
        &mut db,
        revision(Source::Csaf, 1, false),
        vendor_fact(p.clone()),
    )
    .unwrap();
    p.module_stream = "app:20".into();
    record(&mut db, revision(Source::Csaf, 2, false), vendor_fact(p)).unwrap();
    assert_eq!(
        vendor::assess(&db, "pkg-1-1.x86_64", "CVE", &cpe, "app:18")
            .unwrap()
            .verdict,
        Verdict::Unknown
    );
    for src in [Source::Ghsa, Source::Osv, Source::RustSec, Source::GoVulnDb] {
        let facts = Facts {
            ranges: vec![range(
                Ecosystem::Go,
                "one",
                Constraint::Exact("1.0.0".into()),
            )],
            ..Default::default()
        };
        record(&mut db, revision(src, 1, false), facts).unwrap();
        record(&mut db, revision(src, 2, false), Facts::default()).unwrap();
    }
    assert!(unmanaged::assess(&db, Ecosystem::Go, "one", "1.0.0")
        .unwrap()
        .is_empty());
}

#[test]
fn only_an_applicable_installed_package_seeds_a_revised_cve() {
    let mut db = open_in_memory().unwrap();
    let mut p = product(Status::Fixed);
    db.execute_batch(
        "INSERT INTO repo_cpe(repo_id,cpe) VALUES('app','cpe:/a:vendor:product');
        INSERT INTO packages(nevra,name,version,release,arch,repo_id,module_stream) VALUES
        ('pkg-1-1.x86_64','pkg','1','1','x86_64','app','app:18'),
        ('pkg-1:2.0-1.x86_64','pkg','2.0','1','x86_64','app','app:18'),
        ('pkg-1-1.i686','pkg','1','1','i686','app','app:18');",
    )
    .unwrap();
    record(
        &mut db,
        revision(Source::Csaf, 1, false),
        vendor_fact(p.clone()),
    )
    .unwrap();
    assert_eq!(
        rhel_secdb_core::query::find_pkg_ids_by_cve(&db, "CVE").unwrap(),
        [1]
    );
    p.fixed_nevra = None;
    record(
        &mut db,
        revision(Source::Csaf, 2, false),
        vendor_fact(p.clone()),
    )
    .unwrap();
    let result = vendor::assess(&db, "pkg-1-1.x86_64", "CVE", &p.cpe, "app:18").unwrap();
    assert_eq!(result.verdict, Verdict::Unknown);
    assert_eq!(result.evidence[0].product.status, Status::Fixed);
    assert!(rhel_secdb_core::query::find_pkg_ids_by_cve(&db, "CVE")
        .unwrap()
        .is_empty());
}

#[test]
fn partial_write_rolls_back_revision_and_receipt() {
    let mut db = open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TRIGGER stop_write BEFORE INSERT ON source_metric
        BEGIN SELECT RAISE(ABORT,'fixture'); END",
    )
    .unwrap();
    assert!(record(&mut db, revision(Source::Epss, 1, false), score("5.0")).is_err());
    assert!(current(&db, "CVE").unwrap().is_empty());
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM source_receipt", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute_batch("DROP TRIGGER stop_write").unwrap();
    assert_eq!(
        record(&mut db, revision(Source::Epss, 1, false), score("5.0")).unwrap(),
        RecordOutcome::Recorded
    );
}

#[test]
fn explicit_release_identity_keeps_semver_builds_distinct() {
    let mut db = open_in_memory().unwrap();
    let facts = Facts {
        ranges: vec![
            range(Ecosystem::Go, "g", Constraint::Exact("1.2.3+one".into())),
            range(Ecosystem::Pypi, "a", Constraint::Exact("1!2.0.0".into())),
        ],
        ..Default::default()
    };
    record(&mut db, revision(Source::Osv, 1, false), facts).unwrap();
    assert!(!unmanaged::assess(&db, Ecosystem::Go, "g", "v1.2.3+one")
        .unwrap()
        .is_empty());
    assert!(unmanaged::assess(&db, Ecosystem::Go, "g", "v1.2.3+two")
        .unwrap()
        .is_empty());
    assert!(!unmanaged::assess(&db, Ecosystem::Pypi, "a", "1!2")
        .unwrap()
        .is_empty());
}

#[test]
fn failed_upgrade_leaves_the_legacy_schema_intact() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(SCHEMA_SQL).unwrap();
    conn.execute_batch(
        "CREATE TABLE current_revision(sentinel INTEGER);
        CREATE TABLE artifact_range(incompatible TEXT)",
    )
    .unwrap();
    assert!(init_schema(&conn).is_err());
    let created: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='source_revision')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!created);
}

#[test]
fn incomplete_fix_conflicts_and_actions_only_suppress_recommendations() {
    let mut db = open_in_memory().unwrap();
    let mut p = product(Status::Fixed);
    p.action = Some("wont_fix".into());
    record(
        &mut db,
        revision(Source::Csaf, 1, false),
        vendor_fact(p.clone()),
    )
    .unwrap();
    let a = vendor::assess(&db, "pkg-1-1.x86_64", "CVE", &p.cpe, &p.module_stream).unwrap();
    assert_eq!(a.verdict, Verdict::Vulnerable);
    assert_eq!(a.compared_fix, p.fixed_nevra);
    assert!(a.available_fix.is_none());
    p.fixed_nevra = None;
    let mut f = vendor_fact(p.clone());
    f.products.push(product(Status::NotAffected));
    record(&mut db, revision(Source::Csaf, 2, false), f).unwrap();
    assert_eq!(
        vendor::assess(&db, "pkg-1-1.x86_64", "CVE", &p.cpe, &p.module_stream)
            .unwrap()
            .verdict,
        Verdict::Unknown
    );
}

#[test]
fn errata_follow_the_installed_minor_branch_in_both_apis() {
    let mut db = open_in_memory().unwrap();
    db.execute("INSERT INTO cves(cve_id) VALUES ('CVE')", [])
        .unwrap();
    let mut facts = Facts::default();
    for rel in ["23.el9_2.4", "26.el9_3.2"] {
        let mut p = product(Status::Fixed);
        let fix = format!("pkg-0:7.76.1-{rel}.x86_64");
        p.fixed_nevra = Some(fix.clone());
        db.execute("INSERT INTO vuln_status(cve_id,cpe,pkg_name,module_stream,status,fixed_nevra) VALUES ('CVE',?1,'pkg',?2,'fixed',?3)",rusqlite::params![p.cpe,p.module_stream,fix]).unwrap();
        facts.products.push(p);
    }
    let p = facts.products[0].clone();
    for revised in [false, true] {
        if revised {
            record(&mut db, revision(Source::Csaf, 1, false), facts.clone()).unwrap();
        }
        for (release, expected) in [
            ("23.el9_2.4", Verdict::Fixed),
            ("26.el9_3.0", Verdict::Vulnerable),
            ("26.el9_3.2", Verdict::Fixed),
        ] {
            let a = vendor::assess(
                &db,
                &format!("pkg-0:7.76.1-{release}.x86_64"),
                "CVE",
                &p.cpe,
                &p.module_stream,
            )
            .unwrap();
            assert_eq!(a.verdict, expected);
            assert!(a
                .compared_fix
                .unwrap()
                .contains(if release.starts_with("23") {
                    "el9_2"
                } else {
                    "el9_3"
                }));
        }
    }
}

#[test]
fn normalized_identifiers_and_opaque_releases_survive_replay() {
    let mut db = open_in_memory().unwrap();
    let mut facts = Facts::default();
    for c in [
        Constraint::Exact("snapshot".into()),
        interval(None, bound("2.0.0", false)),
    ] {
        facts.ranges.push(range(Ecosystem::Cargo, "Serde_JSON", c));
    }
    let mut r = revision(Source::Osv, 1, false);
    r.vulnerability = " CVE ";
    r.advisory = " notice ";
    record(&mut db, r, facts.clone()).unwrap();
    for a in &mut facts.ranges {
        a.package = "serde-json".into();
    }
    assert_eq!(
        record(&mut db, revision(Source::Osv, 1, false), facts).unwrap(),
        RecordOutcome::Repeated
    );
    assert_eq!(current(&db, "CVE").unwrap()[0].advisory, "notice");
    assert_eq!(
        unmanaged::assess(&db, Ecosystem::Cargo, "serde-json", "snapshot")
            .unwrap()
            .into_values()
            .collect::<Vec<_>>(),
        [Match::Affected]
    );
    let f = Facts {
        ranges: vec![range(
            Ecosystem::Go,
            "g",
            interval(bound("v1+incompatible", true), bound("v1.3.0", false)),
        )],
        ..Default::default()
    };
    record(&mut db, revision(Source::Osv, 2, false), f).unwrap();
    assert_eq!(
        unmanaged::assess(&db, Ecosystem::Go, "g", "v1.2+incompatible")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn cvss_metrics_retained_and_erratum_selected() {
    let mut db = open_in_memory().unwrap();
    let mut p = product(Status::Fixed);
    let mut f = vendor_fact(p.clone());
    p.erratum = Some("RHSA-test".into());
    f.products.push(p.clone());
    let mut m = metric("9.8");
    m.kind = "cvss_v3".into();
    m.version = Some("3.1".into());
    m.vector = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into());
    f.metrics.push(m.clone());
    let mut sev = m.clone();
    sev.kind = "severity".into();
    sev.value = Some("important".into());
    sev.vector = None;
    sev.version = None;
    f.metrics.push(sev);
    record(&mut db, revision(Source::Csaf, 1, false), f).unwrap();
    let rows = check_package_cve(
        &db,
        "pkg-1-1.x86_64",
        Some("CVE"),
        Some(&p.cpe),
        Some(&p.module_stream),
    )
    .unwrap();
    assert_eq!(rows[0].rhsa_id, "RHSA-test");
    assert_eq!(
        (&*rows[0].severity, rows[0].cvss_v3_score),
        ("important", Some(9.8))
    );
    let mut vector_only = vendor_fact(p.clone());
    vector_only.metrics.push(Metric {
        value: None,
        version: None,
        ..m.clone()
    });
    db.execute(
        "INSERT INTO cves(cve_id,severity,cvss_v3_score) VALUES ('CVE','moderate',2.0)",
        [],
    )
    .unwrap();
    record(&mut db, revision(Source::Csaf, 2, false), vector_only).unwrap();
    let rows = check_package_cve(
        &db,
        "pkg-1-1.x86_64",
        Some("CVE"),
        Some(&p.cpe),
        Some(&p.module_stream),
    )
    .unwrap();
    assert_eq!(
        (&*rows[0].severity, rows[0].cvss_v3_score),
        ("moderate", Some(9.8))
    );
    for (i, (version, vector, value)) in [
        ("3.0", m.vector.clone(), "9.8"),
        ("3.1", m.vector.clone(), "1"),
        ("3.1", Some("CVSS:3.1/AV:N".into()), "9.8"),
        ("3.1", None, "NaN"),
    ]
    .into_iter()
    .enumerate()
    {
        let bad = Metric {
            version: Some(version.into()),
            vector,
            value: Some(value.into()),
            ..m.clone()
        };
        let mut facts = vendor_fact(product(Status::NotAffected));
        facts.metrics = vec![bad, m.clone()];
        record(&mut db, revision(Source::Csaf, 3 + i as i64, false), facts).unwrap();
        let id = current(&db, "CVE").unwrap()[0].id;
        let saved = detail(&db, id).unwrap();
        assert_eq!(saved.raw, b"original bytes");
        assert_eq!(saved.metrics, vec![m.clone()]);
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM rejected_metric WHERE revision=?1",
                [id],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        let rows = check_package_cve(
            &db,
            "pkg-1-1.x86_64",
            Some("CVE"),
            Some(&p.cpe),
            Some(&p.module_stream),
        )
        .unwrap();
        assert_eq!(rows[0].verdict, Verdict::NotAffected);
        assert_eq!(rows[0].cvss_v3_score, Some(9.8));
    }
}

#[test]
fn imported_source_and_unknown_architectures_do_not_hide_installed_binaries() {
    let mut db = open_in_memory().unwrap();
    let mut p = product(Status::KnownAffected);
    p.arch = None;
    db.execute("INSERT INTO repo_cpe VALUES ('repo',?1)", [&p.cpe])
        .unwrap();
    for arch in ["src", "unknown", "x86_64"] {
        db.execute("INSERT INTO packages(nevra,name,version,release,arch,repo_id,module_stream) VALUES (?1,'pkg','1','1',?2,'repo',?3)",rusqlite::params![format!("pkg-1-1.{arch}"),arch,p.module_stream]).unwrap();
    }
    record(&mut db, revision(Source::Csaf, 1, false), vendor_fact(p)).unwrap();
    assert_eq!(
        rhel_secdb_core::query::find_pkg_ids_by_cve(&db, "CVE").unwrap(),
        [3]
    );
}

#[test]
fn source_limits_apply_before_writing_and_to_preexisting_database_rows() {
    let mut db = open_in_memory().unwrap();
    let large = "x".repeat(16 * 1024 + 1);
    let mut r = revision(Source::Osv, 1, false);
    let raw = vec![0; 32 * 1024 * 1024 + 1];
    r.raw = &raw;
    assert!(record(&mut db, r, Facts::default()).is_err());
    let mut p = product(Status::Fixed);
    p.erratum = Some(large.clone());
    assert!(record(&mut db, revision(Source::Csaf, 1, false), vendor_fact(p)).is_err());
    for f in [
        score(&large),
        Facts {
            ranges: vec![range(
                Ecosystem::Go,
                "g",
                Constraint::Git {
                    repo: "r".into(),
                    events: large.clone(),
                },
            )],
            ..Default::default()
        },
        Facts {
            metrics: vec![metric("1"); 65537],
            ..Default::default()
        },
    ] {
        assert!(record(&mut db, revision(Source::Osv, 1, false), f).is_err());
    }
    assert!(current(&db, "CVE").unwrap().is_empty());
    record(&mut db, revision(Source::Osv, 1, false), Facts::default()).unwrap();
    db.execute(
        "INSERT INTO source_metric(revision,kind) VALUES(1,?1)",
        [large],
    )
    .unwrap();
    assert!(detail(&db, 1).is_err());
    db.execute("DELETE FROM source_metric", []).unwrap();
    db.execute("UPDATE source_revision SET raw=zeroblob(33554433)", [])
        .unwrap();
    assert!(detail(&db, 1).is_err());
    db.execute("UPDATE source_revision SET raw=x''", [])
        .unwrap();
    db.execute_batch("WITH RECURSIVE n(i) AS (VALUES(101) UNION ALL SELECT i+1 FROM n WHERE i<65636) INSERT INTO source_receipt SELECT 1,i FROM n").unwrap();
    assert!(detail(&db, 1).is_err());
    let mut next = revision(Source::Osv, 1, false);
    next.collected_us = 70000;
    record(&mut db, next, Facts::default()).unwrap();
    assert_eq!(detail(&db, 1).unwrap().collected_us.len(), 65536);
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM source_receipt WHERE collected_us=70000",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
}

#[test]
fn conflicting_scoped_notice_prevents_a_definite_parallel_verdict() {
    let mut db = open_in_memory().unwrap();
    let p = product(Status::Fixed);
    record(
        &mut db,
        revision(Source::Csaf, 1, false),
        vendor_fact(p.clone()),
    )
    .unwrap();
    record(
        &mut db,
        revision(Source::Csaf, 1, false),
        vendor_fact(product(Status::NotAffected)),
    )
    .unwrap();
    let mut parallel = revision(Source::Csaf, 2, false);
    parallel.advisory = "second";
    record(&mut db, parallel, vendor_fact(p.clone())).unwrap();
    let rows = check_package_cve(
        &db,
        "pkg-1-1.x86_64",
        Some("CVE"),
        Some(&p.cpe),
        Some(&p.module_stream),
    )
    .unwrap();
    assert_eq!(rows[0].verdict, Verdict::Unknown);
    assert!(rows[0].fixed_nevra.is_empty());
}

#[test]
fn future_withdrawal_cannot_hide_vendor_revision() {
    let mut db = open_in_memory().unwrap();
    let p = product(Status::NotAffected);
    record(
        &mut db,
        revision(Source::Csaf, 100, false),
        vendor_fact(p.clone()),
    )
    .unwrap();
    for stamp in [101, i64::MAX] {
        assert!(record(
            &mut db,
            revision(Source::Csaf, stamp, true),
            Facts::default()
        )
        .is_err());
    }
    // Simulate an invalid withdrawal stored before the timestamp check existed.
    db.execute("INSERT INTO source_revision SELECT 2,source,advisory,vulnerability,?1,1,raw,raw_hash,projection_hash FROM source_revision WHERE id=1", [i64::MAX]).unwrap();
    db.execute("INSERT INTO source_receipt VALUES (2, 101)", [])
        .unwrap();
    db.execute_batch(
        "DROP VIEW current_revision; DROP VIEW latest_revision;
        CREATE VIEW latest_revision AS SELECT * FROM source_revision;
        CREATE VIEW current_revision AS SELECT * FROM latest_revision;
        PRAGMA user_version=0",
    )
    .unwrap();
    init_schema(&db).unwrap();
    assert_eq!(current(&db, "CVE").unwrap()[0].modified_us, 100);
    assert_eq!(
        vendor::assess(&db, "pkg-1-1.x86_64", "CVE", &p.cpe, &p.module_stream)
            .unwrap()
            .verdict,
        Verdict::NotAffected
    );
}

#[test]
fn newer_schema_is_preserved() {
    let db = open_in_memory().unwrap();
    db.execute_batch("PRAGMA user_version=5").unwrap();
    assert!(init_schema(&db).is_err());
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0))
            .unwrap(),
        5
    );
}

#[test]
fn cve_prefix_case_does_not_split_revisions() {
    let mut db = open_in_memory().unwrap();
    let p = product(Status::KnownAffected);
    let mut r = revision(Source::Csaf, 1, false);
    r.vulnerability = "cve-2023-1234";
    record(&mut db, r, vendor_fact(p.clone())).unwrap();
    db.execute(
        "UPDATE source_revision SET vulnerability='cve-2023-1234'",
        [],
    )
    .unwrap();
    let mut repeated = revision(Source::Csaf, 1, false);
    repeated.vulnerability = "CVE-2023-1234";
    assert_eq!(
        record(&mut db, repeated, vendor_fact(p.clone())).unwrap(),
        RecordOutcome::Repeated
    );
    for id in ["cve-2023-1234", "CVE-2023-1234", " CvE-2023-1234 "] {
        assert_eq!(current(&db, id).unwrap().len(), 1);
        assert_eq!(
            check_package_cve(
                &db,
                "pkg-1-1.x86_64",
                Some(id),
                Some(&p.cpe),
                Some(&p.module_stream)
            )
            .unwrap()[0]
                .verdict,
            Verdict::Vulnerable
        );
        assert_eq!(
            vendor::assess(&db, "pkg-1-1.x86_64", id, &p.cpe, &p.module_stream)
                .unwrap()
                .verdict,
            Verdict::Vulnerable
        );
    }
}

#[test]
fn legacy_archless_fixes_are_discoverable_but_do_not_assert_a_scoped_verdict() {
    let db = open_in_memory().unwrap();
    db.execute_batch(
        "INSERT INTO cves(cve_id) VALUES ('CVE');
        INSERT INTO vuln_status(cve_id,cpe,pkg_name,status,fixed_nevra)
        VALUES ('CVE','rhel9','pkg','fixed','pkg-1:2-3.el9')",
    )
    .unwrap();
    for (stream, verdict) in [(None, Verdict::Vulnerable), (Some(""), Verdict::Unknown)] {
        let rows = check_package_cve(
            &db,
            "pkg-1:1-1.el9.x86_64",
            Some("CVE"),
            Some("rhel9"),
            stream,
        )
        .unwrap();
        assert_eq!(rows[0].verdict, verdict);
    }
}

#[test]
fn bundled_sqlite_counts_utf8_bytes() {
    let db = open_in_memory().unwrap();
    let (bytes, characters): (i64, i64) = db
        .query_row("SELECT octet_length('한'),length('한')", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((bytes, characters), (3, 1));
}

#[test]
fn versions_in_the_same_product_scope_keep_individual_verdicts() {
    let mut db = open_in_memory().unwrap();
    let p = product(Status::Fixed);
    db.execute("INSERT INTO repo_cpe VALUES ('repo',?1)", [&p.cpe])
        .unwrap();
    for version in ["1.0", "2.0", "3.0"] {
        db.execute(
            "INSERT INTO packages(nevra,name,epoch,version,release,arch,repo_id,module_stream)
            VALUES (?1,'pkg','1',?2,'1','x86_64','repo',?3)",
            rusqlite::params![
                format!("pkg-1:{version}-1.x86_64"),
                version,
                p.module_stream
            ],
        )
        .unwrap();
    }
    record(&mut db, revision(Source::Csaf, 1, false), vendor_fact(p)).unwrap();
    assert_eq!(
        rhel_secdb_core::query::find_pkg_ids_by_cve(&db, "CVE").unwrap(),
        [1]
    );
}

#[test]
fn oversized_query_results_report_an_error() {
    let db = open_in_memory().unwrap();
    // A virtual result set exercises both read limits without a huge fixture.
    db.execute_batch(
        "CREATE TEMP VIEW latest_revision AS
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<65537)
         SELECT i AS id,'CSAF' AS source,'notice' AS advisory,'CVE' AS vulnerability,
                1 AS modified_us,0 AS withdrawn,'' AS raw_hash,'' AS projection_hash FROM n;
         CREATE TEMP VIEW current_revision AS SELECT 0 AS id WHERE 0;
         INSERT INTO cves(cve_id) VALUES ('legacy');
         CREATE TEMP VIEW vuln_status AS SELECT 'legacy' AS cve_id,'package' AS pkg_name,
              '' AS module_stream,'area' AS cpe,'known_affected' AS status,
              '' AS fixed_nevra,'' AS rhsa_id FROM latest_revision;",
    )
    .unwrap();
    assert!(current(&db, "CVE")
        .unwrap_err()
        .to_string()
        .contains("too many current revisions"));
    assert!(
        check_package_cve(&db, "package-1-1.x86_64", Some("legacy"), None, None)
            .unwrap_err()
            .to_string()
            .contains("too many legacy rows")
    );
}

#[test]
fn go_toolchain_and_module_versions_share_the_publishers_order() {
    for (input, expected) in [
        ("go1.22.1", "1.22.1"),
        ("go1.21rc1", "1.21.0-rc.1"),
        ("v2+incompatible", "2.0.0+incompatible"),
    ] {
        assert_eq!(
            rhel_secdb_core::unmanaged::go_version(input)
                .unwrap()
                .to_string(),
            expected
        );
    }
}
