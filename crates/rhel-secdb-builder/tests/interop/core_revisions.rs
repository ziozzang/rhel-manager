//! Run inside sources::fetch::tests against the source-aware core (see README).
use super::*;
use rhel_secdb_core::{db, evidence, vendor};
use rusqlite::Connection;

#[allow(clippy::panic)] // Unknown statuses in this fixed oracle are test failures.
fn apply(db: &mut Connection, row: &Value, source: evidence::Source) {
    let group = &row["facts"][0];
    assert_eq!(source.as_str(), row["source"]);
    let optional = |v: &Value| v.as_str().map(str::to_owned);
    let facts = evidence::Facts {
        products: group["products"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| vendor::Product {
                package: p["package"].as_str().unwrap().into(),
                cpe: p["cpe"].as_str().unwrap().into(),
                module_stream: p["module_stream"].as_str().unwrap().into(),
                arch: optional(&p["arch"]),
                fixed_nevra: optional(&p["fixed_nevra"]),
                erratum: optional(&p["erratum"]),
                action: optional(&p["action"]),
                status: match p["status"].as_str().unwrap() {
                    "fixed" => vendor::Status::Fixed,
                    "known_affected" => vendor::Status::KnownAffected,
                    "known_not_affected" => vendor::Status::NotAffected,
                    "under_investigation" => vendor::Status::UnderInvestigation,
                    s => panic!("unknown status {s}"),
                },
            })
            .collect(),
        metrics: group["metrics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| evidence::Metric {
                kind: m["kind"].as_str().unwrap().into(),
                value: optional(&m["value"]),
                version: optional(&m["version"]),
                vector: optional(&m["vector"]),
                issuer: optional(&m["issuer"]),
            })
            .collect(),
        ranges: vec![],
    };
    assert_eq!(group["ranges"], json!([]));
    // Round-trip the wire metric fields through the real core representation.
    assert_eq!(
        serde_json::to_value(&facts.metrics).unwrap(),
        group["metrics"]
    );
    evidence::record(
        db,
        evidence::Revision {
            source,
            advisory: row["advisory"].as_str().unwrap(),
            vulnerability: group["vulnerabilities"][0].as_str().unwrap(),
            modified_us: row["modified_us"].as_i64().unwrap(),
            collected_us: ts().timestamp_micros(),
            withdrawn: row["withdrawn"].as_bool().unwrap(),
            raw: row["raw"].as_str().unwrap().as_bytes(),
        },
        facts,
    )
    .unwrap();
}

#[test]
fn public_revisions_replace_products_and_probability_in_core() {
    let mut db = db::open_in_memory().unwrap();
    db::init_schema(&db).unwrap();
    let dir = tempfile::tempdir().unwrap();
    for (day, csv, expected) in [
        (29, include_str!("../fixtures/epss-previous.csv"), "0.72601"),
        (30, EPSS, "0.63769"),
    ] {
        let date = NaiveDate::from_ymd_opt(2026, 11, day).unwrap();
        let file = dir.path().join(day.to_string());
        run(
            &Replay::new(vec![gzip(csv)]),
            Feed::Epss { date },
            ts(),
            &file,
        )
        .unwrap();
        let rows = read(&file);
        let row = rows
            .iter()
            .find(|r| r["advisory"] == "CVE-2023-4911")
            .unwrap();
        assert_eq!(rows[0]["publisher"], evidence::Source::Epss.as_str());
        apply(&mut db, row, evidence::Source::Epss);
        let current = evidence::current(&db, "CVE-2023-4911").unwrap();
        assert_eq!(current.len(), 1);
        let detail = evidence::detail(&db, current[0].id).unwrap();
        assert_eq!(
            detail
                .metrics
                .iter()
                .find(|m| m.kind == "epss")
                .unwrap()
                .value
                .as_deref(),
            Some(expected)
        );
    }
    let mut csaf: Value =
        serde_json::from_slice(include_bytes!("../fixtures/cve-2024-3094.json")).unwrap();
    for n in 0..2 {
        let row = serde_json::to_value(parse_csaf(&b(&csaf)).unwrap()).unwrap();
        apply(&mut db, &row, evidence::Source::Csaf);
        let count:i64=db.query_row("SELECT count(*) FROM current_revision r JOIN csaf_product p ON p.revision=r.id WHERE vulnerability='CVE-2024-3094'",[],|r|r.get(0)).unwrap();
        if n == 0 {
            assert!(count > 0);
        } else {
            assert_eq!(count, 0);
        }
        csaf["vulnerabilities"][0]["product_status"] = json!({});
        csaf["document"]["tracking"]["current_release_date"] = json!(T);
    }
}
