use proptest::prelude::*;
use rhel_secdb_builder::sources::{
    parse_csaf, parse_ghsa, parse_nvd, parse_osv, read_osv_zip, Source,
};
use serde_json::{json, Value};
use std::io::{Cursor, Write};

const OSV: &[u8] = include_bytes!("fixtures/osv.json");
const GHSA: &[u8] = include_bytes!("fixtures/ghsa.json");
const XZ: &[u8] = include_bytes!("fixtures/cve-2024-3094.json");
fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

#[test]
fn vendor_binary_identity_and_xz_vex() {
    let o = parse_csaf(include_bytes!("fixtures/cve-2022-3602.json")).unwrap();
    let products = o.facts[0]["products"].as_array().unwrap();
    assert!(products.iter().any(|p| p["package"] == "openssl"
        && p["arch"] == "x86_64"
        && p["fixed_nevra"] == "openssl-1:3.0.1-43.el9_0.x86_64"
        && p["cpe"].as_str().unwrap().contains("baseos")));
    let x = parse_csaf(XZ).unwrap();
    let row = x.facts[0]["products"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["package"] == "xz-libs" && p["cpe"] == "cpe:/o:redhat:enterprise_linux:9")
        .unwrap();
    assert_eq!(row["status"], "known_not_affected");
    assert!(row["fixed_nevra"].is_null());
}

#[test]
fn vendor_revision_replaces_product_actions() {
    let mut v: Value = serde_json::from_slice(XZ).unwrap();
    let id = "red_hat_enterprise_linux_9:xz-libs";
    v["vulnerabilities"][0]["product_status"] = json!({"known_affected":[id]});
    for (category, expected) in [
        ("none_available", "none_available"),
        ("no_fix_planned", "wont_fix"),
    ] {
        v["vulnerabilities"][0]["remediations"] =
            json!([{"category":category,"details":"text varies","product_ids":[id]}]);
        let d = parse_csaf(&bytes(&v)).unwrap();
        let p = &d.facts[0]["products"][0];
        assert_eq!(p["action"], expected);
        assert_eq!(p["status"], "known_affected");
    }
    v["vulnerabilities"][0]["product_status"] = json!({});
    assert_eq!(
        parse_csaf(&bytes(&v)).unwrap().facts[0]["products"],
        json!([])
    );
}

#[test]
fn vendor_modular_rpm_preserves_epoch_arch_and_stream() {
    let doc = json!({"document":{"tracking":{"id":"RHSA-test","current_release_date":"2026-01-01T00:00:00Z"}},
        "product_tree":{"branches":[{"product":{"product_id":"rpm","product_identification_helper":{"purl":"pkg:rpm/redhat/nodejs@18.2-3.el9?epoch=1&arch=aarch64&rpmmod=nodejs%3A18%3A123"}}},{"product":{"product_id":"rhel","product_identification_helper":{"cpe":"cpe:/a:redhat:enterprise_linux:9::appstream"}}}],
        "relationships":[{"category":"default_component_of","product_reference":"rpm","relates_to_product_reference":"rhel","full_product_name":{"product_id":"rhel:rpm"}}]},
        "vulnerabilities":[{"cve":"CVE-2024-1234","product_status":{"fixed":["rhel:rpm"]}}]});
    let d = parse_csaf(&bytes(&doc)).unwrap();
    let p = &d.facts[0]["products"][0];
    assert_eq!(p["module_stream"], "nodejs:18");
    assert_eq!(p["fixed_nevra"], "nodejs-1:18.2-3.el9.aarch64");
}

#[test]
fn public_advisories_match_upstream_boundaries() {
    for d in [
        parse_osv(Source::Osv, OSV).unwrap(),
        parse_ghsa(GHSA).unwrap(),
    ] {
        let ranges = d.facts[0]["ranges"].as_array().unwrap();
        let row = ranges.iter().find(|r| r["package"] == "lodash").unwrap();
        assert_eq!(
            row["constraint"],
            json!({"Interval":{"lower":null,"upper":{"version":"4.17.21","inclusive":false}}})
        );
        assert_eq!(d.facts[0]["vulnerabilities"], json!(["CVE-2021-23337"]));
        assert_eq!(d.facts[0]["products"], json!([]));
    }
    for (s, input, id, name, n) in [
        (
            Source::GoVulnDb,
            include_bytes!("fixtures/go.json").as_slice(),
            "GO-2022-0191",
            "stdlib",
            2,
        ),
        (
            Source::RustSec,
            include_bytes!("fixtures/rustsec.json").as_slice(),
            "RUSTSEC-2020-0071",
            "time",
            8,
        ),
    ] {
        let d = parse_osv(s, input).unwrap();
        assert_eq!(d.advisory, id);
        let rows = d.facts[0]["ranges"].as_array().unwrap();
        assert_eq!(rows.len(), n);
        assert_eq!(rows[0]["package"], name);
    }
}

#[test]
fn osv_open_exact_and_commit_ranges_never_merge() {
    let mut v: Value = serde_json::from_slice(include_bytes!("fixtures/go.json")).unwrap();
    v["affected"][0]["versions"] = json!(["1.0.0", "1.0.2"]);
    v["affected"][0]["ranges"] = json!([{"type":"SEMVER","events":[{"introduced":"1.2.0"}]},
        {"type":"GIT","repo":"https://go.googlesource.com/go","events":[{"introduced":"abc1234"}]}]);
    let d = parse_osv(Source::GoVulnDb, &bytes(&v)).unwrap();
    let rs = d.facts[0]["ranges"].as_array().unwrap();
    assert_eq!(rs.len(), 4);
    assert_eq!(rs[0]["constraint"], json!({"Exact":"1.0.0"}));
    assert_eq!(rs[1]["constraint"], json!({"Exact":"1.0.2"}));
    assert_eq!(
        rs[2]["constraint"]["Interval"],
        json!({"lower":{"version":"1.2.0","inclusive":true},"upper":null})
    );
    assert!(rs[3]["constraint"].get("Git").is_some());
}

#[test]
fn withdrawals_and_unsupported_ranges_clear_actionable_facts() {
    for s in [Source::Osv, Source::GoVulnDb, Source::RustSec, Source::Ghsa] {
        let is_ghsa = s == Source::Ghsa;
        let mut v: Value = serde_json::from_slice(if is_ghsa { GHSA } else { OSV }).unwrap();
        v[if is_ghsa { "withdrawn_at" } else { "withdrawn" }] = json!("2026-11-30T00:00:00Z");
        let raw = bytes(&v);
        let d = if is_ghsa {
            parse_ghsa(&raw)
        } else {
            parse_osv(s, &raw)
        }
        .unwrap();
        assert!(d.withdrawn);
        assert_eq!(d.facts[0]["metrics"], json!([]));
        assert_eq!(d.facts[0]["ranges"], json!([]));
        assert_eq!(d.raw.as_bytes(), raw);
    }
    let mut v: Value = serde_json::from_slice(GHSA).unwrap();
    v["vulnerabilities"] = json!([{"package":{"ecosystem":"npm","name":"pkg"},"vulnerable_version_range":"future syntax"}]);
    let d = parse_ghsa(&bytes(&v)).unwrap();
    assert_eq!(d.source_facts["unprojected"], 1);
    assert_eq!(d.facts[0]["ranges"], json!([]));
}

#[test]
fn nvd_keeps_boolean_tree_and_range_free_citations() {
    let page: Value = serde_json::from_slice(include_bytes!("fixtures/nvd.json")).unwrap();
    let mut row = page["vulnerabilities"][0].clone();
    let real = parse_nvd(&bytes(&row)).unwrap();
    assert_eq!(
        real.source_facts["configurations"],
        row["cve"]["configurations"]
    );
    assert!(real.facts[0]["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["version"] == "3.1" && m["value"] == "10.0"));
    let tree = json!([{"operator":"AND","negate":true,"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:v:p:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartExcluding":"1.2"}]}]}]);
    row["cve"]["configurations"] = tree.clone();
    assert_eq!(
        parse_nvd(&bytes(&row)).unwrap().source_facts["configurations"],
        tree
    );
    row["cve"].as_object_mut().unwrap().remove("configurations");
    assert_eq!(
        parse_nvd(&bytes(&row)).unwrap().facts[0]["ranges"],
        json!([])
    );
}

fn zip_file(name: &str, data: &[u8]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
    writer.write_all(data).unwrap();
    writer.finish().unwrap().into_inner()
}
#[test]
fn zip_identity_crc_and_truncation() {
    let mut zip = zip_file("GHSA-35jh-r3h4-6jhm.json", OSV);
    let mut count = 0;
    read_osv_zip(Source::Osv, &zip, |_| {
        count += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 1);
    assert!(read_osv_zip(Source::Osv, &zip[..zip.len() / 2], |_| Ok(())).is_err());
    let i = zip.windows(6).position(|w| w == b"lodash").unwrap();
    zip[i] = b'L';
    assert!(read_osv_zip(Source::Osv, &zip, |_| Ok(())).is_err());
    assert!(read_osv_zip(Source::Osv, &zip_file("../x.json", OSV), |_| Ok(())).is_err());
    assert!(read_osv_zip(
        Source::RustSec,
        &zip_file("RUSTSEC-other.json", OSV),
        |_| Ok(())
    )
    .is_err());
}

proptest! {
    #[test]
    fn ghsa_endpoint_is_exact(n in 0u16..500, inclusive in any::<bool>()){
        let version=format!("1.{n}.0");let mut v:Value=serde_json::from_slice(GHSA).unwrap();
        v["vulnerabilities"]=json!([{"package":{"name":"p","ecosystem":"npm"},"vulnerable_version_range":format!("{} {version}",if inclusive{">="}else{">"})}]);
        let d=parse_ghsa(&bytes(&v)).unwrap();
        prop_assert_eq!(&d.facts[0]["ranges"][0]["constraint"]["Interval"],&json!({"lower":{"version":version,"inclusive":inclusive},"upper":null}));
    }
}

#[test]
fn go_bulk_streaming_member_uses_actual_decoded_byte_count() {
    let mut ids = Vec::new();
    read_osv_zip(
        Source::GoVulnDb,
        include_bytes!("fixtures/go-stream.zip"),
        |d| {
            ids.push(d.advisory);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(ids, ["GO-2022-0191"]);
}

#[test]
fn published_ranges_preserve_every_endpoint_and_inclusion() {
    type Case = (
        &'static [u8],
        Source,
        &'static str,
        &'static [(&'static str, &'static str)],
    );
    let cases: &[Case] = &[
        (
            include_bytes!("fixtures/pypi.json"),
            Source::Osv,
            "requests",
            &[("2.3.0", "2.31.0")],
        ),
        (
            include_bytes!("fixtures/maven.json"),
            Source::Osv,
            "org.apache.logging.log4j:log4j-core",
            &[
                ("2.13.0", "2.15.0"),
                ("2.0-beta9", "2.3.1"),
                ("2.4", "2.12.2"),
            ],
        ),
        (
            include_bytes!("fixtures/go.json"),
            Source::GoVulnDb,
            "stdlib",
            &[("", "1.10.6"), ("1.11.0-0", "1.11.3")],
        ),
        (
            include_bytes!("fixtures/rustsec.json"),
            Source::RustSec,
            "time",
            &[
                ("0.0.0-0", "0.2.0"),
                ("0.2.1-0", "0.2.1"),
                ("0.2.2-0", "0.2.2"),
                ("0.2.3-0", "0.2.3"),
                ("0.2.4-0", "0.2.4"),
                ("0.2.5-0", "0.2.5"),
                ("0.2.6-0", "0.2.6"),
                ("0.2.7-0", "0.2.23"),
            ],
        ),
    ];
    for (input, src, name, pairs) in cases {
        let d = parse_osv(*src, input).unwrap();
        let actual: Vec<_> = d.facts[0]["ranges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["package"] == *name)
            .filter_map(|v| v["constraint"].get("Interval").cloned())
            .collect();
        let expected:Vec<_>=pairs.iter().map(|(a,b)|json!({"lower":if a.is_empty(){Value::Null}else{json!({"version":a,"inclusive":true})},"upper":{"version":b,"inclusive":false}})).collect();
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn missing_vector_and_withdrawal_do_not_emit_active_scores() {
    let d = parse_ghsa(GHSA).unwrap();
    let m = d.facts[0]["metrics"].as_array().unwrap();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0]["kind"], "cvss_v3");
    assert_eq!(m[0]["value"], "7.2");
    let page: Value = serde_json::from_slice(include_bytes!("fixtures/nvd.json")).unwrap();
    let mut row = page["vulnerabilities"][0].clone();
    row["cve"]["vulnStatus"] = json!("Rejected");
    assert_eq!(
        parse_nvd(&bytes(&row)).unwrap().facts[0]["metrics"],
        json!([])
    );
}

#[test]
fn unknown_package_ranges_remain_counted_and_git_evidence_is_retained() {
    assert_eq!(
        parse_osv(Source::Osv, OSV).unwrap().source_facts["unprojected"],
        56
    );
    let mut d: Value = serde_json::from_slice(OSV).unwrap();
    d["affected"] = json!([{"ranges":[{"type":"GIT","repo":"https://example.org/repo","events":[{"introduced":"0"}]}]}]);
    let f = parse_osv(Source::Osv, &bytes(&d)).unwrap().source_facts;
    assert_eq!(f["unprojected"], 1);
    assert_eq!(f["git_ranges"][0]["range"], d["affected"][0]["ranges"][0]);
}

#[test]
fn csaf_optional_tree_relationship_and_direct_product_reference() {
    let mut v = json!({"document":{"tracking":{"id":"RHSA-2026:1234","current_release_date":"2026-11-30T00:00:00Z"}},"vulnerabilities":[{"cve":"CVE-2026-1234"}]});
    assert_eq!(
        parse_csaf(&bytes(&v)).unwrap().facts[0]["products"],
        json!([])
    );
    let cpe = "cpe:/a:redhat:enterprise_linux:9";
    v["product_tree"] = json!({"branches":[{"product":{"product_id":"rpm","product_identification_helper":{"purl":"pkg:rpm/redhat/openssl@1%3A3.0.1-43.el9_0?arch=x86_64&rpmmod=tool+kit%3A1#usr/bin","cpe":cpe}}},{"product":{"product_id":"rhel","product_identification_helper":{"cpe":cpe}}}],"relationships":[{"category":"optional_component_of","product_reference":"rpm","relates_to_product_reference":"rhel","full_product_name":{"product_id":"optional"}}]});
    v["vulnerabilities"][0]["product_status"] = json!({"fixed":["rpm","optional"]});
    let d = parse_csaf(&bytes(&v)).unwrap();
    let rows = d.facts[0]["products"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for r in rows {
        let rpm = rhel_secdb_core::rpmver::parse_nevra(r["fixed_nevra"].as_str().unwrap()).unwrap();
        assert_eq!(
            (
                rpm.name.as_str(),
                rpm.epoch.as_str(),
                rpm.version.as_str(),
                rpm.release.as_str(),
                rpm.arch.as_str()
            ),
            ("openssl", "1", "3.0.1", "43.el9_0", "x86_64")
        );
        assert_eq!(r["module_stream"], "tool+kit:1");
        assert_eq!(r["erratum"], "RHSA-2026:1234");
    }
}

#[test]
fn maven_long_numeric_repeated_events_and_opaque_qualifiers() {
    let mut d: Value = serde_json::from_slice(include_bytes!("fixtures/maven.json")).unwrap();
    let mut events = Vec::new();
    for _ in 0..32 {
        for v in ["1-1", "1.0.alpha", "1", "1.0-20240101120000"] {
            events.push(json!({"fixed":v}));
            events.push(json!({"introduced":v}));
        }
    }
    d["affected"] = json!([{"package":{"ecosystem":"Maven","name":"org.example:lib"},"ranges":[{"type":"ECOSYSTEM","events":events},{"type":"ECOSYSTEM","events":[{"introduced":"${version}"}]}]}]);
    let doc = parse_osv(Source::Osv, &bytes(&d)).unwrap();
    assert_eq!(doc.facts[0]["ranges"], json!([]));
    assert_eq!(doc.source_facts["unprojected"], 1);
}

proptest! {
    #[test]
    fn compound_bounds_intersect_and_keep_alternatives(a in 0u16..300,b in 0u16..300,c in 0u16..300) {
        let mut d:Value=serde_json::from_slice(GHSA).unwrap();
        d["vulnerabilities"]=json!([{"package":{"ecosystem":"npm","name":"library"},"vulnerable_version_range":format!(">= 1.{a}.0, > 1.{b}.0, < 1.{c}.0 || = 2.0.0")}]);
        let doc=parse_ghsa(&bytes(&d)).unwrap();
        let intervals=doc.facts[0]["ranges"].as_array().unwrap();
        let lo=a.max(b);
        prop_assert_eq!(intervals.len(),if lo<c {2}else{1});
        if lo<c {
            prop_assert_eq!(&intervals[0]["constraint"]["Interval"],&json!({"lower":{"version":format!("1.{lo}.0"),"inclusive":a>b},"upper":{"version":format!("1.{c}.0"),"inclusive":false}}));
        }
        let last=&intervals.last().unwrap()["constraint"]["Interval"];
        prop_assert_eq!(&last["lower"],&last["upper"]);
        prop_assert_eq!(&last["lower"],&json!({"version":"2.0.0","inclusive":true}));
    }
}
