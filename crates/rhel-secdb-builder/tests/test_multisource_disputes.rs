use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use rhel_secdb_builder::archive::{compress_to_zst_and_remove, resolve_readable_db};
use rhel_secdb_builder::db::{init_schema, open_connection};
use rhel_secdb_builder::ingest_csaf::ingest_csaf_json_bytes;
use rhel_secdb_builder::ingest_external::{harvest_external_feeds, ExternalHarvestConfig};
use rhel_secdb_core::cvss::{compute_ai_exploitability, parse_cvss_vector};
use rhel_secdb_core::query::{
    audit_rhel_disputes, lookup_cve_enrichment, query_external_advisories_for_pkg,
};
use serde_json::json;
use std::fs;
use std::io::Write;

fn make_zip_archive(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut cd: Vec<u8> = Vec::new();

    for (name, raw) in files {
        let lh_off = out.len() as u32;
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).unwrap();
        let comp = enc.finish().unwrap();
        let nb = name.as_bytes();

        out.extend_from_slice(b"PK");
        out.extend_from_slice(&[3, 4]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(&comp);

        cd.extend_from_slice(b"PK");
        cd.extend_from_slice(&[1, 2]);
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&8u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&lh_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }

    let cd_off = out.len() as u32;
    let cd_sz = cd.len() as u32;
    out.extend_from_slice(&cd);

    out.extend_from_slice(b"PK");
    out.extend_from_slice(&[5, 6]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_sz.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn test_cvss_vector_math_and_ai_scoring() {
    let p1 = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H").expect("v3.1");
    assert!((p1.base_score - 10.0).abs() < 0.01);
    assert_eq!(p1.severity, "Critical");
    assert_eq!(p1.attack_vector, "N");
    assert_eq!(p1.privileges_required, "N");

    let p2 = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").expect("v3.1 9.8");
    assert!((p2.base_score - 9.8).abs() < 0.01);
    assert_eq!(p2.severity, "Critical");

    let (ai_high, reasons_high) = compute_ai_exploitability(
        Some(p2.base_score),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CWE-78,CWE-502",
        true,
        0.91,
        true,
    );
    assert!(ai_high >= 90.0);
    assert!(!reasons_high.is_empty());

    let (ai_low, _) = compute_ai_exploitability(
        Some(4.7),
        "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N",
        "CWE-200",
        false,
        0.001,
        false,
    );
    assert!(ai_low < 20.0);
}

#[test]
fn test_multisource_harvest_and_conservative_rhel_disputes() {
    let dir = tempfile::tempdir().unwrap();
    let ext_dir = dir.path().join("ext-feeds");
    fs::create_dir_all(&ext_dir).unwrap();

    // 1. OSV `all.zip` (RustSec + Go VulnDB + Withdrawn entry)
    let osv_rust = serde_json::to_vec(&json!({
        "id": "RUSTSEC-2024-0010",
        "aliases": ["CVE-2024-0010"],
        "summary": "hyper HTTP parser defect",
        "published": "2024-06-01T00:00:00Z",
        "modified": "2024-06-02T00:00:00Z",
        "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        "database_specific": { "cwe_ids": ["CWE-444"] },
        "affected": [{
            "package": { "ecosystem": "crates.io", "name": "hyper" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0.14.0" }, { "fixed": "0.14.30" }] }]
        }]
    }))
    .unwrap();

    let osv_go = serde_json::to_vec(&json!({
        "id": "GO-2024-0020",
        "aliases": ["CVE-2024-0020"],
        "summary": "golang.org/x/crypto session check",
        "published": "2024-06-05T00:00:00Z",
        "modified": "2024-06-06T00:00:00Z",
        "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" }],
        "database_specific": { "cwe_ids": ["CWE-287"] },
        "affected": [{
            "package": { "ecosystem": "Go", "name": "golang.org/x/crypto" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "0.25.0" }] }]
        }]
    }))
    .unwrap();

    let osv_withdrawn = serde_json::to_vec(&json!({
        "id": "RUSTSEC-2024-9999",
        "withdrawn": "2024-06-07T00:00:00Z",
        "summary": "withdrawn record",
        "affected": [{
            "package": { "ecosystem": "crates.io", "name": "hyper" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "9.9.9" }] }]
        }]
    }))
    .unwrap();

    let zip_bytes = make_zip_archive(&[
        ("RUSTSEC-2024-0010.json", osv_rust),
        ("GO-2024-0020.json", osv_go),
        ("RUSTSEC-2024-9999.json", osv_withdrawn),
    ]);
    fs::write(ext_dir.join("osv.zip"), zip_bytes).unwrap();

    // 2. GitHub GHSA JSON
    let ghsa_bytes = serde_json::to_vec(&json!([{
        "ghsa_id": "GHSA-1111-2222-3333",
        "cve_id": "CVE-2024-0101",
        "summary": "URL parser defect",
        "severity": "critical",
        "published_at": "2024-06-10T00:00:00Z",
        "updated_at": "2024-06-11T00:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-1111-2222-3333",
        "cvss": { "score": 9.8, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
        "cwes": [{ "cwe_id": "CWE-78" }],
        "vulnerabilities": [{
            "package": { "ecosystem": "maven", "name": "org.springframework:spring-webmvc" },
            "vulnerable_version_range": ">= 5.3.0, < 5.3.40",
            "first_patched_version": { "identifier": "5.3.40" }
        }]
    }]))
    .unwrap();
    fs::write(ext_dir.join("ghsa.json"), ghsa_bytes).unwrap();

    // 3. CISA KEV JSON
    let kev_bytes = serde_json::to_vec(&json!({
        "vulnerabilities": [{
            "cveID": "CVE-2024-0102",
            "vendorProject": "OpenSSL",
            "product": "openssl",
            "vulnerabilityName": "OpenSSL verification issue",
            "dateAdded": "2024-06-12",
            "shortDescription": "Catalog entry",
            "dueDate": "2024-07-03",
            "cwes": ["CWE-295"]
        }]
    }))
    .unwrap();
    fs::write(ext_dir.join("cisa-kev.json"), kev_bytes).unwrap();

    // 4. FIRST EPSS CSV.gz
    let epss_csv = "#model_version:v2024,score_date:2024-06-15T00:00:00+0000\n\
cve,epss,percentile\n\
CVE-2024-0101,0.89,0.99\n\
CVE-2024-0102,0.94,0.99\n\
CVE-2024-0103,0.81,0.98\n";
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(epss_csv.as_bytes()).unwrap();
    fs::write(ext_dir.join("epss.csv.gz"), gz.finish().unwrap()).unwrap();

    // 5. NVD CVE 2.0 JSON (`curl` + untracked `sqlite`)
    let nvd_bytes = serde_json::to_vec(&json!({
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-0101",
                    "published": "2024-06-10T00:00:00",
                    "lastModified": "2024-06-11T00:00:00",
                    "descriptions": [{ "lang": "en", "value": "curl defect" }],
                    "metrics": { "cvssMetricV31": [{ "cvssData": {
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8
                    }}]},
                    "weaknesses": [{ "description": [{ "lang": "en", "value": "CWE-78" }] }],
                    "configurations": [{ "nodes": [{ "cpeMatch": [{
                        "vulnerable": true,
                        "criteria": "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "7.70.0",
                        "versionEndExcluding": "8.9.0"
                    }]}]}]
                }
            },
            {
                "cve": {
                    "id": "CVE-2024-0103",
                    "published": "2024-06-12T00:00:00",
                    "lastModified": "2024-06-13T00:00:00",
                    "descriptions": [{ "lang": "en", "value": "sqlite defect" }],
                    "metrics": { "cvssMetricV31": [{ "cvssData": {
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        "baseScore": 10.0
                    }}]},
                    "weaknesses": [{ "description": [{ "lang": "en", "value": "CWE-89" }] }],
                    "configurations": [{ "nodes": [{ "cpeMatch": [{
                        "vulnerable": true,
                        "criteria": "cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "3.30.0",
                        "versionEndExcluding": "3.46.1"
                    }]}]}]
                }
            }
        ]
    }))
    .unwrap();
    fs::write(ext_dir.join("nvd.json"), nvd_bytes).unwrap();

    // 6. Red Hat CSAF VEX documents (`wont_fix` Low on `curl` + `known_not_affected` on `openssl`)
    let raw_sqlite = dir.path().join("work.sqlite");
    let mut conn = open_connection(&raw_sqlite, true).unwrap();
    init_schema(&conn).unwrap();

    let vex_curl = serde_json::to_vec(&json!({
        "document": { "tracking": { "id": "CVE-2024-0101", "initial_release_date": "2024-06-11T00:00:00Z" } },
        "product_tree": {
            "branches": [{
                "category": "vendor",
                "name": "Red Hat",
                "branches": [
                    {
                        "category": "product_name",
                        "name": "RHEL 9 BaseOS",
                        "product": {
                            "name": "RHEL 9 BaseOS",
                            "product_id": "BaseOS-9.4.0.Z.MAIN",
                            "product_identification_helper": { "cpe": "cpe:/o:redhat:enterprise_linux:9::baseos" }
                        }
                    },
                    {
                        "category": "product_version",
                        "name": "curl",
                        "product": { "name": "curl", "product_id": "curl" }
                    }
                ]
            }],
            "relationships": [{
                "product_reference": "curl",
                "relates_to_product_reference": "BaseOS-9.4.0.Z.MAIN",
                "full_product_name": { "name": "curl on RHEL 9", "product_id": "BaseOS-9.4.0.Z.MAIN:curl" }
            }]
        },
        "vulnerabilities": [{
            "cve": "CVE-2024-0101",
            "threats": [{ "category": "impact", "details": "Low" }],
            "scores": [{
                "cvss_v3": { "baseScore": 3.7, "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N" }
            }],
            "product_status": { "known_affected": ["BaseOS-9.4.0.Z.MAIN:curl"] },
            "remediations": [{
                "category": "no_fix_planned",
                "details": "Will not fix in RHEL 9",
                "product_ids": ["BaseOS-9.4.0.Z.MAIN:curl"]
            }]
        }]
    }))
    .unwrap();

    let vex_openssl = serde_json::to_vec(&json!({
        "document": { "tracking": { "id": "CVE-2024-0102", "initial_release_date": "2024-06-12T00:00:00Z" } },
        "product_tree": {
            "branches": [{
                "category": "vendor",
                "name": "Red Hat",
                "branches": [
                    {
                        "category": "product_name",
                        "name": "RHEL 9 BaseOS",
                        "product": {
                            "name": "RHEL 9 BaseOS",
                            "product_id": "BaseOS-9.4.0.Z.MAIN",
                            "product_identification_helper": { "cpe": "cpe:/o:redhat:enterprise_linux:9::baseos" }
                        }
                    },
                    {
                        "category": "product_version",
                        "name": "openssl",
                        "product": { "name": "openssl", "product_id": "openssl" }
                    }
                ]
            }],
            "relationships": [{
                "product_reference": "openssl",
                "relates_to_product_reference": "BaseOS-9.4.0.Z.MAIN",
                "full_product_name": { "name": "openssl on RHEL 9", "product_id": "BaseOS-9.4.0.Z.MAIN:openssl" }
            }]
        },
        "vulnerabilities": [{
            "cve": "CVE-2024-0102",
            "threats": [{ "category": "impact", "details": "Moderate" }],
            "product_status": { "known_not_affected": ["BaseOS-9.4.0.Z.MAIN:openssl"] }
        }]
    }))
    .unwrap();

    ingest_csaf_json_bytes(&mut conn, &vex_curl, &[9], false).unwrap();
    ingest_csaf_json_bytes(&mut conn, &vex_openssl, &[9], false).unwrap();

    let client = reqwest::blocking::Client::new();
    let cfg = ExternalHarvestConfig {
        sources: Vec::new(),
        local_dir: Some(ext_dir),
        ..Default::default()
    };
    let stats = harvest_external_feeds(&mut conn, &client, &cfg).unwrap();
    assert!(stats.advisories_upserted >= 4);
    assert_eq!(stats.kev_entries, 1);
    assert_eq!(stats.epss_entries, 3);

    // Withdrawn OSV entry ignored, active RustSec + Go + Maven indexed
    let hyper_advs = query_external_advisories_for_pkg(&conn, "cargo", "hyper").unwrap();
    assert_eq!(hyper_advs.len(), 1);
    assert_eq!(hyper_advs[0].advisory_id, "RUSTSEC-2024-0010");

    let go_advs = query_external_advisories_for_pkg(&conn, "gomod", "golang.org/x/crypto").unwrap();
    assert_eq!(go_advs.len(), 1);

    let maven_advs =
        query_external_advisories_for_pkg(&conn, "maven", "org.springframework:spring-webmvc")
            .unwrap();
    assert_eq!(maven_advs.len(), 1);
    assert_eq!(maven_advs[0].fixed_ver, "5.3.40");

    let enr = lookup_cve_enrichment(&conn, "CVE-2024-0101")
        .unwrap()
        .expect("CVE-2024-0101 enrichment");
    assert!((enr.ext_cvss_score.unwrap_or(0.0) - 9.8).abs() < 0.01);
    assert!(enr.epss_score >= 0.88);
    assert!(enr.ai_exploitability_score >= 70.0);

    drop(conn);
    let zst_path = dir.path().join("multisource-rhel9.sqlite.zst");
    compress_to_zst_and_remove(&raw_sqlite, &zst_path, 3).unwrap();
    let (_guard, ro_sqlite) = resolve_readable_db(&zst_path).unwrap();
    let ro_conn = open_connection(&ro_sqlite, false).unwrap();

    let disputes = audit_rhel_disputes(&ro_conn, None, 50.0, 50).unwrap();
    assert!(
        disputes.len() >= 3,
        "expected >=3 disputes, got {:?}",
        disputes
    );

    let curl_disp = disputes
        .iter()
        .find(|d| d.cve_id == "CVE-2024-0101" && d.pkg_name == "curl")
        .expect("curl wont_fix dispute");
    assert_eq!(curl_disp.dispute_kind, "rhel_wont_fix_exploitable");
    assert_eq!(curl_disp.rhel_disposition, "wont_fix");
    assert_eq!(curl_disp.upstream_fixed_ver, "8.9.0");

    let openssl_disp = disputes
        .iter()
        .find(|d| d.cve_id == "CVE-2024-0102" && d.pkg_name == "openssl")
        .expect("openssl known_not_affected KEV dispute");
    assert_eq!(openssl_disp.dispute_kind, "rhel_not_affected_disputed");
    assert!(openssl_disp.kev);

    let sqlite_disp = disputes
        .iter()
        .find(|d| d.cve_id == "CVE-2024-0103" && d.pkg_name == "sqlite")
        .expect("sqlite untracked upstream CVE");
    assert_eq!(sqlite_disp.dispute_kind, "rhel_untracked_upstream");
    assert_eq!(sqlite_disp.upstream_fixed_ver, "3.46.1");

    // 9. Verify `rhel_secdb::Matcher` end-to-end against a full `HostScan` (RPMs + Rust/Go/Maven binaries)
    let matcher = rhel_secdb::Matcher::load_from_file(&zst_path).expect("load zst matcher");
    assert_eq!(matcher.multi_source_stats().get_str("backend"), "sqlite.zst");

    let scan_val = rhel_core::json::parse(
        r#"{
          "scan_id": "scan-dispute-e2e",
          "hostname": "rhel9-prod-api",
          "os_name": "Red Hat Enterprise Linux",
          "os_version": "9.4",
          "arch": "x86_64",
          "kernel": "5.14.0-427.el9.x86_64",
          "scanned_at": "2024-06-20T00:00:00Z",
          "packages": [
            { "name": "curl", "epoch": "0", "version": "7.76.1", "release": "29.el9", "arch": "x86_64" },
            { "name": "openssl", "epoch": "1", "version": "3.0.7", "release": "27.el9", "arch": "x86_64" },
            { "name": "sqlite", "epoch": "0", "version": "3.34.1", "release": "7.el9", "arch": "x86_64" }
          ],
          "artifacts": [
            { "artifact_id": "a1", "ecosystem": "cargo", "name": "hyper", "version": "0.14.25", "location": "svc-rust" },
            { "artifact_id": "a2", "ecosystem": "gomod", "name": "golang.org/x/crypto", "version": "0.20.0", "location": "svc-go" },
            { "artifact_id": "a3", "ecosystem": "maven", "name": "org.springframework:spring-webmvc", "version": "5.3.20", "location": "svc.jar" }
          ]
        }"#,
    )
    .unwrap();
    let scan = rhel_core::model::HostScan::from_json(&scan_val).unwrap();
    let summary = matcher.analyze(&scan);

    assert!(summary.disputed_count >= 3, "expected >=3 disputed findings");
    assert!(summary.ai_exploitable_count >= 2);
    assert_eq!(summary.vulnerable_artifacts, 3);
    assert!(summary.kev_count >= 1);

    assert!(summary
        .findings
        .iter()
        .any(|f| f.package_name == "curl" && f.dispute_status == "rhel_wont_fix_exploitable"));
    assert!(summary
        .findings
        .iter()
        .any(|f| f.package_name == "openssl" && f.dispute_status == "rhel_not_affected_disputed"));
    assert!(summary
        .findings
        .iter()
        .any(|f| f.package_name == "sqlite" && f.dispute_status == "rhel_untracked_upstream"));
}
