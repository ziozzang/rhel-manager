use rhel_secdb_builder::db::open_in_memory;
use rhel_secdb_builder::ingest_csaf::{
    apply_csaf_diff_json_bytes, ingest_csaf_json_bytes, ingest_csaf_tar_zst_reader,
};
use rhel_secdb_builder::query::{check_package_cve, Verdict};
use std::io::Cursor;

const SAMPLE_MULTI_RHEL_VEX: &str = r#"{
  "document": {
    "tracking": {
      "id": "CVE-2024-0001",
      "initial_release_date": "2024-06-27T00:00:00+00:00"
    }
  },
  "product_tree": {
    "branches": [
      {
        "category": "vendor",
        "name": "Red Hat",
        "branches": [
          {
            "category": "product_name",
            "name": "Red Hat Enterprise Linux 9 BaseOS",
            "product": {
              "name": "Red Hat Enterprise Linux 9 BaseOS",
              "product_id": "BaseOS-9.4.0.Z.MAIN",
              "product_identification_helper": {
                "cpe": "cpe:/o:redhat:enterprise_linux:9::baseos"
              }
            }
          },
          {
            "category": "product_name",
            "name": "Red Hat Enterprise Linux 9.2 EUS BaseOS",
            "product": {
              "name": "Red Hat Enterprise Linux 9.2 EUS BaseOS",
              "product_id": "BaseOS-9.2.0.Z.EUS",
              "product_identification_helper": {
                "cpe": "cpe:/o:redhat:rhel_eus:9.2::baseos"
              }
            }
          },
          {
            "category": "product_name",
            "name": "Red Hat Enterprise Linux 10 BaseOS",
            "product": {
              "name": "Red Hat Enterprise Linux 10 BaseOS",
              "product_id": "BaseOS-10.0.0.Z.MAIN",
              "product_identification_helper": {
                "cpe": "cpe:/o:redhat:enterprise_linux:10::baseos"
              }
            }
          },
          {
            "category": "product_version",
            "name": "openssl-1:3.0.7-28.el9_4.x86_64",
            "product": {
              "name": "openssl-1:3.0.7-28.el9_4.x86_64",
              "product_id": "openssl-1:3.0.7-28.el9_4.x86_64",
              "product_identification_helper": {
                "purl": "pkg:rpm/redhat/openssl@3.0.7-28.el9_4?arch=x86_64&epoch=1"
              }
            }
          },
          {
            "category": "product_version",
            "name": "openssl-1:3.2.2-6.el10_0.x86_64",
            "product": {
              "name": "openssl-1:3.2.2-6.el10_0.x86_64",
              "product_id": "openssl-1:3.2.2-6.el10_0.x86_64",
              "product_identification_helper": {
                "purl": "pkg:rpm/redhat/openssl@3.2.2-6.el10_0?arch=x86_64&epoch=1"
              }
            }
          }
        ]
      }
    ],
    "relationships": [
      {
        "product_reference": "openssl-1:3.0.7-28.el9_4.x86_64",
        "relates_to_product_reference": "BaseOS-9.4.0.Z.MAIN",
        "full_product_name": {
          "name": "openssl on RHEL 9",
          "product_id": "BaseOS-9.4.0.Z.MAIN:openssl-1:3.0.7-28.el9_4.x86_64"
        }
      },
      {
        "product_reference": "openssl-1:3.0.7-28.el9_4.x86_64",
        "relates_to_product_reference": "BaseOS-9.2.0.Z.EUS",
        "full_product_name": {
          "name": "openssl on RHEL 9.2 EUS",
          "product_id": "BaseOS-9.2.0.Z.EUS:openssl-1:3.0.7-28.el9_4.x86_64"
        }
      },
      {
        "product_reference": "openssl-1:3.2.2-6.el10_0.x86_64",
        "relates_to_product_reference": "BaseOS-10.0.0.Z.MAIN",
        "full_product_name": {
          "name": "openssl on RHEL 10",
          "product_id": "BaseOS-10.0.0.Z.MAIN:openssl-1:3.2.2-6.el10_0.x86_64"
        }
      }
    ]
  },
  "vulnerabilities": [
    {
      "cve": "CVE-2024-0001",
      "cwe": { "id": "CWE-126" },
      "release_date": "2024-06-27T00:00:00+00:00",
      "scores": [
        {
          "cvss_v3": {
            "baseScore": 9.1,
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
            "baseSeverity": "CRITICAL"
          }
        }
      ],
      "product_status": {
        "fixed": [
          "BaseOS-9.4.0.Z.MAIN:openssl-1:3.0.7-28.el9_4.x86_64",
          "BaseOS-9.2.0.Z.EUS:openssl-1:3.0.7-28.el9_4.x86_64",
          "BaseOS-10.0.0.Z.MAIN:openssl-1:3.2.2-6.el10_0.x86_64"
        ]
      },
      "remediations": [
        {
          "category": "vendor_fix",
          "url": "https://access.redhat.com/errata/RHSA-2024:0001",
          "product_ids": [
            "BaseOS-9.4.0.Z.MAIN:openssl-1:3.0.7-28.el9_4.x86_64"
          ]
        }
      ]
    }
  ]
}"#;

const SAMPLE_VEX_AFFECTED_BEFORE_PATCH: &str = r#"{
  "document": {
    "tracking": {
      "id": "CVE-2024-0001",
      "initial_release_date": "2024-06-20T00:00:00+00:00"
    }
  },
  "product_tree": {
    "branches": [
      {
        "category": "vendor",
        "name": "Red Hat",
        "branches": [
          {
            "category": "product_name",
            "name": "Red Hat Enterprise Linux 9 BaseOS",
            "product": {
              "name": "Red Hat Enterprise Linux 9 BaseOS",
              "product_id": "BaseOS-9.4.0.Z.MAIN",
              "product_identification_helper": {
                "cpe": "cpe:/o:redhat:enterprise_linux:9::baseos"
              }
            }
          },
          {
            "category": "product_version",
            "name": "openssl",
            "product": {
              "name": "openssl",
              "product_id": "openssl"
            }
          }
        ]
      }
    ],
    "relationships": [
      {
        "product_reference": "openssl",
        "relates_to_product_reference": "BaseOS-9.4.0.Z.MAIN",
        "full_product_name": {
          "name": "openssl on RHEL 9",
          "product_id": "BaseOS-9.4.0.Z.MAIN:openssl"
        }
      }
    ]
  },
  "vulnerabilities": [
    {
      "cve": "CVE-2024-0001",
      "product_status": {
        "known_affected": [
          "BaseOS-9.4.0.Z.MAIN:openssl"
        ]
      }
    }
  ]
}"#;

const SAMPLE_NON_MATCHING_VEX: &str = r#"{
  "document": { "tracking": { "id": "CVE-2023-9999" } },
  "product_tree": {
    "branches": [
      {
        "category": "product_name",
        "name": "RHEL 7",
        "product": {
          "name": "RHEL 7",
          "product_id": "RHEL-7",
          "product_identification_helper": {
            "cpe": "cpe:/o:redhat:enterprise_linux:7::server"
          }
        }
      }
    ]
  },
  "vulnerabilities": [
    {
      "cve": "CVE-2023-9999",
      "product_status": { "known_affected": ["RHEL-7"] }
    }
  ]
}"#;

#[test]
fn test_csaf_mainstream_vs_eus_and_verdict() {
    let mut conn = open_in_memory().unwrap();

    let s1 = ingest_csaf_json_bytes(&mut conn, SAMPLE_MULTI_RHEL_VEX.as_bytes(), &[9, 10], false)
        .unwrap();
    assert_eq!(s1.files_matched, 1);
    assert_eq!(s1.cves_upserted, 1);
    assert_eq!(s1.vuln_rows_upserted, 2);

    let s2 = ingest_csaf_json_bytes(
        &mut conn,
        SAMPLE_NON_MATCHING_VEX.as_bytes(),
        &[9, 10],
        false,
    )
    .unwrap();
    assert_eq!(s2.files_matched, 0);
    assert_eq!(s2.vuln_rows_upserted, 0);

    let res_vuln = check_package_cve(
        &conn,
        "openssl-1:3.0.7-27.el9_4.x86_64",
        Some("CVE-2024-0001"),
        Some("cpe:/o:redhat:enterprise_linux:9::baseos"),
        None,
    )
    .unwrap();
    assert_eq!(res_vuln.len(), 1);
    assert_eq!(res_vuln[0].verdict, Verdict::Vulnerable);
    assert_eq!(res_vuln[0].rhsa_id, "RHSA-2024:0001");

    let res_fixed = check_package_cve(
        &conn,
        "openssl-1:3.0.7-28.el9_4.x86_64",
        Some("CVE-2024-0001"),
        Some("cpe:/o:redhat:enterprise_linux:9::baseos"),
        None,
    )
    .unwrap();
    assert_eq!(res_fixed.len(), 1);
    assert_eq!(res_fixed[0].verdict, Verdict::Fixed);

    let s_eus =
        ingest_csaf_json_bytes(&mut conn, SAMPLE_MULTI_RHEL_VEX.as_bytes(), &[9], true).unwrap();
    assert_eq!(s_eus.vuln_rows_upserted, 1);
}

#[test]
fn test_csaf_diff_update_replaces_stale_status() {
    let mut conn = open_in_memory().unwrap();

    // Day 1: CVE-2024-0001 is known_affected (no fix yet)
    let day1 = ingest_csaf_json_bytes(
        &mut conn,
        SAMPLE_VEX_AFFECTED_BEFORE_PATCH.as_bytes(),
        &[9],
        false,
    )
    .unwrap();
    assert_eq!(day1.vuln_rows_upserted, 1);

    let before = check_package_cve(
        &conn,
        "openssl-1:3.0.7-28.el9_4.x86_64",
        Some("CVE-2024-0001"),
        None,
        None,
    )
    .unwrap();
    assert_eq!(before[0].verdict, Verdict::Vulnerable);

    // Day 2: Incremental diff update arrives with vendor fix (RHSA-2024:0001)
    let day2 = apply_csaf_diff_json_bytes(&mut conn, SAMPLE_MULTI_RHEL_VEX.as_bytes(), &[9], false)
        .unwrap();
    assert_eq!(day2.vuln_rows_replaced, 1);
    assert_eq!(day2.vuln_rows_upserted, 1);

    // Stale `known_affected` row must be gone, leaving only the 1 `fixed` row
    let total_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM vuln_status WHERE cve_id = 'CVE-2024-0001'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(total_rows, 1);

    let after = check_package_cve(
        &conn,
        "openssl-1:3.0.7-28.el9_4.x86_64",
        Some("CVE-2024-0001"),
        None,
        None,
    )
    .unwrap();
    assert_eq!(after[0].verdict, Verdict::Fixed);
    assert_eq!(after[0].rhsa_id, "RHSA-2024:0001");
}

#[test]
fn test_csaf_streaming_tar_zst_in_memory() {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);

        let mut h1 = tar::Header::new_gnu();
        h1.set_size(SAMPLE_MULTI_RHEL_VEX.len() as u64);
        h1.set_cksum();
        builder
            .append_data(
                &mut h1,
                "2024/cve-2024-0001.json",
                SAMPLE_MULTI_RHEL_VEX.as_bytes(),
            )
            .unwrap();

        let mut h2 = tar::Header::new_gnu();
        h2.set_size(SAMPLE_NON_MATCHING_VEX.len() as u64);
        h2.set_cksum();
        builder
            .append_data(
                &mut h2,
                "2023/cve-2023-9999.json",
                SAMPLE_NON_MATCHING_VEX.as_bytes(),
            )
            .unwrap();

        builder.finish().unwrap();
    }

    let compressed = zstd::stream::encode_all(Cursor::new(tar_bytes), 3).unwrap();

    let mut conn = open_in_memory().unwrap();
    let stats =
        ingest_csaf_tar_zst_reader(&mut conn, Cursor::new(compressed), &[9], false).unwrap();
    assert_eq!(stats.files_scanned, 2);
    assert_eq!(stats.files_matched, 1);
    assert_eq!(stats.cves_upserted, 1);
    assert_eq!(stats.vuln_rows_upserted, 1);
}
