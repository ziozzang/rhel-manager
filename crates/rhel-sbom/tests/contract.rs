use clap::Parser;
use jiff::Timestamp;
use jsonschema::{Registry, Validator};
use packageurl::PackageUrl;
use rhel_core::model::InstalledPackage;
use rhel_sbom::*;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::LazyLock,
};
use uuid::Uuid;

const MATRIX: &[(&str, &str, &str, usize)] = &[
    ("ubi8", "rhel", "8.10", 185),
    ("ubi9", "rhel", "9.9", 188),
    ("ubi10", "rhel", "10.3", 176),
    ("rockylinux8", "rocky", "8.10", 148),
    ("rockylinux9", "rocky", "9.9", 147),
    ("almalinux9", "almalinux", "9.9", 159),
];
const FORMATS: [Format; 2] = [Format::SpdxJson, Format::CyclonedxJson];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn read_json(path: PathBuf) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn schema(name: &str) -> Value {
    read_json(root().join("tests/schemas").join(name))
}

static SCHEMAS: LazyLock<(Validator, Validator)> = LazyLock::new(|| {
    let registry = Registry::new()
        .add(
            "http://cyclonedx.org/schema/spdx.schema.json",
            schema("spdx.schema.json"),
        )
        .unwrap()
        .add(
            "http://cyclonedx.org/schema/jsf-0.82.schema.json",
            schema("jsf-0.82.schema.json"),
        )
        .unwrap()
        .prepare()
        .unwrap();
    let compile = |name| {
        jsonschema::options()
            .with_registry(&registry)
            .should_validate_formats(true)
            .build(&schema(name))
            .unwrap()
    };
    (
        compile("spdx-2.3.schema.json"),
        compile("bom-1.6.schema.json"),
    )
});

fn validate(format: Format, doc: &Value) {
    let schema = if format == Format::SpdxJson {
        &SCHEMAS.0
    } else {
        &SCHEMAS.1
    };
    if let Err(e) = schema.validate(doc) {
        panic!("{}: {e}", e.instance_path());
    }
}

fn time() -> Timestamp {
    "2026-12-01T00:00:00Z".parse().unwrap()
}
fn inventory() -> Inventory {
    Inventory {
        target: Target::Host("node-a".into()),
        distro: "rhel".into(),
        distro_version: "9.9".into(),
        rpmdb_path: "/var/lib/rpm/rpmdb.sqlite".into(),
        packages: vec![],
        artifacts: vec![],
        coverage_gaps: BTreeMap::new(),
        captured_at: time(),
    }
}
fn rpm(name: &str) -> Rpm {
    Rpm::new(
        InstalledPackage {
            source_rpm: None,
            name: name.into(),
            epoch: "0".into(),
            version: "1".into(),
            release: "1.el9".into(),
            arch: "x86_64".into(),
            install_time: String::new(),
            provides: vec![],
            requires: vec![],
        },
        false,
    )
}
// SBOM-01, Q-13: serialize UTC seconds even when callers supply a
// subsecond timestamp with a nonzero offset.
#[test]
fn document_timestamps_keep_utc_whole_seconds() -> Result<(), Box<dyn std::error::Error>> {
    let mut inv = inventory();
    let instant: Timestamp = "2026-12-01T00:30:00.987+01:00".parse()?;
    inv.captured_at = instant;
    for (format, pointer) in [
        (Format::SpdxJson, "/creationInfo/created"),
        (Format::CyclonedxJson, "/metadata/timestamp"),
    ] {
        let encoded = encode(&inv, format, Options::default(), instant, Uuid::nil())?;
        let doc: Value = serde_json::from_slice(&encoded)?;
        assert_eq!(
            doc.pointer(pointer).and_then(Value::as_str),
            Some("2026-11-30T23:30:00Z")
        );
    }
    Ok(())
}

fn document(inv: &Inventory, format: Format, options: Options) -> Value {
    serde_json::from_slice(&encode(inv, format, options, time(), Uuid::from_u128(1)).unwrap())
        .unwrap()
}
fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap()
}
fn refs(p: &Value) -> impl Iterator<Item = &str> {
    p["externalRefs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| x["referenceType"] == "purl")
        .map(|x| field(x, "referenceLocator"))
}
type Tuple = (String, String, String, String);
fn tuple(name: &str, version: &str, url: &str) -> Tuple {
    let parsed: PackageUrl = url.parse().unwrap();
    let arch = parsed.qualifiers().get("arch").map_or("", |s| s.as_ref());
    // SBOM-06. Check canonical spelling as well as normalized contents.
    assert_eq!(parsed.to_string(), url);
    (name.into(), version.into(), arch.into(), parsed.to_string())
}
fn spdx_set(doc: &Value) -> BTreeSet<Tuple> {
    doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|p| {
            refs(p)
                .filter(|s| s.starts_with("pkg:rpm/"))
                .map(|u| tuple(field(p, "name"), field(p, "versionInfo"), u))
        })
        .collect()
}

// SBOM-01/02/03/04/06. SBOM-T01/T02/T05/T06/T07. RPM's independent tag
// dump and os-release are the input; no identifier is copied from Syft.
#[test]
fn six_rpm_inventories_match_pinned_syft_and_official_schemas() {
    for &(image, distro, version, count) in MATRIX {
        let dir = root().join("tests/fixtures/rpmdb").join(image);
        let mut inv = inventory();
        inv.distro = distro.into();
        inv.distro_version = version.into();
        let measure = read_json(dir.join("measurement.json"));
        inv.rpmdb_path = format!(
            "{}/{}",
            field(&measure, "dbpath"),
            field(&measure, "database")
        );
        for row in fs::read_to_string(dir.join("tags.txt")).unwrap().lines() {
            let fields: Vec<_> = row.split('|').collect();
            let [name, epoch, ver, rel, arch, source, raw_epoch, license, vendor, ..] = fields[..]
            else {
                panic!("incomplete rpm query row")
            };
            let opt = |v: &str| (v != "(none)").then(|| v.to_owned());
            let mut r = rpm(name);
            r.package.epoch = epoch.into();
            r.package.version = ver.into();
            r.package.release = rel.into();
            r.package.arch = opt(arch).unwrap_or_default();
            r.has_explicit_epoch = raw_epoch != "(none)";
            r.package.source_rpm = opt(source);
            r.license = opt(license);
            r.vendor = opt(vendor);
            inv.packages.push(r);
        }
        let golden = read_json(root().join(format!("tests/golden/{image}.spdx.json")));
        assert!(golden["creationInfo"]["creators"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c.as_str().unwrap().contains("syft-1.38.0")));
        let expected = spdx_set(&golden);
        assert_eq!(expected.len(), count);
        for format in FORMATS {
            let doc = document(&inv, format, Options::default());
            validate(format, &doc);
            let actual = if format == Format::SpdxJson {
                spdx_set(&doc)
            } else {
                doc["components"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|p| p["purl"].is_string())
                    .map(|p| tuple(field(p, "name"), field(p, "version"), field(p, "purl")))
                    .collect()
            };
            assert_eq!(
                expected.symmetric_difference(&actual).collect::<Vec<_>>(),
                Vec::<&Tuple>::new(),
                "{image} {format:?}"
            );
            if let Some(dir) = std::env::var_os("SBOM_TEST_OUTPUT_DIR") {
                let ext = if format == Format::SpdxJson {
                    "spdx"
                } else {
                    "cdx"
                };
                fs::write(
                    Path::new(&dir).join(format!("{image}.{ext}.json")),
                    serde_json::to_vec(&doc).unwrap(),
                )
                .unwrap();
            }
        }
    }
}

// SBOM-01/06. SBOM-T03/T04: the official schema does not itself enforce the ID alphabet.
#[test]
fn empty_large_and_special_character_packages() {
    let mut inv = inventory();
    for format in FORMATS {
        validate(format, &document(&inv, format, Options::default()));
    }
    for name in ["libstdc++", "gcc-c++", "gcc-c__", &"x".repeat(255)] {
        let mut r = rpm(name);
        r.package.version = "1~2^3+".into();
        inv.packages.push(r);
    }
    for n in inv.packages.len()..5000 {
        inv.packages.push(rpm(&format!("lib-{n}")));
    }
    for format in FORMATS {
        let doc = document(&inv, format, Options::default());
        validate(format, &doc);
        if format == Format::SpdxJson {
            let packages = doc["packages"].as_array().unwrap();
            let ids: BTreeSet<_> = packages.iter().map(|p| field(p, "SPDXID")).collect();
            assert_eq!(ids.len(), 5002);
            assert!(ids.iter().all(|s| s.starts_with("SPDXRef-")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')));
            let set = spdx_set(&doc);
            assert!(set
                .iter()
                .any(|(_, _, _, s)| s.contains("/libstdc%2B%2B@1~2%5E3%2B-")));
        }
    }
}

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    options: Options,
}

#[test]
fn purl_styles_preserve_explicit_zero_and_license_evidence() {
    // SBOM-03/06/07/08. SBOM-T01/T07. Include explicit zero absent from the matrix.
    let mut inv = inventory();
    let mut r = rpm("gcc-c++");
    r.has_explicit_epoch = true;
    r.repo_id = Some("rhel-9-baseos-rpms".into());
    r.license = Some("GPLv2+ and MIT".into());
    r.vendor = Some("Red Hat, Inc.".into());
    r.cpes.insert("cpe:2.3:a:gnu:gcc:1:*:*:*:*:*:*:*".into());
    inv.packages.push(r);
    for (style, n) in [("syft", 1), ("redhat", 1), ("both", 2)] {
        let opts = Cli::try_parse_from(["sbom", "--purl-style", style])
            .unwrap()
            .options;
        for format in FORMATS {
            let d = document(&inv, format, opts);
            validate(format, &d);
            if format == Format::SpdxJson {
                let p = d["packages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|p| p["name"] == "gcc-c++")
                    .unwrap();
                assert_eq!(p["versionInfo"], "0:1-1.el9");
                assert_eq!(p["licenseDeclared"], "GPL-2.0-or-later AND MIT");
                assert_eq!(p["supplier"], "Organization: Red Hat, Inc.");
                assert_eq!(p["filesAnalyzed"], false);
                assert!(p["externalRefs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["referenceType"] == "cpe23Type"));
                let urls: Vec<_> = refs(p).collect();
                assert_eq!(urls.len(), n);
                assert!(urls.iter().all(|url| url.contains("epoch=0")
                    && url.parse::<PackageUrl>().unwrap().to_string() == **url));
                assert_eq!(
                    urls.last().unwrap().contains("repository_id="),
                    style != "syft"
                );
            } else {
                let p = d["components"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|p| p["name"] == "gcc-c++")
                    .unwrap();
                assert_eq!(
                    field(p, "purl").contains("repository_id="),
                    style == "redhat"
                );
                assert_eq!(p["properties"].is_array(), style == "both");
            }
        }
    }
    inv.packages[0].license = Some("BSD".into());
    let ambiguous = document(&inv, Format::SpdxJson, Options::default());
    let p = ambiguous["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "gcc-c++")
        .unwrap();
    assert_eq!(p["licenseDeclared"], "NOASSERTION");
    assert_eq!(p["comment"], "RPM License: BSD");
    inv.packages[0].license = Some("MIT OR (vendor custom terms".into());
    inv.packages[0].repo_id = None;
    let doc = document(
        &inv,
        Format::SpdxJson,
        Options {
            purl_style: PurlStyle::Redhat,
            no_runtime: false,
        },
    );
    let p = doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "gcc-c++")
        .unwrap();
    assert_eq!(p["licenseDeclared"], "NOASSERTION");
    assert_eq!(p["comment"], "RPM License: MIT OR (vendor custom terms");
    assert_eq!(refs(p).count(), 1);
}

// SBOM-09/10/12/13; SBOM-T10/T11. Changing discovery order and generation
// metadata must not change identities, even when runtime data is included.
#[test]
fn relations_coverage_privacy_and_determinism() {
    let mut inv = inventory();
    let mut app = rpm("app");
    app.package.requires = vec!["libdemo >= 1".into(), "libdemo > 2".into(), "absent".into()];
    let mut lib = rpm("lib");
    lib.package.provides = vec!["libdemo = 1-2".into()];
    app.runtime = Some(Runtime {
        pids: BTreeSet::from([91234]),
        listeners: BTreeSet::from(["tcp:127.0.0.1:4567".into()]),
        deleted_libraries: BTreeSet::from(["/opt/old.so".into()]),
        running: Some(true),
    });
    inv.packages = vec![app, lib];
    inv.artifacts = vec![Artifact {
        purl: "pkg:maven/org.sample/outer@1".into(),
        children: vec![Artifact {
            purl: "pkg:maven/org.sample/inner@1".into(),
            children: vec![],
        }],
    }];
    inv.coverage_gaps
        .insert("proc_maps".into(), "EACCES".into());
    for format in FORMATS {
        let original = document(&inv, format, Options::default());
        validate(format, &original);
        assert!(original.to_string().contains("EACCES"));
        assert!(original.to_string().contains("proc_maps"));
        let opts = Cli::try_parse_from(["sbom", "--no-runtime"])
            .unwrap()
            .options;
        let public = document(&inv, format, opts).to_string();
        for secret in [
            "91234",
            "127.0.0.1:4567",
            "/opt/old.so",
            "rhel-manager:runtime",
        ] {
            assert!(original.to_string().contains(secret));
            assert!(!public.contains(secret));
        }
        inv.packages.reverse();
        let mut next: Value = serde_json::from_slice(
            &encode(
                &inv,
                format,
                Options::default(),
                time() + std::time::Duration::from_secs(86_400),
                Uuid::from_u128(2),
            )
            .unwrap(),
        )
        .unwrap();
        if format == Format::SpdxJson {
            let relations = original["relationships"].as_array().unwrap();
            let ids: BTreeMap<_, _> = original["packages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (field(p, "SPDXID"), field(p, "name")))
                .collect();
            let described: Vec<_> = relations
                .iter()
                .filter(|r| r["relationshipType"] == "DESCRIBES")
                .collect();
            assert_eq!(described.len(), 1);
            assert_eq!(ids[field(described[0], "relatedSpdxElement")], "node-a");
            let contained: BTreeSet<_> = relations
                .iter()
                .filter(|r| r["relationshipType"] == "CONTAINS")
                .map(|r| field(r, "relatedSpdxElement"))
                .collect();
            assert_eq!(contained.len() + 1, ids.len());
            let mut edges = vec![];
            for r in relations {
                let a = field(r, "spdxElementId");
                assert!(a == "SPDXRef-DOCUMENT" || ids.contains_key(a));
                let b = ids[field(r, "relatedSpdxElement")];
                if r["relationshipType"] == "DEPENDS_ON" {
                    edges.push((ids[a], b));
                }
                if b == "inner" {
                    assert_eq!(ids[a], "outer");
                }
            }
            assert_eq!(edges, [("app", "lib")]);
            assert_ne!(next["documentNamespace"], original["documentNamespace"]);
            next["documentNamespace"] = original["documentNamespace"].clone();
            next["creationInfo"]["created"] = original["creationInfo"]["created"].clone();
        }
        assert_eq!(
            serde_json::to_vec(&next).unwrap(),
            serde_json::to_vec(&original).unwrap()
        );
    }
}

#[test]
fn target_split_and_invalid_inputs() {
    // SBOM-11. Keep the host and digest-scoped image distinct.
    let mut host = inventory();
    host.packages.push(rpm("host-only"));
    let mut image = inventory();
    image.target = Target::ImageDigest(format!("sha256:{}", "a".repeat(64)));
    image.packages.push(rpm("image-only"));
    for format in FORMATS {
        let encode =
            |i: &[Inventory]| encode_split(i, format, Options::default(), time(), Uuid::nil());
        let docs = encode(&[host.clone(), image.clone(), image.clone()]).unwrap();
        assert_eq!(docs.len(), 2);
        assert!(!std::str::from_utf8(&docs[&host.target])
            .unwrap()
            .contains("image-only"));
        assert!(!std::str::from_utf8(&docs[&image.target])
            .unwrap()
            .contains("host-only"));
        let mut replica = image.clone();
        replica.captured_at += std::time::Duration::from_secs(5);
        replica.packages[0].runtime = Some(Runtime {
            pids: BTreeSet::from([78231]),
            ..Default::default()
        });
        replica
            .coverage_gaps
            .insert("proc_maps".into(), "EACCES".into());
        let mut other = image.clone();
        other.packages[0].runtime = Some(Runtime {
            pids: BTreeSet::from([78232]),
            ..Default::default()
        });
        let merged = encode(&[replica.clone(), other.clone()]).unwrap();
        assert_eq!(merged, encode(&[other, replica]).unwrap());
        let bytes = std::str::from_utf8(&merged[&image.target]).unwrap();
        for observation in ["78231", "78232", "EACCES"] {
            assert!(bytes.contains(observation));
        }
        let mut conflicting = image.clone();
        conflicting.packages.clear();
        assert!(matches!(
            encode(&[image.clone(), conflicting]),
            Err(Error::ConflictingTarget(_))
        ));
    }
    image.packages.push(rpm("image-only"));
    assert!(encode(
        &image,
        Format::SpdxJson,
        Options::default(),
        time(),
        Uuid::nil()
    )
    .is_err());
    image.target = Target::ImageDigest("tag:latest".into());
    assert!(encode(
        &image,
        Format::SpdxJson,
        Options::default(),
        time(),
        Uuid::nil()
    )
    .is_err());
}

#[test]
fn vendor_repository_urls_match_fifty_csaf_product_ids() {
    // SBOM-07 / SBOM-T08. Reconstruct RPM fields from the independent CSAF
    // product_id; the final column is the vendor's product identification helper.
    let mut cves = BTreeSet::new();
    for row in include_str!("../../../tests/oracle/redhat-vex.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [cve, product, repo, distro, expected] = fields[..] else {
            panic!("invalid VEX row")
        };
        assert!(cves.insert(cve));
        let (nevra, arch) = product.rsplit_once('@').unwrap();
        let (ne, vr) = nevra.rsplit_once(':').unwrap();
        let (name, epoch) = ne.rsplit_once('-').unwrap();
        let (version, release) = vr.rsplit_once('-').unwrap();
        let mut r = rpm(name);
        r.package.arch = arch.into();
        r.package.epoch = epoch.into();
        r.has_explicit_epoch = epoch != "0";
        r.package.version = version.into();
        r.package.release = release.into();
        r.repo_id = Some(repo.into());
        r.repo_distro = Some(distro.into());
        let mut inv = inventory();
        inv.packages.push(r);
        let doc = document(
            &inv,
            Format::SpdxJson,
            Options {
                purl_style: PurlStyle::Both,
                no_runtime: true,
            },
        );
        let package = doc["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap();
        let expected = expected.parse::<PackageUrl>().unwrap();
        assert_eq!(refs(package).nth(1).unwrap(), expected.to_string(), "{cve}");
    }
    assert_eq!(cves.len(), 50);
}

#[test]
fn syft_spdx_uses_bongsu_creator_leading_slash_build_deps_and_overlap() {
    let mut inv = inventory();
    inv.target = Target::ImageDigest(format!("sha256:{}", "b".repeat(64)));
    inv.rpmdb_path = "var/lib/rpm/rpmdb.sqlite".into();
    let mut py_rpm = rpm("python3-urllib3");
    py_rpm.license = Some("MIT".into());
    inv.packages.push(py_rpm);

    let extras = vec![
        ExtraPackage {
            ecosystem: Ecosystem::Cargo,
            name: "audit-demo".into(),
            version: Some("0.1.0".into()),
            purl: "pkg:cargo/audit-demo@0.1.0".into(),
            license: None,
            supplier: None,
            source_info: Ecosystem::Cargo.source_info("/opt/rustapp/audit-demo"),
            origin_file: Some("/opt/rustapp/audit-demo".into()),
            sha1: None,
            sha256: None,
            cpes: BTreeSet::new(),
            parent_purl: None,
            is_build_dependency: false,
            owned_by_rpm_purl: None,
        },
        ExtraPackage {
            ecosystem: Ecosystem::Cargo,
            name: "time".into(),
            version: Some("0.2.22".into()),
            purl: "pkg:cargo/time@0.2.22".into(),
            license: None,
            supplier: None,
            source_info: Ecosystem::Cargo.source_info("/opt/rustapp/audit-demo"),
            origin_file: Some("/opt/rustapp/audit-demo".into()),
            sha1: None,
            sha256: None,
            cpes: BTreeSet::new(),
            parent_purl: Some("pkg:cargo/audit-demo@0.1.0".into()),
            is_build_dependency: true,
            owned_by_rpm_purl: None,
        },
        ExtraPackage {
            ecosystem: Ecosystem::PyPi,
            name: "urllib3".into(),
            version: Some("1.26.5".into()),
            purl: "pkg:pypi/urllib3@1.26.5".into(),
            license: Some("MIT".into()),
            supplier: None,
            source_info: Ecosystem::PyPi
                .source_info("/usr/lib/python3.9/site-packages/urllib3-1.26.5.egg-info/PKG-INFO"),
            origin_file: None,
            sha1: None,
            sha256: None,
            cpes: BTreeSet::new(),
            parent_purl: None,
            is_build_dependency: false,
            owned_by_rpm_purl: Some(
                "pkg:rpm/redhat/python3-urllib3@1-1.el9?arch=x86_64&distro=rhel-9.9".into(),
            ),
        },
    ];
    let files = vec![EvidenceFile {
        path: "/var/lib/rpm/rpmdb.sqlite".into(),
        sha1: sha1_hex(b"rpmdb"),
        sha256: None,
        file_types: vec!["OTHER".into()],
    }];

    let syft_opts = SyftOptions {
        doc_name_override: Some("rhm-eval-polyglot:latest".into()),
        ..SyftOptions::default()
    };
    let bytes = encode_syft_spdx(
        &inv,
        &extras,
        &files,
        Options::default(),
        &syft_opts,
        time(),
        Uuid::from_u128(7),
    )
    .unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    validate(Format::SpdxJson, &doc);

    let creators: Vec<&str> = doc["creationInfo"]["creators"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(creators.iter().any(|c| c.starts_with("Tool: bongsu-")));
    assert!(!creators
        .iter()
        .any(|c| c.contains("syft") || c.contains("Anchore")));
    assert!(!doc["documentNamespace"]
        .as_str()
        .unwrap()
        .contains("anchore.com"));

    let pkgs = doc["packages"].as_array().unwrap();
    let rpm_pkg = pkgs
        .iter()
        .find(|p| p["name"] == "python3-urllib3")
        .unwrap();
    assert_eq!(
        rpm_pkg["sourceInfo"],
        "acquired package info from RPM DB: /var/lib/rpm/rpmdb.sqlite"
    );
    let build_pkg = pkgs.iter().find(|p| p["name"] == "time").unwrap();
    assert_eq!(
        build_pkg["annotations"][0]["comment"],
        "cargo:dependency-kind=build"
    );

    let rels = doc["relationships"].as_array().unwrap();
    assert!(rels.iter().any(|r| {
        r["relationshipType"] == "BUILD_DEPENDENCY_OF" && r["spdxElementId"] == build_pkg["SPDXID"]
    }));
    assert!(rels.iter().any(|r| {
        r["relationshipType"] == "OTHER"
            && r["comment"]
                .as_str()
                .is_some_and(|c| c.starts_with("ownership-by-file-overlap:"))
            && r["spdxElementId"] == rpm_pkg["SPDXID"]
    }));

    // Format::SpdxJson also normalizes relative rpmdb_path with a leading slash.
    let std_doc = document(&inv, Format::SpdxJson, Options::default());
    let std_rpm = std_doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "python3-urllib3")
        .unwrap();
    assert_eq!(
        std_rpm["sourceInfo"],
        "acquired package info from RPM DB: /var/lib/rpm/rpmdb.sqlite"
    );
}
