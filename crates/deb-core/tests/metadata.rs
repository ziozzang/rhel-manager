use deb_core::{
    apt::{parse_packages, parse_release},
    package::parse_status,
    version::Version,
};

const STATUS: &str = "Package: libdemo\nArchitecture: amd64\nVersion: 2:1.0-3+b1\nStatus: hold ok installed\nSource: demo (2:1.0-3)\nMulti-Arch: same";
const PACKAGE: &str = "Package: libdemo\nVersion: 1\nArchitecture: all\nFilename: ./pool/libdemo.deb\nSize: 124\nDescription: first line\n .\n  indented\nDepends: libc6 | alternative,\n another:any";
const DIGEST: &str = "89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567";

// DEBVER-01/02/03
#[test]
fn ordering_and_raw_identity() {
    let classes = [
        vec!["0", "00", "0:0-0"],
        vec!["1~~"],
        vec!["1~~a"],
        vec!["1~"],
        vec!["1", "1-0", "1-00"],
        vec!["1-1~bpo12+1"],
        vec!["1-1"],
        vec!["1-1+b1"],
        vec!["1A"],
        vec!["1a"],
        vec!["1+"],
        vec!["1-2-3"],
        vec!["1."],
        vec!["1.9"],
        vec!["1.10", "1.010"],
        vec!["1:0"],
        vec!["1:2:3"],
        vec!["2147483647:1"],
    ];
    for (i, group) in classes.iter().enumerate() {
        for a in group {
            let va = Version::parse(a).unwrap();
            assert_eq!(va.as_str(), *a);
            for (j, others) in classes.iter().enumerate() {
                for b in others {
                    assert_eq!(va.cmp(&Version::parse(b).unwrap()), i.cmp(&j), "{a}, {b}");
                }
            }
        }
    }
    let padded = format!("1.{}23", "0".repeat(100000));
    assert_eq!(
        Version::parse(&padded).unwrap(),
        Version::parse("1.23").unwrap()
    );
    for s in [
        "",
        "1:",
        ":1",
        "1-",
        "a",
        "1:upstream",
        "1_-1",
        "1-\n",
        "1 x",
        "1-α",
        "2147483648:1",
    ] {
        assert!(Version::parse(s).is_err(), "{s}");
    }
}

// DPKG-01: do not collapse multiarch rows or discard intermediate states.
#[test]
fn installation_source_and_states() {
    let mut records = Vec::new();
    for (i, state) in [
        "installed",
        "unpacked",
        "half-configured",
        "config-files",
        "half-installed",
        "triggers-pending",
        "triggers-awaited",
        "not-installed",
    ]
    .iter()
    .enumerate()
    {
        records.push(format!("Package: demo{i}\nVERSION: 1-3\nArchitecture: all\nStatus: deinstall reinstreq {state}"));
    }
    records.push(STATUS.to_owned());
    records.push(
        STATUS
            .replace("amd64", "i386")
            .replace("demo (2:1.0-3)", "demo"),
    );
    let text = records.join("\n\n").replace('\n', "\r\n");
    let rows = parse_status(text.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 10);
    assert_eq!(rows.iter().filter(|r| r.status.is_installed()).count(), 3);
    assert_eq!(rows[0].multi_arch(), "no");
    assert_eq!(rows[0].status.error_flag, "reinstreq");
    let source = |i: usize| rows[i].package.as_ref().unwrap();
    assert_eq!(source(0).source_name, "demo0");
    assert_eq!(source(8).source_version, "2:1.0-3");
    assert_eq!(source(8).version, "2:1.0-3+b1");
    assert_eq!(source(9).source_version, source(9).version);
    assert_eq!(rows[8].multi_arch(), "same");
    let selection = parse_status(b"Package: demo\nStatus: install ok not-installed")
        .next()
        .unwrap()
        .unwrap();
    assert!(selection.package.is_none());
}

#[test]
fn stanza_errors_preserve_next_observation_and_offset() {
    let input = format!(
        "broken\n\n{STATUS}\n\n{STATUS}\n\n{}\n\n{STATUS}\nversion: 7",
        STATUS.replace("libdemo", "new-demo")
    );
    let rows: Vec<_> = parse_status(input.as_bytes()).collect();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0].as_ref().unwrap_err().offset, 0);
    assert!(rows[1].is_ok());
    assert_eq!(rows[2].as_ref().unwrap_err().offset, STATUS.len() + 10);
    assert!(rows[3].is_ok());
    assert_eq!(rows[4].as_ref().unwrap_err().reason, "duplicate field");
    assert_eq!(parse_status(b" \n\n").count(), 0);
}

#[test]
fn packages_preserve_archive_and_relationship_fields() {
    let records = format!("{PACKAGE}\nSHA256: {DIGEST}\n\n{PACKAGE}\nVersion: bad");
    let mut rows = parse_packages(records.as_bytes());
    let p = rows.next().unwrap().unwrap();
    assert_eq!((p.size, p.filename.as_str()), (124, "./pool/libdemo.deb"));
    assert_eq!(p.sha256.as_deref(), Some(DIGEST));
    assert_eq!(p.fields["description"], "first line\n .\n  indented");
    assert_eq!(p.fields["depends"], "libc6 | alternative,\n another:any");
    assert!(rows.next().unwrap().is_err());
    for (from, to) in [
        ("./pool/", "../pool/"),
        ("124", "-1"),
        ("124", "18446744073709551616"),
    ] {
        assert!(parse_packages(PACKAGE.replace(from, to).as_bytes())
            .next()
            .unwrap()
            .is_err());
    }
}

#[test]
fn release_lists_and_checksums() {
    let row = format!(" {DIGEST} 42 main/binary-amd64/Packages.xz");
    let input = format!("Suite: stable\nCodename: bookworm\nArchitectures: amd64\n arm64\nComponents: main contrib\nSHA256:\n{row}");
    let release = parse_release(input.as_bytes()).unwrap();
    assert_eq!(release.codename.as_deref(), Some("bookworm"));
    assert_eq!(release.architectures, ["amd64", "arm64"]);
    assert_eq!(release.components, ["main", "contrib"]);
    let hash = &release.indexes["main/binary-amd64/Packages.xz"];
    assert_eq!(hash.sha256, DIGEST);
    assert_eq!(hash.size, 42);
    for bad in [
        format!("{input}\n{row}"),
        input.replace(DIGEST, "xx"),
        input.replace(" 42 ", " +42 "),
        input.replace("main/", "../"),
        format!("{input}\n\nSuite: testing"),
        format!("-----BEGIN PGP SIGNED MESSAGE-----\n\n{input}"),
    ] {
        assert!(parse_release(bad.as_bytes()).is_err());
    }
    let flat = format!("SHA256:\n{row}");
    assert_eq!(parse_release(flat.as_bytes()).unwrap().suite, None);
}

// DPKG-03 / DEBVER-03: exercise the byte APIs all the way through each iterator.
fn consume(bytes: &[u8]) {
    for result in parse_status(bytes) {
        std::hint::black_box(result).ok();
    }
    for result in parse_packages(bytes) {
        std::hint::black_box(result).ok();
    }
    std::hint::black_box(parse_release(bytes)).ok();
    if let Ok(s) = std::str::from_utf8(bytes) {
        if let Ok(v) = Version::parse(s) {
            std::hint::black_box(v.cmp(&v));
        }
    }
}

#[test]
fn damaged_metadata_never_panics() {
    let release = format!("Suite: stable\nSHA256:\n {DIGEST} 42 main/Packages");
    for seed in [STATUS, PACKAGE, release.as_str(), "01:1.0~beta-2"] {
        for i in 0..seed.len() {
            consume(&seed.as_bytes()[..i]);
            for byte in [0, b'\n', b'\r', b':', b' ', b'~', 0x7f, 0xff] {
                let mut changed = seed.as_bytes().to_vec();
                changed[i] = byte;
                consume(&changed);
            }
        }
    }
    let mut state = 0x12345678u32;
    for n in 0..10000 {
        let garbage: Vec<_> = (0..n % 256)
            .map(|_| {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                (state >> 24) as u8
            })
            .collect();
        consume(&garbage);
    }
    let mut oversized = vec![b'x'; 8 * 1024 * 1024 + 1];
    oversized.extend_from_slice(b"\n\n");
    oversized.extend_from_slice(STATUS.as_bytes());
    let mut rows = parse_status(&oversized);
    assert_eq!(rows.next().unwrap().unwrap_err().reason, "stanza too large");
    assert!(rows.next().unwrap().is_ok());
}

#[test]
fn tracker_source_and_suite_keep_fix_evidence_distinct() {
    use deb_core::security::{AdvisoryMapping, Tracker};
    let tracker: Tracker = serde_json::from_str(r#"{
        "glibc": {
            "CVE-1999-0199": {"releases":{"bookworm":{"status":"resolved","fixed_version":"2.2-1","repositories":{}}}},
            "CVE-2005-0403": {"releases":{"bookworm":{"status":"resolved","fixed_version":"0","repositories":{}}}},
            "CVE-2010-4756": {"releases":{"bookworm":{"status":"open","repositories":{}}}}
        }
    }"#).unwrap();
    let fixed = |id: &str| {
        tracker["glibc"][id].releases["bookworm"]
            .fixed_version
            .as_deref()
    };
    assert_eq!(fixed("CVE-1999-0199"), Some("2.2-1"));
    assert_eq!(fixed("CVE-2005-0403"), Some("0"));
    assert_eq!(fixed("CVE-2010-4756"), None);

    let mapping = AdvisoryMapping {
        dsa: "DSA-example-1".into(),
        source_package: "glibc".into(),
        codename: "bookworm".into(),
        cves: vec!["CVE-1999-0199".into(), "CVE-2005-0403".into()],
        fixed_source_version: None,
    };
    for cve in mapping.cves {
        assert!(tracker[&mapping.source_package][&cve]
            .releases
            .contains_key(&mapping.codename));
    }
}
