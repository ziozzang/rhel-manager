use crate::{
    identity::{coordinates, license, Coordinates},
    relations, Error, Inventory, Options, Rpm, Target,
};
use jiff::{tz::Offset, Timestamp};
use packageurl::PackageUrl;
use rhel_core::sha256::sha256_hex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const UNKNOWN: &str = "NOASSERTION";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ecosystem {
    PyPi,
    Npm,
    Maven,
    Golang,
    Cargo,
}

impl Ecosystem {
    fn syft_id_prefix(self) -> &'static str {
        match self {
            Self::PyPi => "python",
            Self::Npm => "npm",
            Self::Maven => "java-archive",
            Self::Golang => "go-module",
            Self::Cargo => "rust-crate",
        }
    }

    pub fn source_info(self, path: &str) -> String {
        match self {
            Self::PyPi => {
                format!("acquired package info from installed python package manifest file: {path}")
            }
            Self::Npm => {
                format!("acquired package info from installed node module manifest file: {path}")
            }
            Self::Maven => format!("acquired package info from installed java archive: {path}"),
            Self::Golang => format!("acquired package info from go module information: {path}"),
            Self::Cargo => format!("acquired package info from rust cargo manifest: {path}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExtraPackage {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: Option<String>,
    pub purl: String,
    pub license: Option<String>,
    pub supplier: Option<String>,
    pub source_info: String,
    pub origin_file: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    pub cpes: BTreeSet<String>,
    pub parent_purl: Option<String>,
    pub is_build_dependency: bool,
    pub owned_by_rpm_purl: Option<String>,
}

#[derive(Clone, Debug)]
pub struct EvidenceFile {
    pub path: String,
    pub sha1: String,
    pub sha256: Option<String>,
    pub file_types: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SyftOptions {
    pub include_operating_system: bool,
    pub creator_organization: Option<String>,
    pub creator_tool: String,
    pub doc_name_override: Option<String>,
    pub root_is_directory: bool,
    pub root_oci_purl: Option<String>,
}

pub const BONGSU_TOOL: &str = concat!("bongsu-", env!("CARGO_PKG_VERSION"));

impl Default for SyftOptions {
    fn default() -> Self {
        Self {
            include_operating_system: true,
            creator_organization: None,
            creator_tool: BONGSU_TOOL.into(),
            doc_name_override: None,
            root_is_directory: false,
            root_oci_purl: None,
        }
    }
}

fn timestamp(time: Timestamp) -> String {
    format!("{time:.0}")
}

fn sanitize_id_part(raw: &str, max_len: usize) -> String {
    let s: String = raw
        .chars()
        .take(max_len)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    s.trim_matches('-').to_owned()
}

fn syft_pkg_id(kind: &str, name: &str, identity: &str) -> String {
    let slug = sanitize_id_part(name, 48);
    let hex = sha256_hex(identity.as_bytes());
    let short = hex.get(..16).unwrap_or(&hex);
    if slug.is_empty() {
        format!("SPDXRef-Package-{kind}-{short}")
    } else {
        format!("SPDXRef-Package-{kind}-{slug}-{short}")
    }
}

fn syft_file_id(rel_path: &str) -> String {
    let clean = rel_path.trim_start_matches('/');
    let slug = sanitize_id_part(clean, 48);
    let hex = sha256_hex(clean.as_bytes());
    let short = hex.get(..16).unwrap_or(&hex);
    if slug.is_empty() {
        format!("SPDXRef-File-{short}")
    } else {
        format!("SPDXRef-File-{slug}-{short}")
    }
}

fn license_ref_id(raw: &str) -> String {
    let mut slug = String::with_capacity(raw.len().min(64));
    for c in raw.chars().take(64) {
        if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
            slug.push(c);
        } else {
            slug.push('-');
        }
    }
    if slug.is_empty() {
        format!("LicenseRef-{}", &sha256_hex(raw.as_bytes())[..12])
    } else {
        format!("LicenseRef-{slug}")
    }
}

fn resolve_license(raw: Option<&str>, extracted: &mut BTreeMap<String, String>) -> String {
    let Some(raw) = raw
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != UNKNOWN)
    else {
        return UNKNOWN.to_owned();
    };
    if let Some(expr) = license(raw) {
        return expr;
    }
    let id = license_ref_id(raw);
    extracted
        .entry(id.clone())
        .or_insert_with(|| raw.to_owned());
    id
}

fn normalize_abs_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn reference(category: &str, kind: &str, value: &str) -> Value {
    json!({
        "referenceCategory": category,
        "referenceType": kind,
        "referenceLocator": value,
    })
}

fn relation(from: &str, kind: &str, to: &str, comment: Option<&str>) -> Value {
    match comment {
        Some(c) => json!({
            "spdxElementId": from,
            "relationshipType": kind,
            "relatedSpdxElement": to,
            "comment": c,
        }),
        None => json!({
            "spdxElementId": from,
            "relationshipType": kind,
            "relatedSpdxElement": to,
        }),
    }
}

/// Pure-Rust SHA-1 (RFC 3174) for SPDX 2.3 File checksums & packageVerificationCode.
pub fn sha1_hex(data: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).saturating_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, &word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes(word_bytes);
            }
        }
        for i in 16..80 {
            let a = w.get(i - 3).copied().unwrap_or(0);
            let b = w.get(i - 8).copied().unwrap_or(0);
            let c = w.get(i - 14).copied().unwrap_or(0);
            let d = w.get(i - 16).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = (a ^ b ^ c ^ d).rotate_left(1);
            }
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    format!("{h0:08x}{h1:08x}{h2:08x}{h3:08x}{h4:08x}")
}

fn verification_code(files: &[EvidenceFile]) -> String {
    let mut sha1s: Vec<&str> = files.iter().map(|f| f.sha1.as_str()).collect();
    sha1s.sort_unstable();
    let mut concat = String::with_capacity(sha1s.len() * 40);
    for s in sha1s {
        concat.push_str(s);
    }
    sha1_hex(concat.as_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn encode_syft_spdx(
    inv: &Inventory,
    extras: &[ExtraPackage],
    files: &[EvidenceFile],
    options: Options,
    syft_opts: &SyftOptions,
    generated_at: Timestamp,
    generation_id: Uuid,
) -> Result<Vec<u8>, Error> {
    for (field, date) in [
        ("capture time", inv.captured_at),
        ("generation time", generated_at),
    ] {
        if !(0..=9999).contains(&Offset::UTC.to_datetime(date).year()) {
            return Err(Error::Invalid {
                field,
                item: date.to_string(),
                reason: "expected a four-digit UTC year",
            });
        }
    }

    let (target_kind, raw_target_name) = match &inv.target {
        Target::Host(name) => ("Host", name.as_str()),
        Target::ImageDigest(digest) => {
            if !digest.strip_prefix("sha256:").is_some_and(|h| {
                h.len() == 64
                    && h.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }) {
                return Err(Error::Invalid {
                    field: "image digest",
                    item: digest.clone(),
                    reason: "expected sha256 and 64 lowercase hexadecimal digits",
                });
            }
            ("Image", digest.as_str())
        }
    };
    if raw_target_name.is_empty() {
        return Err(Error::Invalid {
            field: "target",
            item: target_kind.into(),
            reason: "missing identity",
        });
    }

    let doc_name = syft_opts
        .doc_name_override
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(raw_target_name);
    let root_kind_label = if syft_opts.root_is_directory {
        "Directory"
    } else if target_kind == "Image" {
        "Image"
    } else {
        "Host"
    };
    let root_id = format!(
        "SPDXRef-DocumentRoot-{}-{}",
        root_kind_label,
        sanitize_id_part(doc_name, 64)
    );

    let mut extracted_licenses = BTreeMap::<String, String>::new();
    let mut packages = Vec::<Value>::new();
    let mut file_objs = Vec::<Value>::new();
    let mut file_id_by_path = BTreeMap::<String, String>::new();

    for f in files {
        let abs = normalize_abs_path(&f.path);
        let rel = abs.trim_start_matches('/').to_owned();
        if file_id_by_path.contains_key(&abs) {
            continue;
        }
        let fid = syft_file_id(&rel);
        file_id_by_path.insert(abs, fid.clone());
        let mut checksums = vec![json!({"algorithm": "SHA1", "checksumValue": f.sha1})];
        if let Some(s256) = &f.sha256 {
            checksums.push(json!({"algorithm": "SHA256", "checksumValue": s256}));
        }
        let mut obj = serde_json::Map::new();
        obj.insert("fileName".into(), json!(rel));
        obj.insert("SPDXID".into(), json!(fid));
        if !f.file_types.is_empty() {
            obj.insert("fileTypes".into(), json!(f.file_types));
        }
        obj.insert("checksums".into(), json!(checksums));
        obj.insert("licenseConcluded".into(), json!(UNKNOWN));
        obj.insert("licenseInfoInFiles".into(), json!([UNKNOWN]));
        obj.insert("copyrightText".into(), json!(UNKNOWN));
        file_objs.push(Value::Object(obj));
    }

    let mut root_pkg = serde_json::Map::new();
    root_pkg.insert("name".into(), json!(doc_name));
    root_pkg.insert("SPDXID".into(), json!(root_id));
    if let Target::ImageDigest(digest) = &inv.target {
        root_pkg.insert("versionInfo".into(), json!(digest));
        if let Some(hex) = digest.strip_prefix("sha256:") {
            root_pkg.insert(
                "checksums".into(),
                json!([{"algorithm": "SHA256", "checksumValue": hex}]),
            );
        }
    }
    root_pkg.insert("supplier".into(), json!(UNKNOWN));
    root_pkg.insert("downloadLocation".into(), json!(UNKNOWN));
    if file_objs.is_empty() {
        root_pkg.insert("filesAnalyzed".into(), json!(false));
    } else {
        root_pkg.insert("filesAnalyzed".into(), json!(true));
        root_pkg.insert(
            "packageVerificationCode".into(),
            json!({"packageVerificationCodeValue": verification_code(files)}),
        );
    }
    root_pkg.insert("licenseConcluded".into(), json!(UNKNOWN));
    root_pkg.insert("licenseDeclared".into(), json!(UNKNOWN));
    root_pkg.insert("copyrightText".into(), json!(UNKNOWN));
    if let Some(oci) = &syft_opts.root_oci_purl {
        root_pkg.insert(
            "externalRefs".into(),
            json!([reference("PACKAGE-MANAGER", "purl", oci)]),
        );
    }
    root_pkg.insert(
        "primaryPackagePurpose".into(),
        json!(if syft_opts.root_is_directory {
            "FILE"
        } else if target_kind == "Image" {
            "CONTAINER"
        } else {
            "DEVICE"
        }),
    );
    packages.push(Value::Object(root_pkg));

    let mut contains = BTreeSet::<(String, String)>::new();
    let mut evident_by = BTreeSet::<(String, String)>::new();

    let family = match inv.distro.as_str() {
        "rhel" => "redhat",
        "almalinux" => "alma",
        other => other,
    };
    let os_id = (syft_opts.include_operating_system && !family.is_empty()).then(|| {
        let hex = sha256_hex(format!("{root_id}/{family}/{}", inv.distro_version).as_bytes());
        format!(
            "SPDXRef-OperatingSystem-{}-{}",
            sanitize_id_part(family, 32),
            hex.get(..16).unwrap_or(&hex)
        )
    });
    if let Some(oid) = &os_id {
        contains.insert((root_id.clone(), oid.clone()));
        let mut os = serde_json::Map::new();
        os.insert("SPDXID".into(), json!(oid));
        os.insert("name".into(), json!(family));
        if !inv.distro_version.is_empty() {
            os.insert("versionInfo".into(), json!(inv.distro_version));
        }
        os.insert("downloadLocation".into(), json!(UNKNOWN));
        os.insert("filesAnalyzed".into(), json!(false));
        os.insert("licenseConcluded".into(), json!(UNKNOWN));
        os.insert("licenseDeclared".into(), json!(UNKNOWN));
        os.insert("copyrightText".into(), json!(UNKNOWN));
        os.insert("primaryPackagePurpose".into(), json!("OPERATING_SYSTEM"));
        packages.push(Value::Object(os));
    }

    let abs_rpmdb = normalize_abs_path(&inv.rpmdb_path);
    let rpm_source_info = format!("acquired package info from RPM DB: {abs_rpmdb}");
    let mut seen_ids = BTreeSet::<String>::new();
    seen_ids.insert(root_id.clone());
    if let Some(oid) = &os_id {
        seen_ids.insert(oid.clone());
    }

    let mut rpm_ids = Vec::new();
    let mut purl_to_id = BTreeMap::<String, String>::new();

    for rpm in &inv.packages {
        let coord: Coordinates = coordinates(inv, rpm, options.purl_style)?;
        let id = syft_pkg_id("rpm", &rpm.package.name, &coord.syft);
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        contains.insert((root_id.clone(), id.clone()));
        if let Some(oid) = &os_id {
            contains.insert((oid.clone(), id.clone()));
        }
        if let Some(fid) = file_id_by_path.get(&abs_rpmdb) {
            evident_by.insert((id.clone(), fid.clone()));
        }
        purl_to_id.insert(coord.syft.clone(), id.clone());

        let mut pkg = serde_json::Map::new();
        pkg.insert("name".into(), json!(rpm.package.name));
        pkg.insert("SPDXID".into(), json!(id));
        pkg.insert("versionInfo".into(), json!(coord.version));
        let supplier = rpm
            .vendor
            .as_ref()
            .filter(|v| !v.is_empty())
            .map_or_else(|| UNKNOWN.to_owned(), |v| format!("Organization: {v}"));
        pkg.insert("supplier".into(), json!(supplier));
        if supplier != UNKNOWN {
            pkg.insert("originator".into(), json!(supplier));
        }
        pkg.insert("downloadLocation".into(), json!(UNKNOWN));
        pkg.insert("filesAnalyzed".into(), json!(false));
        pkg.insert("sourceInfo".into(), json!(rpm_source_info));
        pkg.insert("licenseConcluded".into(), json!(UNKNOWN));
        pkg.insert(
            "licenseDeclared".into(),
            json!(resolve_license(
                rpm.license.as_deref(),
                &mut extracted_licenses
            )),
        );
        pkg.insert("copyrightText".into(), json!(UNKNOWN));

        let mut ext_refs: Vec<Value> = rpm
            .cpes
            .iter()
            .map(|c| reference("SECURITY", "cpe23Type", c))
            .collect();
        ext_refs.extend(
            coord
                .refs
                .iter()
                .map(|p| reference("PACKAGE-MANAGER", "purl", p)),
        );
        pkg.insert("externalRefs".into(), json!(ext_refs));

        packages.push(Value::Object(pkg));
        rpm_ids.push((id, rpm));
    }

    let mut creators = Vec::new();
    if let Some(org) = &syft_opts.creator_organization {
        creators.push(format!("Organization: {org}"));
    }
    creators.push(format!("Tool: {}", syft_opts.creator_tool));
    let tool_annotator = format!("Tool: {}", syft_opts.creator_tool);
    let captured_at_str = timestamp(inv.captured_at);

    // Deduplicate non-RPM language/artifact packages by canonical PURL.
    let mut extra_entries: Vec<(&ExtraPackage, String)> = Vec::new();
    for extra in extras {
        let parsed: PackageUrl = extra.purl.parse().map_err(|source| Error::Purl {
            item: extra.purl.clone(),
            source,
        })?;
        let canonical = parsed.to_string();
        if purl_to_id.contains_key(&canonical) {
            continue;
        }
        let id = syft_pkg_id(extra.ecosystem.syft_id_prefix(), &extra.name, &canonical);
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        purl_to_id.insert(canonical.clone(), id.clone());
        contains.insert((root_id.clone(), id.clone()));
        if let Some(orig) = &extra.origin_file {
            let abs = normalize_abs_path(orig);
            if let Some(fid) = file_id_by_path.get(&abs) {
                evident_by.insert((id.clone(), fid.clone()));
            }
        }

        let mut pkg = serde_json::Map::new();
        pkg.insert("name".into(), json!(extra.name));
        pkg.insert("SPDXID".into(), json!(id));
        if let Some(ver) = &extra.version {
            pkg.insert("versionInfo".into(), json!(ver));
        }
        let supplier = extra
            .supplier
            .as_ref()
            .filter(|v| !v.is_empty())
            .map_or_else(|| UNKNOWN.to_owned(), |v| format!("Organization: {v}"));
        pkg.insert("supplier".into(), json!(supplier));
        pkg.insert("downloadLocation".into(), json!(UNKNOWN));
        pkg.insert("filesAnalyzed".into(), json!(false));

        let mut checksums = Vec::new();
        if let Some(s1) = &extra.sha1 {
            checksums.push(json!({"algorithm": "SHA1", "checksumValue": s1}));
        }
        if let Some(s256) = &extra.sha256 {
            checksums.push(json!({"algorithm": "SHA256", "checksumValue": s256}));
        }
        if !checksums.is_empty() {
            pkg.insert("checksums".into(), json!(checksums));
        }
        pkg.insert("sourceInfo".into(), json!(extra.source_info));
        pkg.insert("licenseConcluded".into(), json!(UNKNOWN));
        pkg.insert(
            "licenseDeclared".into(),
            json!(resolve_license(
                extra.license.as_deref(),
                &mut extracted_licenses
            )),
        );
        pkg.insert("copyrightText".into(), json!(UNKNOWN));

        let mut ext_refs: Vec<Value> = extra
            .cpes
            .iter()
            .map(|c| reference("SECURITY", "cpe23Type", c))
            .collect();
        ext_refs.push(reference("PACKAGE-MANAGER", "purl", &canonical));
        pkg.insert("externalRefs".into(), json!(ext_refs));

        if extra.is_build_dependency {
            pkg.insert(
                "annotations".into(),
                json!([{
                    "annotator": tool_annotator,
                    "annotationDate": captured_at_str,
                    "annotationType": "OTHER",
                    "comment": "cargo:dependency-kind=build"
                }]),
            );
        }

        packages.push(Value::Object(pkg));
        extra_entries.push((extra, id));
    }

    let mut relationships = vec![relation("SPDXRef-DOCUMENT", "DESCRIBES", &root_id, None)];
    for (a, b) in contains {
        relationships.push(relation(&a, "CONTAINS", &b, None));
    }
    for (pkg_id, file_id) in evident_by {
        relationships.push(relation(
            &pkg_id,
            "OTHER",
            &file_id,
            Some("evident-by: indicates the package's existence is evident by the given file"),
        ));
    }

    // RPM dependency edges expressed as Syft's `DEPENDENCY_OF` (dependency -> consumer).
    let rpm_refs: Vec<(&str, &Rpm)> = rpm_ids.iter().map(|(id, r)| (id.as_str(), *r)).collect();
    let deps = relations::dependencies(&rpm_refs);
    let mut dep_of_edges = BTreeSet::<(String, String, &'static str)>::new();
    for (consumer, providers) in deps {
        for provider in providers {
            dep_of_edges.insert((provider.to_owned(), consumer.to_owned(), "DEPENDENCY_OF"));
        }
    }
    let mut overlap_edges = BTreeSet::<(String, String)>::new();
    for (extra, child_id) in extra_entries {
        if let Some(parent_purl) = &extra.parent_purl {
            if let Ok(parsed) = parent_purl.parse::<PackageUrl>() {
                if let Some(parent_id) = purl_to_id.get(&parsed.to_string()) {
                    if parent_id != &child_id {
                        let kind = if extra.is_build_dependency {
                            "BUILD_DEPENDENCY_OF"
                        } else {
                            "DEPENDENCY_OF"
                        };
                        dep_of_edges.insert((child_id.clone(), parent_id.clone(), kind));
                    }
                }
            }
        }
        if let Some(rpm_purl) = &extra.owned_by_rpm_purl {
            if let Some(rpm_id) = purl_to_id.get(rpm_purl) {
                overlap_edges.insert((rpm_id.clone(), child_id));
            }
        }
    }
    for (child, parent, kind) in dep_of_edges {
        relationships.push(relation(&child, kind, &parent, None));
    }
    for (rpm_id, child_id) in overlap_edges {
        relationships.push(relation(
            &rpm_id,
            "OTHER",
            &child_id,
            Some("ownership-by-file-overlap: indicates that the parent package claims ownership of a child package since the parent metadata indicates overlap with a location that a cataloger found the child package by"),
        ));
    }

    let mut creation_info = serde_json::Map::new();
    creation_info.insert("licenseListVersion".into(), json!("3.29"));
    creation_info.insert("creators".into(), json!(creators));
    creation_info.insert("created".into(), json!(timestamp(generated_at)));
    if !inv.coverage_gaps.is_empty() {
        let gaps = serde_json::to_string(&inv.coverage_gaps)?;
        creation_info.insert(
            "comment".into(),
            json!(format!("Partial collection: {gaps}")),
        );
    }

    let mut doc = serde_json::Map::new();
    doc.insert("spdxVersion".into(), json!("SPDX-2.3"));
    doc.insert("dataLicense".into(), json!("CC0-1.0"));
    doc.insert("SPDXID".into(), json!("SPDXRef-DOCUMENT"));
    doc.insert("name".into(), json!(doc_name));
    doc.insert(
        "documentNamespace".into(),
        json!(format!(
            "https://github.com/ziozzang/rhel-manager/spdxdocs/{generation_id}-{root_id}"
        )),
    );
    doc.insert("creationInfo".into(), Value::Object(creation_info));
    doc.insert("packages".into(), json!(packages));
    if !file_objs.is_empty() {
        doc.insert("files".into(), json!(file_objs));
    }
    if !extracted_licenses.is_empty() {
        let list: Vec<Value> = extracted_licenses
            .into_iter()
            .map(|(license_id, name)| {
                json!({
                    "licenseId": license_id,
                    "extractedText": UNKNOWN,
                    "name": name,
                })
            })
            .collect();
        doc.insert("hasExtractedLicensingInfos".into(), json!(list));
    }
    doc.insert("relationships".into(), json!(relationships));

    Ok(serde_json::to_vec(&Value::Object(doc))?)
}
