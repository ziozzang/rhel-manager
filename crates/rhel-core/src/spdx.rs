//! Syft-compatible SPDX 2.3 JSON (`spdx-json`) SBOM serializer/deserializer and
//! 5-layer System Metadata Topology builder for unified Host & Container visualization.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{obj, str_array, JsonValue};
use crate::model::{
    DetectedRuntime, ExternalArtifact, HostScan, InstalledPackage, ScanSummary, TargetMeta,
};
use crate::sha256::sha256_hex;

/// Sanitizes an arbitrary string into a valid SPDX-2.3 `idstring` (`[A-Za-z0-9.-]+`).
pub fn sanitize_spdx_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_iso8601_or_fallback(scanned_at: &str) -> String {
    let s = scanned_at.trim();
    if s.contains('T') && s.ends_with('Z') {
        return s.to_string();
    }
    if let Ok(secs) = s.parse::<u64>() {
        // Simple civil-from-days conversion (Howard Hinnant algorithm) for zero-dep UTC ISO-8601
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let hh = rem / 3600;
        let mm = (rem % 3600) / 60;
        let ss = rem % 60;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if m <= 2 { y + 1 } else { y };
        return format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, m, d, hh, mm, ss);
    }
    "2026-12-01T00:00:00Z".to_string()
}

/// Converts a `HostScan` (Host or Container) into a Syft-compatible SPDX 2.3 JSON document.
/// Compatible with Grype, Trivy, Dependency-Track, and `HostScan::from_spdx_json`.
pub fn to_syft_spdx_json(scan: &HostScan) -> JsonValue {
    let is_container = scan.meta.target_type == "container" || !scan.meta.image_ref.is_empty();
    let doc_subject = if is_container && !scan.meta.image_ref.is_empty() {
        scan.meta.image_ref.clone()
    } else if !scan.hostname.is_empty() {
        scan.hostname.clone()
    } else {
        "rhel-target".to_string()
    };

    let created_iso = format_iso8601_or_fallback(&scan.scanned_at);
    let scanner_ver = if scan.scanner_version.is_empty() {
        "0.4.0"
    } else {
        &scan.scanner_version
    };

    let doc_seed = format!(
        "{}|{}|{}|{}|{}",
        doc_subject,
        scan.os_version,
        scan.arch,
        scan.packages.len(),
        created_iso
    );
    let doc_hash = sha256_hex(doc_seed.as_bytes());
    let source_kind_ns = if is_container { "image" } else { "host" };
    let doc_namespace = format!(
        "urn:spdx:syft-compat:rhel-manager:{}:{}-{}",
        source_kind_ns,
        sanitize_spdx_id(&doc_subject),
        &doc_hash[..16]
    );

    let root_id = format!(
        "SPDXRef-DocumentRoot-{}-{}",
        if is_container { "Image" } else { "Host" },
        sanitize_spdx_id(&doc_subject)
    );

    let mut spdx_packages: Vec<JsonValue> = Vec::new();
    let mut relationships: Vec<JsonValue> = Vec::new();

    // 1. DocumentRoot package carrying rich host/container metadata
    let meta_summary = obj(vec![
        ("rhel_manager_meta", scan.meta.to_json()),
        ("hostname", JsonValue::String(scan.hostname.clone())),
        ("os_name", JsonValue::String(scan.os_name.clone())),
        ("os_version", JsonValue::String(scan.os_version.clone())),
        ("arch", JsonValue::String(scan.arch.clone())),
        ("kernel", JsonValue::String(scan.kernel.clone())),
    ])
    .to_json_string();

    spdx_packages.push(obj(vec![
        ("name", JsonValue::String(doc_subject.clone())),
        ("SPDXID", JsonValue::String(root_id.clone())),
        (
            "versionInfo",
            JsonValue::String(if scan.os_version.is_empty() {
                "9".to_string()
            } else {
                scan.os_version.clone()
            }),
        ),
        ("downloadLocation", JsonValue::String("NOASSERTION".to_string())),
        ("filesAnalyzed", JsonValue::Bool(false)),
        ("licenseConcluded", JsonValue::String("NOASSERTION".to_string())),
        ("licenseDeclared", JsonValue::String("NOASSERTION".to_string())),
        (
            "primaryPackagePurpose",
            JsonValue::String(if is_container {
                "CONTAINER".to_string()
            } else {
                "OPERATING-SYSTEM".to_string()
            }),
        ),
        ("sourceInfo", JsonValue::String(meta_summary)),
    ]));

    relationships.push(obj(vec![
        ("spdxElementId", JsonValue::String("SPDXRef-DOCUMENT".to_string())),
        ("relationshipType", JsonValue::String("DESCRIBES".to_string())),
        ("relatedSpdxElement", JsonValue::String(root_id.clone())),
    ]));

    let distro_ver = if scan.os_version.is_empty() {
        "9"
    } else {
        scan.os_version.as_str()
    };
    let default_arch = if scan.arch.is_empty() {
        "x86_64"
    } else {
        scan.arch.as_str()
    };

    // Map capability -> provider SPDXID for RPM dependency graph edges
    let mut cap_provider_spdx: BTreeMap<String, String> = BTreeMap::new();
    let mut rpm_spdx_ids: Vec<(usize, String)> = Vec::new();

    // 2. Installed OS RPM packages (`syft:package:type = rpm`)
    for (idx, pkg) in scan.packages.iter().enumerate() {
        let ep = if pkg.epoch.is_empty() || pkg.epoch == "(none)" {
            "0"
        } else {
            pkg.epoch.as_str()
        };
        let arch = if pkg.arch.is_empty() {
            default_arch
        } else {
            pkg.arch.as_str()
        };
        let ver_rel = if pkg.release.is_empty() {
            pkg.version.clone()
        } else {
            format!("{}-{}", pkg.version, pkg.release)
        };
        let version_info = if ep == "0" {
            ver_rel.clone()
        } else {
            format!("{}:{}", ep, ver_rel)
        };
        let id_hash = &sha256_hex(format!("rpm:{}:{}:{}", pkg.name, version_info, arch).as_bytes())[..12];
        let spdx_id = format!(
            "SPDXRef-Package-rpm-{}-{}",
            sanitize_spdx_id(&pkg.name),
            id_hash
        );

        let mut purl = format!(
            "pkg:rpm/redhat/{}@{}?arch={}",
            pkg.name, ver_rel, arch
        );
        if ep != "0" {
            purl.push_str(&format!("&epoch={}", ep));
        }
        purl.push_str(&format!("&distro=rhel-{}", distro_ver));

        let cpe23 = format!(
            "cpe:2.3:a:redhat:{}:{}:*:*:*:*:*:*:*",
            sanitize_cpe_token(&pkg.name),
            sanitize_cpe_token(&ver_rel)
        );

        cap_provider_spdx.entry(pkg.name.clone()).or_insert_with(|| spdx_id.clone());
        for prov in &pkg.provides {
            let base = prov.split_whitespace().next().unwrap_or(prov.as_str());
            if !base.is_empty() {
                cap_provider_spdx.entry(base.to_string()).or_insert_with(|| spdx_id.clone());
            }
        }
        rpm_spdx_ids.push((idx, spdx_id.clone()));

        spdx_packages.push(obj(vec![
            ("name", JsonValue::String(pkg.name.clone())),
            ("SPDXID", JsonValue::String(spdx_id.clone())),
            ("versionInfo", JsonValue::String(version_info)),
            ("supplier", JsonValue::String("Organization: Red Hat, Inc.".to_string())),
            ("downloadLocation", JsonValue::String("NOASSERTION".to_string())),
            ("filesAnalyzed", JsonValue::Bool(false)),
            ("licenseConcluded", JsonValue::String("NOASSERTION".to_string())),
            ("licenseDeclared", JsonValue::String("NOASSERTION".to_string())),
            ("primaryPackagePurpose", JsonValue::String("LIBRARY".to_string())),
            (
                "sourceInfo",
                JsonValue::String("acquired package info from RPM DB: /var/lib/rpm/rpmdb.sqlite".to_string()),
            ),
            (
                "externalRefs",
                JsonValue::Array(vec![
                    obj(vec![
                        ("referenceCategory", JsonValue::String("SECURITY".to_string())),
                        ("referenceType", JsonValue::String("cpe23Type".to_string())),
                        ("referenceLocator", JsonValue::String(cpe23)),
                    ]),
                    obj(vec![
                        ("referenceCategory", JsonValue::String("PACKAGE-MANAGER".to_string())),
                        ("referenceType", JsonValue::String("purl".to_string())),
                        ("referenceLocator", JsonValue::String(purl)),
                    ]),
                ]),
            ),
        ]));

        relationships.push(obj(vec![
            ("spdxElementId", JsonValue::String(root_id.clone())),
            ("relationshipType", JsonValue::String("CONTAINS".to_string())),
            ("relatedSpdxElement", JsonValue::String(spdx_id)),
        ]));
    }

    // Add RPM `DEPENDS_ON` relationships
    for (idx, src_spdx) in &rpm_spdx_ids {
        let pkg = &scan.packages[*idx];
        let mut seen_targets = BTreeSet::new();
        for req in &pkg.requires {
            let cap = req.split_whitespace().next().unwrap_or(req.as_str());
            if let Some(dst_spdx) = cap_provider_spdx.get(cap) {
                if dst_spdx != src_spdx && seen_targets.insert(dst_spdx.clone()) {
                    relationships.push(obj(vec![
                        ("spdxElementId", JsonValue::String(src_spdx.clone())),
                        ("relationshipType", JsonValue::String("DEPENDS_ON".to_string())),
                        ("relatedSpdxElement", JsonValue::String(dst_spdx.clone())),
                    ]));
                }
            }
        }
    }

    // 3. Non-RPM External / Embedded Application Artifacts (`cargo`, `gomod`, `maven`, `npm`, `pypi`, `composer`, `c-lib`)
    for art in &scan.artifacts {
        let eco = if art.ecosystem.is_empty() {
            "generic"
        } else {
            art.ecosystem.as_str()
        };
        let id_hash = &sha256_hex(
            format!("art:{}:{}:{}:{}", eco, art.name, art.version, art.location).as_bytes(),
        )[..12];
        let spdx_id = format!(
            "SPDXRef-Package-{}-{}-{}",
            sanitize_spdx_id(eco),
            sanitize_spdx_id(&art.name),
            id_hash
        );
        let purl = if !art.purl.is_empty() {
            art.purl.clone()
        } else {
            let ptype = match eco {
                "gomod" => "golang",
                other => other,
            };
            format!("pkg:{}/{}@{}", ptype, art.name, art.version)
        };

        let mut ext_refs = vec![obj(vec![
            ("referenceCategory", JsonValue::String("PACKAGE-MANAGER".to_string())),
            ("referenceType", JsonValue::String("purl".to_string())),
            ("referenceLocator", JsonValue::String(purl)),
        ])];
        if !art.cpe_hint().is_empty() {
            ext_refs.push(obj(vec![
                ("referenceCategory", JsonValue::String("SECURITY".to_string())),
                ("referenceType", JsonValue::String("cpe23Type".to_string())),
                ("referenceLocator", JsonValue::String(art.cpe_hint())),
            ]));
        }

        let mut pkg_fields = vec![
            ("name", JsonValue::String(art.name.clone())),
            ("SPDXID", JsonValue::String(spdx_id.clone())),
            ("versionInfo", JsonValue::String(art.version.clone())),
            ("downloadLocation", JsonValue::String("NOASSERTION".to_string())),
            ("filesAnalyzed", JsonValue::Bool(false)),
            ("licenseConcluded", JsonValue::String("NOASSERTION".to_string())),
            ("licenseDeclared", JsonValue::String("NOASSERTION".to_string())),
            ("primaryPackagePurpose", JsonValue::String("APPLICATION".to_string())),
            (
                "sourceInfo",
                JsonValue::String(format!(
                    "acquired from {} at {}",
                    if art.source_kind.is_empty() { eco } else { &art.source_kind },
                    if art.location.is_empty() { "/" } else { &art.location }
                )),
            ),
            ("externalRefs", JsonValue::Array(ext_refs)),
        ];
        if !art.sha256.is_empty() {
            pkg_fields.push((
                "checksums",
                JsonValue::Array(vec![obj(vec![
                    ("algorithm", JsonValue::String("SHA256".to_string())),
                    ("checksumValue", JsonValue::String(art.sha256.clone())),
                ])]),
            ));
        }
        spdx_packages.push(obj(pkg_fields));
        relationships.push(obj(vec![
            ("spdxElementId", JsonValue::String(root_id.clone())),
            ("relationshipType", JsonValue::String("CONTAINS".to_string())),
            ("relatedSpdxElement", JsonValue::String(spdx_id)),
        ]));
    }

    // 4. Detected Language Runtimes (`jdk`, `python`, `nodejs`, `go`, `rust`, `php`)
    for rt in &scan.runtimes {
        let id_hash = &sha256_hex(
            format!("rt:{}:{}:{}", rt.runtime_type, rt.version, rt.install_path).as_bytes(),
        )[..12];
        let spdx_id = format!(
            "SPDXRef-Package-runtime-{}-{}",
            sanitize_spdx_id(&rt.runtime_type),
            id_hash
        );
        let purl = format!("pkg:generic/runtime-{}@{}", rt.runtime_type, rt.version);
        spdx_packages.push(obj(vec![
            ("name", JsonValue::String(format!("runtime:{}", rt.runtime_type))),
            ("SPDXID", JsonValue::String(spdx_id.clone())),
            ("versionInfo", JsonValue::String(rt.version.clone())),
            ("downloadLocation", JsonValue::String("NOASSERTION".to_string())),
            ("filesAnalyzed", JsonValue::Bool(false)),
            ("licenseConcluded", JsonValue::String("NOASSERTION".to_string())),
            ("licenseDeclared", JsonValue::String("NOASSERTION".to_string())),
            ("primaryPackagePurpose", JsonValue::String("FRAMEWORK".to_string())),
            (
                "sourceInfo",
                JsonValue::String(format!(
                    "runtime manager={} path={}",
                    rt.manager, rt.install_path
                )),
            ),
            (
                "externalRefs",
                JsonValue::Array(vec![obj(vec![
                    ("referenceCategory", JsonValue::String("PACKAGE-MANAGER".to_string())),
                    ("referenceType", JsonValue::String("purl".to_string())),
                    ("referenceLocator", JsonValue::String(purl)),
                ])]),
            ),
        ]));
        relationships.push(obj(vec![
            ("spdxElementId", JsonValue::String(root_id.clone())),
            ("relationshipType", JsonValue::String("CONTAINS".to_string())),
            ("relatedSpdxElement", JsonValue::String(spdx_id)),
        ]));
    }

    obj(vec![
        ("spdxVersion", JsonValue::String("SPDX-2.3".to_string())),
        ("dataLicense", JsonValue::String("CC0-1.0".to_string())),
        ("SPDXID", JsonValue::String("SPDXRef-DOCUMENT".to_string())),
        ("name", JsonValue::String(doc_subject)),
        ("documentNamespace", JsonValue::String(doc_namespace)),
        (
            "creationInfo",
            obj(vec![
                ("licenseListVersion", JsonValue::String("3.25".to_string())),
                (
                    "creators",
                    str_array(&[
                        "Organization: rhel-manager".to_string(),
                        format!("Tool: rhel-sec-scanner-{}", scanner_ver),
                        "Tool: syft-spdx-2.3-compatible".to_string(),
                    ]),
                ),
                ("created", JsonValue::String(created_iso)),
            ]),
        ),
        ("packages", JsonValue::Array(spdx_packages)),
        ("relationships", JsonValue::Array(relationships)),
    ])
}

trait ArtifactCpeExt {
    fn cpe_hint(&self) -> String;
}

impl ArtifactCpeExt for ExternalArtifact {
    fn cpe_hint(&self) -> String {
        if self.name.is_empty() || self.version.is_empty() {
            return String::new();
        }
        format!(
            "cpe:2.3:a:*:{}:{}:*:*:*:*:*:*:*",
            sanitize_cpe_token(&self.name),
            sanitize_cpe_token(&self.version)
        )
    }
}

fn sanitize_cpe_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Parses a Syft `spdx-json` (SPDX 2.2 / 2.3) SBOM document into a `HostScan`!
pub fn from_spdx_json(v: &JsonValue) -> Result<HostScan, String> {
    let spdx_ver = v.get_str("spdxVersion");
    if !spdx_ver.starts_with("SPDX-") {
        return Err("not an SPDX JSON document (missing spdxVersion)".to_string());
    }

    let doc_name = v.get_str("name");
    let ns = v.get_str("documentNamespace");
    let created = v
        .get("creationInfo")
        .map(|c| c.get_str("created"))
        .unwrap_or_default();

    let mut target_type = if ns.contains("/image/")
        || ns.contains(":image:")
        || (doc_name.contains(':') && doc_name.contains('/'))
    {
        "container".to_string()
    } else {
        "host".to_string()
    };
    let mut meta = TargetMeta {
        target_type: target_type.clone(),
        image_ref: if target_type == "container" {
            doc_name.clone()
        } else {
            String::new()
        },
        tags: vec!["spdx-sbom".to_string()],
        ..Default::default()
    };

    let mut hostname = if doc_name.is_empty() {
        "spdx-imported-target".to_string()
    } else {
        doc_name
            .rsplit('/')
            .next()
            .unwrap_or(&doc_name)
            .replace(':', "-")
    };
    let mut os_name = "Red Hat Enterprise Linux".to_string();
    let mut os_version = "9.4".to_string();
    let mut arch = "x86_64".to_string();
    let mut kernel = String::new();

    let mut packages: Vec<InstalledPackage> = Vec::new();
    let mut spdx_to_pkg_idx: BTreeMap<String, usize> = BTreeMap::new();
    let mut artifacts: Vec<ExternalArtifact> = Vec::new();
    let mut runtimes: Vec<DetectedRuntime> = Vec::new();

    let Some(pkg_arr) = v.get("packages").and_then(|a| a.as_array()) else {
        return Err("SPDX JSON missing packages array".to_string());
    };

    for item in pkg_arr {
        let spdx_id = item.get_str("SPDXID");
        let name = item.get_str("name");
        let version_info = item.get_str("versionInfo");
        let purpose = item.get_str("primaryPackagePurpose");
        let source_info = item.get_str("sourceInfo");

        // DocumentRoot metadata recovery if present
        if spdx_id.starts_with("SPDXRef-DocumentRoot-") {
            if purpose == "CONTAINER" {
                target_type = "container".to_string();
                meta.target_type = "container".to_string();
                if meta.image_ref.is_empty() {
                    meta.image_ref = name.clone();
                }
            }
            if let Ok(embedded) = crate::json::parse(&source_info) {
                if let Some(m) = embedded.get("rhel_manager_meta") {
                    meta = TargetMeta::from_json(m);
                    target_type = meta.target_type.clone();
                }
                let h = embedded.get_str("hostname");
                if !h.is_empty() {
                    hostname = h;
                }
                let on = embedded.get_str("os_name");
                if !on.is_empty() {
                    os_name = on;
                }
                let ov = embedded.get_str("os_version");
                if !ov.is_empty() {
                    os_version = ov;
                }
                let ar = embedded.get_str("arch");
                if !ar.is_empty() {
                    arch = ar;
                }
                let kr = embedded.get_str("kernel");
                if !kr.is_empty() {
                    kernel = kr;
                }
            }
            continue;
        }

        // Extract PURL from externalRefs if present
        let purl = item
            .get("externalRefs")
            .and_then(|a| a.as_array())
            .and_then(|refs| {
                refs.iter().find_map(|r| {
                    if r.get_str("referenceType") == "purl" {
                        Some(r.get_str("referenceLocator"))
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_default();

        if purl.starts_with("pkg:rpm/") || spdx_id.starts_with("SPDXRef-Package-rpm-") {
            let (ep, ver, rel, p_arch, distro_opt) = parse_rpm_purl_or_ver(&purl, &version_info, &arch);
            if let Some(dv) = distro_opt {
                os_version = dv;
            }
            if p_arch != "noarch" && !p_arch.is_empty() {
                arch = p_arch.clone();
            }
            let idx = packages.len();
            packages.push(InstalledPackage {
                name: name.clone(),
                epoch: ep,
                version: ver,
                release: rel,
                arch: p_arch,
                install_time: String::new(),
                provides: vec![name],
                requires: Vec::new(),
            });
            spdx_to_pkg_idx.insert(spdx_id, idx);
        } else if name.starts_with("runtime:") || purpose == "FRAMEWORK" && purl.contains("/runtime-") {
            let rt_type = name.trim_start_matches("runtime:").to_string();
            runtimes.push(DetectedRuntime {
                runtime_type: rt_type,
                version: version_info,
                vendor: String::new(),
                manager: "spdx".to_string(),
                install_path: source_info,
                binary_path: String::new(),
                config_source: "spdx-json".to_string(),
                active: true,
                details: BTreeMap::new(),
            });
        } else if !name.is_empty() && purpose != "OPERATING-SYSTEM" {
            let eco = infer_ecosystem_from_purl(&purl);
            let loc = source_info
                .rsplit(" at ")
                .next()
                .unwrap_or("")
                .to_string();
            let sha = item
                .get("checksums")
                .and_then(|a| a.as_array())
                .and_then(|arr| arr.first())
                .map(|c| c.get_str("checksumValue"))
                .unwrap_or_default();
            artifacts.push(ExternalArtifact {
                artifact_id: format!("{}:{}@{}", eco, name, version_info),
                ecosystem: eco,
                name,
                version: version_info,
                purl,
                source_kind: "spdx-import".to_string(),
                location: loc,
                parent_binary: String::new(),
                compiler_or_runtime: String::new(),
                sha256: sha,
                dependencies: Vec::new(),
                metadata: BTreeMap::new(),
            });
        }
    }

    // Reconstruct RPM `requires` from SPDX `DEPENDS_ON` relationships
    if let Some(rel_arr) = v.get("relationships").and_then(|a| a.as_array()) {
        for rel in rel_arr {
            if rel.get_str("relationshipType") == "DEPENDS_ON" {
                let src = rel.get_str("spdxElementId");
                let dst = rel.get_str("relatedSpdxElement");
                if let (Some(&s_idx), Some(&d_idx)) =
                    (spdx_to_pkg_idx.get(&src), spdx_to_pkg_idx.get(&dst))
                {
                    if s_idx != d_idx {
                        let dep_name = packages[d_idx].name.clone();
                        if !packages[s_idx].requires.contains(&dep_name) {
                            packages[s_idx].requires.push(dep_name);
                        }
                    }
                }
            }
        }
    }

    meta.target_type = target_type;
    Ok(HostScan {
        scan_id: String::new(),
        hostname,
        os_name,
        os_version,
        arch,
        kernel,
        scanned_at: created,
        scanner_version: "spdx-2.3-import".to_string(),
        meta,
        packages,
        services: Vec::new(),
        artifacts,
        runtimes,
    })
}

fn parse_rpm_purl_or_ver(
    purl: &str,
    version_info: &str,
    fallback_arch: &str,
) -> (String, String, String, String, Option<String>) {
    let mut epoch = "0".to_string();
    let mut arch = fallback_arch.to_string();
    let mut distro_ver = None;

    if let Some((_, qs)) = purl.split_once('?') {
        for kv in qs.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "epoch" if !v.is_empty() => epoch = v.to_string(),
                    "arch" if !v.is_empty() => arch = v.to_string(),
                    "distro" => {
                        if let Some(ver) = v.strip_prefix("rhel-").or_else(|| v.strip_prefix("el")) {
                            if !ver.is_empty() {
                                distro_ver = Some(ver.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let raw_evr = if !version_info.is_empty() {
        version_info
    } else if let Some((_, after_at)) = purl.split_once('@') {
        after_at.split('?').next().unwrap_or("")
    } else {
        "0-1"
    };

    let without_epoch = if let Some((ep, rest)) = raw_evr.split_once(':') {
        if !ep.is_empty() {
            epoch = ep.to_string();
        }
        rest
    } else {
        raw_evr
    };

    let (ver, rel) = match without_epoch.split_once('-') {
        Some((v, r)) => (v.to_string(), r.to_string()),
        None => (without_epoch.to_string(), "1".to_string()),
    };

    (epoch, ver, rel, arch, distro_ver)
}

fn infer_ecosystem_from_purl(purl: &str) -> String {
    let Some(rest) = purl.strip_prefix("pkg:") else {
        return "generic".to_string();
    };
    let ptype = rest.split('/').next().unwrap_or("generic");
    match ptype {
        "golang" | "gomod" => "gomod",
        "cargo" => "cargo",
        "maven" => "maven",
        "npm" => "npm",
        "pypi" => "pypi",
        "composer" => "composer",
        other => other,
    }
    .to_string()
}

/// Builds a rich 5-layer System Metadata Topology representation of a Host or Container scan
/// for visual architecture rendering in the web console.
pub fn build_system_metadata_view(scan: &HostScan, summary: &ScanSummary) -> JsonValue {
    let mut vuln_by_pkg: BTreeMap<&str, (&str, bool, f64)> = BTreeMap::new();
    for f in &summary.findings {
        if f.ecosystem.is_empty() || f.ecosystem == "rpm" {
            let entry = vuln_by_pkg
                .entry(f.package_name.as_str())
                .or_insert((f.severity.as_str(), f.has_kev, f.max_cvss));
            if f.has_kev {
                entry.1 = true;
            }
            if f.max_cvss > entry.2 {
                entry.2 = f.max_cvss;
                entry.0 = f.severity.as_str();
            }
        }
    }

    // Group RPMs into architectural subsystems
    let mut groups: BTreeMap<&'static str, (usize, usize, usize, Vec<String>)> = BTreeMap::new();
    for g in [
        "kernel_boot",
        "crypto_auth",
        "core_os",
        "workload_service",
        "shared_libs",
    ] {
        groups.insert(g, (0, 0, 0, Vec::new()));
    }

    for pkg in &scan.packages {
        let cat = classify_rpm_subsystem(&pkg.name);
        let entry = groups.get_mut(cat).unwrap();
        entry.0 += 1;
        if let Some((_, kev, _)) = vuln_by_pkg.get(pkg.name.as_str()) {
            entry.1 += 1;
            if *kev {
                entry.2 += 1;
            }
            if entry.3.len() < 8 {
                entry.3.push(format!("{} ({})*", pkg.name, pkg.evr()));
            }
        } else if entry.3.len() < 6 {
            entry.3.push(format!("{} ({})", pkg.name, pkg.evr()));
        }
    }

    let subsystem_labels = [
        ("kernel_boot", "Kernel & Boot ABI"),
        ("crypto_auth", "Crypto & Auth (OpenSSL/SSH)"),
        ("core_os", "Core OS & glibc/systemd"),
        ("workload_service", "Daemons & Middleware"),
        ("shared_libs", "Userland Libraries"),
    ];
    let rpm_subsystems: Vec<JsonValue> = subsystem_labels
        .iter()
        .filter_map(|(key, label)| {
            let (total, vuln, kev, samples) = groups.get(key)?;
            if *total == 0 {
                return None;
            }
            Some(obj(vec![
                ("group_id", JsonValue::String((*key).to_string())),
                ("label", JsonValue::String((*label).to_string())),
                ("total_count", JsonValue::Number(*total as f64)),
                ("vulnerable_count", JsonValue::Number(*vuln as f64)),
                ("kev_count", JsonValue::Number(*kev as f64)),
                ("sample_packages", str_array(samples)),
            ]))
        })
        .collect();

    // Service -> Package bindings with vulnerability propagation
    let service_nodes: Vec<JsonValue> = scan
        .services
        .iter()
        .map(|svc| {
            let mut vuln_cnt = 0usize;
            let mut kev_cnt = 0usize;
            for p in &svc.packages {
                if let Some((_, kev, _)) = vuln_by_pkg.get(p.as_str()) {
                    vuln_cnt += 1;
                    if *kev {
                        kev_cnt += 1;
                    }
                }
            }
            obj(vec![
                ("unit", JsonValue::String(svc.unit.clone())),
                ("state", JsonValue::String(svc.state.clone())),
                ("bound_packages", str_array(&svc.packages)),
                ("vulnerable_bound_count", JsonValue::Number(vuln_cnt as f64)),
                ("kev_bound_count", JsonValue::Number(kev_cnt as f64)),
            ])
        })
        .collect();

    // Ecosystem breakdown of non-RPM application artifacts
    let mut eco_map: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    for art in &scan.artifacts {
        let eco = if art.ecosystem.is_empty() {
            "generic".to_string()
        } else {
            art.ecosystem.clone()
        };
        let ent = eco_map.entry(eco).or_insert_with(|| (0, Vec::new()));
        ent.0 += 1;
        if ent.1.len() < 6 {
            ent.1.push(format!("{}@{}", art.name, art.version));
        }
    }
    let artifact_ecosystems: Vec<JsonValue> = eco_map
        .into_iter()
        .map(|(eco, (cnt, samples))| {
            obj(vec![
                ("ecosystem", JsonValue::String(eco)),
                ("count", JsonValue::Number(cnt as f64)),
                ("samples", str_array(&samples)),
            ])
        })
        .collect();

    let runtime_nodes: Vec<JsonValue> = scan.runtimes.iter().map(|r| r.to_json()).collect();

    obj(vec![
        ("scan_id", JsonValue::String(scan.scan_id.clone())),
        ("hostname", JsonValue::String(scan.hostname.clone())),
        ("target_type", JsonValue::String(scan.meta.target_type.clone())),
        ("os_name", JsonValue::String(scan.os_name.clone())),
        ("os_version", JsonValue::String(scan.os_version.clone())),
        ("arch", JsonValue::String(scan.arch.clone())),
        ("kernel", JsonValue::String(scan.kernel.clone())),
        ("meta", scan.meta.to_json()),
        (
            "counts",
            obj(vec![
                ("packages", JsonValue::Number(scan.packages.len() as f64)),
                (
                    "vulnerable_packages",
                    JsonValue::Number(summary.vulnerable_packages as f64),
                ),
                ("services", JsonValue::Number(scan.services.len() as f64)),
                ("runtimes", JsonValue::Number(scan.runtimes.len() as f64)),
                (
                    "vulnerable_runtimes",
                    JsonValue::Number(summary.vulnerable_runtimes as f64),
                ),
                ("artifacts", JsonValue::Number(scan.artifacts.len() as f64)),
                (
                    "vulnerable_artifacts",
                    JsonValue::Number(summary.vulnerable_artifacts as f64),
                ),
                ("kev_count", JsonValue::Number(summary.kev_count as f64)),
            ]),
        ),
        ("services", JsonValue::Array(service_nodes)),
        ("runtimes", JsonValue::Array(runtime_nodes)),
        ("rpm_subsystems", JsonValue::Array(rpm_subsystems)),
        ("artifact_ecosystems", JsonValue::Array(artifact_ecosystems)),
    ])
}

fn classify_rpm_subsystem(name: &str) -> &'static str {
    if name.starts_with("kernel")
        || name.starts_with("kmod-")
        || name.starts_with("grub2")
        || name.starts_with("dracut")
        || name.starts_with("linux-firmware")
    {
        "kernel_boot"
    } else if name.contains("openssl")
        || name.contains("openssh")
        || name.contains("gnutls")
        || name.contains("krb5")
        || name.contains("ca-certificates")
        || name.contains("pam")
        || name.contains("sudo")
    {
        "crypto_auth"
    } else if matches!(
        name,
        "glibc" | "glibc-common" | "systemd" | "systemd-libs" | "bash" | "coreutils" | "rpm" | "dnf" | "curl" | "zlib"
    ) {
        "core_os"
    } else if matches!(
        name,
        "nginx" | "httpd" | "postgresql" | "redis" | "mariadb" | "docker-ce" | "containerd.io" | "haproxy"
    ) || name.ends_with("-server")
    {
        "workload_service"
    } else {
        "shared_libs"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ServiceBinding;

    #[test]
    fn test_syft_spdx_23_roundtrip_host_and_container() {
        let scan = HostScan {
            scan_id: "ubi9-cnt-1".to_string(),
            hostname: "api-pod-01".to_string(),
            os_name: "Red Hat Enterprise Linux".to_string(),
            os_version: "9.4".to_string(),
            arch: "x86_64".to_string(),
            kernel: "5.14.0-427.el9.x86_64".to_string(),
            scanned_at: "2026-12-01T05:00:00Z".to_string(),
            scanner_version: "0.4.0".to_string(),
            meta: TargetMeta {
                target_type: "container".to_string(),
                machine_id: String::new(),
                container_id: "cri-o://abcdef123456".to_string(),
                image_ref: "registry.internal/team/ubi9-api:1.2.0".to_string(),
                ip_addrs: vec!["10.244.1.9".to_string()],
                tags: vec!["prod".to_string(), "k8s".to_string()],
                assigned_admin: "ziozzang".to_string(),
            },
            packages: vec![
                InstalledPackage {
                    name: "openssl-libs".to_string(),
                    epoch: "1".to_string(),
                    version: "3.0.7".to_string(),
                    release: "24.el9".to_string(),
                    arch: "x86_64".to_string(),
                    install_time: String::new(),
                    provides: vec!["libssl.so.3()(64bit)".to_string()],
                    requires: Vec::new(),
                },
                InstalledPackage {
                    name: "nginx".to_string(),
                    epoch: "1".to_string(),
                    version: "1.22.1".to_string(),
                    release: "2.el9".to_string(),
                    arch: "x86_64".to_string(),
                    install_time: String::new(),
                    provides: vec!["nginx".to_string()],
                    requires: vec!["libssl.so.3()(64bit)".to_string()],
                },
            ],
            services: vec![ServiceBinding {
                unit: "nginx.service".to_string(),
                state: "running".to_string(),
                packages: vec!["nginx".to_string(), "openssl-libs".to_string()],
            }],
            artifacts: vec![ExternalArtifact {
                artifact_id: "maven:log4j-core@2.17.1".to_string(),
                ecosystem: "maven".to_string(),
                name: "org.apache.logging.log4j:log4j-core".to_string(),
                version: "2.17.1".to_string(),
                purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1".to_string(),
                source_kind: "jar-pom".to_string(),
                location: "/opt/app/gateway.jar".to_string(),
                parent_binary: String::new(),
                compiler_or_runtime: "jdk-17".to_string(),
                sha256: "abcd1234".to_string(),
                dependencies: Vec::new(),
                metadata: BTreeMap::new(),
            }],
            runtimes: vec![DetectedRuntime {
                runtime_type: "jdk".to_string(),
                version: "17.0.11".to_string(),
                vendor: "Red Hat".to_string(),
                manager: "system".to_string(),
                install_path: "/usr/lib/jvm/java-17".to_string(),
                binary_path: "/usr/bin/java".to_string(),
                config_source: "PATH".to_string(),
                active: true,
                details: BTreeMap::new(),
            }],
        };

        let spdx = to_syft_spdx_json(&scan);
        assert_eq!(spdx.get_str("spdxVersion"), "SPDX-2.3");
        assert_eq!(spdx.get_str("SPDXID"), "SPDXRef-DOCUMENT");
        assert_eq!(spdx.get_str("name"), "registry.internal/team/ubi9-api:1.2.0");

        let restored = from_spdx_json(&spdx).expect("parse syft spdx-json back to HostScan");
        assert_eq!(restored.meta.target_type, "container");
        assert_eq!(restored.meta.image_ref, "registry.internal/team/ubi9-api:1.2.0");
        assert_eq!(restored.packages.len(), 2);
        assert_eq!(restored.packages[0].evr(), "1:3.0.7-24.el9");
        assert!(restored.packages[1].requires.contains(&"openssl-libs".to_string()));
        assert_eq!(restored.artifacts.len(), 1);
        assert_eq!(restored.artifacts[0].ecosystem, "maven");
        assert_eq!(restored.runtimes.len(), 1);
    }
}
