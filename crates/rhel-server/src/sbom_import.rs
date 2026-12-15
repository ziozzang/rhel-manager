//! Parse uploaded scan JSON in legacy HostScan, SPDX 2.3 JSON, or CycloneDX 1.6 JSON formats.
use std::collections::{BTreeMap, BTreeSet};

use rhel_core::json::JsonValue;
use rhel_core::model::{HostScan, InstalledPackage, TargetMeta};

pub(super) fn parse_scan_json(
    v: &JsonValue,
    header_hostname: Option<&str>,
    header_filename: Option<&str>,
) -> Result<HostScan, String> {
    if !v.get_str("spdxVersion").is_empty() {
        return parse_spdx(v, header_hostname, header_filename);
    }
    if v.get_str("bomFormat").eq_ignore_ascii_case("CycloneDX") {
        return parse_cyclonedx(v, header_hostname, header_filename);
    }
    HostScan::from_json(v)
}

fn clean_host_label(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let stripped = base
        .strip_suffix(".spdx.json")
        .or_else(|| base.strip_suffix(".cdx.json"))
        .or_else(|| base.strip_suffix(".json"))
        .or_else(|| base.strip_suffix(".tar"))
        .unwrap_or(base);
    let cleaned: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('-').to_string();
    if cleaned.is_empty() {
        "spdx-host".to_string()
    } else {
        cleaned.chars().take(64).collect()
    }
}

fn parse_rpm_evr(raw: &str) -> (String, String, String) {
    let s = raw.trim();
    let (epoch, vr) = match s.split_once(':') {
        Some((ep, rest)) if !ep.is_empty() && ep.bytes().all(|b| b.is_ascii_digit()) => {
            (ep.to_string(), rest)
        }
        _ => ("0".to_string(), s),
    };
    let (version, release) = match vr.rsplit_once('-') {
        Some((v, r)) if !v.is_empty() && !r.is_empty() => (v.to_string(), r.to_string()),
        _ => (vr.to_string(), "0".to_string()),
    };
    (epoch, version, release)
}

struct PurlMeta {
    is_rpm: bool,
    arch: String,
    epoch: String,
    distro_version: String,
    upstream: Option<String>,
}

fn parse_rpm_purl(purl: &str) -> PurlMeta {
    let mut meta = PurlMeta {
        is_rpm: purl.starts_with("pkg:rpm/"),
        arch: String::new(),
        epoch: String::new(),
        distro_version: String::new(),
        upstream: None,
    };
    if !meta.is_rpm {
        return meta;
    }
    let Some((_, qs)) = purl.split_once('?') else {
        return meta;
    };
    for pair in qs.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let val = super::percent_decode(v);
        match k {
            "arch" => meta.arch = val,
            "epoch" if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) => {
                meta.epoch = val;
            }
            "upstream" if !val.is_empty() => meta.upstream = Some(val),
            "distro" => {
                // e.g. "rhel-9.9", "rhel-9.4", "rocky-9.4", "almalinux-9.4"
                if let Some((_, ver)) = val.rsplit_once('-') {
                    if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                        meta.distro_version = ver.to_string();
                    }
                }
            }
            _ => {}
        }
    }
    meta
}

fn parse_spdx(
    v: &JsonValue,
    header_hostname: Option<&str>,
    header_filename: Option<&str>,
) -> Result<HostScan, String> {
    let raw_pkgs = v
        .get("packages")
        .and_then(|a| a.as_array())
        .ok_or_else(|| "SPDX JSON does not contain a packages array".to_string())?;

    let mut spdx_id_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut deps_by_spdx_id: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut described_ids: BTreeSet<String> = BTreeSet::new();
    if let Some(rels) = v.get("relationships").and_then(|a| a.as_array()) {
        for rel in rels {
            let from = rel.get_str("spdxElementId");
            let to = rel.get_str("relatedSpdxElement");
            if from.is_empty() || to.is_empty() {
                continue;
            }
            match rel.get_str("relationshipType").as_str() {
                "DEPENDS_ON" => {
                    deps_by_spdx_id.entry(from).or_default().insert(to);
                }
                "DEPENDENCY_OF" => {
                    deps_by_spdx_id.entry(to).or_default().insert(from);
                }
                "DESCRIBES" => {
                    described_ids.insert(to);
                }
                _ => {}
            }
        }
    }

    let mut detected_os_ver = String::new();
    let mut detected_arch = String::new();
    let mut container_image_ref = String::new();
    let mut looks_container = false;
    let mut raw_entries: Vec<(String, InstalledPackage)> = Vec::new();
    let mut seen_pkg_keys: BTreeSet<(String, String, String, String, String)> = BTreeSet::new();

    for p in raw_pkgs {
        let name = p.get_str("name");
        if name.is_empty() {
            continue;
        }
        let spdx_id = p.get_str("SPDXID");
        let version_info = p.get_str("versionInfo");
        let source_info = p.get_str("sourceInfo");
        let purpose = p.get_str("primaryPackagePurpose");

        let mut purl_meta = PurlMeta {
            is_rpm: false,
            arch: String::new(),
            epoch: String::new(),
            distro_version: String::new(),
            upstream: None,
        };
        let mut has_any_purl = false;
        let mut has_oci_purl = false;
        if let Some(refs) = p.get("externalRefs").and_then(|a| a.as_array()) {
            for r in refs {
                if r.get_str("referenceType") == "purl" {
                    let loc = r.get_str("referenceLocator");
                    if !loc.is_empty() {
                        has_any_purl = true;
                        if loc.starts_with("pkg:oci/") {
                            has_oci_purl = true;
                        }
                        let parsed = parse_rpm_purl(&loc);
                        if parsed.is_rpm {
                            purl_meta = parsed;
                            break;
                        }
                    }
                }
            }
        }
        if (described_ids.contains(&spdx_id) || described_ids.is_empty())
            && (purpose == "CONTAINER"
                || has_oci_purl
                || spdx_id.starts_with("SPDXRef-DocumentRoot-Image-")
                || spdx_id.starts_with("SPDXRef-Image-")
                || spdx_id.starts_with("SPDXRef-Container-"))
        {
            looks_container = true;
            if container_image_ref.is_empty() {
                container_image_ref = name.clone();
            }
        }
        let looks_rpm = purl_meta.is_rpm
            || (!has_any_purl
                && (spdx_id.contains("-rpm-")
                    || source_info.contains("RPM DB")
                    || source_info.contains("rpmdb")));
        if !looks_rpm || version_info.is_empty() || version_info == "NOASSERTION" {
            continue;
        }

        let (mut epoch, version, release) = parse_rpm_evr(&version_info);
        if !purl_meta.epoch.is_empty() {
            epoch = purl_meta.epoch;
        }
        if detected_os_ver.is_empty() && !purl_meta.distro_version.is_empty() {
            detected_os_ver = purl_meta.distro_version;
        }
        let arch = if !purl_meta.arch.is_empty() {
            if detected_arch.is_empty() && purl_meta.arch != "noarch" {
                detected_arch = purl_meta.arch.clone();
            }
            purl_meta.arch
        } else {
            "x86_64".to_string()
        };

        if !spdx_id.is_empty() {
            spdx_id_to_name.insert(spdx_id.clone(), name.clone());
        }
        let key = (
            name.clone(),
            epoch.clone(),
            version.clone(),
            release.clone(),
            arch.clone(),
        );
        if !seen_pkg_keys.insert(key) {
            continue;
        }
        raw_entries.push((
            spdx_id,
            InstalledPackage {
                source_rpm: purl_meta.upstream,
                name,
                epoch,
                version,
                release,
                arch,
                install_time: String::new(),
                provides: Vec::new(),
                requires: Vec::new(),
            },
        ));
    }

    if raw_entries.is_empty() {
        return Err("SPDX JSON에서 RPM 패키지를 찾지 못했습니다.".to_string());
    }

    let packages: Vec<InstalledPackage> = raw_entries
        .into_iter()
        .map(|(spdx_id, mut pkg)| {
            if let Some(dep_ids) = deps_by_spdx_id.get(&spdx_id) {
                let mut reqs: Vec<String> = dep_ids
                    .iter()
                    .filter_map(|id| spdx_id_to_name.get(id).cloned())
                    .filter(|dep| dep != &pkg.name)
                    .collect();
                reqs.sort();
                reqs.dedup();
                pkg.requires = reqs;
            }
            pkg
        })
        .collect();

    if detected_os_ver.is_empty() {
        detected_os_ver = infer_os_version_from_releases(&packages);
    }
    if detected_arch.is_empty() {
        detected_arch = "x86_64".to_string();
    }

    let doc_name = v.get_str("name");
    let hostname = header_hostname
        .filter(|s| !s.trim().is_empty())
        .map(clean_host_label)
        .or_else(|| {
            header_filename
                .filter(|s| !s.trim().is_empty())
                .map(clean_host_label)
        })
        .unwrap_or_else(|| clean_host_label(&doc_name));

    let scanned_at = v
        .get("creationInfo")
        .map(|c| c.get_str("created"))
        .unwrap_or_default();

    let mut meta = TargetMeta::default();
    if looks_container || doc_name.contains("image") || doc_name.contains(".tar") {
        meta.target_type = "container".to_string();
        meta.image_ref = if container_image_ref.is_empty() {
            doc_name
        } else {
            container_image_ref
        };
    } else {
        meta.target_type = "host".to_string();
    }
    meta.tags.push("spdx".to_string());

    Ok(HostScan {
        scan_id: String::new(),
        hostname,
        os_name: "Red Hat Enterprise Linux".to_string(),
        os_version: detected_os_ver,
        arch: detected_arch,
        kernel: String::new(),
        scanned_at,
        scanner_version: format!("spdx-import/{}", v.get_str("spdxVersion")),
        meta,
        packages,
        services: Vec::new(),
    })
}

fn parse_cyclonedx(
    v: &JsonValue,
    header_hostname: Option<&str>,
    header_filename: Option<&str>,
) -> Result<HostScan, String> {
    let raw_comps = v
        .get("components")
        .and_then(|a| a.as_array())
        .ok_or_else(|| "CycloneDX JSON does not contain a components array".to_string())?;

    let mut ref_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut deps_by_ref: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(deps) = v.get("dependencies").and_then(|a| a.as_array()) {
        for d in deps {
            let from = d.get_str("ref");
            if from.is_empty() {
                continue;
            }
            for target in d.get_string_vec("dependsOn") {
                deps_by_ref.entry(from.clone()).or_default().insert(target);
            }
        }
    }

    let mut detected_os_ver = String::new();
    let mut detected_arch = String::new();
    let mut raw_entries: Vec<(String, InstalledPackage)> = Vec::new();
    let mut seen_pkg_keys: BTreeSet<(String, String, String, String, String)> = BTreeSet::new();

    for c in raw_comps {
        let name = c.get_str("name");
        let version_info = c.get_str("version");
        let purl = c.get_str("purl");
        if name.is_empty() || version_info.is_empty() {
            continue;
        }
        let purl_meta = parse_rpm_purl(&purl);
        if !purl_meta.is_rpm {
            continue;
        }
        let bom_ref = c.get_str("bom-ref");
        let (mut epoch, version, release) = parse_rpm_evr(&version_info);
        if !purl_meta.epoch.is_empty() {
            epoch = purl_meta.epoch;
        }
        if detected_os_ver.is_empty() && !purl_meta.distro_version.is_empty() {
            detected_os_ver = purl_meta.distro_version;
        }
        let arch = if !purl_meta.arch.is_empty() {
            if detected_arch.is_empty() && purl_meta.arch != "noarch" {
                detected_arch = purl_meta.arch.clone();
            }
            purl_meta.arch
        } else {
            "x86_64".to_string()
        };
        if !bom_ref.is_empty() {
            ref_to_name.insert(bom_ref.clone(), name.clone());
        }
        let key = (
            name.clone(),
            epoch.clone(),
            version.clone(),
            release.clone(),
            arch.clone(),
        );
        if !seen_pkg_keys.insert(key) {
            continue;
        }
        raw_entries.push((
            bom_ref,
            InstalledPackage {
                source_rpm: purl_meta.upstream,
                name,
                epoch,
                version,
                release,
                arch,
                install_time: String::new(),
                provides: Vec::new(),
                requires: Vec::new(),
            },
        ));
    }

    if raw_entries.is_empty() {
        return Err("CycloneDX JSON에서 RPM 패키지를 찾지 못했습니다.".to_string());
    }

    let packages: Vec<InstalledPackage> = raw_entries
        .into_iter()
        .map(|(bom_ref, mut pkg)| {
            if let Some(dep_refs) = deps_by_ref.get(&bom_ref) {
                let mut reqs: Vec<String> = dep_refs
                    .iter()
                    .filter_map(|id| ref_to_name.get(id).cloned())
                    .filter(|dep| dep != &pkg.name)
                    .collect();
                reqs.sort();
                reqs.dedup();
                pkg.requires = reqs;
            }
            pkg
        })
        .collect();

    if detected_os_ver.is_empty() {
        detected_os_ver = infer_os_version_from_releases(&packages);
    }
    if detected_arch.is_empty() {
        detected_arch = "x86_64".to_string();
    }

    let comp_name = v
        .get("metadata")
        .and_then(|m| m.get("component"))
        .map(|c| c.get_str("name"))
        .unwrap_or_default();
    let hostname = header_hostname
        .filter(|s| !s.trim().is_empty())
        .map(clean_host_label)
        .or_else(|| {
            header_filename
                .filter(|s| !s.trim().is_empty())
                .map(clean_host_label)
        })
        .unwrap_or_else(|| clean_host_label(&comp_name));

    let scanned_at = v
        .get("metadata")
        .map(|m| m.get_str("timestamp"))
        .unwrap_or_default();

    let mut meta = TargetMeta {
        target_type: "host".to_string(),
        ..Default::default()
    };
    meta.tags.push("cyclonedx".to_string());

    Ok(HostScan {
        scan_id: String::new(),
        hostname,
        os_name: "Red Hat Enterprise Linux".to_string(),
        os_version: detected_os_ver,
        arch: detected_arch,
        kernel: String::new(),
        scanned_at,
        scanner_version: format!("cyclonedx-import/{}", v.get_str("specVersion")),
        meta,
        packages,
        services: Vec::new(),
    })
}

fn infer_os_version_from_releases(packages: &[InstalledPackage]) -> String {
    for p in packages {
        if let Some(idx) = p.release.find(".el") {
            let rest = &p.release[idx + 3..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                if let Some(minor_rest) = rest[digits.len()..].strip_prefix('_') {
                    let minor: String = minor_rest
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    if !minor.is_empty() {
                        return format!("{digits}.{minor}");
                    }
                }
                return format!("{digits}.0");
            }
        }
    }
    "9.0".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_spdx_supports_syft_and_bongsu_dependency_of_and_container_root() {
        let raw = r#"{
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "rhm-eval-polyglot:latest",
            "creationInfo": {
                "created": "2026-12-15T01:00:00Z",
                "creators": ["Tool: bongsu-0.1.0"]
            },
            "packages": [
                {
                    "SPDXID": "SPDXRef-DocumentRoot-Image-rhm-eval-polyglot-latest",
                    "name": "rhm-eval-polyglot:latest",
                    "primaryPackagePurpose": "CONTAINER"
                },
                {
                    "SPDXID": "SPDXRef-Package-rpm-app-1",
                    "name": "app",
                    "versionInfo": "1.0-1.el9",
                    "sourceInfo": "acquired package info from RPM DB: /var/lib/rpm/rpmdb.sqlite",
                    "externalRefs": [
                        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:rpm/redhat/app@1.0-1.el9?arch=x86_64&distro=rhel-9.9&upstream=app-1.0-1.el9.src.rpm"}
                    ]
                },
                {
                    "SPDXID": "SPDXRef-Package-rpm-openssl-libs-2",
                    "name": "openssl-libs",
                    "versionInfo": "1:3.0.7-24.el9",
                    "sourceInfo": "acquired package info from RPM DB: /var/lib/rpm/rpmdb.sqlite",
                    "externalRefs": [
                        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?arch=x86_64&epoch=1&distro=rhel-9.9&upstream=openssl-3.0.7-24.el9.src.rpm"}
                    ]
                },
                {
                    "SPDXID": "SPDXRef-Package-rust-crate-time-3",
                    "name": "time",
                    "versionInfo": "0.2.22",
                    "externalRefs": [
                        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:cargo/time@0.2.22"}
                    ]
                }
            ],
            "relationships": [
                {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-DocumentRoot-Image-rhm-eval-polyglot-latest"},
                {"spdxElementId": "SPDXRef-Package-rpm-openssl-libs-2", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-Package-rpm-app-1"}
            ]
        }"#;
        let val = rhel_core::json::parse(raw).unwrap();
        let scan = parse_scan_json(&val, None, None).unwrap();
        assert_eq!(scan.meta.target_type, "container");
        assert_eq!(scan.meta.image_ref, "rhm-eval-polyglot:latest");
        assert_eq!(scan.os_version, "9.9");
        assert_eq!(scan.packages.len(), 2);
        let app = scan.packages.iter().find(|p| p.name == "app").unwrap();
        assert_eq!(app.requires, vec!["openssl-libs".to_string()]);
    }
}
