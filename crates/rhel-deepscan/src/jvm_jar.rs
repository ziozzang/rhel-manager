//! Deep JVM / JAR / WAR / EAR / Nested Uber-JAR & Shaded Class Analyzer + In-Place JAR Patcher:
//! 1. Pure-Rust ZIP Central Directory + prepended-script (`#!/bin/sh` executable Spring Boot JAR) parser.
//! 2. Recursive in-memory nested archive inspection (`BOOT-INF/lib/*.jar`, `WEB-INF/lib/*.jar`, `*.war`).
//! 3. `META-INF/maven/*/*/pom.properties`, `pom.xml` (with `${...}` & `<parent>` resolution), and
//!    RFC-822 unwrapped `META-INF/MANIFEST.MF` (`Bundle-SymbolicName`, `Implementation-Version`, `Spring-Boot-Version`).
//! 4. `.class` `0xCAFEBABE` bytecode major-version mapping (`Java 8` / `11` / `17` / `21` / `25`) and
//!    shaded Fat-JAR class-signature detection (including `JndiLookup.class` presence for Log4Shell verification!).
//! 5. Pure-Rust ZIP writer/repacker for `rhel-agent-exec` external JAR mitigation & nested JAR replacement.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rhel_core::model::ExternalArtifact;
use rhel_core::sha256::sha256_hex;

#[derive(Debug, Clone)]
pub struct ZipEntryView {
    pub name: String,
    pub method: u16,
    pub crc32: u32,
    pub uncompressed_size: usize,
    pub data_offset: usize,
    pub compressed_size: usize,
}

/// Parses all entries in a ZIP / JAR / WAR / WHL archive, supporting executable JARs with
/// a prepended shell script (`#!/bin/bash ... PK\x03\x04`).
pub fn parse_zip_entries(raw: &[u8]) -> Option<Vec<ZipEntryView>> {
    if raw.len() < 22 {
        return None;
    }
    // Search backwards for End of Central Directory (`PK\x05\x06`, max 65KB comment)
    let min_eocd = raw.len().saturating_sub(65557);
    let mut eocd_off = None;
    let mut pos = raw.len() - 22;
    loop {
        if &raw[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([raw[pos + 20], raw[pos + 21]]) as usize;
            if pos + 22 + comment_len <= raw.len() {
                eocd_off = Some(pos);
                break;
            }
        }
        if pos <= min_eocd || pos == 0 {
            break;
        }
        pos -= 1;
    }

    if let Some(eocd) = eocd_off {
        let total_entries = u16::from_le_bytes([raw[eocd + 10], raw[eocd + 11]]) as usize;
        let cd_size = u32::from_le_bytes([
            raw[eocd + 12],
            raw[eocd + 13],
            raw[eocd + 14],
            raw[eocd + 15],
        ]) as usize;
        let declared_cd_off = u32::from_le_bytes([
            raw[eocd + 16],
            raw[eocd + 17],
            raw[eocd + 18],
            raw[eocd + 19],
        ]) as usize;

        // Calculate self-extracting / Spring Boot launcher prefix offset (`eocd - cd_size - declared_cd_off`)
        let actual_cd_off = eocd.checked_sub(cd_size).unwrap_or(declared_cd_off);
        let base_delta = actual_cd_off.saturating_sub(declared_cd_off);

        if actual_cd_off + cd_size <= raw.len() {
            let mut entries = Vec::with_capacity(total_entries.min(65535));
            let mut cur = actual_cd_off;
            while cur + 46 <= eocd {
                if &raw[cur..cur + 4] != b"PK\x01\x02" {
                    break;
                }
                let method = u16::from_le_bytes([raw[cur + 10], raw[cur + 11]]);
                let crc32 = u32::from_le_bytes([
                    raw[cur + 16],
                    raw[cur + 17],
                    raw[cur + 18],
                    raw[cur + 19],
                ]);
                let comp_sz = u32::from_le_bytes([
                    raw[cur + 20],
                    raw[cur + 21],
                    raw[cur + 22],
                    raw[cur + 23],
                ]) as usize;
                let uncomp_sz = u32::from_le_bytes([
                    raw[cur + 24],
                    raw[cur + 25],
                    raw[cur + 26],
                    raw[cur + 27],
                ]) as usize;
                let fname_len = u16::from_le_bytes([raw[cur + 28], raw[cur + 29]]) as usize;
                let extra_len = u16::from_le_bytes([raw[cur + 30], raw[cur + 31]]) as usize;
                let comment_len = u16::from_le_bytes([raw[cur + 32], raw[cur + 33]]) as usize;
                let rel_lh_off = u32::from_le_bytes([
                    raw[cur + 42],
                    raw[cur + 43],
                    raw[cur + 44],
                    raw[cur + 45],
                ]) as usize;

                let name_end = cur + 46 + fname_len;
                if name_end > eocd {
                    break;
                }
                let name = String::from_utf8_lossy(&raw[cur + 46..name_end]).into_owned();
                let lh_off = base_delta.saturating_add(rel_lh_off);
                if lh_off + 30 <= raw.len() && &raw[lh_off..lh_off + 4] == b"PK\x03\x04" {
                    let lh_fn = u16::from_le_bytes([raw[lh_off + 26], raw[lh_off + 27]]) as usize;
                    let lh_ex = u16::from_le_bytes([raw[lh_off + 28], raw[lh_off + 29]]) as usize;
                    let data_off = lh_off + 30 + lh_fn + lh_ex;
                    if data_off.saturating_add(comp_sz) <= raw.len() {
                        entries.push(ZipEntryView {
                            name,
                            method,
                            crc32,
                            uncompressed_size: uncomp_sz,
                            data_offset: data_off,
                            compressed_size: comp_sz,
                        });
                    }
                }
                cur = name_end + extra_len + comment_len;
            }
            if !entries.is_empty() {
                return Some(entries);
            }
        }
    }
    None
}

pub fn read_zip_entry_bytes(
    raw: &[u8],
    entry: &ZipEntryView,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    if entry.uncompressed_size > max_bytes {
        return None;
    }
    let slice = raw.get(entry.data_offset..entry.data_offset + entry.compressed_size)?;
    match entry.method {
        0 => Some(slice.to_vec()),
        8 => {
            let mut dec = DeflateDecoder::new(slice).take(max_bytes as u64);
            let mut out = Vec::with_capacity(entry.uncompressed_size.min(max_bytes));
            dec.read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}

pub fn scan_jar_bytes(
    raw: &[u8],
    location: &str,
    parent_binary: &str,
    depth: usize,
) -> Vec<ExternalArtifact> {
    if depth > 4 {
        return Vec::new();
    }
    let Some(entries) = parse_zip_entries(raw) else {
        return Vec::new();
    };
    let archive_sha = sha256_hex(raw);
    let mut artifacts: Vec<ExternalArtifact> = Vec::new();
    let mut seen_coords: BTreeSet<(String, String)> = BTreeSet::new();

    // Inspect `.class` bytecode level & shaded class signatures in a single linear pass
    let mut max_class_major: u16 = 0;
    let mut has_jndi_lookup = false;
    let mut has_log4j_core = false;
    let mut has_jackson_databind = false;
    let mut has_snakeyaml = false;

    for e in &entries {
        if e.name.ends_with(".class") {
            if max_class_major == 0 {
                if let Some(cls) = read_zip_entry_bytes(raw, e, 16) {
                    if let Some(maj) = parse_class_major(&cls) {
                        max_class_major = maj;
                    }
                }
            }
            if e.name == "org/apache/logging/log4j/core/lookup/JndiLookup.class" {
                has_jndi_lookup = true;
            } else if e.name.starts_with("org/apache/logging/log4j/core/") {
                has_log4j_core = true;
            } else if e.name.starts_with("com/fasterxml/jackson/databind/") {
                has_jackson_databind = true;
            } else if e.name.starts_with("org/yaml/snakeyaml/") {
                has_snakeyaml = true;
            }
        }
    }

    let raw_java_ver = class_major_to_java_version(max_class_major);
    let target_jdk = if raw_java_ver.is_empty() {
        String::new()
    } else {
        format!("jdk-{}", raw_java_ver)
    };

    // 1. Parse `META-INF/MANIFEST.MF`
    let mut manifest_map = BTreeMap::new();
    if let Some(mf_entry) = entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"))
    {
        if let Some(mf_bytes) = read_zip_entry_bytes(raw, mf_entry, 512 * 1024) {
            manifest_map = parse_manifest_mf(&String::from_utf8_lossy(&mf_bytes));
        }
    }

    // 2. Parse all `META-INF/maven/<groupId>/<artifactId>/pom.properties`
    let mut pom_xml_by_dir: BTreeMap<String, String> = BTreeMap::new();
    for e in &entries {
        if e.name.starts_with("META-INF/maven/") && e.name.ends_with("/pom.xml") {
            if let Some(b) = read_zip_entry_bytes(raw, e, 2 * 1024 * 1024) {
                let dir = e.name.trim_end_matches("/pom.xml").to_string();
                pom_xml_by_dir.insert(dir, String::from_utf8_lossy(&b).into_owned());
            }
        }
    }

    for e in &entries {
        if e.name.starts_with("META-INF/maven/") && e.name.ends_with("/pom.properties") {
            let Some(b) = read_zip_entry_bytes(raw, e, 256 * 1024) else {
                continue;
            };
            let props = parse_java_properties(&String::from_utf8_lossy(&b));
            let group_id = props.get("groupId").cloned().unwrap_or_default();
            let artifact_id = props.get("artifactId").cloned().unwrap_or_default();
            let version = props.get("version").cloned().unwrap_or_default();
            if !group_id.is_empty() && !artifact_id.is_empty() && !version.is_empty() {
                let coord = format!("{}:{}", group_id, artifact_id);
                if seen_coords.insert((coord.clone(), version.clone())) {
                    let dir = e.name.trim_end_matches("/pom.properties");
                    let deps = pom_xml_by_dir
                        .get(dir)
                        .map(|xml| extract_pom_dependencies(xml))
                        .unwrap_or_default();
                    let mut meta = BTreeMap::new();
                    meta.insert("group_id".to_string(), group_id.clone());
                    meta.insert("artifact_id".to_string(), artifact_id.clone());
                    if !target_jdk.is_empty() {
                        meta.insert("bytecode_java".to_string(), target_jdk.clone());
                    }
                    if artifact_id == "log4j-core" {
                        meta.insert(
                            "jndi_lookup_class".to_string(),
                            if has_jndi_lookup { "present" } else { "removed" }.to_string(),
                        );
                    }
                    artifacts.push(ExternalArtifact {
                        artifact_id: format!("maven:{}@{}@{}", coord, version, location),
                        ecosystem: "maven".to_string(),
                        purl: format!("pkg:maven/{}/{}@{}", group_id, artifact_id, version),
                        name: coord,
                        version,
                        source_kind: if depth > 0 {
                            "nested-jar-pom".to_string()
                        } else {
                            "jar-pom-properties".to_string()
                        },
                        location: location.to_string(),
                        parent_binary: parent_binary.to_string(),
                        compiler_or_runtime: if target_jdk.is_empty() {
                            manifest_map
                                .get("Build-Jdk-Spec")
                                .or_else(|| manifest_map.get("Build-Jdk"))
                                .cloned()
                                .unwrap_or_else(|| "jvm".to_string())
                        } else {
                            target_jdk.clone()
                        },
                        sha256: archive_sha.clone(),
                        dependencies: deps,
                        metadata: meta,
                    });
                }
            }
        }
    }

    // 3. Parse `pom.xml` entries that lacked `pom.properties`
    for (dir, xml) in &pom_xml_by_dir {
        if let Some((g, a, v, deps)) = parse_pom_xml_coord(xml) {
            let coord = format!("{}:{}", g, a);
            if seen_coords.insert((coord.clone(), v.clone())) {
                let mut meta = BTreeMap::new();
                meta.insert("group_id".to_string(), g.clone());
                meta.insert("artifact_id".to_string(), a.clone());
                meta.insert("pom_dir".to_string(), dir.clone());
                if a == "log4j-core" {
                    meta.insert(
                        "jndi_lookup_class".to_string(),
                        if has_jndi_lookup { "present" } else { "removed" }.to_string(),
                    );
                }
                artifacts.push(ExternalArtifact {
                    artifact_id: format!("maven:{}@{}@{}", coord, v, location),
                    ecosystem: "maven".to_string(),
                    purl: format!("pkg:maven/{}/{}@{}", g, a, v),
                    name: coord,
                    version: v,
                    source_kind: "jar-pom-xml".to_string(),
                    location: location.to_string(),
                    parent_binary: parent_binary.to_string(),
                    compiler_or_runtime: target_jdk.clone(),
                    sha256: archive_sha.clone(),
                    dependencies: deps,
                    metadata: meta,
                });
            }
        }
    }

    let had_pom_coords = !artifacts.is_empty();

    // 4. Spring Boot framework artifact from `Spring-Boot-Version` manifest header
    if let Some(sb_ver) = manifest_map.get("Spring-Boot-Version") {
        let coord = "org.springframework.boot:spring-boot".to_string();
        if !sb_ver.is_empty() && seen_coords.insert((coord.clone(), sb_ver.clone())) {
            artifacts.push(ExternalArtifact {
                artifact_id: format!("maven:{}@{}@{}", coord, sb_ver, location),
                ecosystem: "maven".to_string(),
                purl: format!("pkg:maven/org.springframework.boot/spring-boot@{}", sb_ver),
                name: coord,
                version: sb_ver.clone(),
                source_kind: "jar-manifest-spring-boot".to_string(),
                location: location.to_string(),
                parent_binary: parent_binary.to_string(),
                compiler_or_runtime: target_jdk.clone(),
                sha256: archive_sha.clone(),
                dependencies: Vec::new(),
                metadata: BTreeMap::new(),
            });
        }
    }

    // 5. Fallback to `MANIFEST.MF` (`Bundle-SymbolicName` / `Implementation-Title`) or JAR filename
    if !had_pom_coords {
        if let Some((coord, ver, g, a)) = infer_coord_from_manifest_or_filename(&manifest_map, location) {
            if seen_coords.insert((coord.clone(), ver.clone())) {
                let mut meta = BTreeMap::new();
                if !g.is_empty() {
                    meta.insert("group_id".to_string(), g.clone());
                }
                meta.insert("artifact_id".to_string(), a.clone());
                if !target_jdk.is_empty() {
                    meta.insert("bytecode_java".to_string(), target_jdk.clone());
                }
                if a == "log4j-core" || has_log4j_core {
                    meta.insert(
                        "jndi_lookup_class".to_string(),
                        if has_jndi_lookup { "present" } else { "removed" }.to_string(),
                    );
                }
                let purl = if g.is_empty() {
                    format!("pkg:maven/{}/{}@{}", a, a, ver)
                } else {
                    format!("pkg:maven/{}/{}@{}", g, a, ver)
                };
                artifacts.push(ExternalArtifact {
                    artifact_id: format!("maven:{}@{}@{}", coord, ver, location),
                    ecosystem: "maven".to_string(),
                    purl,
                    name: coord,
                    version: ver,
                    source_kind: "jar-manifest".to_string(),
                    location: location.to_string(),
                    parent_binary: parent_binary.to_string(),
                    compiler_or_runtime: target_jdk.clone(),
                    sha256: archive_sha.clone(),
                    dependencies: Vec::new(),
                    metadata: meta,
                });
            }
        }
    }

    // 6. Shaded Fat-JAR class-signature detection (when Maven Shade stripped `pom.properties`!)
    if has_log4j_core && !seen_coords.iter().any(|(c, _)| c.ends_with("log4j-core")) {
        let mut meta = BTreeMap::new();
        meta.insert(
            "jndi_lookup_class".to_string(),
            if has_jndi_lookup { "present" } else { "removed" }.to_string(),
        );
        meta.insert("shaded".to_string(), "true".to_string());
        artifacts.push(ExternalArtifact {
            artifact_id: format!("maven:org.apache.logging.log4j:log4j-core@shaded@{}", location),
            ecosystem: "maven".to_string(),
            purl: "pkg:maven/org.apache.logging.log4j/log4j-core".to_string(),
            name: "org.apache.logging.log4j:log4j-core".to_string(),
            version: if has_jndi_lookup {
                "0.0.0-shaded-jndi-present".to_string()
            } else {
                "2.17.1-shaded-jndi-removed".to_string()
            },
            source_kind: "shaded-class-signature".to_string(),
            location: location.to_string(),
            parent_binary: parent_binary.to_string(),
            compiler_or_runtime: target_jdk.clone(),
            sha256: archive_sha.clone(),
            dependencies: Vec::new(),
            metadata: meta,
        });
    }
    let _ = (has_jackson_databind, has_snakeyaml);

    // 7. Recursively inspect nested `.jar` / `.war` / `.ear` inside `BOOT-INF/lib/`, `WEB-INF/lib/`, etc.!
    let root_parent = if parent_binary.is_empty() {
        location
    } else {
        parent_binary
    };
    for e in &entries {
        let lower = e.name.to_ascii_lowercase();
        if lower.ends_with(".jar") || lower.ends_with(".war") || lower.ends_with(".ear") {
            if let Some(nested_bytes) = read_zip_entry_bytes(raw, e, 128 * 1024 * 1024) {
                let nested_loc = format!("{}!/{}", location, e.name);
                let sub = scan_jar_bytes(&nested_bytes, &nested_loc, root_parent, depth + 1);
                artifacts.extend(sub);
            }
        }
    }

    artifacts
}

pub fn parse_class_major(cls: &[u8]) -> Option<u16> {
    if cls.len() >= 8 && &cls[0..4] == b"\xCA\xFE\xBA\xBE" {
        let maj = u16::from_be_bytes([cls[6], cls[7]]);
        if (45..=80).contains(&maj) {
            return Some(maj);
        }
    }
    None
}

pub fn class_major_to_java_version(major: u16) -> String {
    match major {
        0 => String::new(),
        45..=48 => format!("1.{}", major - 44),
        49 => "5".to_string(),
        50 => "6".to_string(),
        51 => "7".to_string(),
        52 => "8".to_string(),
        m if m >= 53 => format!("{}", m - 44),
        _ => String::new(),
    }
}

/// Unwraps RFC-822 72-byte continuation lines (`\r\n <cont>`) in `META-INF/MANIFEST.MF`.
pub fn parse_manifest_mf(text: &str) -> BTreeMap<String, String> {
    let mut unwrapped: Vec<String> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(last) = unwrapped.last_mut() {
                last.push_str(cont);
                continue;
            }
        }
        unwrapped.push(line.to_string());
    }

    let mut map = BTreeMap::new();
    for line in unwrapped {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if !key.is_empty() && !val.is_empty() {
                map.entry(key).or_insert(val);
            }
        }
    }
    map
}

fn parse_java_properties(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=').or_else(|| line.split_once(':')) {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn infer_coord_from_manifest_or_filename(
    mf: &BTreeMap<String, String>,
    location: &str,
) -> Option<(String, String, String, String)> {
    let sym_name = mf
        .get("Bundle-SymbolicName")
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_string());
    let impl_title = mf.get("Implementation-Title").cloned();
    let vendor_id = mf.get("Implementation-Vendor-Id").cloned();
    let ver = mf
        .get("Implementation-Version")
        .or_else(|| mf.get("Bundle-Version"))
        .or_else(|| mf.get("Specification-Version"))
        .cloned();

    let fname = location
        .rsplit(['/', '\\', '!'])
        .next()
        .unwrap_or(location);
    let stem = fname
        .strip_suffix(".jar")
        .or_else(|| fname.strip_suffix(".war"))
        .or_else(|| fname.strip_suffix(".ear"))
        .unwrap_or(fname);
    let fn_split = split_jar_filename_version(stem);

    let final_ver = ver.or_else(|| fn_split.as_ref().map(|(_, v)| v.clone()))?;
    if final_ver.is_empty() {
        return None;
    }

    if let Some(sn) = sym_name.filter(|s| !s.is_empty()) {
        let art = fn_split
            .as_ref()
            .map(|(a, _)| a.clone())
            .unwrap_or_else(|| sn.rsplit('.').next().unwrap_or(&sn).to_string());
        let grp = vendor_id.unwrap_or_else(|| sn.clone());
        return Some((format!("{}:{}", grp, art), final_ver, grp, art));
    }

    if let Some((art, _)) = fn_split {
        let grp = vendor_id.unwrap_or_default();
        let coord = if grp.is_empty() {
            art.clone()
        } else {
            format!("{}:{}", grp, art)
        };
        return Some((coord, final_ver, grp, art));
    }

    if let Some(title) = impl_title.filter(|s| !s.is_empty()) {
        let clean = title.replace(' ', "-").to_ascii_lowercase();
        let grp = vendor_id.unwrap_or_default();
        let coord = if grp.is_empty() {
            clean.clone()
        } else {
            format!("{}:{}", grp, clean)
        };
        return Some((coord, final_ver, grp, clean));
    }

    None
}

fn split_jar_filename_version(stem: &str) -> Option<(String, String)> {
    let bytes = stem.as_bytes();
    for i in 1..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
            let name = &stem[..i];
            let ver = &stem[i + 1..];
            if !name.is_empty() && ver.contains('.') {
                return Some((name.to_string(), ver.to_string()));
            }
        }
    }
    None
}

/// Parses a Maven `pom.xml` on disk or inside a JAR, resolving `<parent>` & `<properties>` `${...}`!
pub fn parse_pom_xml_file(xml: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let mut out = Vec::new();
    let props = extract_pom_properties_map(xml);
    let (parent_g, _parent_a, parent_v) = extract_tag_triplet_in_block(xml, "parent");

    // Extract root coordinate
    if let Some((g, a, v, deps)) = parse_pom_xml_coord(xml) {
        let coord = format!("{}:{}", g, a);
        out.push(ExternalArtifact {
            artifact_id: format!("maven:{}@{}@{}", coord, v, location),
            ecosystem: "maven".to_string(),
            purl: format!("pkg:maven/{}/{}@{}", g, a, v),
            name: coord,
            version: v,
            source_kind: "maven-pom-xml".to_string(),
            location: location.to_string(),
            parent_binary: String::new(),
            compiler_or_runtime: props
                .get("java.version")
                .or_else(|| props.get("maven.compiler.target"))
                .cloned()
                .unwrap_or_else(|| "maven".to_string()),
            sha256: sha256.to_string(),
            dependencies: deps,
            metadata: BTreeMap::new(),
        });
    }

    // Extract explicit versioned `<dependency>` entries
    for dep_block in extract_xml_blocks(xml, "dependency") {
        let dg = resolve_pom_var(
            &extract_first_tag(dep_block, "groupId").unwrap_or_default(),
            &props,
            &parent_g,
            &parent_v,
        );
        let da = extract_first_tag(dep_block, "artifactId").unwrap_or_default();
        let dv = resolve_pom_var(
            &extract_first_tag(dep_block, "version").unwrap_or_default(),
            &props,
            &parent_g,
            &parent_v,
        );
        if !dg.is_empty() && !da.is_empty() && !dv.is_empty() && !dv.contains("${") {
            let coord = format!("{}:{}", dg, da);
            out.push(ExternalArtifact {
                artifact_id: format!("maven:{}@{}@{}", coord, dv, location),
                ecosystem: "maven".to_string(),
                purl: format!("pkg:maven/{}/{}@{}", dg, da, dv),
                name: coord,
                version: dv,
                source_kind: "maven-pom-dependency".to_string(),
                location: location.to_string(),
                parent_binary: String::new(),
                compiler_or_runtime: "maven".to_string(),
                sha256: sha256.to_string(),
                dependencies: Vec::new(),
                metadata: BTreeMap::new(),
            });
        }
    }
    out
}

fn parse_pom_xml_coord(xml: &str) -> Option<(String, String, String, Vec<String>)> {
    let props = extract_pom_properties_map(xml);
    let (parent_g, _, parent_v) = extract_tag_triplet_in_block(xml, "parent");

    // Strip `<parent>`, `<dependencies>`, `<build>`, `<profiles>` to read top-level tags cleanly
    let stripped = strip_xml_blocks(xml, &["parent", "dependencies", "dependencyManagement", "build", "profiles"]);
    let raw_g = extract_first_tag(&stripped, "groupId").unwrap_or_else(|| parent_g.clone());
    let raw_a = extract_first_tag(&stripped, "artifactId")?;
    let raw_v = extract_first_tag(&stripped, "version").unwrap_or_else(|| parent_v.clone());

    let g = resolve_pom_var(&raw_g, &props, &parent_g, &parent_v);
    let v = resolve_pom_var(&raw_v, &props, &parent_g, &parent_v);
    if g.is_empty() || raw_a.is_empty() || v.is_empty() || v.contains("${") {
        return None;
    }
    let deps = extract_pom_dependencies(xml);
    Some((g, raw_a, v, deps))
}

fn extract_pom_dependencies(xml: &str) -> Vec<String> {
    let props = extract_pom_properties_map(xml);
    let (parent_g, _, parent_v) = extract_tag_triplet_in_block(xml, "parent");
    let mut deps = Vec::new();
    for b in extract_xml_blocks(xml, "dependency") {
        let g = resolve_pom_var(
            &extract_first_tag(b, "groupId").unwrap_or_default(),
            &props,
            &parent_g,
            &parent_v,
        );
        let a = extract_first_tag(b, "artifactId").unwrap_or_default();
        let v = resolve_pom_var(
            &extract_first_tag(b, "version").unwrap_or_default(),
            &props,
            &parent_g,
            &parent_v,
        );
        if !g.is_empty() && !a.is_empty() {
            if v.is_empty() || v.contains("${") {
                deps.push(format!("{}:{}", g, a));
            } else {
                deps.push(format!("{}:{}@{}", g, a, v));
            }
        }
    }
    deps
}

fn resolve_pom_var(
    val: &str,
    props: &BTreeMap<String, String>,
    parent_g: &str,
    parent_v: &str,
) -> String {
    let trimmed = val.trim();
    if let Some(inner) = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        match inner {
            "project.version" | "project.parent.version" | "pom.version" => parent_v.to_string(),
            "project.groupId" | "project.parent.groupId" => parent_g.to_string(),
            other => props.get(other).cloned().unwrap_or_else(|| trimmed.to_string()),
        }
    } else {
        trimmed.to_string()
    }
}

fn extract_pom_properties_map(xml: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for block in extract_xml_blocks(xml, "properties") {
        let mut rest = block;
        while let Some(open_idx) = rest.find('<') {
            let after_open = &rest[open_idx + 1..];
            if after_open.starts_with('/') || after_open.starts_with('!') || after_open.starts_with('?') {
                rest = &after_open[1..];
                continue;
            }
            let Some(gt_idx) = after_open.find('>') else {
                break;
            };
            let tag = after_open[..gt_idx].split_whitespace().next().unwrap_or("").trim();
            if tag.is_empty() || tag.ends_with('/') {
                rest = &after_open[gt_idx + 1..];
                continue;
            }
            let close_pat = format!("</{}>", tag);
            let body_start = &after_open[gt_idx + 1..];
            if let Some(close_idx) = body_start.find(&close_pat) {
                map.insert(tag.to_string(), body_start[..close_idx].trim().to_string());
                rest = &body_start[close_idx + close_pat.len()..];
            } else {
                break;
            }
        }
    }
    map
}

fn extract_tag_triplet_in_block(xml: &str, tag: &str) -> (String, String, String) {
    if let Some(b) = extract_xml_blocks(xml, tag).into_iter().next() {
        (
            extract_first_tag(b, "groupId").unwrap_or_default(),
            extract_first_tag(b, "artifactId").unwrap_or_default(),
            extract_first_tag(b, "version").unwrap_or_default(),
        )
    } else {
        (String::new(), String::new(), String::new())
    }
}

fn extract_first_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

fn extract_xml_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{}", tag);
    let close = format!("</{}>", tag);
    let mut blocks = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let after = &rest[s + open.len()..];
        let Some(first_ch) = after.chars().next() else {
            break;
        };
        if first_ch != '>' && !first_ch.is_whitespace() {
            rest = after;
            continue;
        }
        let Some(gt) = after.find('>') else {
            break;
        };
        let body = &after[gt + 1..];
        let Some(e) = body.find(&close) else {
            break;
        };
        blocks.push(&body[..e]);
        rest = &body[e + close.len()..];
    }
    blocks
}

fn strip_xml_blocks(xml: &str, tags: &[&str]) -> String {
    let mut cur = xml.to_string();
    for tag in tags {
        let open = format!("<{}>", tag);
        let close = format!("</{}>", tag);
        while let Some(s) = cur.find(&open) {
            if let Some(rel_e) = cur[s..].find(&close) {
                let end = s + rel_e + close.len();
                cur.replace_range(s..end, "");
            } else {
                break;
            }
        }
    }
    cur
}

// ============================================================================
// Pure-Rust ZIP / JAR Builder & In-Place Repacker (for `rhel-agent-exec` & Tests)
// ============================================================================

/// Builds a valid ZIP/JAR archive from `(entry_name, uncompressed_bytes, use_deflate)` tuples.
pub fn build_zip_archive(items: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for &(name, payload, deflate) in items {
        let lh_off = out.len() as u32;
        let crc = crc32_zip(payload);
        let (method, comp_bytes): (u16, Vec<u8>) = if deflate && !payload.is_empty() {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            let _ = enc.write_all(payload);
            (8, enc.finish().unwrap_or_else(|_| payload.to_vec()))
        } else {
            (0, payload.to_vec())
        };
        let name_bytes = name.as_bytes();

        // Local file header (`PK\x03\x04`)
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mtime
        out.extend_from_slice(&0u16.to_le_bytes()); // mdate
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(comp_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&comp_bytes);

        // Central directory header (`PK\x01\x02`)
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // mtime
        cd.extend_from_slice(&0u16.to_le_bytes()); // mdate
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(comp_bytes.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attr
        cd.extend_from_slice(&lh_off.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_off = out.len() as u32;
    let cd_sz = cd.len() as u32;
    let cnt = items.len() as u16;
    out.extend_from_slice(&cd);

    // End of central directory (`PK\x05\x06`)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&cnt.to_le_bytes());
    out.extend_from_slice(&cnt.to_le_bytes());
    out.extend_from_slice(&cd_sz.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Repacks an existing JAR/WAR archive while removing matching class/entry paths
/// (e.g., `org/apache/logging/log4j/core/lookup/JndiLookup.class`, including inside nested `BOOT-INF/lib/*.jar`!)
/// or replacing a nested JAR entry (`replacements`: `(entry_suffix_or_prefix, new_entry_name, new_bytes)`).
pub fn patch_jar_archive_bytes(
    raw: &[u8],
    strip_entry_names: &[&str],
    nested_replacements: &[(&str, String, Vec<u8>)],
) -> Result<(Vec<u8>, usize), String> {
    let entries = parse_zip_entries(raw).ok_or_else(|| "not a valid ZIP/JAR archive".to_string())?;
    let mut rebuilt: Vec<(String, Vec<u8>, bool)> = Vec::with_capacity(entries.len());
    let mut changes = 0usize;

    for e in &entries {
        if strip_entry_names.iter().any(|s| e.name == *s) {
            changes += 1;
            continue;
        }
        let Some(mut data) = read_zip_entry_bytes(raw, e, 256 * 1024 * 1024) else {
            return Err(format!("unsupported compression method {} on {}", e.method, e.name));
        };

        // Check if a nested `.jar` entry matches `nested_replacements`
        let mut replaced_entry_name: Option<String> = None;
        for (match_prefix, new_name, new_payload) in nested_replacements {
            if e.name == *match_prefix || e.name.contains(match_prefix) {
                data = new_payload.clone();
                replaced_entry_name = Some(new_name.clone());
                changes += 1;
                break;
            }
        }

        if let Some(new_n) = replaced_entry_name {
            // Spring Boot requires nested `BOOT-INF/lib/*.jar` to be STORED (method 0, uncompressed)!
            let deflate = !new_n.ends_with(".jar");
            rebuilt.push((new_n, data, deflate));
            continue;
        }

        // Recursively strip vulnerable classes inside nested `BOOT-INF/lib/*.jar` or `WEB-INF/lib/*.jar`!
        let lower = e.name.to_ascii_lowercase();
        if !strip_entry_names.is_empty() && (lower.ends_with(".jar") || lower.ends_with(".war")) {
            if let Ok((patched_nested, sub_changes)) =
                patch_jar_archive_bytes(&data, strip_entry_names, &[])
            {
                if sub_changes > 0 {
                    changes += sub_changes;
                    rebuilt.push((e.name.clone(), patched_nested, e.method == 8));
                    continue;
                }
            }
        }

        rebuilt.push((e.name.clone(), data, e.method == 8));
    }

    let refs: Vec<(&str, &[u8], bool)> = rebuilt
        .iter()
        .map(|(n, b, d)| (n.as_str(), b.as_slice(), *d))
        .collect();
    let zip_bytes = build_zip_archive(&refs);
    if raw.starts_with(b"#!") {
        if let Some(pk_off) = raw.windows(4).position(|w| w == b"PK\x03\x04") {
            if pk_off > 0 {
                let mut combined = Vec::with_capacity(pk_off + zip_bytes.len());
                combined.extend_from_slice(&raw[..pk_off]);
                combined.extend_from_slice(&zip_bytes);
                return Ok((combined, changes));
            }
        }
    }
    Ok((zip_bytes, changes))
}

fn crc32_zip(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nested_spring_boot_jar_pom_interpolation_and_repack() {
        let cls17 = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 61, 0x00, 0x01];
        let spring_pom = br#"<project>
            <parent>
                <groupId>org.springframework</groupId>
                <artifactId>spring-framework-bom</artifactId>
                <version>5.3.17</version>
            </parent>
            <artifactId>spring-beans</artifactId>
            <version>${project.parent.version}</version>
        </project>"#;
        let nested_spring = build_zip_archive(&[
            (
                "META-INF/maven/org.springframework/spring-beans/pom.xml",
                spring_pom,
                true,
            ),
            ("org/springframework/beans/BeanUtils.class", &cls17, true),
        ]);

        let manifest = concat!(
            "Manifest-Version: 1.0\r\n",
            "Implementation-Title: order-service\r\n",
            "Implementation-Version: 2.4.0\r\n",
            "Implementation-Vendor-Id: io.acme\r\n",
            "Spring-Boot-Version: 2.6.3\r\n\r\n"
        );
        let outer = build_zip_archive(&[
            ("META-INF/MANIFEST.MF", manifest.as_bytes(), true),
            ("BOOT-INF/classes/io/acme/Main.class", &cls17, true),
            ("BOOT-INF/lib/spring-beans-5.3.17.jar", &nested_spring, false),
        ]);

        let arts = scan_jar_bytes(&outer, "/opt/order.jar", "/opt/order.jar", 0);
        let root_art = arts
            .iter()
            .find(|a| a.name == "io.acme:order-service")
            .expect("outer jar");
        assert_eq!(root_art.compiler_or_runtime, "jdk-17");
        assert!(arts
            .iter()
            .any(|a| a.name == "org.springframework:spring-beans" && a.version == "5.3.17"));

        // Replace nested `spring-beans-5.3.17.jar` with `spring-beans-5.3.34.jar`
        let fixed_pom = br#"groupId=org.springframework
artifactId=spring-beans
version=5.3.34
"#;
        let fixed_nested = build_zip_archive(&[(
            "META-INF/maven/org.springframework/spring-beans/pom.properties",
            fixed_pom,
            true,
        )]);
        let (repacked, changes) = patch_jar_archive_bytes(
            &outer,
            &[],
            &[(
                "spring-beans-5.3.17.jar",
                "BOOT-INF/lib/spring-beans-5.3.34.jar".to_string(),
                fixed_nested,
            )],
        )
        .expect("repack nested jar");
        assert_eq!(changes, 1);

        let post_arts = scan_jar_bytes(&repacked, "/opt/order.jar", "/opt/order.jar", 0);
        assert!(post_arts
            .iter()
            .any(|a| a.name == "org.springframework:spring-beans" && a.version == "5.3.34"));
    }
}
