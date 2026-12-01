//! RHEL 8/9/10+ & UBI repodata (`repomd.xml`, `primary.xml.gz`, `modules.yaml.gz`)
//! streaming ingestion and pre-resolved dependency edge computation.

use anyhow::{anyhow, Context, Result};
use flate2::read::GzDecoder;
use quick_xml::events::Event;
use quick_xml::Reader;
use rhel_core::repodata_text::element;
use rhel_secdb_core::rpmver::{check_evr_match, normalize_evr, parse_nevra};
use rusqlite::{params, Connection};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

/// Build official Red Hat UBI public repository `(repo_id, base_url)` list for a given
/// RHEL major version (e.g., 8, 9, 10) and architecture (e.g., `x86_64`, `aarch64`).
pub fn default_ubi_repos(major: u8, arch: &str) -> Vec<(String, String)> {
    vec![
        (
            format!("ubi-{major}-baseos-rpms"),
            format!("https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi{major}/{major}/{arch}/baseos/os"),
        ),
        (
            format!("ubi-{major}-appstream-rpms"),
            format!("https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi{major}/{major}/{arch}/appstream/os"),
        ),
        (
            format!("ubi-{major}-codeready-builder-rpms"),
            format!("https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi{major}/{major}/{arch}/codeready-builder/os"),
        ),
    ]
}

#[derive(Debug, Default)]
pub struct RepodataStats {
    pub packages: usize,
    pub capabilities: usize,
    pub provides: usize,
    pub requires: usize,
    pub module_mappings: usize,
    pub dependency_edges: usize,
}

#[derive(Debug, Default)]
struct RepomdLocations {
    primary: Option<String>,
    modules: Option<String>,
}

/// Fetch `repomd.xml` from a repo base URL and ingest its `modules` (if present;
/// optional since RHEL 10 removed modularity) + `primary` metadata.
pub fn ingest_remote_repo(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    repo_id: &str,
    base_url: &str,
) -> Result<RepodataStats> {
    let base = base_url.trim_end_matches('/');
    let repomd_url = format!("{base}/repodata/repomd.xml");

    let repomd_bytes = client
        .get(&repomd_url)
        .send()
        .with_context(|| format!("failed to fetch {repomd_url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error fetching {repomd_url}"))?
        .bytes()?;

    let locs = parse_repomd(&repomd_bytes)?;
    let mut module_map: HashMap<String, String> = HashMap::new();

    if let Some(mod_href) = &locs.modules {
        let mod_url = format!("{base}/{mod_href}");
        let resp = client
            .get(&mod_url)
            .send()
            .with_context(|| format!("failed to fetch {mod_url}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error fetching {mod_url}"))?;
        let reader = open_compressed_reader(mod_href, resp)?;
        module_map = parse_modules_yaml(reader)?;
    }

    let primary_href = locs
        .primary
        .ok_or_else(|| anyhow!("repomd.xml at {repomd_url} missing primary data entry"))?;
    let primary_url = format!("{base}/{primary_href}");
    let resp = client
        .get(&primary_url)
        .send()
        .with_context(|| format!("failed to fetch {primary_url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error fetching {primary_url}"))?;
    let reader = open_compressed_reader(&primary_href, resp)?;

    let mut stats = ingest_primary_xml(conn, reader, repo_id, &module_map)?;
    stats.module_mappings = module_map.len();
    Ok(stats)
}

/// Ingest repodata from a local directory containing `*-primary.xml*` and optional `*-modules.yaml*`.
pub fn ingest_local_repodata_dir(conn: &mut Connection, dir: &Path) -> Result<RepodataStats> {
    let mut total = RepodataStats::default();
    let mut primary_files = Vec::new();
    let mut module_files = Vec::new();

    collect_repodata_files(dir, &mut primary_files, &mut module_files)?;

    let mut module_map: HashMap<String, String> = HashMap::new();
    for mpath in &module_files {
        let f = File::open(mpath)?;
        let reader = open_compressed_reader(&mpath.to_string_lossy(), BufReader::new(f))?;
        let m = parse_modules_yaml(reader)?;
        module_map.extend(m);
    }
    total.module_mappings = module_map.len();

    for ppath in &primary_files {
        let repo_id = infer_repo_id(dir, ppath);
        let f = File::open(ppath)?;
        let reader = open_compressed_reader(&ppath.to_string_lossy(), BufReader::new(f))?;
        let s = ingest_primary_xml(conn, reader, &repo_id, &module_map)?;
        total.packages += s.packages;
        total.capabilities += s.capabilities;
        total.provides += s.provides;
        total.requires += s.requires;
    }

    Ok(total)
}

fn collect_repodata_files(
    dir: &Path,
    primaries: &mut Vec<std::path::PathBuf>,
    modules: &mut Vec<std::path::PathBuf>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_repodata_files(&path, primaries, modules)?;
        } else if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            if name.contains("primary.xml") {
                primaries.push(path);
            } else if name.contains("modules.yaml") {
                modules.push(path);
            }
        }
    }
    Ok(())
}

fn infer_repo_id(root: &Path, file_path: &Path) -> String {
    if let Ok(rel) = file_path.strip_prefix(root) {
        for comp in rel.components() {
            let s = comp.as_os_str().to_string_lossy();
            if s != "repodata" && !s.contains("primary.xml") {
                return s.to_string();
            }
        }
    }
    "local-rhel-rpms".to_string()
}

fn open_compressed_reader<R: Read + 'static>(name: &str, reader: R) -> Result<Box<dyn Read>> {
    if name.ends_with(".gz") {
        Ok(Box::new(GzDecoder::new(reader)))
    } else if name.ends_with(".zst") {
        let dec = zstd::stream::Decoder::new(reader)?;
        Ok(Box::new(dec))
    } else {
        Ok(Box::new(reader))
    }
}

fn parse_repomd(bytes: &[u8]) -> Result<RepomdLocations> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut locs = RepomdLocations::default();
    let mut current_type: Option<String> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                if e.local_name().as_ref() == b"data" {
                    current_type = get_attr(e, b"type");
                }
            }
            Ok(Event::Empty(ref e)) => {
                if e.local_name().as_ref() == b"location" {
                    if let (Some(dt), Some(href)) = (&current_type, get_attr(e, b"href")) {
                        if dt == "primary" {
                            locs.primary = Some(href);
                        } else if dt == "modules" {
                            locs.modules = Some(href);
                        }
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                if e.local_name().as_ref() == b"data" {
                    current_type = None;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow!("repomd.xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(locs)
}

#[derive(Debug, Deserialize)]
struct ModuleData {
    #[serde(default)]
    name: String,
    #[serde(default)]
    stream: serde_json::Value,
    #[serde(default)]
    artifacts: Option<ModuleArtifacts>,
}

#[derive(Debug, Deserialize)]
struct ModuleArtifacts {
    #[serde(default)]
    rpms: Vec<String>,
}

/// Read all modulemd mappings. Ignore empty or unrelated documents. Malformed YAML
/// or malformed modulemd aborts this repository before primary ingestion: an
/// incomplete map would silently make modular RPMs appear non-modular.
pub fn parse_modules_yaml<R: Read>(mut reader: R) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    // Untyped fields such as the EL8 context ID "200e0407" may look like
    // overflowing floats while serde buffers the tagged document.
    let options = serde_saphyr::options! {
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::AsString
    };
    for (index, parsed) in
        serde_saphyr::read_with_options::<_, serde_json::Value>(&mut reader, options).enumerate()
    {
        let context = || format!("modules.yaml document {}", index + 1);
        let mut document = parsed.with_context(context)?;
        if document.get("document").and_then(|v| v.as_str()) != Some("modulemd") {
            continue;
        }
        let value = document.get_mut("data").with_context(context)?;
        let data: ModuleData = serde_json::from_value(value.take()).with_context(context)?;
        let stream_str = match &data.stream {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => b.to_string(),
            _ => String::new(),
        };
        if data.name.is_empty() || stream_str.is_empty() {
            return Err(anyhow!(
                "{}: module name and stream are required",
                context()
            ));
        }
        let ms = format!("{}:{}", data.name, stream_str);
        if let Some(artifacts) = data.artifacts {
            for rpm_str in artifacts.rpms {
                if let Some(nevra) = parse_nevra(&rpm_str) {
                    map.insert(nevra.canonical(), ms.clone());
                }
                map.entry(rpm_str).or_insert_with(|| ms.clone());
            }
        }
    }
    Ok(map)
}

#[derive(Debug, Default)]
struct ParsedCap {
    name: String,
    flag: Option<String>,
    evr: String,
}

#[derive(Debug, Default)]
struct ParsedPkg {
    name: String,
    arch: String,
    epoch: String,
    version: String,
    release: String,
    srpm_name: String,
    provides: Vec<ParsedCap>,
    requires: Vec<ParsedCap>,
}

/// Stream-parse a `primary.xml` reader and bulk-insert packages, capabilities, provides, and requires.
pub fn ingest_primary_xml<R: Read>(
    conn: &mut Connection,
    reader: R,
    repo_id: &str,
    module_map: &HashMap<String, String>,
) -> Result<RepodataStats> {
    let mut xml = Reader::from_reader(BufReader::with_capacity(256 * 1024, reader));
    xml.config_mut().trim_text(true);

    let mut buf = Vec::with_capacity(8192);
    let mut stats = RepodataStats::default();

    let mut cap_cache: HashMap<(String, String, String), i64> = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT cap_id, name, COALESCE(flag, ''), evr FROM capabilities")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (id, name, flag, evr) = row?;
            cap_cache.insert((name, flag, evr), id);
        }
    }

    let tx = conn.transaction()?;
    {
        let mut pkg_stmt = tx.prepare_cached(
            "INSERT INTO packages (nevra, name, epoch, version, release, arch, srpm_name, repo_id, module_stream)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(nevra) DO UPDATE SET
               repo_id = CASE WHEN excluded.repo_id != '' THEN excluded.repo_id ELSE packages.repo_id END,
               module_stream = CASE WHEN excluded.module_stream != '' THEN excluded.module_stream ELSE packages.module_stream END
             RETURNING pkg_id",
        )?;
        let mut cap_stmt =
            tx.prepare_cached("INSERT INTO capabilities (name, flag, evr) VALUES (?1, ?2, ?3)")?;
        let mut prov_stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO pkg_provides (pkg_id, cap_id) VALUES (?1, ?2)",
        )?;
        let mut req_stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO pkg_requires (pkg_id, cap_id) VALUES (?1, ?2)",
        )?;

        let mut in_package = false;
        let mut in_provides = false;
        let mut in_requires = false;
        let mut cur = ParsedPkg::default();

        loop {
            match xml.read_event_into(&mut buf) {
                Ok(Event::Start(ref e)) => {
                    let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                    match local.as_str() {
                        "package" => {
                            if get_attr(e, b"type").as_deref() == Some("rpm") {
                                in_package = true;
                                cur = ParsedPkg::default();
                            }
                        }
                        "provides" if in_package => in_provides = true,
                        "requires" if in_package => in_requires = true,
                        "version" if in_package => {
                            cur.epoch = rhel_secdb_core::rpmver::parse_epoch(
                                get_attr(e, b"epoch").as_deref(),
                            )?
                            .to_string();
                            cur.version = get_attr(e, b"ver").unwrap_or_default();
                            cur.release = get_attr(e, b"rel").unwrap_or_default();
                        }
                        "entry" if in_package && (in_provides || in_requires) => {
                            if let Some(cap) = parse_rpm_entry(e) {
                                if in_provides {
                                    cur.provides.push(cap);
                                } else if in_requires {
                                    cur.requires.push(cap);
                                }
                            }
                        }
                        "name" if in_package => cur.name = element(&mut xml, e.name())?,
                        "arch" if in_package => cur.arch = element(&mut xml, e.name())?,
                        "sourcerpm" if in_package => {
                            let srpm = element(&mut xml, e.name())?;
                            cur.srpm_name = parse_nevra(&srpm).map(|n| n.name).unwrap_or(srpm);
                        }
                        _ => {}
                    }
                }
                Ok(Event::Empty(ref e)) => {
                    if !in_package {
                        buf.clear();
                        continue;
                    }
                    let local = e.local_name();
                    match local.as_ref() {
                        b"version" => {
                            cur.epoch = rhel_secdb_core::rpmver::parse_epoch(
                                get_attr(e, b"epoch").as_deref(),
                            )?
                            .to_string();
                            cur.version = get_attr(e, b"ver").unwrap_or_default();
                            cur.release = get_attr(e, b"rel").unwrap_or_default();
                        }
                        b"entry" if in_provides || in_requires => {
                            if let Some(cap) = parse_rpm_entry(e) {
                                if in_provides {
                                    cur.provides.push(cap);
                                } else if in_requires {
                                    cur.requires.push(cap);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Event::End(ref e)) => {
                    let local = e.local_name();
                    match local.as_ref() {
                        b"provides" => in_provides = false,
                        b"requires" => in_requires = false,
                        b"package" if in_package => {
                            in_package = false;
                            if !cur.name.is_empty() && !cur.version.is_empty() {
                                let epoch = if cur.epoch.is_empty() {
                                    "0"
                                } else {
                                    cur.epoch.as_str()
                                };
                                let nevra = format!(
                                    "{}-{}:{}-{}.{}",
                                    cur.name, epoch, cur.version, cur.release, cur.arch
                                );
                                let module_stream =
                                    module_map.get(&nevra).cloned().unwrap_or_default();

                                let pkg_id: i64 = pkg_stmt.query_row(
                                    params![
                                        nevra,
                                        cur.name,
                                        epoch,
                                        cur.version,
                                        cur.release,
                                        cur.arch,
                                        cur.srpm_name,
                                        repo_id,
                                        module_stream,
                                    ],
                                    |r| r.get(0),
                                )?;
                                stats.packages += 1;

                                for cap in &cur.provides {
                                    let key = (
                                        cap.name.clone(),
                                        cap.flag.clone().unwrap_or_default(),
                                        cap.evr.clone(),
                                    );
                                    let cap_id = if let Some(&id) = cap_cache.get(&key) {
                                        id
                                    } else {
                                        cap_stmt.execute(params![
                                            cap.name,
                                            cap.flag.as_deref(),
                                            cap.evr
                                        ])?;
                                        let id = tx.last_insert_rowid();
                                        cap_cache.insert(key, id);
                                        stats.capabilities += 1;
                                        id
                                    };
                                    stats.provides += prov_stmt.execute(params![pkg_id, cap_id])?;
                                }

                                for cap in &cur.requires {
                                    let key = (
                                        cap.name.clone(),
                                        cap.flag.clone().unwrap_or_default(),
                                        cap.evr.clone(),
                                    );
                                    let cap_id = if let Some(&id) = cap_cache.get(&key) {
                                        id
                                    } else {
                                        cap_stmt.execute(params![
                                            cap.name,
                                            cap.flag.as_deref(),
                                            cap.evr
                                        ])?;
                                        let id = tx.last_insert_rowid();
                                        cap_cache.insert(key, id);
                                        stats.capabilities += 1;
                                        id
                                    };
                                    stats.requires += req_stmt.execute(params![pkg_id, cap_id])?;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Event::Eof) => break,
                Err(e) => return Err(anyhow!("primary.xml parse error: {e}")),
                _ => {}
            }
            buf.clear();
        }
    }
    tx.commit()?;
    Ok(stats)
}

fn parse_rpm_entry(e: &quick_xml::events::BytesStart<'_>) -> Option<ParsedCap> {
    let name = get_attr(e, b"name")?;
    if name.is_empty() || name.starts_with("rpmlib(") {
        return None;
    }
    let flag = get_attr(e, b"flags").filter(|f| !f.is_empty());
    let epoch = get_attr(e, b"epoch").unwrap_or_else(|| "0".to_string());
    let ver = get_attr(e, b"ver").unwrap_or_default();
    let rel = get_attr(e, b"rel").unwrap_or_default();
    let evr = if ver.is_empty() {
        String::new()
    } else {
        normalize_evr(&epoch, &ver, &rel)
    };
    Some(ParsedCap { name, flag, evr })
}

fn get_attr(e: &quick_xml::events::BytesStart<'_>, key: &[u8]) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.local_name().as_ref() == key {
            if let Ok(val) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                return Some(val.into_owned());
            }
        }
    }
    None
}

#[derive(Debug)]
struct PkgMeta {
    arch: String,
    module_stream: String,
    os_major: Option<u8>,
}

#[derive(Debug)]
struct ProviderEntry {
    pkg_id: i64,
    evr: String,
    arch: String,
    module_stream: String,
    os_major: Option<u8>,
}

fn infer_os_major(repo_id: &str, release: &str) -> Option<u8> {
    for token in [repo_id, release] {
        for marker in ["el", "ubi-", "rhel-"] {
            if let Some(pos) = token.find(marker) {
                let digits: String = token[pos + marker.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(v) = digits.parse::<u8>() {
                    if (7..=20).contains(&v) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// Pre-resolve `pkg_requires` against `pkg_provides` into `pkg_dependencies`,
/// enforcing architecture, module stream, RPM version, and RHEL major version isolation.
pub fn resolve_dependencies(conn: &mut Connection) -> Result<usize> {
    let mut pkg_meta: HashMap<i64, PkgMeta> = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT pkg_id, arch, module_stream, repo_id, release FROM packages")?;
        let rows = stmt.query_map([], |r| {
            let id: i64 = r.get(0)?;
            let arch: String = r.get(1)?;
            let module_stream: String = r.get(2)?;
            let repo_id: String = r.get(3)?;
            let release: String = r.get(4)?;
            let os_major = infer_os_major(&repo_id, &release);
            Ok((
                id,
                PkgMeta {
                    arch,
                    module_stream,
                    os_major,
                },
            ))
        })?;
        for row in rows {
            let (id, meta) = row?;
            pkg_meta.insert(id, meta);
        }
    }

    let mut providers: HashMap<String, Vec<ProviderEntry>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT pp.pkg_id, c.name, c.evr
             FROM pkg_provides pp
             JOIN capabilities c ON c.cap_id = pp.cap_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (pkg_id, cap_name, evr) = row?;
            if let Some(meta) = pkg_meta.get(&pkg_id) {
                providers.entry(cap_name).or_default().push(ProviderEntry {
                    pkg_id,
                    evr,
                    arch: meta.arch.clone(),
                    module_stream: meta.module_stream.clone(),
                    os_major: meta.os_major,
                });
            }
        }
    }

    let mut edges: Vec<(i64, i64, String)> = Vec::new();
    let mut seen: HashSet<(i64, i64, String)> = HashSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT pr.pkg_id, c.name, c.flag, c.evr
             FROM pkg_requires pr
             JOIN capabilities c ON c.cap_id = pr.cap_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;

        for row in rows {
            let (src_pkg_id, cap_name, req_flag, req_evr) = row?;
            let src_meta = match pkg_meta.get(&src_pkg_id) {
                Some(m) => m,
                None => continue,
            };
            let cand_list = match providers.get(&cap_name) {
                Some(v) => v,
                None => continue,
            };

            for prov in cand_list {
                if prov.pkg_id == src_pkg_id {
                    continue;
                }
                if !os_major_compatible(src_meta.os_major, prov.os_major) {
                    continue;
                }
                if !arch_compatible(&src_meta.arch, &prov.arch) {
                    continue;
                }
                if !module_compatible(&src_meta.module_stream, &prov.module_stream) {
                    continue;
                }
                if !check_evr_match(&prov.evr, req_flag.as_deref(), &req_evr) {
                    continue;
                }
                let key = (src_pkg_id, prov.pkg_id, cap_name.clone());
                if seen.insert(key.clone()) {
                    edges.push(key);
                }
            }
        }
    }

    let tx = conn.transaction()?;
    tx.execute("DELETE FROM pkg_dependencies", [])?;
    {
        let mut ins = tx.prepare_cached(
            "INSERT OR IGNORE INTO pkg_dependencies (src_pkg_id, dst_pkg_id, via_cap_name)
             VALUES (?1, ?2, ?3)",
        )?;
        for (src, dst, cap) in &edges {
            ins.execute(params![src, dst, cap])?;
        }
    }
    tx.commit()?;
    Ok(edges.len())
}

fn os_major_compatible(a: Option<u8>, b: Option<u8>) -> bool {
    match (a, b) {
        (Some(va), Some(vb)) => va == vb,
        _ => true,
    }
}

fn arch_compatible(src_arch: &str, dst_arch: &str) -> bool {
    src_arch == dst_arch || src_arch == "noarch" || dst_arch == "noarch"
}

fn module_compatible(src_mod: &str, dst_mod: &str) -> bool {
    src_mod.is_empty() || dst_mod.is_empty() || src_mod == dst_mod
}

#[test]
fn mixed_appstream_documents_keep_module_artifacts() -> Result<()> {
    // Relevant fields from UBI 8 AppStream maven and EL9 AppStream mariadb.
    let stream = r#"---
document: modulemd
version: 2
data:
  name: maven
  stream: "3.5"
  context: 200e0407
  artifacts:
    rpms: [aopalliance-0:1.0-17.module+el8+2452+b359bfcd.noarch]
---
---
document: modulemd-defaults
version: 1
data:
  module: mariadb
  profiles:
    10.11: [server]
---
metadata: auxiliary
---
[unrelated, sequence]
---
document: modulemd-translations
data: {name: [unexpected, shape]}
---
document: modulemd
version: 2
data:
  name: mariadb
  stream: "10.11"
  artifacts:
    rpms: [galera-0:26.4.27-1.module+el9.8.0+40232+a354f53a.src]
"#;
    let map = parse_modules_yaml(stream.as_bytes())?;
    assert_eq!(map.len(), 2);
    assert!(map.values().any(|m| m == "maven:3.5"));
    assert!(map.values().any(|m| m == "mariadb:10.11"));
    assert!(parse_modules_yaml(b"document: modulemd\ndata: [".as_slice()).is_err());
    Ok(())
}

#[test]
fn real_ubi_appstream_mappings_and_invalid_tail() -> Result<()> {
    for (archive, documents, mappings, digest, rpm, stream) in [
        (
            include_bytes!("../tests/fixtures/ubi8-modules.yaml.gz").as_slice(),
            63,
            3114,
            "bd58ed9456ae0a09458e9f22f0c12ba1ad5059c0d1c47782f1683cbd8b4f535f",
            "aopalliance-0:1.0-17.module+el8+2452+b359bfcd.noarch",
            "maven:3.5",
        ),
        (
            include_bytes!("../tests/fixtures/ubi9-modules.yaml.gz").as_slice(),
            17,
            653,
            "fe8bd2c4d65b7ee3be7b88a5f2732395e629583edd36f8e1cc59123f7613bbee",
            "nodejs-1:18.20.8-1.module+el9.6.0+23094+56b98c98.src",
            "nodejs:18",
        ),
    ] {
        let mut yaml = String::new();
        GzDecoder::new(archive).read_to_string(&mut yaml)?;
        assert_eq!(
            yaml.lines()
                .filter(|line| *line == "document: modulemd")
                .count(),
            documents
        );
        let map = parse_modules_yaml(yaml.as_bytes())?;
        assert_eq!(map.len(), mappings);
        // Digest of every (RPM, stream) pair independently extracted with PyYAML.
        let sorted: std::collections::BTreeMap<_, _> = map.iter().collect();
        let rows: String = sorted
            .iter()
            .map(|(rpm, stream)| format!("{rpm}\t{stream}\n"))
            .collect();
        assert_eq!(rhel_core::sha256::sha256_hex(rows.as_bytes()), digest);
        assert_eq!(map.get(rpm).map(String::as_str), Some(stream));
        for invalid in ["data: [", "data: {artifacts: {rpms: 123}}", "data: {}"] {
            let broken = format!("{yaml}\n---\ndocument: modulemd\n{invalid}\n");
            let err = parse_modules_yaml(broken.as_bytes()).unwrap_err();
            assert!(err.to_string().contains("modules.yaml document"), "{err}");
        }
    }
    Ok(())
}
