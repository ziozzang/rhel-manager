use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use rhel_core::json::{obj, str_array, JsonValue};
use rhel_core::model::{BundlePackageItem, BundlePlan, HostScan, InstalledPackage, RepoPackage};
use rhel_core::rpmver::compare_evr;
use rhel_core::sha256::sha256_hex;

pub struct RepoIndex {
    pub root_dir: String,
    pub repos: Vec<String>,
    pub packages: Vec<RepoPackage>,
    pub by_name: HashMap<String, Vec<RepoPackage>>,
    pub providers: HashMap<String, Vec<RepoPackage>>,
}

impl RepoIndex {
    pub fn empty(root_dir: &str) -> Self {
        Self {
            root_dir: root_dir.to_string(),
            repos: Vec::new(),
            packages: Vec::new(),
            by_name: HashMap::new(),
            providers: HashMap::new(),
        }
    }

    /// Loads all repository subdirectories under `root_dir` (e.g., `BaseOS`, `AppStream`, `CRB`, `EPEL`).
    pub fn load(root_dir: impl AsRef<Path>) -> Result<Self, String> {
        let root = root_dir.as_ref();
        let entries =
            fs::read_dir(root).map_err(|e| format!("read repo root {}: {}", root.display(), e))?;

        let mut sources: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() && !name.starts_with('.') {
                sources.push((name, path));
            }
        }
        Self::load_sources(&root.to_string_lossy(), &sources)
    }

    /// Merges multiple repository directories (`repomd.xml` + `primary.xml(.gz|.zst)` or `.rpm` fallback)
    /// into a single unified cross-repository package & capability index.
    pub fn load_sources(label: &str, sources: &[(String, PathBuf)]) -> Result<Self, String> {
        let mut idx = Self::empty(label);

        for (repo_name, repo_dir) in sources {
            if !repo_dir.exists() {
                return Err(format!(
                    "repo directory does not exist: {}",
                    repo_dir.display()
                ));
            }
            idx.repos.push(repo_name.clone());

            let loaded = match load_repo_metadata(repo_name, repo_dir)? {
                Some(v) if !v.is_empty() => v,
                _ => scan_rpm_fallback(repo_name, repo_dir),
            };

            for rp in loaded {
                idx.by_name
                    .entry(rp.name.clone())
                    .or_default()
                    .push(rp.clone());
                idx.providers
                    .entry(rp.name.clone())
                    .or_default()
                    .push(rp.clone());
                for prov in &rp.provides {
                    let cap = strip_cap_version(prov);
                    if !cap.is_empty() {
                        idx.providers.entry(cap).or_default().push(rp.clone());
                    }
                }
                idx.packages.push(rp);
            }
        }

        for list in idx.by_name.values_mut() {
            sort_newest_first(list);
        }
        for list in idx.providers.values_mut() {
            sort_newest_first(list);
        }
        idx.repos.sort();
        idx.repos.dedup();
        Ok(idx)
    }

    /// Analyzes cross-repository transitive dependencies, reverse blast radius across ALL merged repos,
    /// and missing providers (e.g. unmirrored CRB/EPEL libraries) without requiring a host scan.
    pub fn analyze_multi_repo_deps(&self, targets: &[String], arch: &str) -> JsonValue {
        let arch = if arch.is_empty() { "x86_64" } else { arch };

        // 1. Forward transitive resolution across merged repos
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut resolved: Vec<JsonValue> = Vec::new();
        let mut cross_edges: Vec<JsonValue> = Vec::new();
        let mut missing: Vec<JsonValue> = Vec::new();
        let mut queue: VecDeque<(String, String)> = targets
            .iter()
            .map(|t| (t.clone(), "target".to_string()))
            .collect();

        while let Some((pkg_name, reason)) = queue.pop_front() {
            if !visited.insert(pkg_name.clone()) {
                continue;
            }
            let Some(cand) = self.best_candidate(&pkg_name, arch) else {
                missing.push(obj(vec![
                    ("package", JsonValue::String(pkg_name)),
                    ("repo_name", JsonValue::String(String::new())),
                    (
                        "missing_capability",
                        JsonValue::String("(package not found in any repo)".to_string()),
                    ),
                ]));
                continue;
            };

            resolved.push(obj(vec![
                ("name", JsonValue::String(cand.name.clone())),
                ("repo_name", JsonValue::String(cand.repo_name.clone())),
                ("evr", JsonValue::String(cand.evr())),
                ("arch", JsonValue::String(cand.arch.clone())),
                ("reason", JsonValue::String(reason)),
            ]));

            for req in &cand.requires {
                let cap = strip_cap_version(req);
                if cap.is_empty() || cap.starts_with("rpmlib(") {
                    continue;
                }
                if let Some(prov) = self.best_provider(&cap, arch) {
                    if prov.name != cand.name {
                        cross_edges.push(obj(vec![
                            ("from", JsonValue::String(cand.name.clone())),
                            ("from_repo", JsonValue::String(cand.repo_name.clone())),
                            ("to", JsonValue::String(prov.name.clone())),
                            ("to_repo", JsonValue::String(prov.repo_name.clone())),
                            ("capability", JsonValue::String(cap)),
                        ]));
                        if !visited.contains(&prov.name) {
                            queue.push_back((prov.name.clone(), "dependency".to_string()));
                        }
                    }
                } else {
                    missing.push(obj(vec![
                        ("package", JsonValue::String(cand.name.clone())),
                        ("repo_name", JsonValue::String(cand.repo_name.clone())),
                        ("missing_capability", JsonValue::String(cap)),
                    ]));
                }
            }
        }

        // 2. Reverse Blast Radius across ALL merged repos (which packages in any repo depend on targets?)
        let mut target_caps: BTreeSet<String> = BTreeSet::new();
        let target_names: BTreeSet<String> = targets.iter().cloned().collect();
        for t in targets {
            target_caps.insert(t.clone());
            if let Some(cand) = self.best_candidate(t, arch) {
                for prov in &cand.provides {
                    let c = strip_cap_version(prov);
                    if !c.is_empty() {
                        target_caps.insert(c);
                    }
                }
            }
        }

        let mut rev_blast: Vec<JsonValue> = Vec::new();
        let mut seen_rev: BTreeSet<String> = BTreeSet::new();
        for (name, versions) in &self.by_name {
            if target_names.contains(name) {
                continue;
            }
            let Some(latest) = versions
                .iter()
                .find(|c| c.arch == arch || c.arch == "noarch")
                .or_else(|| versions.first())
            else {
                continue;
            };
            for req in &latest.requires {
                let cap = strip_cap_version(req);
                if target_caps.contains(&cap) && seen_rev.insert(latest.name.clone()) {
                    rev_blast.push(obj(vec![
                        ("name", JsonValue::String(latest.name.clone())),
                        ("repo_name", JsonValue::String(latest.repo_name.clone())),
                        ("evr", JsonValue::String(latest.evr())),
                        ("via_capability", JsonValue::String(cap)),
                    ]));
                    break;
                }
            }
        }

        obj(vec![
            ("repos", str_array(&self.repos)),
            ("requested_packages", str_array(targets)),
            ("resolved_packages", JsonValue::Array(resolved)),
            ("cross_repo_edges", JsonValue::Array(cross_edges)),
            ("reverse_blast_radius", JsonValue::Array(rev_blast)),
            ("missing_providers", JsonValue::Array(missing)),
        ])
    }

    pub fn plan_bundle(&self, scan: &HostScan, target_pkgs: &[String]) -> BundlePlan {
        let installed: HashMap<&str, &InstalledPackage> =
            scan.packages.iter().map(|p| (p.name.as_str(), p)).collect();

        let mut selected: BTreeMap<String, BundlePackageItem> = BTreeMap::new();
        let mut missing_set: BTreeSet<String> = BTreeSet::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<(String, String)> = target_pkgs
            .iter()
            .map(|t| (t.clone(), "target".to_string()))
            .collect();

        while let Some((pkg_name, reason)) = queue.pop_front() {
            if !visited.insert(pkg_name.clone()) {
                continue;
            }
            let Some(cand) = self.best_candidate(&pkg_name, &scan.arch) else {
                if !installed.contains_key(pkg_name.as_str()) || reason == "target" {
                    missing_set.insert(pkg_name);
                }
                continue;
            };

            let (needs_bundle, action, inst_evr) = match installed.get(cand.name.as_str()) {
                Some(inst) => {
                    let cmp = compare_evr(
                        &inst.epoch,
                        &inst.version,
                        &inst.release,
                        &cand.epoch,
                        &cand.version,
                        &cand.release,
                    );
                    (cmp == Ordering::Less, "upgrade".to_string(), inst.evr())
                }
                None => (true, "install".to_string(), String::new()),
            };

            if needs_bundle {
                let filename = Path::new(&cand.relative_path)
                    .file_name()
                    .or_else(|| Path::new(&cand.full_path).file_name())
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| format!("{}.rpm", cand.name));
                let sha = fs::read(&cand.full_path)
                    .map(|b| sha256_hex(&b))
                    .unwrap_or_default();

                selected.insert(
                    cand.name.clone(),
                    BundlePackageItem {
                        name: cand.name.clone(),
                        repo_name: cand.repo_name.clone(),
                        action,
                        installed_evr: inst_evr,
                        target_evr: cand.evr(),
                        reason: reason.clone(),
                        filename,
                        size_bytes: cand.size_bytes,
                        sha256: sha,
                        full_path: cand.full_path.clone(),
                    },
                );

                for req in &cand.requires {
                    let cap = strip_cap_version(req);
                    if cap.is_empty() || cap.starts_with("rpmlib(") {
                        continue;
                    }
                    if let Some(dep_pkg) = self.best_provider(&cap, &scan.arch) {
                        if !visited.contains(&dep_pkg.name) {
                            queue.push_back((dep_pkg.name.clone(), "dependency".to_string()));
                        }
                    } else if !host_provides(&scan.packages, &cap) {
                        missing_set.insert(cap);
                    }
                }
            }
        }

        let mut items: Vec<BundlePackageItem> = selected.into_values().collect();
        items.sort_by(|a, b| {
            let ra = if a.reason == "dependency" { 0 } else { 1 };
            let rb = if b.reason == "dependency" { 0 } else { 1 };
            ra.cmp(&rb).then_with(|| a.name.cmp(&b.name))
        });

        let total_size_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();

        BundlePlan {
            scan_id: scan.scan_id.clone(),
            hostname: scan.hostname.clone(),
            requested_packages: target_pkgs.to_vec(),
            resolved_items: items,
            missing_deps: missing_set.into_iter().collect(),
            total_size_bytes,
            dry_run_command:
                "tar -xzf rhel-patch-bundle.tar.gz && cd rhel-patch-bundle && sudo ./install.sh --dry-run"
                    .to_string(),
            install_command:
                "tar -xzf rhel-patch-bundle.tar.gz && cd rhel-patch-bundle && sudo ./install.sh"
                    .to_string(),
        }
    }

    pub fn build_tar_gz(&self, plan: &BundlePlan) -> Result<Vec<u8>, String> {
        build_tar_gz_from_plan(plan)
    }

    fn best_candidate(&self, name: &str, arch: &str) -> Option<&RepoPackage> {
        let list = self.by_name.get(name)?;
        list.iter()
            .find(|c| arch.is_empty() || c.arch == arch || c.arch == "noarch")
            .or_else(|| list.first())
    }

    fn best_provider(&self, cap: &str, arch: &str) -> Option<&RepoPackage> {
        let list = self.providers.get(cap)?;
        list.iter()
            .find(|c| arch.is_empty() || c.arch == arch || c.arch == "noarch")
            .or_else(|| list.first())
    }
}

/// Builds a self-contained offline `.tar.gz` patch bundle (`rpms/*.rpm`, `manifest.json`,
/// `SHA256SUMS`, `install.sh`) directly from any `BundlePlan` (including SQLite-planned bundles).
pub fn build_tar_gz_from_plan(plan: &BundlePlan) -> Result<Vec<u8>, String> {
    let mut tar_buf = Vec::new();
    let prefix = "rhel-patch-bundle";
    let mtime = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut sha_lines = Vec::new();
    for item in &plan.resolved_items {
        let data =
            fs::read(&item.full_path).map_err(|e| format!("read rpm {}: {}", item.full_path, e))?;
        let digest = sha256_hex(&data);
        sha_lines.push(format!("{}  rpms/{}", digest, item.filename));
        append_tar_entry(
            &mut tar_buf,
            &format!("{}/rpms/{}", prefix, item.filename),
            &data,
            0o644,
            mtime,
        );
    }

    let manifest = plan.to_json().to_json_pretty();
    append_tar_entry(
        &mut tar_buf,
        &format!("{}/manifest.json", prefix),
        manifest.as_bytes(),
        0o644,
        mtime,
    );

    let sha_content = format!("{}\n", sha_lines.join("\n"));
    append_tar_entry(
        &mut tar_buf,
        &format!("{}/SHA256SUMS", prefix),
        sha_content.as_bytes(),
        0o644,
        mtime,
    );

    let install_sh = generate_install_script(plan);
    append_tar_entry(
        &mut tar_buf,
        &format!("{}/install.sh", prefix),
        install_sh.as_bytes(),
        0o755,
        mtime,
    );

    tar_buf.extend_from_slice(&[0u8; 1024]);
    Ok(gzip_wrap_stored(&tar_buf))
}

/// Loads `repodata/repomd.xml` (verifying `<checksum type="sha256">` when present)
/// or discovers `repodata/*primary.xml(.gz|.zst)` directly.
fn load_repo_metadata(
    repo_name: &str,
    repo_dir: &Path,
) -> Result<Option<Vec<RepoPackage>>, String> {
    let repodata_dir = repo_dir.join("repodata");
    if !repodata_dir.is_dir() {
        return Ok(None);
    }

    let repomd_path = repodata_dir.join("repomd.xml");
    let primary_path = if repomd_path.is_file() {
        let repomd_bytes =
            fs::read(&repomd_path).map_err(|e| format!("read {}: {}", repomd_path.display(), e))?;
        let (href, expected_sha256) = parse_repomd_primary(&repomd_bytes)?;
        let p = repo_dir.join(&href);
        let raw = fs::read(&p).map_err(|e| format!("read primary {}: {}", p.display(), e))?;
        if let Some(exp) = expected_sha256.filter(|s| !s.is_empty()) {
            let actual = sha256_hex(&raw);
            if !actual.eq_ignore_ascii_case(&exp) {
                return Err(format!(
                    "repomd.xml sha256 mismatch for {}: expected {}, got {}",
                    p.display(),
                    exp,
                    actual
                ));
            }
        }
        p
    } else {
        let mut found: Option<PathBuf> = None;
        if let Ok(entries) = fs::read_dir(&repodata_dir) {
            for e in entries.flatten() {
                let fname = e.file_name().to_string_lossy().to_string();
                if fname.ends_with("primary.xml")
                    || fname.ends_with("primary.xml.gz")
                    || fname.ends_with("primary.xml.zst")
                {
                    found = Some(e.path());
                    break;
                }
            }
        }
        let Some(p) = found else {
            return Ok(None);
        };
        p
    };

    let file =
        File::open(&primary_path).map_err(|e| format!("open {}: {}", primary_path.display(), e))?;
    let fname = primary_path.to_string_lossy();
    let reader: Box<dyn Read> = if fname.ends_with(".gz") {
        Box::new(GzDecoder::new(BufReader::new(file)))
    } else if fname.ends_with(".zst") {
        let dec = zstd::stream::Decoder::new(BufReader::new(file))
            .map_err(|e| format!("zstd decode {}: {}", fname, e))?;
        Box::new(dec)
    } else {
        Box::new(BufReader::new(file))
    };

    let pkgs = parse_primary_xml_stream(repo_name, repo_dir, reader)?;
    Ok(Some(pkgs))
}

fn parse_repomd_primary(bytes: &[u8]) -> Result<(String, Option<String>), String> {
    let mut xml = Reader::from_reader(bytes);
    xml.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut in_primary = false;
    let mut in_checksum = false;
    let mut is_sha256 = false;
    let mut href: Option<String> = None;
    let mut sha256: Option<String> = None;

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => match e.local_name().as_ref() {
                b"data" => {
                    in_primary = xml_attr(e, b"type").as_deref() == Some("primary");
                }
                b"checksum" if in_primary => {
                    in_checksum = true;
                    is_sha256 = xml_attr(e, b"type").as_deref() == Some("sha256");
                }
                b"location" if in_primary => {
                    href = xml_attr(e, b"href");
                }
                _ => {}
            },
            Ok(Event::Empty(ref e)) => {
                if in_primary && e.local_name().as_ref() == b"location" {
                    href = xml_attr(e, b"href");
                }
            }
            Ok(Event::Text(ref e)) => {
                if in_primary && in_checksum && is_sha256 {
                    if let Ok(t) = e.unescape() {
                        sha256 = Some(t.trim().to_string());
                    }
                }
            }
            Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                b"data" => in_primary = false,
                b"checksum" => {
                    in_checksum = false;
                    is_sha256 = false;
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("repomd.xml parse error: {}", e)),
            _ => {}
        }
        buf.clear();
    }

    let loc =
        href.ok_or_else(|| "repomd.xml missing <data type=\"primary\"> location".to_string())?;
    Ok((loc, sha256))
}

fn parse_primary_xml_stream<R: Read>(
    repo_name: &str,
    repo_dir: &Path,
    reader: R,
) -> Result<Vec<RepoPackage>, String> {
    let mut xml = Reader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(true);
    let mut buf = Vec::with_capacity(8192);
    let mut pkgs = Vec::new();

    let mut in_pkg = false;
    let mut in_provides = false;
    let mut in_requires = false;
    let mut cur_tag = String::new();

    let mut name = String::new();
    let mut arch = String::new();
    let mut epoch = "0".to_string();
    let mut version = String::new();
    let mut release = String::new();
    let mut href = String::new();
    let mut declared_size: u64 = 0;
    let mut provides: Vec<String> = Vec::new();
    let mut requires: Vec<String> = Vec::new();

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "package" => {
                        in_pkg = true;
                        name.clear();
                        arch.clear();
                        epoch = "0".to_string();
                        version.clear();
                        release.clear();
                        href.clear();
                        declared_size = 0;
                        provides.clear();
                        requires.clear();
                    }
                    "provides" if in_pkg => in_provides = true,
                    "requires" if in_pkg => in_requires = true,
                    "version" if in_pkg => {
                        epoch = xml_attr(e, b"epoch").unwrap_or_else(|| "0".to_string());
                        version = xml_attr(e, b"ver").unwrap_or_default();
                        release = xml_attr(e, b"rel").unwrap_or_default();
                    }
                    "location" if in_pkg => {
                        href = xml_attr(e, b"href").unwrap_or_default();
                    }
                    "size" if in_pkg => {
                        declared_size = xml_attr(e, b"package")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                    }
                    "entry" if in_pkg && (in_provides || in_requires) => {
                        if let Some(entry_str) = format_xml_entry(e) {
                            if in_provides {
                                provides.push(entry_str);
                            } else {
                                requires.push(entry_str);
                            }
                        }
                    }
                    _ if in_pkg => cur_tag = local,
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if !in_pkg {
                    buf.clear();
                    continue;
                }
                match e.local_name().as_ref() {
                    b"version" => {
                        epoch = xml_attr(e, b"epoch").unwrap_or_else(|| "0".to_string());
                        version = xml_attr(e, b"ver").unwrap_or_default();
                        release = xml_attr(e, b"rel").unwrap_or_default();
                    }
                    b"location" => {
                        href = xml_attr(e, b"href").unwrap_or_default();
                    }
                    b"size" => {
                        declared_size = xml_attr(e, b"package")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                    }
                    b"entry" if in_provides || in_requires => {
                        if let Some(entry_str) = format_xml_entry(e) {
                            if in_provides {
                                provides.push(entry_str);
                            } else {
                                requires.push(entry_str);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref e)) => {
                if in_pkg && !cur_tag.is_empty() {
                    if let Ok(t) = e.unescape() {
                        match cur_tag.as_str() {
                            "name" => name = t.into_owned(),
                            "arch" => arch = t.into_owned(),
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                b"provides" => in_provides = false,
                b"requires" => in_requires = false,
                b"package" if in_pkg => {
                    in_pkg = false;
                    if !name.is_empty() {
                        let rel_href = if href.is_empty() {
                            format!("Packages/{}-{}-{}.{}.rpm", name, version, release, arch)
                        } else {
                            href.clone()
                        };
                        let full_path = repo_dir.join(&rel_href);
                        // Index metadata even if `.rpm` payload isn't mirrored locally yet
                        let size_bytes = fs::metadata(&full_path)
                            .map(|m| m.len())
                            .unwrap_or(declared_size);

                        pkgs.push(RepoPackage {
                            repo_name: repo_name.to_string(),
                            name: name.clone(),
                            epoch: if epoch.is_empty() {
                                "0".to_string()
                            } else {
                                epoch.clone()
                            },
                            version: version.clone(),
                            release: release.clone(),
                            arch: arch.clone(),
                            relative_path: rel_href,
                            full_path: full_path.to_string_lossy().to_string(),
                            size_bytes,
                            provides: provides.clone(),
                            requires: requires.clone(),
                        });
                    }
                }
                _ => cur_tag.clear(),
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("primary.xml parse error: {}", e)),
            _ => {}
        }
        buf.clear();
    }
    Ok(pkgs)
}

fn xml_attr(e: &BytesStart<'_>, key: &[u8]) -> Option<String> {
    for a in e.attributes().flatten() {
        if a.key.local_name().as_ref() == key {
            if let Ok(v) = a.unescape_value() {
                return Some(v.into_owned());
            }
        }
    }
    None
}

fn format_xml_entry(e: &BytesStart<'_>) -> Option<String> {
    let name = xml_attr(e, b"name")?;
    if name.is_empty() || name.starts_with("rpmlib(") {
        return None;
    }
    let Some(flags) = xml_attr(e, b"flags").filter(|f| !f.is_empty()) else {
        return Some(name);
    };
    let ver = xml_attr(e, b"ver").unwrap_or_default();
    if ver.is_empty() {
        return Some(name);
    }
    let op = match flags.as_str() {
        "GE" => ">=",
        "LE" => "<=",
        "GT" => ">",
        "LT" => "<",
        _ => "=",
    };
    let epoch = xml_attr(e, b"epoch").unwrap_or_default();
    let rel = xml_attr(e, b"rel").unwrap_or_default();
    let mut evr = ver;
    if !rel.is_empty() {
        evr.push('-');
        evr.push_str(&rel);
    }
    if !epoch.is_empty() && epoch != "0" {
        evr = format!("{}:{}", epoch, evr);
    }
    Some(format!("{} {} {}", name, op, evr))
}

fn generate_install_script(plan: &BundlePlan) -> String {
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

# RHEL Offline Security Patch Installer
# Target Host: {host} (Scan ID: {scan_id})
# Packages: {count}

DRY_RUN=0
if [[ "${{1:-}}" == "--dry-run" || "${{1:-}}" == "--test" ]]; then
  DRY_RUN=1
fi

echo "[1/3] Verifying SHA256 checksums..."
sha256sum -c SHA256SUMS

echo "[2/3] Checking RPM transaction (dry-run)..."
rpm -Uvh --test rpms/*.rpm

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "Dry-run succeeded. Re-run without --dry-run to apply updates."
  exit 0
fi

echo "[3/3] Applying offline RPM updates..."
rpm -Uvh rpms/*.rpm
echo "Done. Review impacted services (systemctl status / needs-restarting -s)."
"#,
        host = plan.hostname,
        scan_id = plan.scan_id,
        count = plan.resolved_items.len()
    )
}

fn append_tar_entry(buf: &mut Vec<u8>, name: &str, data: &[u8], mode: u32, mtime: u64) {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    let copy_len = name_bytes.len().min(100);
    header[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    write_octal(&mut header[100..108], mode as u64);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], data.len() as u64);
    write_octal(&mut header[136..148], mtime);

    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk = format!("{:06o}\0 ", checksum);
    header[148..156].copy_from_slice(&chk.as_bytes()[..8]);

    buf.extend_from_slice(&header);
    buf.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        buf.extend(std::iter::repeat(0u8).take(512 - rem));
    }
}

fn write_octal(slot: &mut [u8], val: u64) {
    let width = slot.len() - 1;
    let s = format!("{:0width$o}", val, width = width);
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(width);
    slot[..width].copy_from_slice(&bytes[start..]);
    slot[width] = 0;
}

fn gzip_wrap_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);

    let mut offset = 0usize;
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(65535);
            let is_final = offset + chunk_len >= data.len();
            out.push(if is_final { 0x01 } else { 0x00 });
            let len16 = chunk_len as u16;
            let nlen16 = !len16;
            out.extend_from_slice(&len16.to_le_bytes());
            out.extend_from_slice(&nlen16.to_le_bytes());
            out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }

    let crc = crc32_ieee(data);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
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

fn scan_rpm_fallback(repo_name: &str, repo_dir: &Path) -> Vec<RepoPackage> {
    let mut pkgs = Vec::new();
    let mut stack = vec![repo_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                if fname.ends_with(".rpm") {
                    if let Some((name, ver, rel, arch)) = parse_rpm_filename(fname) {
                        let size_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        let rel_path = p
                            .strip_prefix(repo_dir)
                            .unwrap_or(&p)
                            .to_string_lossy()
                            .to_string();
                        pkgs.push(RepoPackage {
                            repo_name: repo_name.to_string(),
                            name,
                            epoch: "0".to_string(),
                            version: ver,
                            release: rel,
                            arch,
                            relative_path: rel_path,
                            full_path: p.to_string_lossy().to_string(),
                            size_bytes,
                            provides: Vec::new(),
                            requires: Vec::new(),
                        });
                    }
                }
            }
        }
    }
    pkgs
}

fn parse_rpm_filename(filename: &str) -> Option<(String, String, String, String)> {
    let base = filename.strip_suffix(".rpm")?;
    let (rest, arch) = base.rsplit_once('.')?;
    let (rest, rel) = rest.rsplit_once('-')?;
    let (name, ver) = rest.rsplit_once('-')?;
    Some((
        name.to_string(),
        ver.to_string(),
        rel.to_string(),
        arch.to_string(),
    ))
}

fn sort_newest_first(list: &mut [RepoPackage]) {
    list.sort_by(|a, b| {
        compare_evr(
            &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
        )
    });
}

fn strip_cap_version(s: &str) -> String {
    let s = s.trim();
    for sep in [" >=", " <=", " =", " >", " <"] {
        if let Some(idx) = s.find(sep) {
            return s[..idx].trim().to_string();
        }
    }
    s.to_string()
}

fn host_provides(pkgs: &[InstalledPackage], cap: &str) -> bool {
    pkgs.iter()
        .any(|p| p.name == cap || p.provides.iter().any(|pr| strip_cap_version(pr) == cap))
}
