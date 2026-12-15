//! Bounded, zero-duplicate language and binary artifact scanner over a confined `Rootfs`.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

use rhel_artifact::{golang, java, rust_metadata, DependencyKind};
use rhel_core::sha256::sha256_hex;
use rhel_inventory_container::{EntryKind, Rootfs};
use rhel_sbom::{sha1_hex, Ecosystem, EvidenceFile, ExtraPackage};
use serde_json::Value;

const MAX_DIRS: usize = 12_000;
const MAX_FILES: usize = 150_000;
const MAX_META_BYTES: u64 = 2 << 20;
const MAX_ARCHIVE_BYTES: u64 = 128 << 20;
const MAX_ELF_BYTES: u64 = 128 << 20;

const SKIP_DIRS: &[&str] = &[
    "proc",
    "sys",
    "dev",
    "run",
    "tmp",
    "var/tmp",
    "var/cache",
    ".git",
    "__pycache__",
    ".cache",
    "target",
];

#[derive(Clone, Copy, Debug, Default)]
pub struct DeepOptions {
    pub deep: bool,
    pub include_rpm_owned: bool,
}

#[derive(Default)]
pub struct DeepScan {
    pub extras: Vec<ExtraPackage>,
    pub files: Vec<EvidenceFile>,
    pub skipped_rpm_owned: usize,
    pub skipped_hardlinks: usize,
    pub skipped_dup_coords: usize,
}

fn normalize_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Normalize `/usr`-merged aliases so RPM ownership lookups match `/bin` and `/usr/bin` uniformly.
fn rpm_owner_purl(
    path: &str,
    owners: &BTreeMap<PathBuf, Option<usize>>,
    rpm_purls: &[String],
) -> Option<Option<String>> {
    let entry = owners.get(Path::new(path)).or_else(|| {
        let alt = if let Some(rest) = path.strip_prefix("/usr") {
            rest.to_owned()
        } else {
            format!("/usr{path}")
        };
        owners.get(Path::new(&alt))
    })?;
    Some(
        entry
            .and_then(|idx| rpm_purls.get(idx))
            .filter(|s| !s.is_empty())
            .cloned(),
    )
}

fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_dash = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    out.trim_matches('-').to_owned()
}

fn pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn npm_purl(name: &str, version: &str) -> String {
    if let Some((scope, pkg)) = name.split_once('/') {
        format!(
            "pkg:npm/{}/{}@{}",
            pct_encode(scope),
            pct_encode(pkg),
            pct_encode(version)
        )
    } else {
        format!("pkg:npm/{}@{}", pct_encode(name), pct_encode(version))
    }
}

fn golang_purl(module_path: &str, version: Option<&str>) -> String {
    let encoded_path = module_path
        .split('/')
        .map(pct_encode)
        .collect::<Vec<_>>()
        .join("/");
    match version {
        Some(v) if !v.is_empty() => format!("pkg:golang/{encoded_path}@{}", pct_encode(v)),
        _ => format!("pkg:golang/{encoded_path}"),
    }
}

fn decode_go_h1(sum: &str) -> Option<String> {
    let b64 = sum.strip_prefix("h1:")?;
    let bytes = decode_base64(b64)?;
    if bytes.len() != 32 {
        return None;
    }
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a' + 26)),
            b'0'..=b'9' => Some(u32::from(c - b'0' + 52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        let c = if pad1 { 0 } else { val(chunk[2])? };
        let d = if pad2 { 0 } else { val(chunk[3])? };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xff) as u8);
        if !pad1 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !pad2 {
            out.push((triple & 0xff) as u8);
        }
    }
    Some(out)
}

fn hash_file_stream(file: &mut std::fs::File) -> Option<(String, String)> {
    file.rewind().ok()?;
    let mut buf = Vec::new();
    file.take(MAX_ARCHIVE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_ARCHIVE_BYTES {
        return None;
    }
    file.rewind().ok()?;
    Some((sha1_hex(&buf), sha256_hex(&buf)))
}

struct State<'a> {
    root: &'a Rootfs,
    owners: &'a BTreeMap<PathBuf, Option<usize>>,
    rpm_purls: &'a [String],
    include_rpm_owned: bool,
    seen_inodes: BTreeSet<(u64, u64)>,
    seen_purl_idx: BTreeMap<String, usize>,
    seen_files: BTreeSet<String>,
    out: DeepScan,
}

impl State<'_> {
    fn check_owner(&mut self, abs: &str) -> Option<Option<String>> {
        match rpm_owner_purl(abs, self.owners, self.rpm_purls) {
            Some(maybe_purl) => {
                if !self.include_rpm_owned {
                    self.out.skipped_rpm_owned += 1;
                    None
                } else {
                    Some(maybe_purl)
                }
            }
            None => Some(None),
        }
    }

    fn push_file(&mut self, abs_path: &str, sha1: String, sha256: Option<String>, ftype: &str) {
        if self.seen_files.insert(abs_path.to_owned()) {
            self.out.files.push(EvidenceFile {
                path: abs_path.to_owned(),
                sha1,
                sha256,
                file_types: vec![ftype.to_owned()],
            });
        }
    }

    fn push_pkg(&mut self, pkg: ExtraPackage) {
        if let Some(&idx) = self.seen_purl_idx.get(&pkg.purl) {
            self.out.skipped_dup_coords += 1;
            // If an unowned copy also exists at the same coordinates, clear ownership overlap.
            if pkg.owned_by_rpm_purl.is_none() {
                if let Some(existing) = self.out.extras.get_mut(idx) {
                    existing.owned_by_rpm_purl = None;
                }
            }
            return;
        }
        self.seen_purl_idx
            .insert(pkg.purl.clone(), self.out.extras.len());
        self.out.extras.push(pkg);
    }

    fn scan_python_meta(&mut self, rel_path: &Path) {
        let abs = normalize_path(rel_path);
        let Some(owned_by_rpm_purl) = self.check_owner(&abs) else {
            return;
        };
        let Ok((mut file, dev, ino)) = self.root.open_regular_stat(rel_path, MAX_META_BYTES) else {
            return;
        };
        if !self.seen_inodes.insert((dev, ino)) {
            self.out.skipped_hardlinks += 1;
            return;
        }
        let mut raw = Vec::new();
        if file.read_to_end(&mut raw).is_err() {
            return;
        }
        let sha1 = sha1_hex(&raw);
        let sha256 = sha256_hex(&raw);
        let text = String::from_utf8_lossy(&raw);
        let headers = text.split("\n\n").next().unwrap_or("");
        let (mut name, mut version, mut license, mut author) = (None, None, None, None);
        for line in headers.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let val = v.trim();
                if val.is_empty() || val == "UNKNOWN" {
                    continue;
                }
                match k.trim() {
                    "Name" => name = Some(val.to_owned()),
                    "Version" => version = Some(val.to_owned()),
                    "License" if license.is_none() => license = Some(val.to_owned()),
                    "Author" if author.is_none() => author = Some(val.to_owned()),
                    _ => {}
                }
            }
        }
        let (Some(name), Some(version)) = (name, version) else {
            return;
        };
        let purl = format!(
            "pkg:pypi/{}@{}",
            pct_encode(&pep503(&name)),
            pct_encode(&version)
        );
        self.push_file(&abs, sha1, Some(sha256), "TEXT");
        self.push_pkg(ExtraPackage {
            ecosystem: Ecosystem::PyPi,
            name: name.to_ascii_lowercase(),
            version: Some(version),
            purl,
            license,
            supplier: author,
            source_info: Ecosystem::PyPi.source_info(&abs),
            origin_file: Some(abs),
            sha1: None,
            sha256: None,
            cpes: BTreeSet::new(),
            parent_purl: None,
            is_build_dependency: false,
            owned_by_rpm_purl,
        });
    }

    fn scan_node_pkg(&mut self, rel_path: &Path) {
        let abs = normalize_path(rel_path);
        let Some(owned_by_rpm_purl) = self.check_owner(&abs) else {
            return;
        };
        if abs.contains("/test/")
            || abs.contains("/tests/")
            || abs.contains("/fixtures/")
            || abs.contains("/__tests__/")
        {
            return;
        }
        let Ok((mut file, dev, ino)) = self.root.open_regular_stat(rel_path, MAX_META_BYTES) else {
            return;
        };
        if !self.seen_inodes.insert((dev, ino)) {
            self.out.skipped_hardlinks += 1;
            return;
        }
        let mut raw = Vec::new();
        if file.read_to_end(&mut raw).is_err() {
            return;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
            return;
        };
        let Some(name) = v
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let Some(version) = v
            .get("version")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let license = match v.get("license") {
            Some(Value::String(s)) => Some(s.to_owned()),
            Some(Value::Object(o)) => o.get("type").and_then(Value::as_str).map(str::to_owned),
            _ => None,
        };
        let sha1 = sha1_hex(&raw);
        let sha256 = sha256_hex(&raw);
        self.push_file(&abs, sha1, Some(sha256), "TEXT");
        self.push_pkg(ExtraPackage {
            ecosystem: Ecosystem::Npm,
            name: name.to_owned(),
            version: Some(version.to_owned()),
            purl: npm_purl(name, version),
            license,
            supplier: None,
            source_info: Ecosystem::Npm.source_info(&abs),
            origin_file: Some(abs),
            sha1: None,
            sha256: None,
            cpes: BTreeSet::new(),
            parent_purl: None,
            is_build_dependency: false,
            owned_by_rpm_purl,
        });
    }

    fn scan_java(&mut self, rel_path: &Path) {
        let abs = normalize_path(rel_path);
        let Some(owned_by_rpm_purl) = self.check_owner(&abs) else {
            return;
        };
        let Ok((mut file, dev, ino)) = self.root.open_regular_stat(rel_path, MAX_ARCHIVE_BYTES)
        else {
            return;
        };
        if !self.seen_inodes.insert((dev, ino)) {
            self.out.skipped_hardlinks += 1;
            return;
        }
        let Some((file_sha1, file_sha256)) = hash_file_stream(&mut file) else {
            return;
        };
        let Ok(archive) = java::java_archive(&mut file, &abs, 3) else {
            return;
        };
        if archive.coords.is_empty() {
            return;
        }
        self.push_file(&abs, file_sha1.clone(), Some(file_sha256), "ARCHIVE");

        let mut purls_by_idx: Vec<String> = Vec::with_capacity(archive.coords.len());
        for coord in &archive.coords {
            let ns = coord
                .group_id
                .as_deref()
                .unwrap_or(coord.artifact_id.as_str());
            let purl = format!(
                "pkg:maven/{}/{}@{}",
                pct_encode(ns),
                pct_encode(&coord.artifact_id),
                pct_encode(&coord.version)
            );
            purls_by_idx.push(purl);
        }

        for (i, coord) in archive.coords.iter().enumerate() {
            let Some(purl) = purls_by_idx.get(i).cloned() else {
                continue;
            };
            let parent_purl = coord
                .parent_index
                .and_then(|pi| purls_by_idx.get(pi))
                .cloned();
            let top_level = coord.parent_index.is_none();
            self.push_pkg(ExtraPackage {
                ecosystem: Ecosystem::Maven,
                name: coord.artifact_id.clone(),
                version: Some(coord.version.clone()),
                purl,
                license: None,
                supplier: None,
                source_info: Ecosystem::Maven.source_info(&abs),
                origin_file: Some(abs.clone()),
                sha1: top_level.then(|| file_sha1.clone()),
                sha256: None,
                cpes: BTreeSet::new(),
                parent_purl,
                is_build_dependency: false,
                owned_by_rpm_purl: owned_by_rpm_purl.clone(),
            });
        }
    }

    fn scan_elf(&mut self, rel_path: &Path) {
        let abs = normalize_path(rel_path);
        let Some(owned_by_rpm_purl) = self.check_owner(&abs) else {
            return;
        };
        let Ok((mut file, dev, ino)) = self.root.open_regular_stat(rel_path, MAX_ELF_BYTES) else {
            return;
        };
        let mut magic = [0u8; 4];
        if file.read_exact(&mut magic).is_err() || &magic != b"\x7fELF" {
            return;
        }
        if !self.seen_inodes.insert((dev, ino)) {
            self.out.skipped_hardlinks += 1;
            return;
        }
        let _ = file.rewind();
        let rust_res = rust_metadata(&mut file).ok().flatten();
        let _ = file.rewind();
        let go_res = golang::go_buildinfo(&mut file).ok().flatten();

        if rust_res.is_none() && go_res.is_none() {
            return;
        }

        if let Some((sha1, sha256)) = hash_file_stream(&mut file) {
            self.push_file(&abs, sha1, Some(sha256), "BINARY");
        }

        if let Some(rm) = rust_res {
            let purls: Vec<String> = rm
                .packages
                .iter()
                .map(|p| {
                    format!(
                        "pkg:cargo/{}@{}",
                        pct_encode(&p.name),
                        pct_encode(&p.version.to_string())
                    )
                })
                .collect();
            let root_purl = rm
                .packages
                .iter()
                .enumerate()
                .find(|(_, p)| p.root)
                .and_then(|(i, _)| purls.get(i).cloned());

            let mut parents: Vec<Option<String>> = vec![None; rm.packages.len()];
            for (pi, p) in rm.packages.iter().enumerate() {
                if let Some(parent_purl) = purls.get(pi) {
                    for &dep_idx in &p.dependencies {
                        if let Some(slot) = parents.get_mut(dep_idx) {
                            if slot.is_none() {
                                *slot = Some(parent_purl.clone());
                            }
                        }
                    }
                }
            }

            for (i, p) in rm.packages.iter().enumerate() {
                let Some(purl) = purls.get(i).cloned() else {
                    continue;
                };
                let parent_purl = if p.root {
                    None
                } else {
                    parents
                        .get(i)
                        .cloned()
                        .flatten()
                        .or_else(|| root_purl.clone())
                };
                self.push_pkg(ExtraPackage {
                    ecosystem: Ecosystem::Cargo,
                    name: p.name.clone(),
                    version: Some(p.version.to_string()),
                    purl,
                    license: None,
                    supplier: None,
                    source_info: Ecosystem::Cargo.source_info(&abs),
                    origin_file: Some(abs.clone()),
                    sha1: None,
                    sha256: None,
                    cpes: BTreeSet::new(),
                    parent_purl,
                    is_build_dependency: p.kind == DependencyKind::Build,
                    owned_by_rpm_purl: owned_by_rpm_purl.clone(),
                });
            }
        }

        if let Some(gi) = go_res {
            let main_mod = gi.modules.iter().find(|m| m.main_program);
            let main_purl = main_mod
                .map(|m| golang_purl(&m.path, m.version.as_deref()))
                .or_else(|| gi.main_path.as_deref().map(|p| golang_purl(p, None)));

            let std_ver = gi.go_version.trim_start_matches("go").to_owned();
            let std_purl = golang_purl("stdlib", Some(&std_ver));
            let mut std_cpes = BTreeSet::new();
            std_cpes.insert(format!("cpe:2.3:a:golang:go:{std_ver}:-:*:*:*:*:*:*"));
            self.push_pkg(ExtraPackage {
                ecosystem: Ecosystem::Golang,
                name: "stdlib".to_owned(),
                version: Some(gi.go_version.clone()),
                purl: std_purl,
                license: Some("BSD-3-Clause".to_owned()),
                supplier: None,
                source_info: Ecosystem::Golang.source_info(&abs),
                origin_file: Some(abs.clone()),
                sha1: None,
                sha256: None,
                cpes: std_cpes,
                parent_purl: main_purl.clone(),
                is_build_dependency: false,
                owned_by_rpm_purl: owned_by_rpm_purl.clone(),
            });

            if main_mod.is_none() {
                if let Some(mp) = &gi.main_path {
                    self.push_pkg(ExtraPackage {
                        ecosystem: Ecosystem::Golang,
                        name: mp.clone(),
                        version: Some("UNKNOWN".to_owned()),
                        purl: golang_purl(mp, None),
                        license: None,
                        supplier: None,
                        source_info: Ecosystem::Golang.source_info(&abs),
                        origin_file: Some(abs.clone()),
                        sha1: None,
                        sha256: None,
                        cpes: BTreeSet::new(),
                        parent_purl: None,
                        is_build_dependency: false,
                        owned_by_rpm_purl: owned_by_rpm_purl.clone(),
                    });
                }
            }

            for m in &gi.modules {
                let purl = golang_purl(&m.path, m.version.as_deref());
                let sha256 = m.sum.as_deref().and_then(decode_go_h1);
                let parent_purl = if m.main_program {
                    None
                } else {
                    main_purl.clone()
                };
                self.push_pkg(ExtraPackage {
                    ecosystem: Ecosystem::Golang,
                    name: m.path.clone(),
                    version: Some(m.version.clone().unwrap_or_else(|| "UNKNOWN".to_owned())),
                    purl,
                    license: None,
                    supplier: None,
                    source_info: Ecosystem::Golang.source_info(&abs),
                    origin_file: Some(abs.clone()),
                    sha1: None,
                    sha256,
                    cpes: BTreeSet::new(),
                    parent_purl,
                    is_build_dependency: false,
                    owned_by_rpm_purl: owned_by_rpm_purl.clone(),
                });
            }
        }
    }
}

pub fn scan_rootfs(
    root: &Rootfs,
    owners: &BTreeMap<PathBuf, Option<usize>>,
    rpm_purls: &[String],
    rpmdb_rel: Option<&Path>,
    opts: DeepOptions,
) -> DeepScan {
    let mut state = State {
        root,
        owners,
        rpm_purls,
        include_rpm_owned: opts.include_rpm_owned,
        seen_inodes: BTreeSet::new(),
        seen_purl_idx: BTreeMap::new(),
        seen_files: BTreeSet::new(),
        out: DeepScan::default(),
    };

    if let Some(db_rel) = rpmdb_rel {
        if let Ok((mut f, _, _)) = root.open_regular_stat(db_rel, 512 << 20) {
            if let Some((s1, s256)) = hash_file_stream(&mut f) {
                state.push_file(&normalize_path(db_rel), s1, Some(s256), "OTHER");
            }
        }
    }

    if !opts.deep {
        return state.out;
    }

    let mut queue = VecDeque::new();
    queue.push_back(PathBuf::from("."));
    let mut dirs_visited = 0usize;
    let mut files_visited = 0usize;

    while let Some(dir) = queue.pop_front() {
        dirs_visited += 1;
        if dirs_visited > MAX_DIRS || files_visited > MAX_FILES {
            break;
        }
        let Ok(entries) = root.read_dir(&dir) else {
            continue;
        };
        let has_node_env = entries
            .iter()
            .any(|(n, _)| n == "node_modules" || n == "package-lock.json");

        for (name, kind) in entries {
            let child = if dir == Path::new(".") {
                PathBuf::from(&name)
            } else {
                dir.join(&name)
            };
            let rel_str = child.to_string_lossy();
            match kind {
                EntryKind::Dir => {
                    if SKIP_DIRS.iter().any(|s| rel_str == *s || name == *s) {
                        continue;
                    }
                    if rel_str.contains("node_modules")
                        && matches!(name.as_str(), "test" | "tests" | "fixtures" | "__tests__")
                    {
                        continue;
                    }
                    if name.ends_with(".dist-info") {
                        state.scan_python_meta(&child.join("METADATA"));
                        continue;
                    }
                    if name.ends_with(".egg-info") {
                        state.scan_python_meta(&child.join("PKG-INFO"));
                        continue;
                    }
                    queue.push_back(child);
                }
                EntryKind::File => {
                    files_visited += 1;
                    if name.ends_with(".egg-info") {
                        state.scan_python_meta(&child);
                    } else if name == "package.json"
                        && (rel_str.contains("node_modules/") || has_node_env)
                    {
                        state.scan_node_pkg(&child);
                    } else if name.ends_with(".jar")
                        || name.ends_with(".war")
                        || name.ends_with(".ear")
                    {
                        state.scan_java(&child);
                    } else if !name.contains(".so")
                        && !name.ends_with(".o")
                        && !name.ends_with(".a")
                        && !name.ends_with(".ko")
                        && !name.ends_with(".pyc")
                        && !name.ends_with(".py")
                        && !name.ends_with(".txt")
                        && !name.ends_with(".json")
                        && !name.ends_with(".md")
                    {
                        state.scan_elf(&child);
                    }
                }
                EntryKind::Symlink | EntryKind::Other => {}
            }
        }
    }

    state.out
}
