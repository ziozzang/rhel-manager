//! `rhel-deepscan`: Deep Binary, Archive & Runtime Environment Scanner ("Beyond Syft").
//!
//! Extracts embedded crates, Go modules, nested/shaded JAR Maven coordinates, Node.js SEA / `pkg` /
//! Bun / Deno / webpack-esbuild bundles, PyInstaller / Python wheels / dist-info, PHP Composer packages,
//! statically linked C libraries, and multi-version runtime environments (`jdk`, `jre`, `python`/`pyenv`,
//! `nodejs`/`npm`/`nvm`/`volta`/`fnm`, `php`/`phpenv`/`remi`, `go`, `rust`).

pub mod binfmt;
pub mod go_bin;
pub mod jvm_jar;
pub mod node_npm;
pub mod python_php;
pub mod runtimes;
pub mod rust_bin;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rhel_core::json::{obj, JsonValue};
use rhel_core::model::{DetectedRuntime, ExternalArtifact};
use rhel_core::sha256::sha256_hex;

use crate::binfmt::{scan_embedded_c_libs, BinaryImage};
use crate::go_bin::{parse_go_mod, scan_go_binary};
use crate::jvm_jar::{parse_pom_xml_file, scan_jar_bytes};
use crate::node_npm::{
    parse_package_json, parse_package_lock_json, parse_pnpm_lock, parse_yarn_lock,
    scan_js_bundle_or_sourcemap, scan_node_compiled_binary,
};
use crate::python_php::{
    parse_composer_json_lock, parse_pipfile_lock, parse_poetry_or_uv_lock, parse_python_metadata,
    parse_requirements_txt, scan_pyinstaller_binary, scan_wheel_bytes,
};
use crate::runtimes::{
    deduplicate_runtimes, inspect_binary_for_runtime, inspect_directory_for_runtimes,
    probe_live_host_runtimes,
};
use crate::rust_bin::{parse_cargo_lock, scan_rust_binary};

#[derive(Debug, Clone)]
pub struct DeepScanOptions {
    pub paths: Vec<PathBuf>,
    pub max_depth: usize,
    pub max_file_size_bytes: u64,
    pub probe_live_commands: bool,
    /// Optional case-insensitive filter across name, purl, ecosystem, runtime, or file path.
    pub search_query: String,
    pub ecosystem_filter: String,
}

impl Default for DeepScanOptions {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            max_depth: 12,
            max_file_size_bytes: 256 * 1024 * 1024, // 256 MB
            probe_live_commands: false,
            search_query: String::new(),
            ecosystem_filter: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DeepScanResult {
    pub scanned_files: usize,
    pub scanned_binaries: usize,
    pub scanned_archives: usize,
    pub artifacts: Vec<ExternalArtifact>,
    pub runtimes: Vec<DetectedRuntime>,
}

impl DeepScanResult {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("scanned_files", JsonValue::Number(self.scanned_files as f64)),
            (
                "scanned_binaries",
                JsonValue::Number(self.scanned_binaries as f64),
            ),
            (
                "scanned_archives",
                JsonValue::Number(self.scanned_archives as f64),
            ),
            (
                "total_artifacts",
                JsonValue::Number(self.artifacts.len() as f64),
            ),
            (
                "total_runtimes",
                JsonValue::Number(self.runtimes.len() as f64),
            ),
            (
                "artifacts",
                JsonValue::Array(self.artifacts.iter().map(|a| a.to_json()).collect()),
            ),
            (
                "runtimes",
                JsonValue::Array(self.runtimes.iter().map(|r| r.to_json()).collect()),
            ),
        ])
    }
}

/// Executes a full deep scan across `opts.paths` (files and/or directories), extracting
/// both `ExternalArtifact`s and `DetectedRuntime`s, and applying optional search filters.
pub fn run_deep_scan(opts: &DeepScanOptions) -> DeepScanResult {
    let mut res = DeepScanResult::default();
    let mut artifact_map: BTreeMap<String, ExternalArtifact> = BTreeMap::new();
    let mut runtimes = Vec::new();

    for root in &opts.paths {
        if !root.exists() {
            continue;
        }
        if root.is_file() {
            if let Some(parent) = root.parent() {
                inspect_directory_for_runtimes(parent, &mut runtimes);
            }
            scan_single_file(root, opts.max_file_size_bytes, &mut res, &mut artifact_map, &mut runtimes);
        } else if root.is_dir() {
            walk_directory(
                root,
                0,
                opts.max_depth,
                opts.max_file_size_bytes,
                &mut res,
                &mut artifact_map,
                &mut runtimes,
            );
        }
    }

    if opts.probe_live_commands {
        probe_live_host_runtimes(&mut runtimes);
    }

    let q_lower = opts.search_query.trim().to_ascii_lowercase();
    let eco_lower = opts.ecosystem_filter.trim().to_ascii_lowercase();

    res.artifacts = artifact_map
        .into_values()
        .filter(|a| {
            let eco_ok = eco_lower.is_empty() || a.ecosystem.eq_ignore_ascii_case(&eco_lower);
            let q_ok = q_lower.is_empty()
                || a.name.to_ascii_lowercase().contains(&q_lower)
                || a.purl.to_ascii_lowercase().contains(&q_lower)
                || a.version.to_ascii_lowercase().contains(&q_lower)
                || a.location.to_ascii_lowercase().contains(&q_lower)
                || a.source_kind.to_ascii_lowercase().contains(&q_lower)
                || a.ecosystem.to_ascii_lowercase().contains(&q_lower);
            eco_ok && q_ok
        })
        .collect();

    res.runtimes = deduplicate_runtimes(runtimes)
        .into_iter()
        .filter(|r| {
            let eco_ok = eco_lower.is_empty() || r.runtime_type.eq_ignore_ascii_case(&eco_lower);
            let q_ok = q_lower.is_empty()
                || r.runtime_type.to_ascii_lowercase().contains(&q_lower)
                || r.version.to_ascii_lowercase().contains(&q_lower)
                || r.vendor.to_ascii_lowercase().contains(&q_lower)
                || r.manager.to_ascii_lowercase().contains(&q_lower)
                || r.install_path.to_ascii_lowercase().contains(&q_lower);
            eco_ok && q_ok
        })
        .collect();

    res
}

/// Inspects a single binary or archive file directly from bytes or path.
pub fn inspect_single_artifact_file(
    path: &Path,
) -> Result<(Vec<ExternalArtifact>, Vec<DetectedRuntime>), String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    Ok(inspect_bytes_with_path(&raw, path))
}

pub fn inspect_bytes_with_path(
    raw: &[u8],
    path: &Path,
) -> (Vec<ExternalArtifact>, Vec<DetectedRuntime>) {
    let loc = path.to_string_lossy().to_string();
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let lower_fname = fname.to_ascii_lowercase();
    let mut artifacts = Vec::new();
    let mut runtimes = Vec::new();

    // 1. Check JVM / Wheel ZIP archives (`.jar`, `.war`, `.ear`, `.whl`)
    if lower_fname.ends_with(".jar") || lower_fname.ends_with(".war") || lower_fname.ends_with(".ear") {
        artifacts.extend(scan_jar_bytes(raw, &loc, &loc, 0));
        return (artifacts, runtimes);
    }
    if lower_fname.ends_with(".whl") {
        artifacts.extend(scan_wheel_bytes(raw, &loc));
        return (artifacts, runtimes);
    }

    // 2. Check native executables & shared libraries (ELF / Mach-O / PE)
    if let Some(img) = BinaryImage::parse(raw) {
        let sha = sha256_hex(raw);
        inspect_binary_for_runtime(path, raw, &mut runtimes);
        artifacts.extend(scan_go_binary(&img, &loc, &sha));
        artifacts.extend(scan_rust_binary(&img, &loc, &sha));
        artifacts.extend(scan_node_compiled_binary(raw, &loc, &sha));
        artifacts.extend(scan_pyinstaller_binary(raw, &loc, &sha));
        artifacts.extend(scan_embedded_c_libs(raw, &loc, &sha));

        // Self-extracting executable JAR check (e.g. executable binary with appended ZIP!)
        if raw.windows(4).any(|w| w == b"PK\x05\x06") {
            artifacts.extend(scan_jar_bytes(raw, &loc, &loc, 0));
        }
        return (artifacts, runtimes);
    }

    // 3. Shell-prepended Spring Boot executable JAR (`#!/bin/bash ... PK\x05\x06`)
    if raw.starts_with(b"#!") && raw.windows(4).any(|w| w == b"PK\x05\x06") {
        artifacts.extend(scan_jar_bytes(raw, &loc, &loc, 0));
        return (artifacts, runtimes);
    }

    // 4. Manifests, lockfiles, and JS bundles
    let sha = sha256_hex(raw);
    if let Ok(text) = std::str::from_utf8(raw) {
        match fname {
            "Cargo.lock" => artifacts.extend(parse_cargo_lock(text, &loc, &sha)),
            "go.mod" => artifacts.extend(parse_go_mod(text, &loc, &sha)),
            "pom.xml" => artifacts.extend(parse_pom_xml_file(text, &loc, &sha)),
            "package-lock.json" | "npm-shrinkwrap.json" => {
                artifacts.extend(parse_package_lock_json(text, &loc, &sha));
            }
            "yarn.lock" => artifacts.extend(parse_yarn_lock(text, &loc, &sha)),
            "pnpm-lock.yaml" => artifacts.extend(parse_pnpm_lock(text, &loc, &sha)),
            "package.json" => {
                let is_nm = loc.contains("/node_modules/") || loc.contains("\\node_modules\\");
                if is_nm {
                    if let Some(art) = parse_package_json(text, &loc, &sha, true) {
                        artifacts.push(art);
                    }
                }
            }
            "METADATA" | "PKG-INFO"
                if loc.contains(".dist-info") || loc.contains(".egg-info") =>
            {
                if let Some(art) = parse_python_metadata(text, &loc, &sha, "python") {
                    artifacts.push(art);
                }
            }
            "requirements.txt" => artifacts.extend(parse_requirements_txt(text, &loc, &sha)),
            "poetry.lock" | "uv.lock" => {
                artifacts.extend(parse_poetry_or_uv_lock(text, &loc, &sha));
            }
            "Pipfile.lock" => artifacts.extend(parse_pipfile_lock(text, &loc, &sha)),
            "composer.lock" => artifacts.extend(parse_composer_json_lock(text, &loc, &sha)),
            "installed.json" if loc.contains("composer") => {
                artifacts.extend(parse_composer_json_lock(text, &loc, &sha));
            }
            _ if is_js_bundle_filename(&lower_fname, &loc) => {
                artifacts.extend(scan_js_bundle_or_sourcemap(text, &loc, &sha));
            }
            _ => {}
        }
    }

    (artifacts, runtimes)
}

fn is_js_bundle_filename(lower_fname: &str, full_loc: &str) -> bool {
    if full_loc.contains("/node_modules/") || full_loc.contains("\\node_modules\\") {
        return false;
    }
    lower_fname.ends_with(".js.map")
        || lower_fname.ends_with(".mjs.map")
        || lower_fname.ends_with(".bundle.js")
        || lower_fname.ends_with(".min.js")
        || ((full_loc.contains("/dist/") || full_loc.contains("/build/"))
            && (lower_fname.ends_with(".js")
                || lower_fname.ends_with(".mjs")
                || lower_fname.ends_with(".cjs")))
}

fn walk_directory(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    max_file_size: u64,
    res: &mut DeepScanResult,
    artifact_map: &mut BTreeMap<String, ExternalArtifact>,
    runtimes: &mut Vec<DetectedRuntime>,
) {
    if depth > max_depth {
        return;
    }
    let dname = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if should_skip_dir(dname) {
        return;
    }

    inspect_directory_for_runtimes(dir, runtimes);

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        // Avoid infinite symlink loops while still inspecting files
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_directory(
                &path,
                depth + 1,
                max_depth,
                max_file_size,
                res,
                artifact_map,
                runtimes,
            );
        } else if ft.is_file() {
            scan_single_file(&path, max_file_size, res, artifact_map, runtimes);
        }
    }
}

fn should_skip_dir(dname: &str) -> bool {
    matches!(
        dname,
        ".git"
            | ".hg"
            | ".svn"
            | "proc"
            | "sys"
            | "dev"
            | "run"
            | "__pycache__"
            | ".cache"
            | ".gradle"
            | ".m2"
            | ".cargo"
    )
}

fn scan_single_file(
    path: &Path,
    max_file_size: u64,
    res: &mut DeepScanResult,
    artifact_map: &mut BTreeMap<String, ExternalArtifact>,
    runtimes: &mut Vec<DetectedRuntime>,
) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    let len = meta.len();
    if len == 0 || len > max_file_size {
        return;
    }

    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let lower = fname.to_ascii_lowercase();
    let loc_str = path.to_string_lossy();

    let is_archive = lower.ends_with(".jar")
        || lower.ends_with(".war")
        || lower.ends_with(".ear")
        || lower.ends_with(".whl");
    let is_manifest = matches!(
        fname,
        "Cargo.lock"
            | "go.mod"
            | "pom.xml"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "package.json"
            | "METADATA"
            | "PKG-INFO"
            | "requirements.txt"
            | "poetry.lock"
            | "uv.lock"
            | "Pipfile.lock"
            | "composer.lock"
            | "installed.json"
    ) || is_js_bundle_filename(&lower, &loc_str);

    // Fast magic header peek (4 bytes) before reading large non-manifest files!
    if !is_archive && !is_manifest {
        use std::io::Read;
        let Ok(mut f) = fs::File::open(path) else {
            return;
        };
        let mut magic = [0u8; 4];
        if f.read_exact(&mut magic).is_err() {
            return;
        }
        let m32_le = u32::from_le_bytes(magic);
        let m32_be = u32::from_be_bytes(magic);
        let looks_binary_or_sfx = &magic == b"\x7fELF"
            || m32_le == 0xFEED_FACF
            || m32_be == 0xFEED_FACF
            || m32_le == 0xFEED_FACE
            || m32_be == 0xFEED_FACE
            || m32_be == 0xCAFE_BABE
            || &magic[0..2] == b"MZ"
            || (&magic[0..2] == b"#!" && len > 128);
        if !looks_binary_or_sfx {
            return;
        }
    }

    let Ok(raw) = fs::read(path) else {
        return;
    };
    res.scanned_files += 1;
    if is_archive {
        res.scanned_archives += 1;
    } else if !is_manifest {
        res.scanned_binaries += 1;
    }

    let (arts, rts) = inspect_bytes_with_path(&raw, path);
    for a in arts {
        artifact_map.insert(a.artifact_id.clone(), a);
    }
    runtimes.extend(rts);
}
