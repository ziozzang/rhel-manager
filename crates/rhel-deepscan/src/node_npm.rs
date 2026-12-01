//! Deep Node.js / NPM / Compiled JS Binary & Bundle Analyzer:
//! 1. Node.js Single Executable Applications (`NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2`).
//! 2. Vercel `pkg` / `@yao-pkg/pkg` compiled binaries (`/snapshot/.../node_modules/<pkg>/package.json`).
//! 3. Bun (`---- Bun! ----`) & Deno (`d3n0l4nd`) standalone compiled JS executables.
//! 4. Bundled/Minified JS (`webpack`, `esbuild`, `rollup`, `ncc`) & `.js.map` sourcemaps.
//! 5. Filesystem `node_modules/**/package.json`, `package-lock.json` (v1/v2/v3), `yarn.lock`, `pnpm-lock.yaml`.

use std::collections::{BTreeMap, BTreeSet};

use rhel_core::json::{self, JsonValue};
use rhel_core::model::ExternalArtifact;

use crate::binfmt::find_subslice_positions;

const NODE_SEA_FUSE: &[u8] = b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2";
const BUN_TRAILER: &[u8] = b"---- Bun! ----";
const DENO_TRAILER: &[u8] = b"d3n0l4nd";

pub fn scan_node_compiled_binary(
    raw: &[u8],
    location: &str,
    sha256: &str,
) -> Vec<ExternalArtifact> {
    let is_sea = !find_subslice_positions(raw, NODE_SEA_FUSE).is_empty();
    let is_pkg = !find_subslice_positions(raw, b"/snapshot/").is_empty()
        || !find_subslice_positions(raw, b"C:\\snapshot\\").is_empty()
        || !find_subslice_positions(raw, b"PAYLOAD_POSITION").is_empty();
    let is_bun = !find_subslice_positions(raw, BUN_TRAILER).is_empty();
    let is_deno = !find_subslice_positions(raw, DENO_TRAILER).is_empty();

    if !is_sea && !is_pkg && !is_bun && !is_deno {
        return Vec::new();
    }

    let runtime_label = if is_bun {
        "bun-standalone".to_string()
    } else if is_deno {
        "deno-standalone".to_string()
    } else if let Some(nv) = extract_embedded_node_version(raw) {
        format!("node-{}", nv)
    } else if is_sea {
        "node-sea".to_string()
    } else {
        "node-pkg".to_string()
    };

    let source_kind = if is_sea {
        "node-sea-binary"
    } else if is_pkg {
        "npm-pkg-snapshot-binary"
    } else if is_bun {
        "bun-compiled-binary"
    } else {
        "deno-compiled-binary"
    };

    let mut found: BTreeMap<(String, String), ExternalArtifact> = BTreeMap::new();

    // Emit embedded Node.js runtime itself if version was extracted from the binary!
    if let Some(nv) = extract_embedded_node_version(raw) {
        found.insert(
            ("node".to_string(), nv.clone()),
            ExternalArtifact {
                artifact_id: format!("npm:node@{}@{}", nv, location),
                ecosystem: "npm".to_string(),
                purl: format!("pkg:generic/node@{}", nv),
                name: "node".to_string(),
                version: nv,
                source_kind: source_kind.to_string(),
                location: location.to_string(),
                parent_binary: location.to_string(),
                compiler_or_runtime: runtime_label.clone(),
                sha256: sha256.to_string(),
                dependencies: Vec::new(),
                metadata: BTreeMap::new(),
            },
        );
    }

    // 1. Extract embedded `package.json` objects (`{"name":"...","version":"..."}`) inside `pkg` snapshots / SEA blobs
    for (name, ver, deps) in scan_embedded_package_jsons(raw) {
        found
            .entry((name.clone(), ver.clone()))
            .or_insert_with(|| ExternalArtifact {
                artifact_id: format!("npm:{}@{}@{}", name, ver, location),
                ecosystem: "npm".to_string(),
                purl: format_npm_purl(&name, &ver),
                name,
                version: ver,
                source_kind: source_kind.to_string(),
                location: location.to_string(),
                parent_binary: location.to_string(),
                compiler_or_runtime: runtime_label.clone(),
                sha256: sha256.to_string(),
                dependencies: deps,
                metadata: BTreeMap::new(),
            });
    }

    // 2. Extract Deno / Bun `npm:<pkg>@<ver>` & `.pnpm/<pkg>@<ver>` specifiers + JS license banners
    for (name, ver) in extract_js_bundle_specifiers_from_bytes(raw) {
        found
            .entry((name.clone(), ver.clone()))
            .or_insert_with(|| ExternalArtifact {
                artifact_id: format!("npm:{}@{}@{}", name, ver, location),
                ecosystem: "npm".to_string(),
                purl: format_npm_purl(&name, &ver),
                name,
                version: ver,
                source_kind: source_kind.to_string(),
                location: location.to_string(),
                parent_binary: location.to_string(),
                compiler_or_runtime: runtime_label.clone(),
                sha256: sha256.to_string(),
                dependencies: Vec::new(),
                metadata: BTreeMap::new(),
            });
    }

    found.into_values().collect()
}

fn extract_embedded_node_version(raw: &[u8]) -> Option<String> {
    for marker in [&b"Node.js v"[..], &b"node/v"[..]] {
        for pos in find_subslice_positions(raw, marker) {
            let after = &raw[pos + marker.len()..];
            let slice = &after[..after.len().min(20)];
            let end = slice
                .iter()
                .position(|&b| !(b.is_ascii_digit() || b == b'.'))
                .unwrap_or(slice.len());
            if end >= 5 {
                if let Ok(v) = std::str::from_utf8(&slice[..end]) {
                    if v.split('.').count() == 3 {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

fn scan_embedded_package_jsons(raw: &[u8]) -> Vec<(String, String, Vec<String>)> {
    let mut results = Vec::new();
    for pos in find_subslice_positions(raw, b"\"name\"") {
        // Walk backwards up to 128 bytes to find enclosing `{`
        let lookback = pos.saturating_sub(128);
        let Some(rel_brace) = raw[lookback..=pos].iter().rposition(|&b| b == b'{') else {
            continue;
        };
        let obj_start = lookback + rel_brace;
        // Walk forward balanced braces up to 16KB
        let max_end = raw.len().min(obj_start + 16384);
        if let Some(json_slice) = slice_balanced_json_object(&raw[obj_start..max_end]) {
            if !json_slice.windows(9).any(|w| w == b"\"version\"") {
                continue;
            }
            if let Ok(txt) = std::str::from_utf8(json_slice) {
                if let Ok(val) = json::parse(txt) {
                    let name = val.get_str("name");
                    let ver = val.get_str("version");
                    if is_valid_npm_pkg_name(&name) && is_valid_npm_version(&ver) {
                        let deps = extract_deps_from_pkg_json(&val);
                        results.push((name, ver, deps));
                    }
                }
            }
        }
    }
    results
}

fn slice_balanced_json_object(buf: &[u8]) -> Option<&[u8]> {
    if buf.first().copied() != Some(b'{') {
        return None;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, &b) in buf.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&buf[..=i]);
                }
            }
            c if c < 0x09 => return None,
            _ => {}
        }
    }
    None
}

/// Scans compiled/minified JS bundles (`*.bundle.js`, `dist/*.js`) and `.js.map` sourcemaps.
pub fn scan_js_bundle_or_sourcemap(
    content: &str,
    location: &str,
    sha256: &str,
) -> Vec<ExternalArtifact> {
    let mut found: BTreeMap<(String, String), String> = BTreeMap::new();

    // 1. If `.js.map` JSON sourcemap, inspect `sources` paths (`.pnpm/<pkg>@<ver>`, `node_modules/...`)
    if location.ends_with(".map") || content.trim_start().starts_with('{') {
        if let Ok(val) = json::parse(content) {
            for src in val.get_string_vec("sources") {
                if let Some((n, v)) = parse_pnpm_or_url_path_version(&src) {
                    found.insert((n, v), "js-sourcemap".to_string());
                }
            }
        }
    }

    // 2. Scan inline `package.json` objects bundled by webpack / esbuild / ncc
    for (name, ver, _) in scan_embedded_package_jsons(content.as_bytes()) {
        found.entry((name, ver)).or_insert_with(|| "js-bundle-pkg-json".to_string());
    }

    // 3. Scan `@license` / `/*! <pkg> v<ver> */` banners & `npm:` / `.pnpm/` specifiers
    for (name, ver) in extract_js_bundle_specifiers_from_bytes(content.as_bytes()) {
        found.entry((name, ver)).or_insert_with(|| "js-bundle-banner".to_string());
    }

    let mut out = Vec::new();
    for ((name, ver), kind) in found {
        out.push(ExternalArtifact {
            artifact_id: format!("npm:{}@{}@{}", name, ver, location),
            ecosystem: "npm".to_string(),
            purl: format_npm_purl(&name, &ver),
            name,
            version: ver,
            source_kind: kind,
            location: location.to_string(),
            parent_binary: location.to_string(),
            compiler_or_runtime: "js-bundle".to_string(),
            sha256: sha256.to_string(),
            dependencies: Vec::new(),
            metadata: BTreeMap::new(),
        });
    }
    out
}

fn extract_js_bundle_specifiers_from_bytes(raw: &[u8]) -> Vec<(String, String)> {
    let mut out = BTreeSet::new();

    // `npm:<pkg>@<ver>` or `npm:@scope/pkg@<ver>` (Deno / Bun / esbuild)
    for pos in find_subslice_positions(raw, b"npm:") {
        let after = &raw[pos + 4..raw.len().min(pos + 100)];
        let end = after
            .iter()
            .position(|&b| matches!(b, 0 | b'"' | b'\'' | b' ' | b'\n' | b'\r' | b')' | b';' | b','))
            .unwrap_or(after.len());
        if let Ok(spec) = std::str::from_utf8(&after[..end]) {
            // Strip subpath after version (`/index.js`)
            if let Some((pkg_ver, _)) = split_npm_spec_with_version(spec) {
                out.insert(pkg_ver);
            }
        }
    }

    // `.pnpm/<pkg>@<ver>` paths in bundles / sourcemaps
    for pos in find_subslice_positions(raw, b".pnpm/") {
        let after = &raw[pos + 6..raw.len().min(pos + 120)];
        let end = after
            .iter()
            .position(|&b| matches!(b, b'/' | b'\\' | b'"' | b'\'' | 0))
            .unwrap_or(after.len());
        if let Ok(seg) = std::str::from_utf8(&after[..end]) {
            if let Some((n, v)) = parse_pnpm_segment(seg) {
                out.insert((n, v));
            }
        }
    }

    // `/*! <pkg> v<ver>` or `@license <pkg> v<ver>` or `* <pkg> v<ver>`
    for marker in [&b"/*! "[..], &b"@license "[..]] {
        for pos in find_subslice_positions(raw, marker) {
            let after = &raw[pos + marker.len()..raw.len().min(pos + 96)];
            let line_end = after
                .iter()
                .position(|&b| b == b'\n' || b == b'\r' || b == b'*' || b == 0)
                .unwrap_or(after.len());
            if let Ok(line) = std::str::from_utf8(&after[..line_end]) {
                let mut toks = line.split_whitespace();
                if let (Some(raw_name), Some(raw_ver)) = (toks.next(), toks.next()) {
                    let cname = raw_name.trim_matches(|c: char| c == ',' || c == ':').to_ascii_lowercase();
                    let cver = raw_ver.trim_start_matches('v').trim_matches(|c: char| c == ',' || c == ';');
                    if is_valid_npm_pkg_name(&cname) && is_valid_npm_version(cver) {
                        out.insert((cname, cver.to_string()));
                    }
                }
            }
        }
    }

    out.into_iter().collect()
}

fn split_npm_spec_with_version(spec: &str) -> Option<((String, String), &str)> {
    // `@scope/name@1.2.3/sub` or `lodash@4.17.20/fp`
    let at_idx = if spec.starts_with('@') {
        spec[1..].find('@').map(|i| i + 1)?
    } else {
        spec.find('@')?
    };
    let name = &spec[..at_idx];
    let rest = &spec[at_idx + 1..];
    let ver_end = rest.find('/').unwrap_or(rest.len());
    let ver = &rest[..ver_end];
    if is_valid_npm_pkg_name(name) && is_valid_npm_version(ver) {
        Some(((name.to_string(), ver.to_string()), &rest[ver_end..]))
    } else {
        None
    }
}

fn parse_pnpm_or_url_path_version(src: &str) -> Option<(String, String)> {
    if let Some(idx) = src.find(".pnpm/") {
        let rem = &src[idx + 6..];
        let seg = rem.split('/').next()?;
        return parse_pnpm_segment(seg);
    }
    None
}

fn parse_pnpm_segment(seg: &str) -> Option<(String, String)> {
    // `@babel+core@7.24.0_...` or `lodash@4.17.20`
    let clean = seg.split('_').next().unwrap_or(seg);
    let at_idx = if clean.starts_with('@') {
        clean[1..].find('@').map(|i| i + 1)?
    } else {
        clean.find('@')?
    };
    let name = clean[..at_idx].replace('+', "/");
    let ver = &clean[at_idx + 1..];
    if is_valid_npm_pkg_name(&name) && is_valid_npm_version(ver) {
        Some((name, ver.to_string()))
    } else {
        None
    }
}

/// Parses a `package.json` file (inside `node_modules/<pkg>/package.json` or app root).
pub fn parse_package_json(
    content: &str,
    location: &str,
    sha256: &str,
    is_node_modules: bool,
) -> Option<ExternalArtifact> {
    let val = json::parse(content).ok()?;
    let name = val.get_str("name");
    let ver = val.get_str("version");
    if !is_valid_npm_pkg_name(&name) || !is_valid_npm_version(&ver) {
        return None;
    }
    let deps = extract_deps_from_pkg_json(&val);
    Some(ExternalArtifact {
        artifact_id: format!("npm:{}@{}@{}", name, ver, location),
        ecosystem: "npm".to_string(),
        purl: format_npm_purl(&name, &ver),
        name,
        version: ver,
        source_kind: if is_node_modules {
            "node-modules-pkg-json".to_string()
        } else {
            "app-package-json".to_string()
        },
        location: location.to_string(),
        parent_binary: String::new(),
        compiler_or_runtime: "npm".to_string(),
        sha256: sha256.to_string(),
        dependencies: deps,
        metadata: BTreeMap::new(),
    })
}

/// Parses `package-lock.json` (v1 `dependencies` + v2/v3 `packages`).
pub fn parse_package_lock_json(content: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let Ok(val) = json::parse(content) else {
        return Vec::new();
    };
    let mut by_key: BTreeMap<(String, String), ExternalArtifact> = BTreeMap::new();

    // v2 / v3 `packages` map (`"node_modules/lodash": { "version": "4.17.20", ... }`)
    if let Some(pkgs) = val.get("packages").and_then(|p| p.as_object()) {
        for (pkg_path, pval) in pkgs {
            if pkg_path.is_empty() {
                continue;
            }
            let explicit_name = pval.get_str("name");
            let name = if !explicit_name.is_empty() {
                explicit_name
            } else if let Some((_, tail)) = pkg_path.rsplit_once("node_modules/") {
                tail.to_string()
            } else {
                continue;
            };
            let ver = pval.get_str("version");
            if is_valid_npm_pkg_name(&name) && is_valid_npm_version(&ver) {
                let deps = extract_deps_from_pkg_json(pval);
                by_key.insert(
                    (name.clone(), ver.clone()),
                    ExternalArtifact {
                        artifact_id: format!("npm:{}@{}@{}", name, ver, location),
                        ecosystem: "npm".to_string(),
                        purl: format_npm_purl(&name, &ver),
                        name,
                        version: ver,
                        source_kind: "npm-package-lock".to_string(),
                        location: location.to_string(),
                        parent_binary: String::new(),
                        compiler_or_runtime: "npm".to_string(),
                        sha256: sha256.to_string(),
                        dependencies: deps,
                        metadata: BTreeMap::new(),
                    },
                );
            }
        }
    }

    // v1 `dependencies` map (recursive)
    if by_key.is_empty() {
        if let Some(deps) = val.get("dependencies").and_then(|d| d.as_object()) {
            collect_v1_npm_lock_deps(deps, location, sha256, &mut by_key);
        }
    }

    by_key.into_values().collect()
}

fn collect_v1_npm_lock_deps(
    deps: &BTreeMap<String, JsonValue>,
    location: &str,
    sha256: &str,
    out: &mut BTreeMap<(String, String), ExternalArtifact>,
) {
    for (name, dval) in deps {
        let ver = dval.get_str("version");
        if is_valid_npm_pkg_name(name) && is_valid_npm_version(&ver) {
            out.entry((name.clone(), ver.clone())).or_insert_with(|| ExternalArtifact {
                artifact_id: format!("npm:{}@{}@{}", name, ver, location),
                ecosystem: "npm".to_string(),
                purl: format_npm_purl(name, &ver),
                name: name.clone(),
                version: ver,
                source_kind: "npm-package-lock-v1".to_string(),
                location: location.to_string(),
                parent_binary: String::new(),
                compiler_or_runtime: "npm".to_string(),
                sha256: sha256.to_string(),
                dependencies: Vec::new(),
                metadata: BTreeMap::new(),
            });
        }
        if let Some(nested) = dval.get("dependencies").and_then(|n| n.as_object()) {
            collect_v1_npm_lock_deps(nested, location, sha256, out);
        }
    }
}

/// Parses `yarn.lock` (classic v1 & Berry v2+).
pub fn parse_yarn_lock(content: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let mut by_key: BTreeMap<(String, String), ExternalArtifact> = BTreeMap::new();
    let mut cur_names: Vec<String> = Vec::new();

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("__metadata:") {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
            cur_names.clear();
            let hdr = trimmed.trim_end_matches(':').trim_matches('"');
            for spec in hdr.split(',') {
                let s = spec.trim().trim_matches('"');
                let at_idx = if s.starts_with('@') {
                    s[1..].find('@').map(|i| i + 1)
                } else {
                    s.find('@')
                };
                if let Some(idx) = at_idx {
                    let pkg_name = &s[..idx];
                    if is_valid_npm_pkg_name(pkg_name) {
                        cur_names.push(pkg_name.to_string());
                    }
                }
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("version ")
            .or_else(|| trimmed.strip_prefix("version:"))
        {
            let ver = rest.trim().trim_matches('"').to_string();
            if is_valid_npm_version(&ver) {
                for name in &cur_names {
                    by_key
                        .entry((name.clone(), ver.clone()))
                        .or_insert_with(|| ExternalArtifact {
                            artifact_id: format!("npm:{}@{}@{}", name, ver, location),
                            ecosystem: "npm".to_string(),
                            purl: format_npm_purl(name, &ver),
                            name: name.clone(),
                            version: ver.clone(),
                            source_kind: "yarn-lock".to_string(),
                            location: location.to_string(),
                            parent_binary: String::new(),
                            compiler_or_runtime: "yarn".to_string(),
                            sha256: sha256.to_string(),
                            dependencies: Vec::new(),
                            metadata: BTreeMap::new(),
                        });
                }
                cur_names.clear();
            }
        }
    }
    by_key.into_values().collect()
}

/// Parses `pnpm-lock.yaml` (v5 / v6 / v9 `packages:` keys).
pub fn parse_pnpm_lock(content: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let mut by_key: BTreeMap<(String, String), ExternalArtifact> = BTreeMap::new();
    let mut in_packages = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') {
            in_packages = trimmed == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if (indent == 2 || indent == 4) && trimmed.ends_with(':') {
            let key = trimmed
                .trim_end_matches(':')
                .trim_matches('\'')
                .trim_matches('"')
                .trim_start_matches('/');
            // Remove peer suffix `(react@18.2.0)` or `_react@18.2.0`
            let base = key.split('(').next().unwrap_or(key);
            let base = base.split('_').next().unwrap_or(base);
            let parsed = if let Some((idx, sep_len)) = if base.starts_with('@') {
                base[1..]
                    .find('@')
                    .map(|i| (i + 1, 1))
                    .or_else(|| {
                        // v5 `/@scope/pkg/1.2.3`
                        let second_slash = base[1..].find('/').map(|s1| {
                            base[1 + s1 + 1..]
                                .find('/')
                                .map(|s2| 1 + s1 + 1 + s2)
                        })??;
                        Some((second_slash, 1))
                    })
            } else {
                base.find('@')
                    .map(|i| (i, 1))
                    .or_else(|| base.find('/').map(|i| (i, 1)))
            } {
                let n = &base[..idx];
                let v = &base[idx + sep_len..];
                Some((n.to_string(), v.to_string()))
            } else {
                None
            };

            if let Some((name, ver)) = parsed {
                if is_valid_npm_pkg_name(&name) && is_valid_npm_version(&ver) {
                    by_key
                        .entry((name.clone(), ver.clone()))
                        .or_insert_with(|| ExternalArtifact {
                            artifact_id: format!("npm:{}@{}@{}", name, ver, location),
                            ecosystem: "npm".to_string(),
                            purl: format_npm_purl(&name, &ver),
                            name,
                            version: ver,
                            source_kind: "pnpm-lock".to_string(),
                            location: location.to_string(),
                            parent_binary: String::new(),
                            compiler_or_runtime: "pnpm".to_string(),
                            sha256: sha256.to_string(),
                            dependencies: Vec::new(),
                            metadata: BTreeMap::new(),
                        });
                }
            }
        }
    }
    by_key.into_values().collect()
}

fn extract_deps_from_pkg_json(val: &JsonValue) -> Vec<String> {
    let mut deps = Vec::new();
    if let Some(m) = val.get("dependencies").and_then(|d| d.as_object()) {
        for (k, v) in m {
            if let Some(vs) = v.as_str() {
                deps.push(format!("{}@{}", k, vs));
            } else {
                deps.push(k.clone());
            }
        }
    }
    deps
}

pub fn format_npm_purl(name: &str, ver: &str) -> String {
    if let Some(scoped) = name.strip_prefix('@') {
        format!("pkg:npm/%40{}@{}", scoped, ver)
    } else {
        format!("pkg:npm/{}@{}", name, ver)
    }
}

pub fn is_valid_npm_pkg_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 120 || s.starts_with('.') || s.starts_with('_') {
        return false;
    }
    if let Some(rest) = s.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        !scope.is_empty()
            && !pkg.is_empty()
            && !pkg.contains('/')
            && scope.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            && pkg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    } else {
        !s.contains('/')
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    }
}

pub fn is_valid_npm_version(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let base = s.split(['-', '+']).next().unwrap_or(s);
    let mut parts = base.split('.');
    let (Some(a), Some(b), Some(c)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    parts.next().is_none()
        && !a.is_empty()
        && !b.is_empty()
        && !c.is_empty()
        && a.bytes().all(|x| x.is_ascii_digit())
        && b.bytes().all(|x| x.is_ascii_digit())
        && c.bytes().all(|x| x.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_sea_vercel_pkg_sourcemap_and_lockfiles() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"Node.js v20.10.0\0");
        raw.extend_from_slice(b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1\0");
        raw.extend_from_slice(b"/snapshot/app/node_modules/lodash/package.json\0");
        raw.extend_from_slice(br#"{"name":"lodash","version":"4.17.20"}"#);

        let arts = scan_node_compiled_binary(&raw, "/opt/bin/edge-cli", "sha1");
        assert!(arts.iter().any(|a| a.name == "lodash" && a.version == "4.17.20"));

        let smap = r#"{"version":3,"sources":["../node_modules/.pnpm/axios@1.5.1/node_modules/axios/index.js"]}"#;
        let sm_arts = scan_js_bundle_or_sourcemap(smap, "/opt/dist/app.min.js.map", "sha2");
        assert!(sm_arts.iter().any(|a| a.name == "axios" && a.version == "1.5.1"));

        let pnpm = "lockfileVersion: '6.0'\npackages:\n  /express@4.18.2:\n    resolution: {integrity: sha512-x}\n";
        let pnpm_arts = parse_pnpm_lock(pnpm, "/opt/pnpm-lock.yaml", "sha3");
        assert!(pnpm_arts.iter().any(|a| a.name == "express" && a.version == "4.18.2"));
    }
}
