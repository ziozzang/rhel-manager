//! Deep Rust crate extractor for compiled binaries & workspaces (Stronger than Syft):
//! 1. `.dep-v0` / `__dep_v0` (`cargo-auditable` zlib-compressed dependency graph JSON).
//! 2. Standard `cargo build --release` binaries (without `cargo-auditable`!) via Cargo registry
//!    panic/location strings (`/cargo/registry/src/index.crates.io-.../<crate>-<ver>/...`,
//!    `github.com-...`, `.cargo/git/checkouts/...`) + `rustc` compiler version extraction!
//! 3. Project `Cargo.lock` (v1/v2/v3/v4) package & dependency graph parser.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use flate2::read::ZlibDecoder;
use rhel_core::json::{self, JsonValue};
use rhel_core::model::ExternalArtifact;

use crate::binfmt::{find_subslice_positions, BinaryImage};

pub fn scan_rust_binary(
    img: &BinaryImage<'_>,
    location: &str,
    sha256: &str,
) -> Vec<ExternalArtifact> {
    let rustc_ver = detect_rustc_version(img.data).unwrap_or_default();
    let mut by_key: BTreeMap<(String, String), ExternalArtifact> = BTreeMap::new();

    // 1. Check `.dep-v0` / `__dep_v0` (`cargo-auditable` embedded zlib JSON)
    if let Some(sec_bytes) = img.section_bytes(&[".dep-v0", "__dep_v0", "__DATA,__dep_v0"]) {
        for art in parse_cargo_auditable_section(sec_bytes, location, sha256, &rustc_ver) {
            by_key.insert((art.name.clone(), art.version.clone()), art);
        }
    }

    // 2. Scan `.rodata` / `__cstring` / entire binary for Cargo registry & git checkout paths!
    // Even when `.dep-v0` is absent (99% of standard Rust binaries in the wild!), `#[track_caller]`
    // and panic formatters embed exact `<crate_name>-<semver>` strings from Cargo's registry!
    for (crate_name, crate_ver, registry_src) in extract_crates_from_rodata_paths(img.data) {
        by_key
            .entry((crate_name.clone(), crate_ver.clone()))
            .or_insert_with(|| {
                let mut meta = BTreeMap::new();
                meta.insert("registry_source".to_string(), registry_src);
                ExternalArtifact {
                    artifact_id: format!("cargo:{}@{}@{}", crate_name, crate_ver, location),
                    ecosystem: "cargo".to_string(),
                    purl: format!("pkg:cargo/{}@{}", crate_name, crate_ver),
                    name: crate_name,
                    version: crate_ver,
                    source_kind: "rust-binary-panic-registry".to_string(),
                    location: location.to_string(),
                    parent_binary: location.to_string(),
                    compiler_or_runtime: if rustc_ver.is_empty() {
                        "rustc".to_string()
                    } else {
                        rustc_ver.clone()
                    },
                    sha256: sha256.to_string(),
                    dependencies: Vec::new(),
                    metadata: meta,
                }
            });
    }

    by_key.into_values().collect()
}

pub fn detect_rustc_version(raw: &[u8]) -> Option<String> {
    for pos in find_subslice_positions(raw, b"rustc 1.") {
        let slice = &raw[pos..raw.len().min(pos + 64)];
        // Must start with `rustc 1.<digit>` so packed string literals like `"rustc 1."` are ignored!
        if !slice.get(8).map(|b| b.is_ascii_digit()).unwrap_or(false) {
            continue;
        }
        let end = slice
            .iter()
            .position(|&b| {
                b == 0
                    || b == b'\n'
                    || b == b'\r'
                    || b == b')'
                    || !(b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'('))
            })
            .map(|i| if slice.get(i) == Some(&b')') { i + 1 } else { i })
            .unwrap_or(slice.len());
        if let Ok(s) = std::str::from_utf8(&slice[..end]) {
            let trimmed = s.trim();
            let ver_tok = trimmed.strip_prefix("rustc ").unwrap_or("");
            let core = ver_tok.split(|c: char| c.is_whitespace() || c == '-').next().unwrap_or("");
            if core.split('.').count() >= 3
                && core.split('.').take(3).all(|seg| !seg.is_empty() && seg.bytes().all(|x| x.is_ascii_digit()))
            {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn parse_cargo_auditable_section(
    sec_bytes: &[u8],
    location: &str,
    sha256: &str,
    rustc_ver: &str,
) -> Vec<ExternalArtifact> {
    // `.dep-v0` contains zlib-compressed UTF-8 JSON (sometimes preceded by padding zeros)
    let start = sec_bytes.iter().position(|&b| b != 0).unwrap_or(0);
    let mut dec = ZlibDecoder::new(&sec_bytes[start..]);
    let mut json_str = String::new();
    if dec.read_to_string(&mut json_str).is_err() {
        return Vec::new();
    }
    let Ok(val) = json::parse(&json_str) else {
        return Vec::new();
    };
    let Some(pkgs) = val.get("packages").and_then(|p| p.as_array()) else {
        return Vec::new();
    };

    // Resolve index-based `dependencies: [0, 3, 5]` into `name@version`
    let idx_names: Vec<String> = pkgs
        .iter()
        .map(|p| {
            let n = p.get_str("name");
            let v = p.get_str("version");
            if v.is_empty() { n } else { format!("{}@{}", n, v) }
        })
        .collect();

    let mut out = Vec::new();
    for p in pkgs {
        if p.get_bool("root") && p.get_str("source") == "local" && p.get_str("version").is_empty() {
            continue;
        }
        let name = p.get_str("name");
        let version = p.get_str("version");
        if name.is_empty() || version.is_empty() {
            continue;
        }
        let mut deps = Vec::new();
        if let Some(dep_arr) = p.get("dependencies").and_then(|d| d.as_array()) {
            for idx_val in dep_arr {
                if let Some(idx) = idx_val.as_f64() {
                    if let Some(dn) = idx_names.get(idx as usize) {
                        deps.push(dn.clone());
                    }
                }
            }
        }
        let mut meta = BTreeMap::new();
        let src = p.get_str("source");
        if !src.is_empty() {
            meta.insert("source".to_string(), src);
        }
        let kind = p.get_str("kind");
        if !kind.is_empty() {
            meta.insert("dep_kind".to_string(), kind);
        }
        if p.get_bool("root") {
            meta.insert("root_package".to_string(), "true".to_string());
        }

        out.push(ExternalArtifact {
            artifact_id: format!("cargo:{}@{}@{}", name, version, location),
            ecosystem: "cargo".to_string(),
            purl: format!("pkg:cargo/{}@{}", name, version),
            name,
            version,
            source_kind: "rust-dep-v0".to_string(),
            location: location.to_string(),
            parent_binary: location.to_string(),
            compiler_or_runtime: if rustc_ver.is_empty() {
                "rustc".to_string()
            } else {
                rustc_ver.to_string()
            },
            sha256: sha256.to_string(),
            dependencies: deps,
            metadata: meta,
        });
    }
    out
}

fn extract_crates_from_rodata_paths(raw: &[u8]) -> Vec<(String, String, String)> {
    let mut results: BTreeSet<(String, String, String)> = BTreeSet::new();

    // Match both Unix (`registry/src/`) and Windows (`registry\src\`) Cargo registry layouts
    for needle in [&b"registry/src/"[..], &b"registry\\src\\"[..]] {
        for pos in find_subslice_positions(raw, needle) {
            let after = &raw[pos + needle.len()..];
            let max_scan = after.len().min(180);
            let slice = &after[..max_scan];
            // Extract `<registry_host_dir>/<crate_dir>/`
            let sep_pred = |b: u8| b == b'/' || b == b'\\';
            let Some(first_sep) = slice.iter().position(|&b| sep_pred(b)) else {
                continue;
            };
            let reg_host = match std::str::from_utf8(&slice[..first_sep]) {
                Ok(s) if is_clean_path_component(s) => s,
                _ => continue,
            };
            let rem = &slice[first_sep + 1..];
            let Some(second_sep) = rem.iter().position(|&b| sep_pred(b)) else {
                continue;
            };
            let crate_dir = match std::str::from_utf8(&rem[..second_sep]) {
                Ok(s) if is_clean_path_component(s) => s,
                _ => continue,
            };
            if let Some((cname, cver)) = split_cargo_crate_dir(crate_dir) {
                results.insert((cname, cver, reg_host.to_string()));
            }
        }
    }

    // Match `.cargo/git/checkouts/<crate>-<16hex>/<rev>/`
    for needle in [&b"cargo/git/checkouts/"[..], &b"cargo\\git\\checkouts\\"[..]] {
        for pos in find_subslice_positions(raw, needle) {
            let after = &raw[pos + needle.len()..];
            let slice = &after[..after.len().min(160)];
            let sep_pred = |b: u8| b == b'/' || b == b'\\';
            let Some(first_sep) = slice.iter().position(|&b| sep_pred(b)) else {
                continue;
            };
            let checkout_dir = match std::str::from_utf8(&slice[..first_sep]) {
                Ok(s) if is_clean_path_component(s) => s,
                _ => continue,
            };
            let rem = &slice[first_sep + 1..];
            let Some(second_sep) = rem.iter().position(|&b| sep_pred(b)) else {
                continue;
            };
            let rev = match std::str::from_utf8(&rem[..second_sep]) {
                Ok(s) if is_clean_path_component(s) && !s.is_empty() => s,
                _ => continue,
            };
            // `<crate>-<hash>`
            if let Some((cname, hash_tail)) = checkout_dir.rsplit_once('-') {
                if !cname.is_empty() && hash_tail.chars().all(|c| c.is_ascii_hexdigit()) {
                    results.insert((
                        cname.to_string(),
                        format!("0.0.0-git.{}", rev),
                        "cargo-git-checkout".to_string(),
                    ));
                }
            }
        }
    }

    results.into_iter().collect()
}

fn is_clean_path_component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'+'))
}

/// Splits `<crate-name>-<version>` accurately even when `<crate-name>` contains hyphens
/// (e.g., `tokio-util-0.7.11` -> `("tokio-util", "0.7.11")`,
/// `zstd-safe-7.2.1+zstd.1.5.6` -> `("zstd-safe", "7.2.1+zstd.1.5.6")`,
/// `serde-1.0.210-rc.1` -> `("serde", "1.0.210-rc.1")`).
pub fn split_cargo_crate_dir(dir_name: &str) -> Option<(String, String)> {
    let bytes = dir_name.as_bytes();
    for i in 1..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
            let name_cand = &dir_name[..i];
            let ver_cand = &dir_name[i + 1..];
            if is_valid_crate_name(name_cand) && looks_like_semver(ver_cand) {
                return Some((name_cand.to_string(), ver_cand.to_string()));
            }
        }
    }
    None
}

fn is_valid_crate_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn looks_like_semver(s: &str) -> bool {
    let base = s.split(['-', '+']).next().unwrap_or(s);
    let mut parts = base.split('.');
    let Some(maj) = parts.next() else { return false };
    let Some(min) = parts.next() else { return false };
    let Some(pat) = parts.next() else { return false };
    parts.next().is_none()
        && !maj.is_empty()
        && !min.is_empty()
        && !pat.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
        && pat.bytes().all(|b| b.is_ascii_digit())
}

/// Parses a `Cargo.lock` file (`[[package]]` entries) into `ExternalArtifact` items.
pub fn parse_cargo_lock(content: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let mut out = Vec::new();
    let mut cur_name = String::new();
    let mut cur_ver = String::new();
    let mut cur_src = String::new();
    let mut cur_deps: Vec<String> = Vec::new();
    let mut in_pkg = false;
    let mut in_deps = false;

    let flush_pkg = |out: &mut Vec<ExternalArtifact>,
                     name: &mut String,
                     ver: &mut String,
                     src: &mut String,
                     deps: &mut Vec<String>| {
        if !name.is_empty() && !ver.is_empty() {
            let mut meta = BTreeMap::new();
            if !src.is_empty() {
                meta.insert("source".to_string(), src.clone());
            }
            out.push(ExternalArtifact {
                artifact_id: format!("cargo:{}@{}@{}", name, ver, location),
                ecosystem: "cargo".to_string(),
                purl: format!("pkg:cargo/{}@{}", name, ver),
                name: name.clone(),
                version: ver.clone(),
                source_kind: "cargo-lock".to_string(),
                location: location.to_string(),
                parent_binary: String::new(),
                compiler_or_runtime: "cargo".to_string(),
                sha256: sha256.to_string(),
                dependencies: deps.clone(),
                metadata: meta,
            });
        }
        name.clear();
        ver.clear();
        src.clear();
        deps.clear();
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if in_pkg {
                flush_pkg(&mut out, &mut cur_name, &mut cur_ver, &mut cur_src, &mut cur_deps);
            }
            in_pkg = true;
            in_deps = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if line.starts_with('[') {
            flush_pkg(&mut out, &mut cur_name, &mut cur_ver, &mut cur_src, &mut cur_deps);
            in_pkg = false;
            in_deps = false;
            continue;
        }
        if in_deps {
            if line.starts_with(']') {
                in_deps = false;
            } else {
                let dep = line.trim_matches(',').trim().trim_matches('"');
                if !dep.is_empty() {
                    let normalized = dep
                        .split_whitespace()
                        .take(2)
                        .collect::<Vec<_>>()
                        .join("@");
                    cur_deps.push(normalized);
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("name =") {
            cur_name = unquote_toml(rest);
        } else if let Some(rest) = line.strip_prefix("version =") {
            cur_ver = unquote_toml(rest);
        } else if let Some(rest) = line.strip_prefix("source =") {
            cur_src = unquote_toml(rest);
        } else if let Some(rest) = line.strip_prefix("dependencies =") {
            let r = rest.trim();
            if r.starts_with('[') && r.ends_with(']') {
                let inner = &r[1..r.len() - 1];
                for item in inner.split(',') {
                    let d = item.trim().trim_matches('"');
                    if !d.is_empty() {
                        cur_deps.push(d.split_whitespace().take(2).collect::<Vec<_>>().join("@"));
                    }
                }
            } else if r.starts_with('[') {
                in_deps = true;
            }
        }
    }
    if in_pkg {
        flush_pkg(&mut out, &mut cur_name, &mut cur_ver, &mut cur_src, &mut cur_deps);
    }
    out
}

fn unquote_toml(s: &str) -> String {
    s.trim().trim_matches('"').trim_matches('\'').to_string()
}

/// Builds a synthetic `.dep-v0` section payload (`zlib(JSON)`) for unit testing or tooling.
pub fn encode_cargo_auditable_payload(json_payload: &JsonValue) -> Vec<u8> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = enc.write_all(json_payload.to_json_string().as_bytes());
    enc.finish().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect_single_artifact_file;
    use rhel_core::json::obj;

    #[test]
    fn test_extract_real_crates_from_current_rust_test_binary() {
        let exe = std::env::current_exe().expect("current_exe");
        let (arts, _) = inspect_single_artifact_file(&exe).expect("inspect rust binary");
        let crates: Vec<_> = arts.iter().filter(|a| a.ecosystem == "cargo").collect();
        assert!(
            !crates.is_empty(),
            "expected real crates extracted from native Rust binary {}, got {:?}",
            exe.display(),
            arts
        );
        assert!(crates
            .iter()
            .any(|c| c.name == "flate2" || c.name == "crc32fast" || c.name == "miniz_oxide"));
    }

    #[test]
    fn test_cargo_auditable_zlib_and_cargo_lock_parsing() {
        let payload = obj(vec![(
            "packages",
            JsonValue::Array(vec![
                obj(vec![
                    ("name", JsonValue::String("app-srv".into())),
                    ("version", JsonValue::String("0.2.0".into())),
                    ("root", JsonValue::Bool(true)),
                    ("dependencies", JsonValue::Array(vec![JsonValue::Number(1.0)])),
                ]),
                obj(vec![
                    ("name", JsonValue::String("h2".into())),
                    ("version", JsonValue::String("0.3.24".into())),
                ]),
            ]),
        )]);
        let compressed = encode_cargo_auditable_payload(&payload);
        let parsed =
            parse_cargo_auditable_section(&compressed, "app/app-srv", "sha1", "rustc 1.78.0");
        assert_eq!(parsed.len(), 2);
        assert!(parsed.iter().any(|p| p.name == "h2" && p.version == "0.3.24"));

        let lock = r#"
[[package]]
name = "rustls"
version = "0.21.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "sct 0.7.1",
]
"#;
        let lock_arts = parse_cargo_lock(lock, "/app/Cargo.lock", "sha2");
        assert_eq!(lock_arts.len(), 1);
        assert_eq!(lock_arts[0].name, "rustls");
        assert_eq!(lock_arts[0].version, "0.21.10");
    }
}
