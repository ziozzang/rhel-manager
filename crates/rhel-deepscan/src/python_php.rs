//! Python (`dist-info`, `egg-info`, `.whl`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`,
//! `uv.lock`, and compiled **PyInstaller** `MEI` binaries) & PHP (`composer.lock`, `installed.json`)
//! deep package analyzer.

use std::collections::{BTreeMap, BTreeSet};

use rhel_core::json;
use rhel_core::model::ExternalArtifact;
use rhel_core::sha256::sha256_hex;

use crate::binfmt::find_subslice_positions;
use crate::jvm_jar::{parse_zip_entries, read_zip_entry_bytes};

const PYINSTALLER_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

/// Detects and extracts embedded Python runtime + dist-info packages from PyInstaller standalone binaries!
pub fn scan_pyinstaller_binary(
    raw: &[u8],
    location: &str,
    sha256: &str,
) -> Vec<ExternalArtifact> {
    if find_subslice_positions(raw, PYINSTALLER_MAGIC).is_empty() {
        return Vec::new();
    }

    let mut py_ver = String::new();
    for marker in [&b"libpython3."[..], &b"python3."[..], &b"python3"[..]] {
        for pos in find_subslice_positions(raw, marker) {
            let slice = &raw[pos..raw.len().min(pos + 24)];
            let end = slice
                .iter()
                .position(|&b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'_'))
                .unwrap_or(slice.len());
            if let Ok(tok) = std::str::from_utf8(&slice[..end]) {
                if let Some(digits) = tok
                    .strip_prefix("libpython")
                    .or_else(|| tok.strip_prefix("python"))
                {
                    let v_part = digits.split(".so").next().unwrap_or(digits).trim_end_matches('d');
                    if v_part.starts_with("3.") && v_part.len() >= 3 {
                        py_ver = format!("python-{}", v_part);
                        break;
                    } else if v_part.len() == 3 && v_part.starts_with('3') && v_part.chars().all(|c| c.is_ascii_digit()) {
                        py_ver = format!("python-3.{}", &v_part[1..]);
                        break;
                    }
                }
            }
        }
        if !py_ver.is_empty() {
            break;
        }
    }

    let runtime = if py_ver.is_empty() {
        "pyinstaller".to_string()
    } else {
        py_ver
    };

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    // PyInstaller embeds `<pkg>-<ver>.dist-info` paths in its CArchive TOC!
    for suffix in [&b".dist-info"[..], &b".egg-info"[..]] {
        for pos in find_subslice_positions(raw, suffix) {
            let lookback = pos.saturating_sub(96);
            let window = &raw[lookback..pos];
            let start = window
                .iter()
                .rposition(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
                .map(|i| i + 1)
                .unwrap_or(0);
            if let Ok(stem) = std::str::from_utf8(&window[start..]) {
                if let Some((raw_name, raw_ver)) = stem.rsplit_once('-') {
                    let name = normalize_pypi_name(raw_name);
                    if !name.is_empty()
                        && raw_ver.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                        && seen.insert((name.clone(), raw_ver.to_string()))
                    {
                        out.push(ExternalArtifact {
                            artifact_id: format!("pypi:{}@{}@{}", name, raw_ver, location),
                            ecosystem: "pypi".to_string(),
                            purl: format!("pkg:pypi/{}@{}", name, raw_ver),
                            name,
                            version: raw_ver.to_string(),
                            source_kind: "pyinstaller-binary".to_string(),
                            location: location.to_string(),
                            parent_binary: location.to_string(),
                            compiler_or_runtime: runtime.clone(),
                            sha256: sha256.to_string(),
                            dependencies: Vec::new(),
                            metadata: BTreeMap::new(),
                        });
                    }
                }
            }
        }
    }

    // Even if `.dist-info` was stripped, emit the PyInstaller embedded CPython runtime artifact
    if let Some(v) = runtime.strip_prefix("python-") {
        out.push(ExternalArtifact {
            artifact_id: format!("pypi:cpython@{}@{}", v, location),
            ecosystem: "pypi".to_string(),
            purl: format!("pkg:generic/python@{}", v),
            name: "python".to_string(),
            version: v.to_string(),
            source_kind: "pyinstaller-binary".to_string(),
            location: location.to_string(),
            parent_binary: location.to_string(),
            compiler_or_runtime: runtime,
            sha256: sha256.to_string(),
            dependencies: Vec::new(),
            metadata: BTreeMap::new(),
        });
    }

    out
}

/// Parses Python `METADATA` (`.dist-info/METADATA`) or `PKG-INFO` (`.egg-info/PKG-INFO`).
pub fn parse_python_metadata(
    content: &str,
    location: &str,
    sha256: &str,
    runtime_hint: &str,
) -> Option<ExternalArtifact> {
    let mut name = String::new();
    let mut version = String::new();
    let mut requires = Vec::new();

    for raw_line in content.lines() {
        if raw_line.trim().is_empty() && !name.is_empty() && !version.is_empty() {
            break; // End of RFC 822 headers before description body
        }
        if let Some(v) = raw_line.strip_prefix("Name:") {
            if name.is_empty() {
                name = normalize_pypi_name(v.trim());
            }
        } else if let Some(v) = raw_line.strip_prefix("Version:") {
            if version.is_empty() {
                version = v.trim().to_string();
            }
        } else if let Some(v) = raw_line.strip_prefix("Requires-Dist:") {
            let dep = v.split(';').next().unwrap_or(v).trim();
            let dep_name = dep
                .split(|c: char| matches!(c, ' ' | '(' | '>' | '<' | '=' | '!' | '~'))
                .next()
                .unwrap_or("")
                .trim();
            if !dep_name.is_empty() {
                requires.push(normalize_pypi_name(dep_name));
            }
        }
    }

    if name.is_empty() || version.is_empty() {
        return None;
    }

    Some(ExternalArtifact {
        artifact_id: format!("pypi:{}@{}@{}", name, version, location),
        ecosystem: "pypi".to_string(),
        purl: format!("pkg:pypi/{}@{}", name, version),
        name,
        version,
        source_kind: "python-dist-info".to_string(),
        location: location.to_string(),
        parent_binary: String::new(),
        compiler_or_runtime: if runtime_hint.is_empty() {
            "python".to_string()
        } else {
            runtime_hint.to_string()
        },
        sha256: sha256.to_string(),
        dependencies: requires,
        metadata: BTreeMap::new(),
    })
}

/// Scans a `.whl` wheel archive in memory.
pub fn scan_wheel_bytes(raw: &[u8], location: &str) -> Vec<ExternalArtifact> {
    let Some(entries) = parse_zip_entries(raw) else {
        return Vec::new();
    };
    let sha = sha256_hex(raw);
    let mut out = Vec::new();
    for e in &entries {
        if e.name.ends_with(".dist-info/METADATA") {
            if let Some(b) = read_zip_entry_bytes(raw, e, 512 * 1024) {
                if let Some(mut art) =
                    parse_python_metadata(&String::from_utf8_lossy(&b), location, &sha, "wheel")
                {
                    art.source_kind = "python-wheel".to_string();
                    out.push(art);
                }
            }
        }
    }
    out
}

/// Parses `requirements.txt` (`pkg==1.2.3`).
pub fn parse_requirements_txt(content: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let main_spec = line.split(';').next().unwrap_or(line).trim();
        if let Some((raw_name, raw_ver)) = main_spec.split_once("==") {
            let base_name = raw_name.split('[').next().unwrap_or(raw_name).trim();
            let name = normalize_pypi_name(base_name);
            let ver = raw_ver.split_whitespace().next().unwrap_or("").trim();
            if !name.is_empty() && !ver.is_empty() && !ver.contains('*') {
                out.push(ExternalArtifact {
                    artifact_id: format!("pypi:{}@{}@{}", name, ver, location),
                    ecosystem: "pypi".to_string(),
                    purl: format!("pkg:pypi/{}@{}", name, ver),
                    name,
                    version: ver.to_string(),
                    source_kind: "python-requirements".to_string(),
                    location: location.to_string(),
                    parent_binary: String::new(),
                    compiler_or_runtime: "pip".to_string(),
                    sha256: sha256.to_string(),
                    dependencies: Vec::new(),
                    metadata: BTreeMap::new(),
                });
            }
        }
    }
    out
}

/// Parses `poetry.lock` or `uv.lock` (`[[package]]` blocks).
pub fn parse_poetry_or_uv_lock(content: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let kind = if location.ends_with("uv.lock") {
        "python-uv-lock"
    } else {
        "python-poetry-lock"
    };
    let mut out = Vec::new();
    let mut cur_name = String::new();
    let mut cur_ver = String::new();
    let mut in_pkg = false;

    let flush = |out: &mut Vec<ExternalArtifact>, n: &mut String, v: &mut String| {
        if !n.is_empty() && !v.is_empty() {
            let norm = normalize_pypi_name(n);
            out.push(ExternalArtifact {
                artifact_id: format!("pypi:{}@{}@{}", norm, v, location),
                ecosystem: "pypi".to_string(),
                purl: format!("pkg:pypi/{}@{}", norm, v),
                name: norm,
                version: v.clone(),
                source_kind: kind.to_string(),
                location: location.to_string(),
                parent_binary: String::new(),
                compiler_or_runtime: "python".to_string(),
                sha256: sha256.to_string(),
                dependencies: Vec::new(),
                metadata: BTreeMap::new(),
            });
        }
        n.clear();
        v.clear();
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if in_pkg {
                flush(&mut out, &mut cur_name, &mut cur_ver);
            }
            in_pkg = true;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if line.starts_with('[') {
            flush(&mut out, &mut cur_name, &mut cur_ver);
            in_pkg = false;
            continue;
        }
        if let Some(r) = line.strip_prefix("name =") {
            cur_name = r.trim().trim_matches('"').to_string();
        } else if let Some(r) = line.strip_prefix("version =") {
            cur_ver = r.trim().trim_matches('"').to_string();
        }
    }
    if in_pkg {
        flush(&mut out, &mut cur_name, &mut cur_ver);
    }
    out
}

/// Parses `Pipfile.lock` (`default` and `develop` sections).
pub fn parse_pipfile_lock(content: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let Ok(val) = json::parse(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        if let Some(pkgs) = val.get(section).and_then(|s| s.as_object()) {
            for (raw_name, pval) in pkgs {
                let ver = pval.get_str("version").trim_start_matches("==").to_string();
                let name = normalize_pypi_name(raw_name);
                if !name.is_empty() && !ver.is_empty() {
                    out.push(ExternalArtifact {
                        artifact_id: format!("pypi:{}@{}@{}", name, ver, location),
                        ecosystem: "pypi".to_string(),
                        purl: format!("pkg:pypi/{}@{}", name, ver),
                        name,
                        version: ver,
                        source_kind: "python-pipfile-lock".to_string(),
                        location: location.to_string(),
                        parent_binary: String::new(),
                        compiler_or_runtime: "pipenv".to_string(),
                        sha256: sha256.to_string(),
                        dependencies: Vec::new(),
                        metadata: BTreeMap::new(),
                    });
                }
            }
        }
    }
    out
}

/// Parses PHP `composer.lock` or `vendor/composer/installed.json`.
pub fn parse_composer_json_lock(
    content: &str,
    location: &str,
    sha256: &str,
) -> Vec<ExternalArtifact> {
    let Ok(val) = json::parse(content) else {
        return Vec::new();
    };
    let mut lists = Vec::new();
    if let Some(arr) = val.as_array() {
        lists.push(arr);
    } else {
        if let Some(arr) = val.get("packages").and_then(|p| p.as_array()) {
            lists.push(arr);
        }
        if let Some(arr) = val.get("packages-dev").and_then(|p| p.as_array()) {
            lists.push(arr);
        }
    }

    let mut out = Vec::new();
    for arr in lists {
        for pkg in arr {
            let name = pkg.get_str("name");
            let raw_ver = pkg.get_str("version");
            let ver = raw_ver.strip_prefix('v').unwrap_or(&raw_ver).to_string();
            if name.is_empty() || ver.is_empty() {
                continue;
            }
            let mut deps = Vec::new();
            if let Some(req) = pkg.get("require").and_then(|r| r.as_object()) {
                for (dk, dv) in req {
                    if dk != "php" && !dk.starts_with("ext-") {
                        if let Some(vs) = dv.as_str() {
                            deps.push(format!("{}@{}", dk, vs));
                        }
                    }
                }
            }
            out.push(ExternalArtifact {
                artifact_id: format!("composer:{}@{}@{}", name, ver, location),
                ecosystem: "composer".to_string(),
                purl: format!("pkg:composer/{}@{}", name, ver),
                name,
                version: ver,
                source_kind: "php-composer-lock".to_string(),
                location: location.to_string(),
                parent_binary: String::new(),
                compiler_or_runtime: "composer".to_string(),
                sha256: sha256.to_string(),
                dependencies: deps,
                metadata: BTreeMap::new(),
            });
        }
    }
    out
}

pub fn normalize_pypi_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = false;
    for ch in s.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    out.trim_end_matches('-').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pyinstaller_poetry_and_composer_lock() {
        let mut pyi = Vec::new();
        pyi.extend_from_slice(b"libpython3.11.so.1.0\0");
        pyi.extend_from_slice(b"urllib3-2.0.5.dist-info/METADATA\0");
        pyi.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e\x00\x00\x00\x00");
        let arts = scan_pyinstaller_binary(&pyi, "/opt/bin/collector", "sha1");
        assert!(arts.iter().any(|a| a.name == "urllib3" && a.version == "2.0.5"));

        let poetry = "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n";
        let p_arts = parse_poetry_or_uv_lock(poetry, "/opt/poetry.lock", "sha2");
        assert!(p_arts.iter().any(|a| a.name == "requests" && a.version == "2.31.0"));

        let comp = r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"v7.4.2"}]}"#;
        let c_arts = parse_composer_json_lock(comp, "/var/www/composer.lock", "sha3");
        assert!(c_arts
            .iter()
            .any(|a| a.name == "guzzlehttp/guzzle" && a.version == "7.4.2"));
    }
}
