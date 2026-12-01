//! Deep Go binary & `go.mod` dependency extractor (ELF / Mach-O / PE, including `-ldflags="-s -w"` stripped binaries):
//! 1. Go `\xff Go buildinf:` header (Go 1.18+ inline varint strings + Go 1.13–1.17 virtual-address pointer dereferencing).
//! 2. Go `runtime/debug.modinfo` 16-byte sentinel framing (`3077af0c...` .. `f9324331...`).
//! 3. `dep`, `mod`, `=>` (`replace` module overrides — critical for accurate CVE false-positive elimination!),
//!    and `build` compiler/CGO/VCS settings, plus Go stdlib (`stdlib` / `go1.X.Y`) artifact emission.
//! 4. Filesystem `go.mod` parser (`module`, `go`, `require`, `replace`).

use std::collections::BTreeMap;

use rhel_core::model::ExternalArtifact;

use crate::binfmt::{find_subslice_positions, BinaryImage};

const GO_BUILDINF_MAGIC: &[u8; 14] = b"\xff Go buildinf:";

const MODINFO_START: [u8; 16] = [
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const MODINFO_END: [u8; 16] = [
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x77, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];

#[derive(Debug, Clone, Default)]
pub struct GoBinaryMetadata {
    pub go_version: String,
    pub path: String,
    pub main_mod: Option<(String, String, String)>,
    pub deps: Vec<GoModDep>,
    pub build_settings: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct GoModDep {
    pub path: String,
    pub version: String,
    pub sum: String,
    pub replaced_from: Option<(String, String)>,
}

pub fn scan_go_binary(
    img: &BinaryImage<'_>,
    location: &str,
    sha256: &str,
) -> Vec<ExternalArtifact> {
    let Some(meta) = extract_go_binary_metadata(img) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let go_ver_clean = meta
        .go_version
        .strip_prefix("go")
        .unwrap_or(&meta.go_version)
        .to_string();

    // Emit Go standard library (`stdlib`) artifact if Go version is known (just like Syft, plus build flags!)
    if !go_ver_clean.is_empty() {
        let mut std_meta = meta.build_settings.clone();
        if !meta.path.is_empty() {
            std_meta.insert("entry_package".to_string(), meta.path.clone());
        }
        out.push(ExternalArtifact {
            artifact_id: format!("gomod:stdlib@{}@{}", go_ver_clean, location),
            ecosystem: "gomod".to_string(),
            purl: format!("pkg:golang/stdlib@{}", go_ver_clean),
            name: "stdlib".to_string(),
            version: go_ver_clean.clone(),
            source_kind: "go-buildinfo".to_string(),
            location: location.to_string(),
            parent_binary: location.to_string(),
            compiler_or_runtime: meta.go_version.clone(),
            sha256: sha256.to_string(),
            dependencies: Vec::new(),
            metadata: std_meta,
        });
    }

    // Main module
    if let Some((mpath, mver, msum)) = &meta.main_mod {
        if !mpath.is_empty() && mver != "(devel)" && !mver.is_empty() {
            let mut m = meta.build_settings.clone();
            m.insert("role".to_string(), "main".to_string());
            if !msum.is_empty() {
                m.insert("h1_sum".to_string(), msum.clone());
            }
            out.push(ExternalArtifact {
                artifact_id: format!("gomod:{}@{}@{}", mpath, mver, location),
                ecosystem: "gomod".to_string(),
                purl: format!("pkg:golang/{}@{}", mpath, mver),
                name: mpath.clone(),
                version: mver.clone(),
                source_kind: "go-buildinfo".to_string(),
                location: location.to_string(),
                parent_binary: location.to_string(),
                compiler_or_runtime: meta.go_version.clone(),
                sha256: sha256.to_string(),
                dependencies: meta
                    .deps
                    .iter()
                    .map(|d| format!("{}@{}", d.path, d.version))
                    .collect(),
                metadata: m,
            });
        }
    }

    // Dependency modules (already resolved with `=>` replace directives!)
    for dep in meta.deps {
        let mut dmeta = BTreeMap::new();
        if !dep.sum.is_empty() {
            dmeta.insert("h1_sum".to_string(), dep.sum.clone());
        }
        if let Some((orig_path, orig_ver)) = dep.replaced_from {
            dmeta.insert(
                "replaced_from".to_string(),
                format!("{}@{}", orig_path, orig_ver),
            );
        }
        for (k, v) in &meta.build_settings {
            if matches!(k.as_str(), "CGO_ENABLED" | "GOOS" | "GOARCH" | "vcs.revision") {
                dmeta.insert(k.clone(), v.clone());
            }
        }
        out.push(ExternalArtifact {
            artifact_id: format!("gomod:{}@{}@{}", dep.path, dep.version, location),
            ecosystem: "gomod".to_string(),
            purl: format!("pkg:golang/{}@{}", dep.path, dep.version),
            name: dep.path,
            version: dep.version,
            source_kind: "go-buildinfo".to_string(),
            location: location.to_string(),
            parent_binary: location.to_string(),
            compiler_or_runtime: meta.go_version.clone(),
            sha256: sha256.to_string(),
            dependencies: Vec::new(),
            metadata: dmeta,
        });
    }

    out
}

pub fn extract_go_binary_metadata(img: &BinaryImage<'_>) -> Option<GoBinaryMetadata> {
    let mut go_version = String::new();
    let mut modinfo_text = String::new();

    // 1. Check dedicated `.go.buildinfo` / `__go_buildinfo` section first, then fallback to raw scan
    let search_bufs: Vec<(usize, &[u8])> = if let Some(sec) = img
        .sections
        .iter()
        .find(|s| s.name == ".go.buildinfo" || s.name == "__go_buildinfo" || s.name.ends_with("__go_buildinfo"))
    {
        if let Some(slice) = img.data.get(sec.offset..sec.offset.saturating_add(sec.size)) {
            vec![(sec.offset, slice)]
        } else {
            vec![(0, img.data)]
        }
    } else {
        vec![(0, img.data)]
    };

    for (_base_off, buf) in search_bufs {
        for rel_pos in find_subslice_positions(buf, GO_BUILDINF_MAGIC) {
            let hdr = &buf[rel_pos..];
            if hdr.len() < 32 {
                continue;
            }
            let ptr_size = hdr[14] as usize;
            let flags = hdr[15];
            if ptr_size != 4 && ptr_size != 8 {
                continue;
            }
            if (flags & 0x02) != 0 {
                // Go 1.18+ inline varint format at offset 32
                let mut cur = 32;
                if let Some((ver_s, next_cur)) = read_uvarint_str(hdr, cur) {
                    go_version = ver_s;
                    cur = next_cur;
                    if let Some((mod_s, _)) = read_uvarint_str(hdr, cur) {
                        modinfo_text = strip_modinfo_sentinels(mod_s.as_bytes());
                    }
                }
            } else {
                // Go 1.13–1.17 pointer-chased format at offset 16
                let le = (flags & 0x01) == 0;
                let vers_va = read_ptr_endian(hdr, 16, ptr_size, le).unwrap_or(0);
                let mod_va = read_ptr_endian(hdr, 16 + ptr_size, ptr_size, le).unwrap_or(0);
                if let Some(v) = deref_go_string(img, vers_va, ptr_size, le) {
                    go_version = v;
                }
                if let Some(m) = deref_go_bytes(img, mod_va, ptr_size, le) {
                    modinfo_text = strip_modinfo_sentinels(&m);
                }
            }
            if !go_version.is_empty() || !modinfo_text.is_empty() {
                break;
            }
        }
    }

    // 2. Fallback: scan directly for `MODINFO_START` .. `MODINFO_END` framing sentinel in raw binary
    if modinfo_text.is_empty() {
        for start_pos in find_subslice_positions(img.data, &MODINFO_START) {
            let body_start = start_pos + MODINFO_START.len();
            let search_window = &img.data[body_start..img.data.len().min(body_start + 512 * 1024)];
            if let Some(rel_end) = find_subslice_positions(search_window, &MODINFO_END).into_iter().next() {
                modinfo_text = String::from_utf8_lossy(&search_window[..rel_end]).into_owned();
                break;
            }
        }
    }

    // 3. Fallback Go runtime version probe (`go1.XX.YY`) ONLY if Go buildid or buildinfo exists
    if go_version.is_empty() {
        let has_go_marker = !modinfo_text.is_empty()
            || img.sections.iter().any(|s| s.name.contains("go.build"))
            || !find_subslice_positions(img.data, b"Go build ID:").is_empty();
        if has_go_marker {
            go_version = scan_raw_go_version(img.data).unwrap_or_default();
        }
    }

    if go_version.is_empty() && modinfo_text.is_empty() {
        return None;
    }

    let mut meta = parse_modinfo_lines(&modinfo_text);
    meta.go_version = go_version;
    Some(meta)
}

fn read_uvarint_str(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut len: u64 = 0;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(pos)?;
        pos += 1;
        len |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 63 {
            return None;
        }
    }
    let slen = len as usize;
    let end = pos.checked_add(slen)?;
    let slice = buf.get(pos..end)?;
    Some((String::from_utf8_lossy(slice).into_owned(), end))
}

fn read_ptr_endian(buf: &[u8], off: usize, ptr_size: usize, le: bool) -> Option<u64> {
    if ptr_size == 8 {
        let b: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
        Some(if le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
    } else {
        let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b) as u64
        } else {
            u32::from_be_bytes(b) as u64
        })
    }
}

fn deref_go_bytes(img: &BinaryImage<'_>, str_struct_va: u64, ptr_size: usize, le: bool) -> Option<Vec<u8>> {
    let struct_off = img.va_to_offset(str_struct_va)?;
    let data_va = read_ptr_endian(img.data, struct_off, ptr_size, le)?;
    let len = read_ptr_endian(img.data, struct_off + ptr_size, ptr_size, le)? as usize;
    if len == 0 || len > 4 * 1024 * 1024 {
        return None;
    }
    let data_off = img.va_to_offset(data_va)?;
    Some(img.data.get(data_off..data_off + len)?.to_vec())
}

fn deref_go_string(img: &BinaryImage<'_>, str_struct_va: u64, ptr_size: usize, le: bool) -> Option<String> {
    let bytes = deref_go_bytes(img, str_struct_va, ptr_size, le)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn strip_modinfo_sentinels(raw: &[u8]) -> String {
    let mut slice = raw;
    if slice.len() >= 32
        && slice.starts_with(&MODINFO_START)
        && slice.ends_with(&MODINFO_END)
    {
        slice = &slice[16..slice.len() - 16];
    }
    String::from_utf8_lossy(slice).trim().to_string()
}

fn scan_raw_go_version(raw: &[u8]) -> Option<String> {
    for pos in find_subslice_positions(raw, b"go1.") {
        let s = &raw[pos..raw.len().min(pos + 24)];
        let mut end = 4;
        while end < s.len() {
            let b = s[end];
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' {
                end += 1;
            } else {
                break;
            }
        }
        if end >= 6 {
            if let Ok(txt) = std::str::from_utf8(&s[..end]) {
                if txt[4..].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    return Some(txt.to_string());
                }
            }
        }
    }
    None
}

pub fn parse_modinfo_lines(text: &str) -> GoBinaryMetadata {
    let mut meta = GoBinaryMetadata::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.first().copied().unwrap_or("") {
            "path" if cols.len() >= 2 => {
                meta.path = cols[1].trim().to_string();
            }
            "mod" if cols.len() >= 3 => {
                meta.main_mod = Some((
                    cols[1].trim().to_string(),
                    cols[2].trim().to_string(),
                    cols.get(3).copied().unwrap_or("").trim().to_string(),
                ));
            }
            "dep" if cols.len() >= 3 => {
                meta.deps.push(GoModDep {
                    path: cols[1].trim().to_string(),
                    version: cols[2].trim().to_string(),
                    sum: cols.get(3).copied().unwrap_or("").trim().to_string(),
                    replaced_from: None,
                });
            }
            "=>" if cols.len() >= 3 => {
                // Replace directive applies to the immediately preceding `dep`!
                if let Some(last) = meta.deps.last_mut() {
                    let orig = (last.path.clone(), last.version.clone());
                    last.path = cols[1].trim().to_string();
                    last.version = cols[2].trim().to_string();
                    last.sum = cols.get(3).copied().unwrap_or("").trim().to_string();
                    last.replaced_from = Some(orig);
                }
            }
            "build" if cols.len() >= 2 => {
                for kv in &cols[1..] {
                    if let Some((k, v)) = kv.split_once('=') {
                        meta.build_settings
                            .insert(k.trim().to_string(), v.trim().to_string());
                    } else {
                        meta.build_settings
                            .insert(kv.trim().to_string(), "true".to_string());
                    }
                }
            }
            _ => {}
        }
    }
    meta
}

/// Parses a `go.mod` file on disk (`module`, `go`, `require`, and `replace` directives).
pub fn parse_go_mod(content: &str, location: &str, sha256: &str) -> Vec<ExternalArtifact> {
    let mut go_ver = String::new();
    let mut requires: Vec<(String, String)> = Vec::new();
    let mut replaces: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut in_req_block = false;
    let mut in_rep_block = false;

    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == ")" {
            in_req_block = false;
            in_rep_block = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("go ") {
            go_ver = rest.trim().to_string();
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_req_block = true;
            continue;
        }
        if line.starts_with("replace (") || line == "replace(" {
            in_rep_block = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("require ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                requires.push((parts[0].to_string(), parts[1].to_string()));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("replace ") {
            parse_go_replace_line(rest, &mut replaces);
            continue;
        }
        if in_req_block {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                requires.push((parts[0].to_string(), parts[1].to_string()));
            }
        } else if in_rep_block {
            parse_go_replace_line(line, &mut replaces);
        }
    }

    let mut out = Vec::new();
    for (mpath, mver) in requires {
        let (eff_path, eff_ver, rep_from) = if let Some((rp, rv)) = replaces
            .get(&format!("{}@{}", mpath, mver))
            .or_else(|| replaces.get(&mpath))
        {
            (rp.clone(), rv.clone(), Some(format!("{}@{}", mpath, mver)))
        } else {
            (mpath, mver, None)
        };
        if eff_ver.is_empty() || eff_path.starts_with('.') || eff_path.starts_with('/') {
            continue;
        }
        let mut meta = BTreeMap::new();
        if let Some(rf) = rep_from {
            meta.insert("replaced_from".to_string(), rf);
        }
        out.push(ExternalArtifact {
            artifact_id: format!("gomod:{}@{}@{}", eff_path, eff_ver, location),
            ecosystem: "gomod".to_string(),
            purl: format!("pkg:golang/{}@{}", eff_path, eff_ver),
            name: eff_path,
            version: eff_ver,
            source_kind: "go-mod-file".to_string(),
            location: location.to_string(),
            parent_binary: String::new(),
            compiler_or_runtime: if go_ver.is_empty() {
                "go".to_string()
            } else {
                format!("go{}", go_ver)
            },
            sha256: sha256.to_string(),
            dependencies: Vec::new(),
            metadata: meta,
        });
    }
    out
}

fn parse_go_replace_line(line: &str, replaces: &mut BTreeMap<String, (String, String)>) {
    let Some((lhs, rhs)) = line.split_once("=>") else {
        return;
    };
    let lparts: Vec<&str> = lhs.split_whitespace().collect();
    let rparts: Vec<&str> = rhs.split_whitespace().collect();
    if lparts.is_empty() || rparts.len() < 2 {
        return;
    }
    let key = if lparts.len() >= 2 {
        format!("{}@{}", lparts[0], lparts[1])
    } else {
        lparts[0].to_string()
    };
    replaces.insert(key, (rparts[0].to_string(), rparts[1].to_string()));
}
