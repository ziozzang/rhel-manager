//! Mirroring official language runtime release archives onto local or NAS storage:
//!
//! - `nodejs-dist`: `nodejs.org/dist` (`linux-x64.tar.xz` + `headers.tar.gz` +
//!   `SHASUMS256.txt`/`.asc` + filtered `index.json`/`index.tab` for `nvm`/`fnm`).
//! - `python-source`: `python.org/ftp/python` (`Python-X.Y.Z.tar.xz` + `.asc` +
//!   `pyenv-mirror/<sha256>` hardlinks for `PYTHON_BUILD_MIRROR_URL`).
//! - `go-dl`: `go.dev/dl/?mode=json&include=all` (`linux-amd64.tar.gz` verified
//!   against the official SHA-256 + filtered `index.json`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{anyhow, bail, Result};
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_LENGTH, CONTENT_RANGE, RANGE};
use reqwest::StatusCode;
use rhel_core::storage_path::{safe_join, StorageName};
use serde::{Deserialize, Serialize};

use crate::fetch::{
    download_verified, get_bytes, get_optional, hash_file, part_path, write_atomic,
};
use crate::{RepoReport, RunOptions};

const MIB: f64 = (1u64 << 20) as f64;
const MAX_RUNTIME_FILE_BYTES: u64 = 2u64 << 30;

#[derive(Debug, Clone, Deserialize)]
pub struct RuntimeConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(flatten)]
    pub kind: RuntimeKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub prune: bool,
}

fn default_true() -> bool {
    true
}
fn default_keep_per_series() -> usize {
    2
}
fn default_go_minors() -> usize {
    3
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RuntimeKind {
    /// Official Node.js binary releases (`nodejs.org/dist`) compatible with `nvm` / `fnm`.
    NodejsDist {
        #[serde(default = "default_nodejs_url")]
        url: String,
        majors: Vec<u32>,
        #[serde(default = "default_keep_per_series")]
        keep_per_major: usize,
        /// Suffixes to fetch per release, e.g. `["linux-x64.tar.xz", "headers.tar.gz"]`.
        #[serde(default = "default_nodejs_suffixes")]
        suffixes: Vec<String>,
    },
    /// Official Python source tarballs (`python.org/ftp/python`) + `pyenv` sha256 mirror dir.
    PythonSource {
        #[serde(default = "default_python_url")]
        url: String,
        /// Minor series such as `["3.9", "3.10", "3.11", "3.12", "3.13", "3.14"]`.
        minors: Vec<String>,
        #[serde(default = "default_keep_per_series")]
        keep_per_minor: usize,
    },
    /// Official Go binary releases (`go.dev/dl`).
    GoDl {
        #[serde(default = "default_go_url")]
        url: String,
        /// How many newest minor series (e.g. 1.24, 1.25, 1.26) to keep.
        #[serde(default = "default_go_minors")]
        keep_minors: usize,
        #[serde(default = "default_keep_per_series")]
        keep_per_minor: usize,
        #[serde(default = "default_go_os")]
        os: String,
        #[serde(default = "default_go_arch")]
        arch: String,
    },
}

fn default_nodejs_url() -> String {
    "https://nodejs.org/dist".into()
}
fn default_nodejs_suffixes() -> Vec<String> {
    vec!["linux-x64.tar.xz".into(), "headers.tar.gz".into()]
}
fn default_python_url() -> String {
    "https://www.python.org/ftp/python".into()
}
fn default_go_url() -> String {
    "https://go.dev/dl".into()
}
fn default_go_os() -> String {
    "linux".into()
}
fn default_go_arch() -> String {
    "amd64".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RuntimeState {
    files: BTreeMap<String, String>, // rel_path -> sha256
}

fn log(opts: &RunOptions, msg: impl AsRef<str>) {
    if !opts.quiet {
        eprintln!("{}", msg.as_ref());
    }
}

type Semver = (u32, u32, u32);
type NodeEntry = (Semver, String, serde_json::Value);
type PyEntry = (Semver, String);
type GoEntry = (Semver, serde_json::Value);

/// Parses a dotted numeric version (`v22.24.0`, `3.12.16`, `go1.26.1`) into numeric parts.
pub fn parse_semver_tuple(raw: &str) -> Option<Semver> {
    let s = raw.trim().trim_start_matches('v').trim_start_matches("go");
    if s.contains('-') || s.contains("rc") || s.contains("beta") || s.contains("alpha") {
        return None;
    }
    let mut parts = s.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = match parts.next() {
        Some(p) => p.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parses `<64-hex>  <filename>` lines from `SHASUMS256.txt`.
pub fn parse_shasums256(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(hex), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let clean = name.trim_start_matches('*');
            map.insert(clean.to_string(), hex.to_ascii_lowercase());
        }
    }
    map
}

fn validate_segment(seg: &str) -> Result<&str> {
    let s = seg.trim();
    if s.is_empty()
        || s.contains('/')
        || s.contains('\\')
        || s.contains('\0')
        || s == "."
        || s == ".."
        || s.starts_with('.')
    {
        bail!("unsafe runtime path segment '{seg}'");
    }
    Ok(s)
}

fn link_or_copy_file(src: &Path, dst: &Path) -> Result<()> {
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = part_path(dst);
    let _ = fs::remove_file(&tmp);
    if fs::hard_link(src, &tmp).is_err() {
        fs::copy(src, &tmp)?;
    }
    fs::rename(&tmp, dst)?;
    Ok(())
}

/// Streams a file without a pre-known checksum (e.g. `python.org` `.tar.xz`)
/// using HTTP Range resume into `<dest>.part`, validates leading magic bytes,
/// hashes by reading back from disk, and renames atomically.
fn download_resumable_magic(
    client: &Client,
    url: &str,
    dest: &Path,
    magic: &[u8],
) -> Result<(u64, String)> {
    if let Some(p) = dest.parent() {
        fs::create_dir_all(p)?;
    }
    let part = part_path(dest);
    let mut last_err = anyhow!("no attempt");
    for attempt in 0..=4u32 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(
                2u64.saturating_pow(attempt.min(5)),
            ));
        }
        let have = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        let mut req = client.get(url);
        if have > 0 {
            req = req.header(RANGE, format!("bytes={have}-"));
        }
        let mut resp = match req.send() {
            Ok(r) => r,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        let status = resp.status();
        if status == StatusCode::RANGE_NOT_SATISFIABLE {
            let _ = fs::remove_file(&part);
            last_err = anyhow!("HTTP 416 range reset");
            continue;
        }
        let content_len = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let (mut file, base_offset) = if have > 0 && status == StatusCode::PARTIAL_CONTENT {
            let ok_range = resp
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.starts_with(&format!("bytes {have}-")))
                .unwrap_or(false);
            if !ok_range {
                let _ = fs::remove_file(&part);
                last_err = anyhow!("unexpected Content-Range");
                continue;
            }
            let mut f = OpenOptions::new().append(true).open(&part)?;
            f.seek(SeekFrom::End(0))?;
            (f, have)
        } else if status.is_success() {
            (File::create(&part)?, 0)
        } else {
            last_err = anyhow!("HTTP {status}");
            continue;
        };
        let cap = MAX_RUNTIME_FILE_BYTES.saturating_sub(base_offset) + 1;
        let copied = match io::copy(&mut (&mut resp).take(cap), &mut file) {
            Ok(n) => n,
            Err(e) => {
                let _ = file.flush();
                let _ = file.sync_all();
                last_err = e.into();
                continue;
            }
        };
        file.flush()?;
        file.sync_all()?;
        drop(file);
        let sz = fs::metadata(&part)?.len();
        if sz > MAX_RUNTIME_FILE_BYTES {
            let _ = fs::remove_file(&part);
            bail!("runtime archive exceeds {MAX_RUNTIME_FILE_BYTES} bytes");
        }
        if let Some(cl) = content_len {
            if copied != cl {
                last_err = anyhow!("short read: {copied} of {cl} bytes");
                continue;
            }
        }
        if !magic.is_empty() {
            let mut head = vec![0u8; magic.len()];
            let mut f = File::open(&part)?;
            if f.read_exact(&mut head).is_err() || head != magic {
                let _ = fs::remove_file(&part);
                last_err = anyhow!("archive magic header mismatch");
                continue;
            }
        }
        let sha = hash_file(&part, "sha256")?;
        fs::rename(&part, dest)?;
        return Ok((sz, sha));
    }
    Err(last_err.context(format!("GET {url}")))
}

pub fn mirror_runtime(
    dest_root: &Path,
    rt: &RuntimeConfig,
    client: &Client,
    opts: &RunOptions,
) -> Result<RepoReport> {
    let id = StorageName::new(&rt.id).map_err(|_| anyhow!("invalid runtime id '{}'", rt.id))?;
    let started = Instant::now();
    let url = match &rt.kind {
        RuntimeKind::NodejsDist { url, .. }
        | RuntimeKind::PythonSource { url, .. }
        | RuntimeKind::GoDl { url, .. } => url.clone(),
    };
    let mut rep = RepoReport {
        id: rt.id.clone(),
        url: url.clone(),
        selection: "runtime-release".into(),
        metadata_mode: "official runtime release mirror".into(),
        ..Default::default()
    };
    log(opts, format!("== runtime {}: syncing from {}", rt.id, url));

    let runtimes_root = dest_root.join("runtimes");
    let state_path = dest_root
        .join("state")
        .join(format!("runtime-{}.state.json", rt.id));
    let mut state: RuntimeState = fs::read(&state_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let rt_dir = if opts.dry_run {
        runtimes_root.join(&rt.id)
    } else {
        fs::create_dir_all(&runtimes_root)?;
        let d = id.under(&runtimes_root, &[])?;
        fs::create_dir_all(&d)?;
        d
    };
    rep.path = rt_dir.display().to_string();

    match &rt.kind {
        RuntimeKind::NodejsDist {
            url,
            majors,
            keep_per_major,
            suffixes,
        } => sync_nodejs(
            rt,
            url,
            majors,
            *keep_per_major,
            suffixes,
            &rt_dir,
            &mut state,
            client,
            opts,
            &mut rep,
        )?,
        RuntimeKind::PythonSource {
            url,
            minors,
            keep_per_minor,
        } => sync_python(
            rt,
            url,
            minors,
            *keep_per_minor,
            &rt_dir,
            &mut state,
            client,
            opts,
            &mut rep,
        )?,
        RuntimeKind::GoDl {
            url,
            keep_minors,
            keep_per_minor,
            os,
            arch,
        } => sync_go(
            rt,
            url,
            *keep_minors,
            *keep_per_minor,
            os,
            arch,
            &rt_dir,
            &mut state,
            client,
            opts,
            &mut rep,
        )?,
    }

    rep.elapsed_secs = started.elapsed().as_secs_f64();
    rep.finished_at = jiff::Timestamp::now().to_string();
    if !opts.dry_run {
        write_atomic(
            &state_path,
            serde_json::to_string_pretty(&state)?.as_bytes(),
        )?;
        let mut sums = String::new();
        for (rel, sha) in &state.files {
            sums.push_str(&format!("{sha}  {rel}\n"));
        }
        write_atomic(&rt_dir.join("SHA256SUMS"), sums.as_bytes())?;
        let rep_path = dest_root
            .join("state")
            .join(format!("runtime-{}.report.json", rt.id));
        write_atomic(&rep_path, serde_json::to_string_pretty(&rep)?.as_bytes())?;
    }
    Ok(rep)
}

#[allow(clippy::too_many_arguments)]
fn sync_nodejs(
    rt: &RuntimeConfig,
    url: &str,
    majors: &[u32],
    keep_per_major: usize,
    suffixes: &[String],
    rt_dir: &Path,
    state: &mut RuntimeState,
    client: &Client,
    opts: &RunOptions,
    rep: &mut RepoReport,
) -> Result<()> {
    let base = url.trim_end_matches('/');
    let idx_bytes = get_bytes(client, &format!("{base}/index.json"), 4)?;
    let tab_bytes = get_optional(client, &format!("{base}/index.tab"), 2)?;
    let entries: Vec<serde_json::Value> = serde_json::from_slice(&idx_bytes)?;
    rep.upstream_packages = entries.len();

    let mut by_major: BTreeMap<u32, Vec<NodeEntry>> = BTreeMap::new();
    for e in entries {
        let Some(ver) = e.get("version").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(tup) = parse_semver_tuple(ver) else {
            continue;
        };
        if majors.is_empty() || majors.contains(&tup.0) {
            by_major
                .entry(tup.0)
                .or_default()
                .push((tup, ver.to_string(), e));
        }
    }

    let mut chosen: Vec<(String, serde_json::Value)> = Vec::new();
    for (_m, mut list) in by_major {
        list.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, ver, val) in list.into_iter().take(keep_per_major.max(1)) {
            chosen.push((ver, val));
        }
    }
    chosen.sort_by_key(|a| std::cmp::Reverse(parse_semver_tuple(&a.0)));
    rep.selected_packages = chosen.len();
    rep.notes.push(format!(
        "Node.js versions: {}",
        chosen
            .iter()
            .map(|(v, _)| v.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if opts.dry_run {
        return Ok(());
    }

    let dist_dir = rt_dir.join("dist");
    fs::create_dir_all(&dist_dir)?;
    let mut kept_dirs: BTreeSet<String> = BTreeSet::new();

    for (ver, _) in &chosen {
        let ver_seg = validate_segment(ver)?;
        kept_dirs.insert(ver_seg.to_string());
        let ver_dir = safe_join(&dist_dir, [ver_seg])?;
        fs::create_dir_all(&ver_dir)?;

        let sums_url = format!("{base}/{ver_seg}/SHASUMS256.txt");
        let sums_bytes = get_bytes(client, &sums_url, 4)?;
        let sums_map = parse_shasums256(std::str::from_utf8(&sums_bytes)?);
        write_atomic(&ver_dir.join("SHASUMS256.txt"), &sums_bytes)?;
        if let Ok(Some(asc)) = get_optional(client, &format!("{sums_url}.asc"), 2) {
            write_atomic(&ver_dir.join("SHASUMS256.txt.asc"), &asc)?;
        }

        for suf in suffixes {
            let fname = format!("node-{ver_seg}-{suf}");
            let Some(expected_sha) = sums_map.get(&fname) else {
                continue;
            };
            let dest = safe_join(&ver_dir, [fname.as_str()])?;
            let rel = format!("dist/{ver_seg}/{fname}");
            if !opts.force && dest.exists() && state.files.get(&rel) == Some(expected_sha) {
                rep.reused_files += 1;
                rep.selected_bytes += fs::metadata(&dest)?.len();
                continue;
            }
            if dest.exists()
                && hash_file(&dest, "sha256")
                    .map(|h| &h == expected_sha)
                    .unwrap_or(false)
            {
                rep.verified_by_rehash += 1;
                rep.selected_bytes += fs::metadata(&dest)?.len();
                state.files.insert(rel, expected_sha.clone());
                continue;
            }
            let dl_url = format!("{base}/{ver_seg}/{fname}");
            let n = download_verified(client, &dl_url, &dest, 0, "sha256", expected_sha, 4)?;
            let sz = fs::metadata(&dest)?.len();
            rep.downloaded_files += 1;
            rep.downloaded_bytes += n;
            rep.selected_bytes += sz;
            state.files.insert(rel, expected_sha.clone());
            log(
                opts,
                format!("   verified {fname} ({:.1} MiB)", sz as f64 / MIB),
            );
        }
    }

    // Write filtered index.json and index.tab containing only mirrored versions
    // so `nvm` / `fnm` resolve exclusively to versions present on this mirror.
    let filtered_json: Vec<&serde_json::Value> = chosen.iter().map(|(_, v)| v).collect();
    write_atomic(
        &dist_dir.join("index.json"),
        serde_json::to_string_pretty(&filtered_json)?.as_bytes(),
    )?;
    if let Some(tab) = tab_bytes {
        if let Ok(text) = std::str::from_utf8(&tab) {
            let mut out = String::new();
            for (idx, line) in text.lines().enumerate() {
                if idx == 0 || kept_dirs.contains(line.split('\t').next().unwrap_or("")) {
                    out.push_str(line);
                    out.push('\n');
                }
            }
            write_atomic(&dist_dir.join("index.tab"), out.as_bytes())?;
        }
    }

    if opts.prune || rt.prune {
        rep.pruned_files = prune_version_dirs(&dist_dir, &kept_dirs, "dist/", state)?;
    }
    rep.unchanged = rep.downloaded_files == 0;
    rep.published = true;
    log(opts, format!("   published {}", dist_dir.display()));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sync_python(
    rt: &RuntimeConfig,
    url: &str,
    minors: &[String],
    keep_per_minor: usize,
    rt_dir: &Path,
    state: &mut RuntimeState,
    client: &Client,
    opts: &RunOptions,
    rep: &mut RepoReport,
) -> Result<()> {
    let base = url.trim_end_matches('/');
    let listing = String::from_utf8_lossy(&get_bytes(client, &format!("{base}/"), 4)?).into_owned();
    let mut by_minor: BTreeMap<String, Vec<PyEntry>> = BTreeMap::new();
    let mut all_count = 0usize;
    for chunk in listing.split("href=\"") {
        let Some(end) = chunk.find('"') else {
            continue;
        };
        let raw = chunk[..end].trim_end_matches('/');
        let Some(tup) = parse_semver_tuple(raw) else {
            continue;
        };
        all_count += 1;
        let minor_key = format!("{}.{}", tup.0, tup.1);
        if minors.is_empty() || minors.contains(&minor_key) {
            by_minor
                .entry(minor_key)
                .or_default()
                .push((tup, raw.to_string()));
        }
    }
    rep.upstream_packages = all_count;

    let mut chosen: Vec<String> = Vec::new();
    for (_m, mut list) in by_minor {
        list.sort_by_key(|a| std::cmp::Reverse(a.0));
        list.dedup_by(|a, b| a.1 == b.1);
        for (_, ver) in list.into_iter().take(keep_per_minor.max(1)) {
            chosen.push(ver);
        }
    }
    chosen.sort_by_key(|a| std::cmp::Reverse(parse_semver_tuple(a)));
    rep.selected_packages = chosen.len();
    rep.notes
        .push(format!("Python source versions: {}", chosen.join(", ")));
    if opts.dry_run {
        return Ok(());
    }

    let ftp_dir = rt_dir.join("ftp");
    let pyenv_dir = rt_dir.join("pyenv-mirror");
    fs::create_dir_all(&ftp_dir)?;
    fs::create_dir_all(&pyenv_dir)?;

    let mut kept_dirs: BTreeSet<String> = BTreeSet::new();
    let mut kept_hashes: BTreeSet<String> = BTreeSet::new();
    const XZ_MAGIC: &[u8] = &[0xfd, b'7', b'z', b'X', b'Z', 0x00];

    for ver in &chosen {
        let ver_seg = validate_segment(ver)?;
        kept_dirs.insert(ver_seg.to_string());
        let ver_dir = safe_join(&ftp_dir, [ver_seg])?;
        fs::create_dir_all(&ver_dir)?;
        let fname = format!("Python-{ver_seg}.tar.xz");
        let dest = safe_join(&ver_dir, [fname.as_str()])?;
        let rel = format!("ftp/{ver_seg}/{fname}");
        let dl_url = format!("{base}/{ver_seg}/{fname}");

        let sha = if !opts.force && dest.exists() && state.files.contains_key(&rel) {
            rep.reused_files += 1;
            rep.selected_bytes += fs::metadata(&dest)?.len();
            state.files[&rel].clone()
        } else {
            let (sz, sha) = download_resumable_magic(client, &dl_url, &dest, XZ_MAGIC)?;
            if let Ok(Some(asc)) = get_optional(client, &format!("{dl_url}.asc"), 2) {
                let _ = write_atomic(&ver_dir.join(format!("{fname}.asc")), &asc);
            }
            rep.downloaded_files += 1;
            rep.downloaded_bytes += sz;
            rep.selected_bytes += sz;
            state.files.insert(rel, sha.clone());
            log(
                opts,
                format!("   verified {fname} ({:.1} MiB)", sz as f64 / MIB),
            );
            sha
        };

        // `pyenv` resolves `PYTHON_BUILD_MIRROR_URL/<sha256>`.
        kept_hashes.insert(sha.clone());
        let pyenv_link = safe_join(&pyenv_dir, [sha.as_str()])?;
        if !pyenv_link.exists() {
            link_or_copy_file(&dest, &pyenv_link)?;
        }
    }

    if opts.prune || rt.prune {
        let mut pruned = prune_version_dirs(&ftp_dir, &kept_dirs, "ftp/", state)?;
        for ent in fs::read_dir(&pyenv_dir)? {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if ent.file_type()?.is_file() && !kept_hashes.contains(&name) {
                let _ = fs::remove_file(ent.path());
                pruned += 1;
            }
        }
        rep.pruned_files = pruned;
    }
    rep.unchanged = rep.downloaded_files == 0;
    rep.published = true;
    log(
        opts,
        format!(
            "   published {} (pyenv mirror: {})",
            ftp_dir.display(),
            pyenv_dir.display()
        ),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sync_go(
    rt: &RuntimeConfig,
    url: &str,
    keep_minors: usize,
    keep_per_minor: usize,
    target_os: &str,
    target_arch: &str,
    rt_dir: &Path,
    state: &mut RuntimeState,
    client: &Client,
    opts: &RunOptions,
    rep: &mut RepoReport,
) -> Result<()> {
    let base = url.trim_end_matches('/');
    let idx_bytes = get_bytes(client, &format!("{base}/?mode=json&include=all"), 4)?;
    let releases: Vec<serde_json::Value> = serde_json::from_slice(&idx_bytes)?;
    rep.upstream_packages = releases.len();

    let mut by_minor: BTreeMap<(u32, u32), Vec<GoEntry>> = BTreeMap::new();
    for r in releases {
        if r.get("stable").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        let Some(ver) = r.get("version").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(tup) = parse_semver_tuple(ver) else {
            continue;
        };
        by_minor.entry((tup.0, tup.1)).or_default().push((tup, r));
    }

    let mut minor_keys: Vec<(u32, u32)> = by_minor.keys().copied().collect();
    minor_keys.sort_by(|a, b| b.cmp(a));
    minor_keys.truncate(keep_minors.max(1));

    let mut chosen: Vec<(String, String, String, u64, serde_json::Value)> = Vec::new();
    for mk in minor_keys {
        if let Some(mut list) = by_minor.remove(&mk) {
            list.sort_by_key(|a| std::cmp::Reverse(a.0));
            for (_, rel) in list.into_iter().take(keep_per_minor.max(1)) {
                let ver = rel
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let Some(files) = rel.get("files").and_then(|v| v.as_array()) else {
                    continue;
                };
                if let Some(f) = files.iter().find(|f| {
                    f.get("kind").and_then(|v| v.as_str()) == Some("archive")
                        && f.get("os").and_then(|v| v.as_str()) == Some(target_os)
                        && f.get("arch").and_then(|v| v.as_str()) == Some(target_arch)
                }) {
                    let fname = f
                        .get("filename")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let sha = f
                        .get("sha256")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let sz = f.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                    if !fname.is_empty() && sha.len() == 64 {
                        chosen.push((ver, fname, sha, sz, rel));
                    }
                }
            }
        }
    }
    rep.selected_packages = chosen.len();
    rep.notes.push(format!(
        "Go versions: {}",
        chosen
            .iter()
            .map(|(v, ..)| v.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if opts.dry_run {
        rep.selected_bytes = chosen.iter().map(|(_, _, _, sz, _)| *sz).sum();
        return Ok(());
    }

    let dl_dir = rt_dir.join("dl");
    fs::create_dir_all(&dl_dir)?;
    let mut kept_files: BTreeSet<String> = BTreeSet::new();

    for (_ver, fname, expected_sha, expected_sz, _) in &chosen {
        let seg = validate_segment(fname)?;
        kept_files.insert(seg.to_string());
        let dest = safe_join(&dl_dir, [seg])?;
        let rel = format!("dl/{seg}");
        if !opts.force && dest.exists() && state.files.get(&rel) == Some(expected_sha) {
            rep.reused_files += 1;
            rep.selected_bytes += fs::metadata(&dest)?.len();
            continue;
        }
        if dest.exists()
            && hash_file(&dest, "sha256")
                .map(|h| &h == expected_sha)
                .unwrap_or(false)
        {
            rep.verified_by_rehash += 1;
            rep.selected_bytes += fs::metadata(&dest)?.len();
            state.files.insert(rel, expected_sha.clone());
            continue;
        }
        let dl_url = format!("{base}/{seg}");
        let n = download_verified(
            client,
            &dl_url,
            &dest,
            *expected_sz,
            "sha256",
            expected_sha,
            4,
        )?;
        let sz = fs::metadata(&dest)?.len();
        rep.downloaded_files += 1;
        rep.downloaded_bytes += n;
        rep.selected_bytes += sz;
        state.files.insert(rel, expected_sha.clone());
        log(
            opts,
            format!("   verified {seg} ({:.1} MiB)", sz as f64 / MIB),
        );
    }

    let filtered: Vec<&serde_json::Value> = chosen.iter().map(|(_, _, _, _, r)| r).collect();
    write_atomic(
        &dl_dir.join("index.json"),
        serde_json::to_string_pretty(&filtered)?.as_bytes(),
    )?;

    if opts.prune || rt.prune {
        let mut pruned = 0usize;
        for ent in fs::read_dir(&dl_dir)? {
            let ent = ent?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if ent.file_type()?.is_file()
                && name.ends_with(".tar.gz")
                && !kept_files.contains(&name)
            {
                let _ = fs::remove_file(ent.path());
                state.files.remove(&format!("dl/{name}"));
                pruned += 1;
            }
        }
        rep.pruned_files = pruned;
    }
    rep.unchanged = rep.downloaded_files == 0;
    rep.published = true;
    log(opts, format!("   published {}", dl_dir.display()));
    Ok(())
}

fn prune_version_dirs(
    parent: &Path,
    kept: &BTreeSet<String>,
    state_prefix: &str,
    state: &mut RuntimeState,
) -> Result<usize> {
    let mut removed = 0usize;
    let mut to_drop: Vec<PathBuf> = Vec::new();
    for ent in fs::read_dir(parent)? {
        let ent = ent?;
        if !ent.file_type()?.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if !kept.contains(&name) {
            to_drop.push(ent.path());
            let prefix = format!("{state_prefix}{name}/");
            state.files.retain(|k, _| !k.starts_with(&prefix));
        }
    }
    for dir in to_drop {
        let _ = fs::remove_dir_all(&dir);
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_semver_variants_and_rejects_prereleases() {
        assert_eq!(parse_semver_tuple("v22.24.0"), Some((22, 24, 0)));
        assert_eq!(parse_semver_tuple("3.12.16"), Some((3, 12, 16)));
        assert_eq!(parse_semver_tuple("go1.26"), Some((1, 26, 0)));
        assert_eq!(parse_semver_tuple("go1.26.1"), Some((1, 26, 1)));
        assert_eq!(parse_semver_tuple("v27.0.0-alpha.0"), None);
        assert_eq!(parse_semver_tuple("go1.26rc1"), None);
    }

    #[test]
    fn parses_shasums256_manifest() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let text = format!(
            "{h1}  node-v22.24.0-linux-x64.tar.xz\n{h2} *node-v22.24.0-headers.tar.gz\nbad line\n"
        );
        let m = parse_shasums256(&text);
        assert_eq!(m.get("node-v22.24.0-linux-x64.tar.xz"), Some(&h1));
        assert_eq!(m.get("node-v22.24.0-headers.tar.gz"), Some(&h2));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn parses_runtime_config_json() {
        let raw = r#"[
          {"id":"nodejs","kind":"nodejs-dist","majors":[20,22],"keep_per_major":2,"prune":true},
          {"id":"python","kind":"python-source","minors":["3.11","3.12"],"keep_per_minor":2,"prune":true},
          {"id":"go","kind":"go-dl","keep_minors":3,"keep_per_minor":2,"prune":true}
        ]"#;
        let parsed: Vec<RuntimeConfig> = serde_json::from_str(raw).expect("parse runtimes");
        assert_eq!(parsed.len(), 3);
    }
}
