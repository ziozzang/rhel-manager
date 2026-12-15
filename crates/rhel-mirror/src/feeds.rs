//! Mirroring offline vulnerability and security feeds onto local or NAS storage.
//!
//! Supports:
//! - `redhat-csaf`: Red Hat CSAF v2 advisories / VEX archives (`archive_latest.txt`
//!   -> `.tar.zst` verified against `.sha256` + `.asc`, plus incremental `changes.csv`
//!   and `deletions.csv`).
//! - `http-files`: explicit list of files under a base URL (e.g. Red Hat OVAL v2
//!   RHEL 9 `.oval.xml.bz2` files) using conditional HTTP requests (`ETag` /
//!   `Last-Modified` -> `304 Not Modified`) and atomic SHA-256-tracked writes.
//! - `single-file`: single feed document (e.g. CISA KEV JSON, EPSS `.csv.gz`
//!   following redirect to the dated file) with format sanity checks and retention.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::blocking::Client;
use reqwest::header::{
    CONTENT_LENGTH, CONTENT_RANGE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, RANGE,
};
use reqwest::{StatusCode, Url};
use rhel_core::storage_path::{safe_join, StorageName};
use serde::{Deserialize, Serialize};

use crate::fetch::{
    download_verified, get_bytes, get_optional, hash_file, part_path, write_atomic,
};
use crate::{RepoReport, RunOptions};

const MIB: f64 = (1u64 << 20) as f64;
/// Upper bound on any single streamed security feed file (4 GiB).
const MAX_FEED_FILE_BYTES: u64 = 4u64 << 30;

#[derive(Debug, Clone, Deserialize)]
pub struct FeedConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(flatten)]
    pub kind: FeedKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Remove superseded archives or dated snapshots beyond `keep`.
    #[serde(default)]
    pub prune: bool,
    /// Number of archives / dated files to retain when `prune` is enabled.
    #[serde(default = "default_keep")]
    pub keep: usize,
}

fn default_true() -> bool {
    true
}
fn default_keep() -> usize {
    2
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum FeedKind {
    /// Red Hat CSAF v2 feed directory (`archive_latest.txt`, `.tar.zst`, `.sha256`,
    /// `.asc`, `changes.csv`, `deletions.csv`).
    RedhatCsaf { url: String },
    /// Explicit files under a common base URL (e.g. Red Hat OVAL v2 RHEL 9).
    HttpFiles { url: String, files: Vec<String> },
    /// One feed URL (optionally resolving redirects to a dated filename such as
    /// EPSS `epss_scores-YYYY-MM-DD.csv.gz` and validating JSON or gzip header).
    SingleFile {
        url: String,
        filename: String,
        #[serde(default)]
        format: FileFormat,
        /// When true, also keep a copy under the redirected final URL filename.
        #[serde(default)]
        save_redirected_name: bool,
    },
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FileFormat {
    #[default]
    Any,
    Json,
    Gzip,
    Bzip2,
    Zip,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FeedState {
    files: BTreeMap<String, CachedFileMeta>,
    #[serde(default)]
    latest_archive: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
struct CachedFileMeta {
    sha256: String,
    size: u64,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
}

fn log(opts: &RunOptions, msg: impl AsRef<str>) {
    if !opts.quiet {
        eprintln!("{}", msg.as_ref());
    }
}

fn validate_file_name(name: &str) -> Result<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('.')
    {
        bail!("unsafe feed file name '{name}'");
    }
    Ok(trimmed)
}

fn join_dir_url(base: &str, file: &str) -> Result<Url> {
    let mut b = base.trim().to_string();
    if !b.ends_with('/') {
        b.push('/');
    }
    let base_url = Url::parse(&b).with_context(|| format!("invalid feed URL '{base}'"))?;
    let file = validate_file_name(file)?;
    let u = base_url.join(file)?;
    if !u.as_str().starts_with(base_url.as_str()) {
        bail!("feed file '{file}' escapes base URL");
    }
    Ok(u)
}

/// Parses a standard `<64-hex>  <filename>` or bare `<64-hex>` `.sha256` file.
pub fn parse_sha256_file(text: &str) -> Result<String> {
    let first = text
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("empty sha256 file"))?;
    if first.len() != 64 || !first.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 digest '{first}'");
    }
    Ok(first.to_ascii_lowercase())
}

fn verify_format(data: &[u8], format: FileFormat, label: &str) -> Result<()> {
    match format {
        FileFormat::Any => Ok(()),
        FileFormat::Json => {
            let _: serde_json::Value = serde_json::from_slice(data)
                .with_context(|| format!("{label} is not valid JSON"))?;
            Ok(())
        }
        FileFormat::Gzip => {
            if !data.starts_with(&[0x1f, 0x8b]) {
                bail!("{label} does not start with a gzip header");
            }
            Ok(())
        }
        FileFormat::Bzip2 => {
            if !data.starts_with(b"BZh") {
                bail!("{label} does not start with a bzip2 header");
            }
            Ok(())
        }
        FileFormat::Zip => {
            if !data.starts_with(b"PK\x03\x04") && !data.starts_with(b"PK\x05\x06") {
                bail!("{label} does not start with a ZIP header");
            }
            Ok(())
        }
    }
}

fn verify_file_format(path: &Path, format: FileFormat, label: &str) -> Result<()> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    match format {
        FileFormat::Any => Ok(()),
        FileFormat::Json => {
            let _: serde_json::Value =
                serde_json::from_reader(BufReader::with_capacity(128 * 1024, f))
                    .with_context(|| format!("{label} is not valid JSON"))?;
            Ok(())
        }
        FileFormat::Gzip | FileFormat::Bzip2 | FileFormat::Zip => {
            let mut head = [0u8; 8];
            let n = f.read(&mut head)?;
            verify_format(&head[..n], format, label)
        }
    }
}

struct StreamedFetch {
    not_modified: bool,
    size: u64,
    sha256: String,
    final_url: String,
    etag: Option<String>,
    last_modified: Option<String>,
}

/// Streams `url` into `<dest>.part` with HTTP Range resume across retries and
/// interrupted runs, verifies the file format and SHA-256 by reading back from
/// storage, and leaves the verified result in `<dest>.part` (unless `304 Not
/// Modified`).
fn fetch_conditional_to_part(
    client: &Client,
    url: &str,
    dest: &Path,
    format: FileFormat,
    label: &str,
    prev: Option<&CachedFileMeta>,
    force: bool,
) -> Result<StreamedFetch> {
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
        } else if !force {
            if let Some(m) = prev {
                if let Some(etag) = m.etag.as_deref().filter(|s| !s.is_empty()) {
                    req = req.header(IF_NONE_MATCH, etag);
                }
                if let Some(lm) = m.last_modified.as_deref().filter(|s| !s.is_empty()) {
                    req = req.header(IF_MODIFIED_SINCE, lm);
                }
            }
        }
        let mut resp = match req.send() {
            Ok(r) => r,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        let status = resp.status();
        if status == StatusCode::NOT_MODIFIED {
            return Ok(StreamedFetch {
                not_modified: true,
                size: prev.map(|p| p.size).unwrap_or(0),
                sha256: prev.map(|p| p.sha256.clone()).unwrap_or_default(),
                final_url: resp.url().as_str().to_string(),
                etag: prev.and_then(|p| p.etag.clone()),
                last_modified: prev.and_then(|p| p.last_modified.clone()),
            });
        }
        if status == StatusCode::RANGE_NOT_SATISFIABLE {
            let _ = fs::remove_file(&part);
            last_err = anyhow!("HTTP 416 range reset; retrying from byte 0");
            continue;
        }
        let final_url = resp.url().as_str().to_string();
        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let last_modified = resp
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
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
                last_err = anyhow!("unexpected Content-Range header");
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

        let remaining_cap = MAX_FEED_FILE_BYTES.saturating_sub(base_offset) + 1;
        let copy_res = io::copy(&mut (&mut resp).take(remaining_cap), &mut file);
        let copied = match copy_res {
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

        let now = fs::metadata(&part)?.len();
        if now > MAX_FEED_FILE_BYTES {
            let _ = fs::remove_file(&part);
            bail!("feed document exceeds {MAX_FEED_FILE_BYTES} bytes");
        }
        if let Some(cl) = content_len {
            if copied != cl {
                last_err = anyhow!("short read: got {copied} of {cl} bytes");
                continue;
            }
        }
        if let Err(e) = verify_file_format(&part, format, label) {
            let _ = fs::remove_file(&part);
            last_err = e;
            continue;
        }
        let sha256 = hash_file(&part, "sha256")?;
        return Ok(StreamedFetch {
            not_modified: false,
            size: now,
            sha256,
            final_url,
            etag,
            last_modified,
        });
    }
    Err(last_err.context(format!("GET {url}")))
}

pub fn mirror_feed(
    dest_root: &Path,
    feed: &FeedConfig,
    client: &Client,
    opts: &RunOptions,
) -> Result<RepoReport> {
    let id = StorageName::new(&feed.id).map_err(|_| anyhow!("invalid feed id '{}'", feed.id))?;
    let started = Instant::now();
    let url = match &feed.kind {
        FeedKind::RedhatCsaf { url }
        | FeedKind::HttpFiles { url, .. }
        | FeedKind::SingleFile { url, .. } => url.clone(),
    };
    let mut rep = RepoReport {
        id: feed.id.clone(),
        url: url.clone(),
        selection: "security-feed".into(),
        metadata_mode: "verified security feed".into(),
        ..Default::default()
    };
    log(opts, format!("== feed {}: syncing from {}", feed.id, url));

    let feeds_root = dest_root.join("security-feeds");
    let state_path = dest_root
        .join("state")
        .join(format!("feed-{}.state.json", feed.id));
    let mut state: FeedState = fs::read(&state_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let feed_dir = if opts.dry_run {
        feeds_root.join(&feed.id)
    } else {
        fs::create_dir_all(&feeds_root)?;
        let d = id.under(&feeds_root, &[])?;
        fs::create_dir_all(&d)?;
        d
    };
    rep.path = feed_dir.display().to_string();

    match &feed.kind {
        FeedKind::RedhatCsaf { url } => {
            sync_redhat_csaf(feed, url, &feed_dir, &mut state, client, opts, &mut rep)?;
        }
        FeedKind::HttpFiles { url, files } => {
            sync_http_files(url, files, &feed_dir, &mut state, client, opts, &mut rep)?;
        }
        FeedKind::SingleFile {
            url,
            filename,
            format,
            save_redirected_name,
        } => {
            sync_single_file(
                feed,
                url,
                filename,
                *format,
                *save_redirected_name,
                &feed_dir,
                &mut state,
                client,
                opts,
                &mut rep,
            )?;
        }
    }

    rep.elapsed_secs = started.elapsed().as_secs_f64();
    rep.finished_at = jiff::Timestamp::now().to_string();
    if !opts.dry_run {
        write_atomic(
            &state_path,
            serde_json::to_string_pretty(&state)?.as_bytes(),
        )?;
        let manifest_path = feed_dir.join("SHA256SUMS");
        let mut sums = String::new();
        for (name, meta) in &state.files {
            sums.push_str(&format!("{}  {}\n", meta.sha256, name));
        }
        write_atomic(&manifest_path, sums.as_bytes())?;
        let rep_path = dest_root
            .join("state")
            .join(format!("feed-{}.report.json", feed.id));
        write_atomic(&rep_path, serde_json::to_string_pretty(&rep)?.as_bytes())?;
    }
    Ok(rep)
}

fn sync_redhat_csaf(
    feed: &FeedConfig,
    url: &str,
    feed_dir: &Path,
    state: &mut FeedState,
    client: &Client,
    opts: &RunOptions,
    rep: &mut RepoReport,
) -> Result<()> {
    let latest_bytes = get_bytes(client, join_dir_url(url, "archive_latest.txt")?.as_str(), 4)?;
    let archive_name = validate_file_name(std::str::from_utf8(&latest_bytes)?)?.to_string();
    let sha_name = format!("{archive_name}.sha256");
    let sha_bytes = get_bytes(client, join_dir_url(url, &sha_name)?.as_str(), 4)?;
    let expected_sha = parse_sha256_file(std::str::from_utf8(&sha_bytes)?)?;
    rep.upstream_revision = archive_name.clone();
    rep.upstream_repomd_sha256 = expected_sha.clone();
    rep.selected_packages = 3; // archive + changes.csv + deletions.csv

    let archive_dest = if opts.dry_run {
        feed_dir.join(&archive_name)
    } else {
        safe_join(feed_dir, [archive_name.as_str()])?
    };
    let already_ok = state
        .files
        .get(&archive_name)
        .is_some_and(|m| m.sha256 == expected_sha)
        && fs::metadata(&archive_dest).is_ok()
        && !opts.force;

    if opts.dry_run {
        rep.notes.push(format!(
            "latest archive: {archive_name} (sha256 {}..., already cached: {already_ok})",
            &expected_sha[..12]
        ));
        return Ok(());
    }

    if already_ok {
        rep.reused_files += 1;
        log(opts, format!("   archive {archive_name} already verified"));
    } else {
        let verified_existing = archive_dest.exists()
            && hash_file(&archive_dest, "sha256")
                .map(|h| h == expected_sha)
                .unwrap_or(false);
        if verified_existing {
            rep.verified_by_rehash += 1;
            let sz = fs::metadata(&archive_dest)?.len();
            state.files.insert(
                archive_name.clone(),
                CachedFileMeta {
                    sha256: expected_sha.clone(),
                    size: sz,
                    ..Default::default()
                },
            );
            log(
                opts,
                format!("   archive {archive_name} verified by rehash"),
            );
        } else {
            let archive_url = join_dir_url(url, &archive_name)?;
            log(opts, format!("   downloading {archive_name} ..."));
            let n = download_verified(
                client,
                archive_url.as_str(),
                &archive_dest,
                0,
                "sha256",
                &expected_sha,
                4,
            )?;
            let sz = fs::metadata(&archive_dest)?.len();
            rep.downloaded_files += 1;
            rep.downloaded_bytes += n;
            rep.selected_bytes += sz;
            state.files.insert(
                archive_name.clone(),
                CachedFileMeta {
                    sha256: expected_sha.clone(),
                    size: sz,
                    ..Default::default()
                },
            );
            log(
                opts,
                format!("   verified {archive_name} ({:.1} MiB)", sz as f64 / MIB),
            );
        }
    }

    // Companion verification files (.sha256, .asc) and latest pointer.
    write_atomic(&safe_join(feed_dir, [sha_name.as_str()])?, &sha_bytes)?;
    let asc_name = format!("{archive_name}.asc");
    if let Some(asc) = get_optional(client, join_dir_url(url, &asc_name)?.as_str(), 4)? {
        write_atomic(&safe_join(feed_dir, [asc_name.as_str()])?, &asc)?;
    }

    // Incremental CSV indices (changes.csv + deletions.csv).
    for csv in ["changes.csv", "deletions.csv"] {
        let dest = safe_join(feed_dir, [csv])?;
        let prev = state.files.get(csv).filter(|_| dest.exists());
        let fetched = fetch_conditional_to_part(
            client,
            join_dir_url(url, csv)?.as_str(),
            &dest,
            FileFormat::Any,
            csv,
            prev,
            opts.force,
        )?;
        if fetched.not_modified {
            rep.reused_files += 1;
        } else {
            let part = part_path(&dest);
            let same = prev.is_some_and(|m| m.sha256 == fetched.sha256);
            if same {
                let _ = fs::remove_file(&part);
                rep.reused_files += 1;
            } else {
                fs::rename(&part, &dest)
                    .with_context(|| format!("rename {} -> {}", part.display(), dest.display()))?;
                rep.downloaded_files += 1;
                rep.downloaded_bytes += fetched.size;
            }
            rep.selected_bytes += fetched.size;
            state.files.insert(
                csv.to_string(),
                CachedFileMeta {
                    sha256: fetched.sha256,
                    size: fetched.size,
                    etag: fetched.etag,
                    last_modified: fetched.last_modified,
                },
            );
        }
    }

    write_atomic(&feed_dir.join("archive_latest.txt"), &latest_bytes)?;
    state.latest_archive = Some(archive_name.clone());

    if opts.prune || feed.prune {
        rep.pruned_files =
            prune_old_archives(feed_dir, ".tar.zst", &archive_name, feed.keep.max(1), state)?;
    }
    rep.unchanged = rep.downloaded_files == 0;
    rep.published = true;
    rep.published_repomd_sha256 = expected_sha;
    log(opts, format!("   published {}", feed_dir.display()));
    Ok(())
}

fn sync_http_files(
    url: &str,
    files: &[String],
    feed_dir: &Path,
    state: &mut FeedState,
    client: &Client,
    opts: &RunOptions,
    rep: &mut RepoReport,
) -> Result<()> {
    rep.upstream_packages = files.len();
    rep.selected_packages = files.len();
    for raw_name in files {
        let name = validate_file_name(raw_name)?;
        let file_url = join_dir_url(url, name)?;
        if opts.dry_run {
            rep.notes.push(format!("would sync {name}"));
            continue;
        }
        let dest = safe_join(feed_dir, [name])?;
        let prev = state.files.get(name).filter(|_| dest.exists());
        let format = if name.ends_with(".bz2") {
            FileFormat::Bzip2
        } else if name.ends_with(".gz") {
            FileFormat::Gzip
        } else if name.ends_with(".zip") {
            FileFormat::Zip
        } else if name.ends_with(".json") {
            FileFormat::Json
        } else {
            FileFormat::Any
        };
        let fetched = fetch_conditional_to_part(
            client,
            file_url.as_str(),
            &dest,
            format,
            name,
            prev,
            opts.force,
        )?;
        if fetched.not_modified {
            rep.reused_files += 1;
            rep.selected_bytes += fetched.size;
            continue;
        }
        let part = part_path(&dest);
        let same = prev.is_some_and(|m| m.sha256 == fetched.sha256);
        if same {
            let _ = fs::remove_file(&part);
            rep.reused_files += 1;
        } else {
            fs::rename(&part, &dest)
                .with_context(|| format!("rename {} -> {}", part.display(), dest.display()))?;
            rep.downloaded_files += 1;
            rep.downloaded_bytes += fetched.size;
            log(
                opts,
                format!("   saved {name} ({:.2} MiB)", fetched.size as f64 / MIB),
            );
        }
        rep.selected_bytes += fetched.size;
        state.files.insert(
            name.to_string(),
            CachedFileMeta {
                sha256: fetched.sha256,
                size: fetched.size,
                etag: fetched.etag,
                last_modified: fetched.last_modified,
            },
        );
    }
    if !opts.dry_run {
        rep.unchanged = rep.downloaded_files == 0;
        rep.published = true;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sync_single_file(
    feed: &FeedConfig,
    url: &str,
    filename: &str,
    format: FileFormat,
    save_redirected_name: bool,
    feed_dir: &Path,
    state: &mut FeedState,
    client: &Client,
    opts: &RunOptions,
    rep: &mut RepoReport,
) -> Result<()> {
    let name = validate_file_name(filename)?;
    rep.upstream_packages = 1;
    rep.selected_packages = 1;
    if opts.dry_run {
        rep.notes.push(format!("would sync {url} -> {name}"));
        return Ok(());
    }
    let dest = safe_join(feed_dir, [name])?;
    let prev = state.files.get(name).filter(|_| dest.exists());
    let fetched = fetch_conditional_to_part(client, url, &dest, format, name, prev, opts.force)?;
    if fetched.not_modified {
        rep.reused_files = 1;
        rep.unchanged = true;
        rep.published = true;
        rep.selected_bytes = fetched.size;
        rep.published_repomd_sha256 = fetched.sha256;
        log(opts, format!("   {name} unchanged (304)"));
        return Ok(());
    }
    let part = part_path(&dest);
    let same_content = prev.is_some_and(|m| m.sha256 == fetched.sha256);
    if same_content {
        let _ = fs::remove_file(&part);
    } else {
        fs::rename(&part, &dest)
            .with_context(|| format!("rename {} -> {}", part.display(), dest.display()))?;
    }
    let mut kept_dated: Option<String> = None;
    if save_redirected_name {
        if let Some(redir) = Url::parse(&fetched.final_url)
            .ok()
            .and_then(|u| u.path_segments()?.next_back().map(str::to_string))
            .filter(|s| s != name && validate_file_name(s).is_ok())
        {
            let redir_dest = safe_join(feed_dir, [redir.as_str()])?;
            if !redir_dest.exists() || !same_content {
                let tmp = part_path(&redir_dest);
                let _ = fs::remove_file(&tmp);
                if fs::hard_link(&dest, &tmp).is_err() {
                    fs::copy(&dest, &tmp)?;
                }
                fs::rename(&tmp, &redir_dest)?;
            }
            rep.upstream_revision = redir.clone();
            kept_dated = Some(redir);
        }
    }
    if same_content {
        rep.reused_files = 1;
        rep.unchanged = true;
    } else {
        rep.downloaded_files = 1;
        rep.downloaded_bytes = fetched.size;
    }
    rep.selected_bytes = fetched.size;
    rep.published = true;
    rep.published_repomd_sha256 = fetched.sha256.clone();
    state.files.insert(
        name.to_string(),
        CachedFileMeta {
            sha256: fetched.sha256,
            size: fetched.size,
            etag: fetched.etag,
            last_modified: fetched.last_modified,
        },
    );
    if (opts.prune || feed.prune) && save_redirected_name {
        if let Some(ref cur) = kept_dated {
            let suffix = name.find('.').map(|i| &name[i..]).unwrap_or("");
            if !suffix.is_empty() {
                rep.pruned_files =
                    prune_dated_snapshots(feed_dir, suffix, name, cur, feed.keep.max(1))?;
            }
        }
    }
    log(
        opts,
        format!("   saved {name} ({:.2} MiB)", fetched.size as f64 / MIB),
    );
    Ok(())
}

fn prune_old_archives(
    feed_dir: &Path,
    suffix: &str,
    current: &str,
    keep: usize,
    state: &mut FeedState,
) -> Result<usize> {
    let mut items: Vec<String> = Vec::new();
    for ent in fs::read_dir(feed_dir)? {
        let ent = ent?;
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.ends_with(suffix) && ent.file_type()?.is_file() {
            items.push(name);
        }
    }
    items.sort();
    items.reverse();
    let mut removed = 0usize;
    let mut kept = 0usize;
    for name in items {
        if name == current || kept < keep {
            kept += 1;
            continue;
        }
        let _ = fs::remove_file(feed_dir.join(&name));
        let _ = fs::remove_file(feed_dir.join(format!("{name}.sha256")));
        let _ = fs::remove_file(feed_dir.join(format!("{name}.asc")));
        state.files.remove(&name);
        removed += 1;
    }
    Ok(removed)
}

fn prune_dated_snapshots(
    feed_dir: &Path,
    suffix: &str,
    alias_name: &str,
    current: &str,
    keep: usize,
) -> Result<usize> {
    let mut items: Vec<String> = Vec::new();
    for ent in fs::read_dir(feed_dir)? {
        let ent = ent?;
        let name = ent.file_name().to_string_lossy().into_owned();
        if name != alias_name && name.ends_with(suffix) && ent.file_type()?.is_file() {
            items.push(name);
        }
    }
    items.sort();
    items.reverse();
    let mut removed = 0usize;
    let mut kept = 0usize;
    for name in items {
        if name == current || kept < keep {
            kept += 1;
            continue;
        }
        let _ = fs::remove_file(feed_dir.join(&name));
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_feed_config_json() {
        let raw = r#"[
          {"id":"a","kind":"redhat-csaf","url":"https://example.com/advisories","prune":true,"keep":2},
          {"id":"b","kind":"http-files","url":"https://example.com/oval","files":["rhel-9.oval.xml.bz2"]},
          {"id":"c","kind":"single-file","url":"https://example.com/kev.json","filename":"kev.json","format":"json"}
        ]"#;
        let parsed: Vec<FeedConfig> = serde_json::from_str(raw).expect("parse feeds");
        assert_eq!(parsed.len(), 3);
    }

    #[test]
    fn parses_sha256_formats() {
        let h = "a".repeat(64);
        assert_eq!(
            parse_sha256_file(&format!("{h}  csaf.tar.zst\n")).expect("ok"),
            h
        );
        assert_eq!(parse_sha256_file(&h.to_uppercase()).expect("ok"), h);
        assert!(parse_sha256_file("short  x").is_err());
        assert!(parse_sha256_file("").is_err());
    }

    #[test]
    fn validates_feed_file_names_and_formats() {
        assert!(validate_file_name("rhel-9.oval.xml.bz2").is_ok());
        for bad in ["../a", "a/b", ".hidden", "", ".."] {
            assert!(validate_file_name(bad).is_err(), "{bad}");
        }
        assert!(verify_format(br#"{"ok":true}"#, FileFormat::Json, "kev").is_ok());
        assert!(verify_format(b"not json", FileFormat::Json, "kev").is_err());
        assert!(verify_format(&[0x1f, 0x8b, 0x08], FileFormat::Gzip, "epss").is_ok());
        assert!(verify_format(b"<html>", FileFormat::Gzip, "epss").is_err());
        assert!(verify_format(b"BZh9", FileFormat::Bzip2, "oval").is_ok());
    }

    #[test]
    fn prunes_older_archives_keeping_newest_n() {
        let d = tempfile::tempdir().expect("tmp");
        let mut st = FeedState::default();
        for f in [
            "csaf_2026-12-01.tar.zst",
            "csaf_2026-12-07.tar.zst",
            "csaf_2026-12-13.tar.zst",
        ] {
            fs::write(d.path().join(f), b"z").expect("w");
            fs::write(d.path().join(format!("{f}.sha256")), b"s").expect("w");
            st.files.insert(f.to_string(), CachedFileMeta::default());
        }
        let n = prune_old_archives(d.path(), ".tar.zst", "csaf_2026-12-13.tar.zst", 2, &mut st)
            .expect("prune");
        assert_eq!(n, 1);
        assert!(!d.path().join("csaf_2026-12-01.tar.zst").exists());
        assert!(!d.path().join("csaf_2026-12-01.tar.zst.sha256").exists());
        assert!(d.path().join("csaf_2026-12-07.tar.zst").exists());
        assert!(d.path().join("csaf_2026-12-13.tar.zst").exists());
    }
}
