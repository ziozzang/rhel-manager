//! `rhel-mirror`: copies public RPM repositories onto local or network
//! storage (for example a NAS share) so RHEL hosts and the rhel-manager
//! analysis can use them without reaching the internet.
//!
//! For each configured repository the mirror
//! 1. downloads `repomd.xml` and the metadata it lists, checking each
//!    document's checksum;
//! 2. chooses packages (`all`, `latest` or a policy such as `cuda-latest`);
//! 3. downloads every chosen RPM to `<file>.part`, reads it back from storage,
//!    and renames it only when the checksum from the repository metadata
//!    matches;
//! 4. publishes metadata last: the upstream `repodata/` unchanged (keeping its
//!    signature) when everything is mirrored, or rewritten metadata that lists
//!    exactly the mirrored packages. Package signatures are never touched, so
//!    `gpgcheck=1` keeps working.
//!
//! Nothing becomes visible to clients until all chosen packages are verified.

pub mod feeds;
pub mod fetch;
pub mod metadata;
pub mod pack;
pub mod redhat;
pub mod runtimes;
pub mod secdb_pack;
pub mod select;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Mutex;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use reqwest::blocking::Client;
use reqwest::Url;
use rhel_core::storage_path::{safe_join, StorageName};
use serde::{Deserialize, Serialize};

use crate::fetch::{
    digest_hex, download_verified, get_bytes, get_optional, hash_file, write_atomic,
};
use crate::metadata::{
    decompress_any, filter_metadata, open_metadata, parse_modules, parse_primary, parse_repomd,
    ModuleDoc, Pkg, Repomd,
};
use crate::select::{select, Selection, SelectionResult};

const GIB: f64 = (1u64 << 30) as f64;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorConfig {
    /// Mirror root, e.g. `/mnt/smb_storage/rhel-mirror`.
    pub dest: PathBuf,
    #[serde(default = "default_jobs")]
    pub jobs: usize,
    /// Refuse to download when the chosen packages of one run exceed this size.
    #[serde(default)]
    pub max_total_gib: Option<f64>,
    /// Base URL clients use to reach `dest` (written into the sample `.repo` files).
    #[serde(default)]
    pub client_base_url: Option<String>,
    #[serde(default)]
    pub proxy_url: Option<String>,
    /// Store each package once under `<dest>/pool/<algo>/<xx>/<checksum>.rpm`
    /// and hard-link it into every repository that lists it, so the same RPM
    /// in several repositories (RHEL 9, 9.2 ... 9.8, EUS) takes space once.
    #[serde(default = "default_true")]
    pub pool: bool,
    /// Red Hat subscription settings for repositories with `"auth": "redhat"`.
    #[serde(default)]
    pub redhat: Option<redhat::RedHatAuth>,
    #[serde(default)]
    pub repos: Vec<RepoConfig>,
    /// Offline vulnerability / security feeds to mirror under `<dest>/security-feeds/`.
    #[serde(default)]
    pub feeds: Vec<feeds::FeedConfig>,
    /// Official language runtime releases (`nodejs.org/dist`, `python.org/ftp/python`,
    /// `go.dev/dl`) to mirror under `<dest>/runtimes/`.
    #[serde(default)]
    pub runtimes: Vec<runtimes::RuntimeConfig>,
}

fn default_jobs() -> usize {
    4
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub url: String,
    #[serde(default = "default_selection")]
    pub select: Selection,
    /// Architectures to keep (`noarch` must be listed explicitly). Empty = all binaries.
    #[serde(default)]
    pub arches: Vec<String>,
    #[serde(default)]
    pub gpg_key_url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Client certificate (PEM) for repositories that need one, such as the
    /// Red Hat CDN entitlement certificate. Kept outside the mirror.
    #[serde(default)]
    pub tls_client_cert: Option<PathBuf>,
    /// Private key (PEM) of `tls_client_cert`.
    #[serde(default)]
    pub tls_client_key: Option<PathBuf>,
    /// Extra trusted CA (PEM), e.g. `redhat-uep.pem`.
    #[serde(default)]
    pub tls_ca_cert: Option<PathBuf>,
    /// `"redhat"`: use the subscription certificate from the `redhat` settings.
    #[serde(default)]
    pub auth: Option<String>,
    /// After publishing, delete RPMs the retention policy no longer keeps.
    #[serde(default)]
    pub prune: bool,
}

use crate::redhat::expand_home;

fn client_for(
    cfg: &MirrorConfig,
    repo: &RepoConfig,
    shared: &Client,
    rh: &mut Option<redhat::CdnCredentials>,
    opts: &RunOptions,
) -> Result<Client> {
    match repo.auth.as_deref() {
        None => {}
        Some("redhat") => {
            let auth = cfg
                .redhat
                .as_ref()
                .ok_or_else(|| anyhow!("repository {} needs the 'redhat' settings", repo.id))?;
            if rh.is_none() {
                let c = redhat::ensure_credentials(auth, shared)?;
                log(
                    opts,
                    format!(
                        "   Red Hat CDN certificate {} (valid until {})",
                        if c.renewed { "renewed" } else { "reused" },
                        jiff::Timestamp::from_second(c.not_after)
                            .map(|t| t.to_string())
                            .unwrap_or_default()
                    ),
                );
                *rh = Some(c);
            }
            let c = rh
                .as_ref()
                .ok_or_else(|| anyhow!("no Red Hat credentials"))?;
            let mut pem = fs::read(&c.cert)?;
            pem.push(b'\n');
            pem.extend(fs::read(&c.key)?);
            let mut ca = redhat::REDHAT_UEP_PEM.to_vec();
            if let Some(extra) = &repo.tls_ca_cert {
                ca.push(b'\n');
                ca.extend(fs::read(expand_home(extra))?);
            }
            return fetch::build_client(&fetch::HttpSettings {
                proxy_url: cfg.proxy_url.clone(),
                client_identity_pem: Some(pem),
                ca_pem: Some(ca),
                ..Default::default()
            });
        }
        Some(other) => bail!("unknown auth '{other}' for repository {}", repo.id),
    }
    if repo.tls_client_cert.is_none() && repo.tls_ca_cert.is_none() {
        return Ok(shared.clone());
    }
    let read = |p: &Path| {
        let p = expand_home(p);
        fs::read(&p).with_context(|| format!("read {}", p.display()))
    };
    let identity = match (&repo.tls_client_cert, &repo.tls_client_key) {
        (Some(c), Some(k)) => {
            let mut pem = read(c)?;
            pem.push(b'\n');
            pem.extend(read(k)?);
            Some(pem)
        }
        (Some(c), None) => Some(read(c)?),
        (None, Some(_)) => bail!("tls_client_key given without tls_client_cert"),
        (None, None) => None,
    };
    fetch::build_client(&fetch::HttpSettings {
        proxy_url: cfg.proxy_url.clone(),
        client_identity_pem: identity,
        ca_pem: repo.tls_ca_cert.as_deref().map(read).transpose()?,
        ..Default::default()
    })
}

fn default_selection() -> Selection {
    Selection::All
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub dry_run: bool,
    /// Re-check every package even when upstream metadata is unchanged.
    pub force: bool,
    pub prune: bool,
    pub only: Vec<String>,
    pub quiet: bool,
    /// Also write `<id>.packages.txt` (checksum, size, location) here, even in a dry run.
    pub list_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RepoReport {
    pub id: String,
    pub url: String,
    pub selection: String,
    pub upstream_revision: String,
    pub upstream_repomd_sha256: String,
    pub upstream_packages: usize,
    pub selected_packages: usize,
    pub selected_bytes: u64,
    pub metadata_mode: String,
    pub downloaded_files: usize,
    pub downloaded_bytes: u64,
    pub reused_files: usize,
    /// Packages already in the pool (from another repository) and only linked.
    pub linked_from_pool: usize,
    /// Links that fell back to copies because the storage refused a hard link.
    pub copied_instead_of_linked: usize,
    pub verified_by_rehash: usize,
    pub pool_files_removed: usize,
    /// True when upstream metadata was unchanged and nothing had to be done.
    pub unchanged: bool,
    pub failed: Vec<String>,
    pub pruned_files: usize,
    pub published: bool,
    pub published_repomd_sha256: String,
    pub notes: Vec<String>,
    pub external_requirements: BTreeMap<String, usize>,
    pub elapsed_secs: f64,
    pub finished_at: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct VerifiedState {
    /// location -> "algo:hex" of a file already read back and verified.
    files: BTreeMap<String, String>,
}

fn validate_location(loc: &str) -> Result<Vec<&str>> {
    let parts: Vec<&str> = loc.split('/').collect();
    if loc.is_empty()
        || loc.contains('\\')
        || loc.contains('\0')
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        bail!("unsafe package location '{loc}'");
    }
    Ok(parts)
}

fn local_path(repo_dir: &Path, loc: &str) -> Result<PathBuf> {
    let parts = validate_location(loc)?;
    // Create parent directories one level at a time under the checked root.
    let mut cur: Vec<&str> = Vec::new();
    for p in parts.iter().take(parts.len().saturating_sub(1)) {
        cur.push(p);
        let d = safe_join(repo_dir, &cur)?;
        fs::create_dir_all(&d)?;
    }
    Ok(safe_join(repo_dir, &parts)?)
}

fn join_url(base: &str, href: &str) -> Result<Url> {
    let mut b = base.trim().to_string();
    if !b.ends_with('/') {
        b.push('/');
    }
    let base = Url::parse(&b).with_context(|| format!("invalid repository URL '{base}'"))?;
    validate_location(href)?;
    let u = base.join(href)?;
    if !u.as_str().starts_with(base.as_str()) {
        bail!("location '{href}' leaves the repository URL");
    }
    Ok(u)
}

fn log(opts: &RunOptions, msg: impl AsRef<str>) {
    if !opts.quiet {
        eprintln!("{}", msg.as_ref());
    }
}

fn now_rfc3339() -> String {
    jiff::Timestamp::now().to_string()
}

pub fn run(cfg: &MirrorConfig, opts: &RunOptions) -> Result<Vec<RepoReport>> {
    let client = fetch::build_client(&fetch::HttpSettings {
        proxy_url: cfg.proxy_url.clone(),
        ..Default::default()
    })?;
    if !opts.dry_run {
        fs::create_dir_all(&cfg.dest)
            .with_context(|| format!("create mirror root {}", cfg.dest.display()))?;
        for sub in ["repos", "state", "keys", "client"] {
            fs::create_dir_all(cfg.dest.join(sub))?;
        }
    }
    let mut reports = Vec::new();
    let mut rh: Option<redhat::CdnCredentials> = None;

    let active_repos: Vec<_> = cfg
        .repos
        .iter()
        .filter(|repo| {
            if !opts.only.is_empty() {
                opts.only.iter().any(|o| o == &repo.id)
            } else {
                repo.enabled
            }
        })
        .collect();
    let active_feeds: Vec<_> = cfg
        .feeds
        .iter()
        .filter(|feed| {
            if !opts.only.is_empty() {
                opts.only.iter().any(|o| o == &feed.id)
            } else {
                feed.enabled
            }
        })
        .collect();
    let active_runtimes: Vec<_> = cfg
        .runtimes
        .iter()
        .filter(|rt| {
            if !opts.only.is_empty() {
                opts.only.iter().any(|o| o == &rt.id)
            } else {
                rt.enabled
            }
        })
        .collect();

    let total_units = active_repos.len() + active_feeds.len() + active_runtimes.len();
    let mut done_units = 0usize;
    let mut cum_dl_files = 0usize;
    let mut cum_dl_bytes = 0u64;

    let emit_progress = |done: usize,
                         total: usize,
                         current: &str,
                         status: &str,
                         dl_files: usize,
                         dl_bytes: u64,
                         unchanged: bool,
                         failed: bool| {
        if !opts.quiet {
            let line = serde_json::json!({
                "done": done,
                "total": total,
                "current": current,
                "status": status,
                "downloaded_files": dl_files,
                "downloaded_bytes": dl_bytes,
                "unchanged": unchanged,
                "failed": failed,
            });
            eprintln!("[PROGRESS] {line}");
        }
    };

    for repo in active_repos {
        emit_progress(
            done_units,
            total_units,
            &repo.id,
            "running",
            cum_dl_files,
            cum_dl_bytes,
            false,
            false,
        );
        let started = Instant::now();
        let mut rep = client_for(cfg, repo, &client, &mut rh, opts)
            .and_then(|c| mirror_repo(cfg, repo, &c, opts))
            .unwrap_or_else(|e| RepoReport {
                id: repo.id.clone(),
                url: repo.url.clone(),
                failed: vec![format!("{e:#}")],
                ..Default::default()
            });
        rep.elapsed_secs = started.elapsed().as_secs_f64();
        rep.finished_at = now_rfc3339();
        if !opts.dry_run && StorageName::new(&repo.id).is_ok() {
            let path = cfg
                .dest
                .join("state")
                .join(format!("{}.report.json", repo.id));
            write_atomic(&path, serde_json::to_string_pretty(&rep)?.as_bytes())?;
        }
        done_units += 1;
        cum_dl_files += rep.downloaded_files;
        cum_dl_bytes = cum_dl_bytes.saturating_add(rep.downloaded_bytes);
        emit_progress(
            done_units,
            total_units,
            &repo.id,
            "done",
            cum_dl_files,
            cum_dl_bytes,
            rep.unchanged,
            !rep.failed.is_empty(),
        );
        reports.push(rep);
    }
    for feed in active_feeds {
        emit_progress(
            done_units,
            total_units,
            &feed.id,
            "running",
            cum_dl_files,
            cum_dl_bytes,
            false,
            false,
        );
        let rep =
            feeds::mirror_feed(&cfg.dest, feed, &client, opts).unwrap_or_else(|e| RepoReport {
                id: feed.id.clone(),
                selection: "security-feed".into(),
                failed: vec![format!("{e:#}")],
                finished_at: now_rfc3339(),
                ..Default::default()
            });
        done_units += 1;
        cum_dl_files += rep.downloaded_files;
        cum_dl_bytes = cum_dl_bytes.saturating_add(rep.downloaded_bytes);
        emit_progress(
            done_units,
            total_units,
            &feed.id,
            "done",
            cum_dl_files,
            cum_dl_bytes,
            rep.unchanged,
            !rep.failed.is_empty(),
        );
        reports.push(rep);
    }
    for rt in active_runtimes {
        emit_progress(
            done_units,
            total_units,
            &rt.id,
            "running",
            cum_dl_files,
            cum_dl_bytes,
            false,
            false,
        );
        let rep =
            runtimes::mirror_runtime(&cfg.dest, rt, &client, opts).unwrap_or_else(|e| RepoReport {
                id: rt.id.clone(),
                selection: "runtime-release".into(),
                failed: vec![format!("{e:#}")],
                finished_at: now_rfc3339(),
                ..Default::default()
            });
        done_units += 1;
        cum_dl_files += rep.downloaded_files;
        cum_dl_bytes = cum_dl_bytes.saturating_add(rep.downloaded_bytes);
        emit_progress(
            done_units,
            total_units,
            &rt.id,
            "done",
            cum_dl_files,
            cum_dl_bytes,
            rep.unchanged,
            !rep.failed.is_empty(),
        );
        reports.push(rep);
    }
    let pruned_any = opts.prune
        || cfg
            .repos
            .iter()
            .any(|r| r.prune && reports.iter().any(|x| x.id == r.id && x.pruned_files > 0));
    if pruned_any && cfg.pool && !opts.dry_run {
        let removed = gc_pool(&cfg.dest.join("pool"))?;
        log(
            opts,
            format!("== pool: removed {removed} packages no repository uses"),
        );
        if let Some(last) = reports.last_mut() {
            last.pool_files_removed = removed;
        }
    }
    Ok(reports)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
struct PublishedState {
    upstream_repomd_sha256: String,
    selection: String,
    arches: Vec<String>,
}

fn fetch_data(client: &Client, repo: &RepoConfig, md: &Repomd, kind: &str) -> Result<Vec<u8>> {
    let d = md
        .get(kind)
        .ok_or_else(|| anyhow!("repomd.xml has no '{kind}' metadata"))?;
    let bytes = get_bytes(client, join_url(&repo.url, &d.href)?.as_str(), 4)?;
    let got = digest_hex(&d.checksum_type, &bytes)?;
    if got != d.checksum {
        bail!(
            "{kind} metadata checksum mismatch ({} vs {got})",
            d.checksum
        );
    }
    if let Some(sz) = d.size {
        if sz != bytes.len() as u64 {
            bail!("{kind} metadata size mismatch");
        }
    }
    Ok(bytes)
}

fn mirror_repo(
    cfg: &MirrorConfig,
    repo: &RepoConfig,
    client: &Client,
    opts: &RunOptions,
) -> Result<RepoReport> {
    let id =
        StorageName::new(&repo.id).map_err(|_| anyhow!("invalid repository id '{}'", repo.id))?;
    let mut rep = RepoReport {
        id: repo.id.clone(),
        url: repo.url.clone(),
        selection: serde_json::to_string(&repo.select)?,
        ..Default::default()
    };
    log(
        opts,
        format!("== {}: reading metadata from {}", repo.id, repo.url),
    );
    let repomd_bytes = get_bytes(
        client,
        join_url(&repo.url, "repodata/repomd.xml")?.as_str(),
        4,
    )?;
    rep.upstream_repomd_sha256 = digest_hex("sha256", &repomd_bytes)?;
    let md = parse_repomd(&repomd_bytes)?;
    rep.upstream_revision = md.revision.clone();
    let published_state = PublishedState {
        upstream_repomd_sha256: rep.upstream_repomd_sha256.clone(),
        selection: rep.selection.clone(),
        arches: repo.arches.clone(),
    };
    let published_path = cfg
        .dest
        .join("state")
        .join(format!("{}.published.json", repo.id));
    if !opts.force && !opts.dry_run && !opts.prune {
        let last: Option<PublishedState> = fs::read(&published_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let live = cfg
            .dest
            .join("repos")
            .join(&repo.id)
            .join("repodata/repomd.xml");
        if last.as_ref() == Some(&published_state) && live.exists() {
            rep.unchanged = true;
            rep.published = true;
            rep.notes.push(
                "upstream metadata unchanged since the last successful run; nothing to do".into(),
            );
            log(opts, "   unchanged upstream; skipped");
            return Ok(rep);
        }
    }

    let primary_bytes = fetch_data(client, repo, &md, "primary")?;
    let pkgs = parse_primary(open_metadata(&primary_bytes)?)?;
    rep.upstream_packages = pkgs.len();
    let modules: Vec<ModuleDoc> = match (&repo.select, md.get("modules")) {
        (Selection::All, _) | (_, None) => Vec::new(),
        (_, Some(_)) => {
            let raw = decompress_any(&fetch_data(client, repo, &md, "modules")?)?;
            parse_modules(&String::from_utf8(raw).context("modules.yaml is not UTF-8")?)?
        }
    };
    let SelectionResult {
        selected,
        roots: _,
        external,
        notes,
        modules_kept,
    } = select(&pkgs, &repo.arches, &repo.select, &modules)?;
    rep.notes = notes;
    rep.external_requirements = external;
    rep.selected_packages = selected.len();
    rep.selected_bytes = selected.iter().map(|&i| pkgs[i].size).sum();
    let verbatim = selected.len() == pkgs.len();
    rep.metadata_mode = if verbatim {
        "upstream repodata copied unchanged (signature kept)".into()
    } else {
        "repodata rewritten to list only mirrored packages".into()
    };
    log(
        opts,
        format!(
            "   {} of {} packages chosen, {:.2} GiB",
            selected.len(),
            pkgs.len(),
            rep.selected_bytes as f64 / GIB
        ),
    );
    for p in &selected {
        if pkgs[*p].location_base.is_some() {
            bail!(
                "package {} uses xml:base locations, which are not supported",
                pkgs[*p].nevra()
            );
        }
    }
    if let Some(max) = cfg.max_total_gib {
        if rep.selected_bytes as f64 / GIB > max {
            rep.failed.push(format!(
                "chosen packages ({:.2} GiB) exceed max_total_gib ({max} GiB); nothing downloaded",
                rep.selected_bytes as f64 / GIB
            ));
            return Ok(rep);
        }
    }
    if let Some(dir) = &opts.list_dir {
        fs::create_dir_all(dir)?;
        let mut list = String::new();
        for &i in &selected {
            let p = &pkgs[i];
            list.push_str(&format!(
                "{}:{}  {}  {}\n",
                p.checksum_type, p.pkgid, p.size, p.location
            ));
        }
        fs::write(dir.join(format!("{}.packages.txt", repo.id)), list)?;
    }
    if opts.dry_run {
        return Ok(rep);
    }

    let repos_root = cfg.dest.join("repos");
    fs::create_dir_all(&repos_root)?;
    let repo_dir = id.under(&repos_root, &[])?;
    fs::create_dir_all(&repo_dir)?;
    rep.path = repo_dir.display().to_string();
    let state_path = cfg
        .dest
        .join("state")
        .join(format!("{}.verified.json", repo.id));
    let state: VerifiedState = fs::read(&state_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let dl = download_all(
        cfg,
        repo,
        client,
        opts,
        &repo_dir,
        &pkgs,
        &selected,
        state,
        &state_path,
    )?;
    rep.downloaded_files = dl.downloaded;
    rep.downloaded_bytes = dl.bytes;
    rep.reused_files = dl.reused;
    rep.linked_from_pool = dl.linked;
    rep.copied_instead_of_linked = dl.copied;
    rep.verified_by_rehash = dl.rehashed;
    rep.failed = dl.failed;
    if !rep.failed.is_empty() {
        rep.notes
            .push("some packages failed; metadata was NOT published, rerun to retry".into());
        return Ok(rep);
    }

    // Publish metadata.
    let new_dir = repo_dir.join("repodata.new");
    if new_dir.exists() {
        fs::remove_dir_all(&new_dir)?;
    }
    fs::create_dir_all(&new_dir)?;
    let mut signed_repomd = false;
    let published_repomd = if verbatim {
        for d in &md.data {
            let name = d
                .href
                .strip_prefix("repodata/")
                .filter(|n| !n.contains('/'))
                .ok_or_else(|| anyhow!("metadata location '{}' is outside repodata/", d.href))?;
            let bytes = if d.kind == "primary" {
                primary_bytes.clone()
            } else {
                fetch_data(client, repo, &md, &d.kind)?
            };
            write_atomic(&safe_join(&new_dir, [name])?, &bytes)?;
        }
        for extra in ["repomd.xml.asc", "repomd.xml.key"] {
            if let Ok(Some(b)) = get_optional(
                client,
                join_url(&repo.url, &format!("repodata/{extra}"))?.as_str(),
                1,
            ) {
                if b.windows(14).any(|w| w == b"-----BEGIN PGP") {
                    write_atomic(&new_dir.join(extra), &b)?;
                    signed_repomd |= extra == "repomd.xml.asc";
                }
            }
        }
        write_atomic(&new_dir.join("repomd.xml"), &repomd_bytes)?;
        repomd_bytes.clone()
    } else {
        let keep: HashSet<String> = selected.iter().map(|&i| pkgs[i].pkgid.clone()).collect();
        let mut entries = Vec::new();
        for d in &md.data {
            let kind = d.kind.as_str();
            // SQLite and zchunk variants describe all upstream packages; dnf
            // falls back to the XML documents written here.
            if kind.ends_with("_db") || kind.ends_with("_zck") {
                continue;
            }
            match kind {
                "primary" | "filelists" | "other" => {
                    let bytes = if kind == "primary" {
                        primary_bytes.clone()
                    } else {
                        fetch_data(client, repo, &md, kind)?
                    };
                    let (xml, n) = filter_metadata(open_metadata(&bytes)?, &keep)?;
                    if n != keep.len() {
                        bail!(
                            "{kind} metadata lists {n} of the {} chosen packages",
                            keep.len()
                        );
                    }
                    entries.push(write_generated(&new_dir, kind, &xml)?);
                }
                "modules" => {
                    let kept = modules_kept.clone().unwrap_or_default();
                    if kept.iter().any(|&i| modules[i].modulemd.is_some()) {
                        let text: String = kept.iter().map(|&i| modules[i].text.as_str()).collect();
                        entries.push(write_generated(&new_dir, "modules", text.as_bytes())?);
                    }
                }
                _ => {
                    // updateinfo (security advisories), comps groups, productid ...
                    // are copied unchanged.
                    let name = d
                        .href
                        .strip_prefix("repodata/")
                        .filter(|n| !n.contains('/'))
                        .ok_or_else(|| {
                            anyhow!("metadata location '{}' is outside repodata/", d.href)
                        })?;
                    let bytes = fetch_data(client, repo, &md, kind)?;
                    write_atomic(&safe_join(&new_dir, [name])?, &bytes)?;
                    entries.push(GeneratedEntry {
                        kind: kind.to_string(),
                        href: d.href.clone(),
                        checksum_type: d.checksum_type.clone(),
                        checksum: d.checksum.clone(),
                        open_checksum: None,
                        size: bytes.len() as u64,
                        open_size: None,
                    });
                }
            }
        }
        let repomd = render_repomd(&entries);
        write_atomic(&new_dir.join("repomd.xml"), repomd.as_bytes())?;
        repomd.into_bytes()
    };
    swap_repodata(&repo_dir, &new_dir)?;
    rep.published = true;
    write_atomic(
        &published_path,
        serde_json::to_string_pretty(&published_state)?.as_bytes(),
    )?;
    rep.published_repomd_sha256 = digest_hex("sha256", &published_repomd)?;

    if opts.prune || repo.prune {
        let keep: HashSet<PathBuf> = selected
            .iter()
            .filter_map(|&i| local_path(&repo_dir, &pkgs[i].location).ok())
            .collect();
        rep.pruned_files = prune(&repo_dir, &keep)?;
    }

    // Selection list, GPG key and a sample client definition.
    let mut list = String::new();
    for &i in &selected {
        let p = &pkgs[i];
        list.push_str(&format!(
            "{}:{}  {}  {}\n",
            p.checksum_type, p.pkgid, p.size, p.location
        ));
    }
    write_atomic(
        &cfg.dest
            .join("state")
            .join(format!("{}.packages.txt", repo.id)),
        list.as_bytes(),
    )?;
    let mut gpg_name = None;
    if let Some(k) = &repo.gpg_key_url {
        // `file:` paths are read locally (keys shipped with rhel-mirror or
        // taken from a RHEL system); anything else is fetched.
        let key = match k.strip_prefix("file://") {
            Some(path) => fs::read(expand_home(Path::new(path)))
                .with_context(|| format!("read GPG key {path}"))?,
            None => get_bytes(client, k, 4)?,
        };
        let name = format!("{}.gpg", repo.id);
        write_atomic(&cfg.dest.join("keys").join(&name), &key)?;
        gpg_name = Some(name);
    }
    let base = cfg
        .client_base_url
        .clone()
        .unwrap_or_else(|| format!("file://{}", cfg.dest.display()));
    let base = base.trim_end_matches('/');
    let mut repo_file = format!(
        "# Generated by rhel-mirror {} from {}\n[{}]\nname={}\nbaseurl={base}/repos/{}\nenabled=1\ngpgcheck=1\nrepo_gpgcheck={}\n",
        now_rfc3339(),
        repo.url,
        repo.id,
        repo.name.clone().unwrap_or_else(|| repo.id.clone()),
        repo.id,
        if signed_repomd { 1 } else { 0 },
    );
    if let Some(g) = gpg_name {
        repo_file.push_str(&format!("gpgkey={base}/keys/{g}\n"));
    }
    if !signed_repomd {
        repo_file.push_str("# The repository metadata carries no vendor signature (rewritten, or not signed\n# upstream); every RPM is still checked against the vendor key (gpgcheck=1).\n");
    }
    write_atomic(
        &cfg.dest.join("client").join(format!("{}.repo", repo.id)),
        repo_file.as_bytes(),
    )?;
    log(opts, format!("   published {}", repo_dir.display()));
    Ok(rep)
}

struct DownloadOutcome {
    downloaded: usize,
    bytes: u64,
    reused: usize,
    rehashed: usize,
    linked: usize,
    copied: usize,
    failed: Vec<String>,
}

/// Pool location of a package: `<dest>/pool/<algo>/<first two hex>/<hex>.rpm`.
fn pool_path(dest: &Path, algo: &str, hex: &str) -> Result<PathBuf> {
    let algo = algo.to_ascii_lowercase();
    if !matches!(algo.as_str(), "sha224" | "sha256" | "sha384" | "sha512")
        || hex.len() < 16
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("unusable package checksum {algo}:{hex}");
    }
    let hex = hex.to_ascii_lowercase();
    let dir = dest.join("pool").join(&algo).join(&hex[..2]);
    fs::create_dir_all(&dir)?;
    Ok(dir.join(format!("{hex}.rpm")))
}

/// Makes `dst` the same file as `src`: a hard link when the storage allows
/// it, otherwise a copy. Returns true when it had to copy.
fn link_or_copy(src: &Path, dst: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    if let (Ok(a), Ok(b)) = (fs::metadata(src), fs::metadata(dst)) {
        if a.ino() == b.ino() && a.dev() == b.dev() {
            return Ok(false);
        }
    }
    if let Some(dir) = dst.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = fetch::part_path(dst);
    let _ = fs::remove_file(&tmp);
    let copied = match fs::hard_link(src, &tmp) {
        Ok(()) => false,
        Err(_) => {
            let n = fs::copy(src, &tmp)?;
            if n != fs::metadata(src)?.len() {
                let _ = fs::remove_file(&tmp);
                bail!("short copy of {}", src.display());
            }
            true
        }
    };
    fs::rename(&tmp, dst).with_context(|| format!("rename to {}", dst.display()))?;
    Ok(copied)
}

/// Removes pool files that no repository links to any more (link count 1)
/// AND that are not referenced by any stored snapshot manifest under `<dest>/snapshots/*.json`.
/// Also cleans up unreferenced archived repodata files under `<dest>/snapshots/meta/`.
pub fn gc_pool(pool: &Path) -> Result<usize> {
    use std::os::unix::fs::MetadataExt;
    if !pool.exists() {
        return Ok(0);
    }
    let (protected_rpms, protected_meta) = pool
        .parent()
        .map(pack::collect_all_snapshot_referenced_hashes)
        .unwrap_or_default();

    let mut n = 0;
    let mut stack = vec![pool.to_path_buf()];
    while let Some(d) = stack.pop() {
        for ent in fs::read_dir(&d)? {
            let ent = ent?;
            let ft = ent.file_type()?;
            if ft.is_dir() {
                stack.push(ent.path());
            } else if ft.is_file() {
                let p = ent.path();
                if p.extension().map(|e| e == "rpm") != Some(true) {
                    continue;
                }
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    if protected_rpms.contains(&stem.to_ascii_lowercase()) {
                        continue;
                    }
                }
                let meta = fs::metadata(&p)?;
                // A file another run has just downloaded sits in the pool for a
                // moment before it is linked into its repository; leave young
                // files alone so concurrent runs never lose work.
                let young = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_none_or(|age| age < std::time::Duration::from_secs(3600));
                if meta.nlink() == 1 && !young {
                    fs::remove_file(&p)?;
                    n += 1;
                }
            }
        }
    }

    // Also prune orphaned repodata meta blobs no longer referenced by any stored snapshot.
    if let Some(mirror_root) = pool.parent() {
        let meta_root = mirror_root.join("snapshots").join("meta");
        if meta_root.is_dir() {
            let mut mstack = vec![meta_root];
            while let Some(d) = mstack.pop() {
                let Ok(rd) = fs::read_dir(&d) else { continue };
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        mstack.push(p);
                    } else if p.is_file() {
                        let fname = ent.file_name().to_string_lossy().to_ascii_lowercase();
                        if protected_meta.contains(&fname) {
                            continue;
                        }
                        let young = fs::metadata(&p)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.elapsed().ok())
                            .is_none_or(|age| age < std::time::Duration::from_secs(3600));
                        if !young {
                            let _ = fs::remove_file(&p);
                        }
                    }
                }
            }
        }
    }
    Ok(n)
}

#[allow(clippy::too_many_arguments)]
fn download_all(
    cfg: &MirrorConfig,
    repo: &RepoConfig,
    client: &Client,
    opts: &RunOptions,
    repo_dir: &Path,
    pkgs: &[Pkg],
    selected: &[usize],
    state: VerifiedState,
    state_path: &Path,
) -> Result<DownloadOutcome> {
    let done_bytes = AtomicU64::new(0);
    let done_files = AtomicUsize::new(0);
    let total_bytes: u64 = selected.iter().map(|&i| pkgs[i].size).sum();
    let state = Mutex::new(state);
    let out = Mutex::new(DownloadOutcome {
        downloaded: 0,
        bytes: 0,
        reused: 0,
        rehashed: 0,
        linked: 0,
        copied: 0,
        failed: Vec::new(),
    });
    let started = Instant::now();
    let save_state = |st: &VerifiedState| -> Result<()> {
        write_atomic(state_path, serde_json::to_string(st)?.as_bytes())
    };

    // The first package with a given checksum fetches it; later ones (same
    // RPM listed twice) run afterwards and only link from the pool.
    let mut seen = HashSet::new();
    let (first, dups): (Vec<usize>, Vec<usize>) = selected
        .iter()
        .partition(|&&i| seen.insert(pkgs[i].pkgid.as_str()));
    for batch in [&first, &dups] {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..cfg.jobs.max(1) {
                s.spawn(|| loop {
                    let k = next.fetch_add(1, AtomicOrdering::SeqCst);
                    let Some(&i) = batch.get(k) else { break };
                    let p = &pkgs[i];
                    let tag = format!("{}:{}", p.checksum_type, p.pkgid);
                    let res = (|| -> Result<(&'static str, u64, bool)> {
                        let dest = local_path(repo_dir, &p.location)?;
                        let pool = if cfg.pool {
                            Some(pool_path(&cfg.dest, &p.checksum_type, &p.pkgid)?)
                        } else {
                            None
                        };
                        if let Ok(m) = fs::metadata(&dest) {
                            if m.len() == p.size {
                                let known = state
                                    .lock()
                                    .map(|st| st.files.get(&p.location) == Some(&tag))
                                    .unwrap_or(false);
                                if known
                                    || hash_file(&dest, &p.checksum_type)?
                                        .eq_ignore_ascii_case(&p.pkgid)
                                {
                                    if let Some(pp) = &pool {
                                        if !pp.exists() {
                                            link_or_copy(&dest, pp)?;
                                        }
                                    }
                                    return Ok((
                                        if known { "reused" } else { "rehashed" },
                                        0,
                                        false,
                                    ));
                                }
                            }
                        }
                        let url = join_url(&repo.url, &p.location)?;
                        let Some(pp) = pool else {
                            let n = download_verified(
                                client,
                                url.as_str(),
                                &dest,
                                p.size,
                                &p.checksum_type,
                                &p.pkgid,
                                4,
                            )?;
                            return Ok(("downloaded", n, false));
                        };
                        // Pool files are created only after verification, and
                        // are named by checksum, so a present one is trusted.
                        if fs::metadata(&pp)
                            .map(|m| m.len() == p.size)
                            .unwrap_or(false)
                        {
                            let copied = link_or_copy(&pp, &dest)?;
                            return Ok(("linked", 0, copied));
                        }
                        let n = download_verified(
                            client,
                            url.as_str(),
                            &pp,
                            p.size,
                            &p.checksum_type,
                            &p.pkgid,
                            4,
                        )?;
                        let copied = link_or_copy(&pp, &dest)?;
                        Ok(("downloaded", n, copied))
                    })();
                    let n_done = done_files.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                    let b_done = done_bytes.fetch_add(p.size, AtomicOrdering::SeqCst) + p.size;
                    let mut o = match out.lock() {
                        Ok(o) => o,
                        Err(_) => break,
                    };
                    match res {
                        Ok((how, n, copied)) => {
                            match how {
                                "reused" => o.reused += 1,
                                "rehashed" => o.rehashed += 1,
                                "linked" => o.linked += 1,
                                _ => {
                                    o.downloaded += 1;
                                    o.bytes += n;
                                }
                            }
                            if copied {
                                o.copied += 1;
                            }
                            if let Ok(mut st) = state.lock() {
                                st.files.insert(p.location.clone(), tag);
                                if n_done.is_multiple_of(25) {
                                    let _ = save_state(&st);
                                }
                            }
                            if how == "downloaded"
                                || n_done.is_multiple_of(200)
                                || n_done == selected.len()
                            {
                                let secs = started.elapsed().as_secs_f64().max(0.001);
                                log(
                                    opts,
                                    format!(
                                        "   [{n_done}/{}] {:.2}/{:.2} GiB  {:.1} MiB/s  {} {}",
                                        selected.len(),
                                        b_done as f64 / GIB,
                                        total_bytes as f64 / GIB,
                                        o.bytes as f64 / secs / (1u64 << 20) as f64,
                                        how,
                                        p.nevra()
                                    ),
                                );
                            }
                        }
                        Err(e) => {
                            log(opts, format!("   FAILED {}: {e:#}", p.nevra()));
                            o.failed.push(format!("{}: {e:#}", p.nevra()));
                        }
                    }
                });
            }
        });
    }
    if let Ok(st) = state.lock() {
        save_state(&st)?;
    }
    out.into_inner()
        .map_err(|_| anyhow!("download worker panicked"))
}

struct GeneratedEntry {
    kind: String,
    href: String,
    checksum_type: String,
    checksum: String,
    open_checksum: Option<String>,
    size: u64,
    open_size: Option<u64>,
}

fn write_generated(dir: &Path, kind: &str, xml: &[u8]) -> Result<GeneratedEntry> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(xml)?;
    let comp = gz.finish()?;
    let checksum = digest_hex("sha256", &comp)?;
    let ext = if kind == "modules" { "yaml" } else { "xml" };
    let name = format!("{checksum}-{kind}.{ext}.gz");
    write_atomic(&dir.join(&name), &comp)?;
    Ok(GeneratedEntry {
        kind: kind.to_string(),
        href: format!("repodata/{name}"),
        checksum_type: "sha256".into(),
        checksum,
        open_checksum: Some(digest_hex("sha256", xml)?),
        size: comp.len() as u64,
        open_size: Some(xml.len() as u64),
    })
}

fn render_repomd(entries: &[GeneratedEntry]) -> String {
    let ts = jiff::Timestamp::now().as_second();
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd xmlns=\"http://linux.duke.edu/metadata/repo\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n",
    );
    s.push_str(&format!("  <revision>{ts}</revision>\n"));
    for e in entries {
        s.push_str(&format!(
            "  <data type=\"{}\">\n    <checksum type=\"{}\">{}</checksum>\n",
            e.kind, e.checksum_type, e.checksum
        ));
        if let Some(oc) = &e.open_checksum {
            s.push_str(&format!(
                "    <open-checksum type=\"sha256\">{oc}</open-checksum>\n"
            ));
        }
        s.push_str(&format!(
            "    <location href=\"{}\"/>\n    <timestamp>{ts}</timestamp>\n    <size>{}</size>\n",
            e.href, e.size
        ));
        if let Some(os) = e.open_size {
            s.push_str(&format!("    <open-size>{os}</open-size>\n"));
        }
        s.push_str("  </data>\n");
    }
    s.push_str("</repomd>\n");
    s
}

/// Replaces `repodata/` with the freshly written directory. Old metadata is
/// kept as `repodata.old` until the new one is in place.
fn swap_repodata(repo_dir: &Path, new_dir: &Path) -> Result<()> {
    let live = repo_dir.join("repodata");
    let old = repo_dir.join("repodata.old");
    if old.exists() {
        fs::remove_dir_all(&old)?;
    }
    if live.exists() {
        fs::rename(&live, &old).context("move current repodata aside")?;
    }
    if let Err(e) = fs::rename(new_dir, &live) {
        if old.exists() {
            let _ = fs::rename(&old, &live);
        }
        return Err(anyhow!(e).context("activate new repodata"));
    }
    if old.exists() {
        fs::remove_dir_all(&old)?;
    }
    Ok(())
}

/// Deletes `.rpm` files under `repo_dir` that the current metadata no longer lists.
fn prune(repo_dir: &Path, keep: &HashSet<PathBuf>) -> Result<usize> {
    let mut n = 0;
    let mut stack = vec![repo_dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for ent in fs::read_dir(&d)? {
            let ent = ent?;
            let ft = ent.file_type()?;
            let p = ent.path();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if p.file_name()
                    .map(|n| n.to_string_lossy().starts_with("repodata"))
                    != Some(true)
                {
                    stack.push(p);
                }
            } else if p.extension().map(|e| e == "rpm") == Some(true) && !keep.contains(&p) {
                fs::remove_file(&p)?;
                n += 1;
            }
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_locations() {
        assert!(validate_location("Packages/a.rpm").is_ok());
        for bad in [
            "../a.rpm",
            "/etc/passwd",
            "a//b.rpm",
            "a/./b.rpm",
            "a\\b.rpm",
            "",
        ] {
            assert!(validate_location(bad).is_err(), "{bad}");
        }
        assert!(join_url("https://x.example/repo", "Packages/a.rpm").is_ok());
        assert_eq!(
            join_url("https://x.example/repo/", "Packages/a+b~1.rpm")
                .expect("url")
                .as_str(),
            "https://x.example/repo/Packages/a+b~1.rpm"
        );
    }

    #[test]
    fn swaps_repodata_and_renders_repomd() {
        let d = tempfile::tempdir().expect("tmp");
        let live = d.path().join("repodata");
        fs::create_dir_all(&live).expect("mk");
        fs::write(live.join("old"), b"1").expect("w");
        let new = d.path().join("repodata.new");
        fs::create_dir_all(&new).expect("mk");
        let e = write_generated(&new, "primary", b"<metadata packages=\"0\"/>").expect("gen");
        let xml = render_repomd(&[e]);
        fs::write(new.join("repomd.xml"), &xml).expect("w");
        swap_repodata(d.path(), &new).expect("swap");
        assert!(live.join("repomd.xml").exists());
        assert!(!live.join("old").exists());
        assert!(!new.exists());
        let md = parse_repomd(xml.as_bytes()).expect("parse");
        let p = md.get("primary").expect("primary");
        assert!(live.join(p.href.trim_start_matches("repodata/")).exists());
    }

    #[test]
    fn pool_links_and_gc() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().expect("tmp");
        let hex = "ab".repeat(32);
        let pp = pool_path(d.path(), "SHA256", &hex).expect("pool");
        assert!(pp.ends_with(format!("pool/sha256/ab/{hex}.rpm")));
        fs::write(&pp, b"rpm").expect("w");
        let a = d.path().join("repos/x/Packages/a.rpm");
        let b = d.path().join("repos/y/Packages/a.rpm");
        assert!(!link_or_copy(&pp, &a).expect("link a"));
        assert!(!link_or_copy(&pp, &b).expect("link b"));
        assert!(!link_or_copy(&pp, &b).expect("relink is a no-op"));
        assert_eq!(fs::metadata(&pp).expect("m").nlink(), 3);
        assert_eq!(gc_pool(&d.path().join("pool")).expect("gc"), 0);
        fs::remove_file(&a).expect("rm");
        fs::remove_file(&b).expect("rm");
        // Freshly written: kept.
        assert_eq!(gc_pool(&d.path().join("pool")).expect("gc"), 0);
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        fs::File::options()
            .write(true)
            .open(&pp)
            .expect("open")
            .set_modified(old)
            .expect("mtime");
        assert_eq!(gc_pool(&d.path().join("pool")).expect("gc"), 1);
        assert!(!pp.exists());
        assert!(pool_path(d.path(), "md5", &hex).is_err());
        assert!(pool_path(d.path(), "sha256", "../../etc/passwd0000").is_err());
    }

    #[test]
    fn prunes_only_unlisted_rpms() {
        let d = tempfile::tempdir().expect("tmp");
        let root = d.path().canonicalize().expect("canon");
        let a = root.join("Packages/a.rpm");
        let b = root.join("Packages/b.rpm");
        fs::create_dir_all(a.parent().expect("p")).expect("mk");
        fs::write(&a, b"a").expect("w");
        fs::write(&b, b"b").expect("w");
        fs::create_dir_all(root.join("repodata")).expect("mk");
        fs::write(root.join("repodata/x.rpm"), b"x").expect("w");
        let keep: HashSet<PathBuf> = [local_path(&root, "Packages/a.rpm").expect("lp")].into();
        assert_eq!(prune(&root, &keep).expect("prune"), 1);
        assert!(a.exists() && !b.exists());
        assert!(root.join("repodata/x.rpm").exists());
    }
}
