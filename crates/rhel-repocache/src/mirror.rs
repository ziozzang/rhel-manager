//! External-to-Local RPM Repository Mirroring Engine (`reposync` + full `repodata` cloner).
//!
//! Mirrors an external HTTP/HTTPS repository (or local upstream directory) into a target local
//! directory on disk while preserving exact `repodata/*` files and `<location href="..."/>`
//! RPM paths, verifying SHA-256 digests, supporting incremental resume (`skip_existing`),
//! architecture filtering (`x86_64` / `aarch64` + `noarch`), and optional package-subset +
//! full transitive dependency closure filtering.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use flate2::write::GzEncoder;
use flate2::Compression;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::sha256::sha256_hex;
use rusqlite::{params, Connection};

use crate::config::{normalize_repo_base_url, RepoConnectionSettings};
use crate::query::resolve_closure_pkg_ids;
use crate::sync::build_http_client;

#[derive(Debug, Clone)]
pub struct MirrorOptions {
    pub repo_id: String,
    pub source_url: String,
    pub dest_dir: PathBuf,
    pub arch_filter: String,
    pub package_filter: Vec<String>,
    pub include_deps: bool,
    pub metadata_only: bool,
    pub max_packages: usize,
    pub skip_existing: bool,
}

#[derive(Debug, Clone)]
pub struct MirrorProgress {
    pub phase: String,
    pub total_rpms: usize,
    pub processed_rpms: usize,
    pub downloaded_rpms: usize,
    pub skipped_existing_rpms: usize,
    pub bytes_written: u64,
    pub current_item: String,
}

#[derive(Debug, Clone)]
pub struct MirrorSummary {
    pub repo_id: String,
    pub source_url: String,
    pub dest_dir: String,
    pub arch_filter: String,
    pub metadata_files: usize,
    pub total_rpms: usize,
    pub downloaded_rpms: usize,
    pub reused_cache_rpms: usize,
    pub skipped_existing_rpms: usize,
    pub bytes_written: u64,
    pub elapsed_ms: u64,
    pub manifest_path: String,
    pub dnf_repo_snippet: String,
}

impl MirrorSummary {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("repo_id", JsonValue::String(self.repo_id.clone())),
            ("source_url", JsonValue::String(self.source_url.clone())),
            ("dest_dir", JsonValue::String(self.dest_dir.clone())),
            ("arch_filter", JsonValue::String(self.arch_filter.clone())),
            (
                "metadata_files",
                JsonValue::Number(self.metadata_files as f64),
            ),
            ("total_rpms", JsonValue::Number(self.total_rpms as f64)),
            (
                "downloaded_rpms",
                JsonValue::Number(self.downloaded_rpms as f64),
            ),
            (
                "reused_cache_rpms",
                JsonValue::Number(self.reused_cache_rpms as f64),
            ),
            (
                "skipped_existing_rpms",
                JsonValue::Number(self.skipped_existing_rpms as f64),
            ),
            (
                "bytes_written",
                JsonValue::Number(self.bytes_written as f64),
            ),
            ("elapsed_ms", JsonValue::Number(self.elapsed_ms as f64)),
            (
                "manifest_path",
                JsonValue::String(self.manifest_path.clone()),
            ),
            (
                "dnf_repo_snippet",
                JsonValue::String(self.dnf_repo_snippet.clone()),
            ),
        ])
    }
}

#[derive(Debug, Clone, Default)]
struct RepomdAsset {
    data_type: String,
    href: String,
    sha256: String,
}

#[derive(Debug, Clone)]
struct MirrorPkgRow {
    pkg_id: i64,
    name: String,
    arch: String,
    location_href: String,
    pkg_sha256: String,
    size_bytes: u64,
}

/// Mirrors `opts.source_url` (which must already be synced into `conn` under `opts.repo_id`)
/// into `opts.dest_dir`, cloning all `repomd.xml` metadata assets and matching `.rpm` payloads.
pub fn mirror_repo_to_directory<F>(
    conn: &Connection,
    cache_dir: &Path,
    opts: &MirrorOptions,
    settings: &RepoConnectionSettings,
    mut on_progress: F,
) -> Result<MirrorSummary>
where
    F: FnMut(MirrorProgress),
{
    let started = Instant::now();
    if opts.dest_dir.as_os_str().is_empty() {
        return Err(anyhow!("dest_dir cannot be empty"));
    }
    if opts.source_url.trim().is_empty() {
        return Err(anyhow!("source_url cannot be empty"));
    }

    let is_http =
        opts.source_url.starts_with("http://") || opts.source_url.starts_with("https://");
    let client = if is_http {
        Some(build_http_client(settings)?)
    } else {
        None
    };

    let repodata_dest = opts.dest_dir.join("repodata");
    fs::create_dir_all(&repodata_dest)
        .with_context(|| format!("failed to create mirror dir {}", repodata_dest.display()))?;

    on_progress(MirrorProgress {
        phase: "repodata".to_string(),
        total_rpms: 0,
        processed_rpms: 0,
        downloaded_rpms: 0,
        skipped_existing_rpms: 0,
        bytes_written: 0,
        current_item: "repodata/repomd.xml".to_string(),
    });

    let mut bytes_written = 0u64;
    let mut metadata_files = 0usize;
    let mut sha256_lines: Vec<String> = Vec::new();

    // 1. Mirror `repodata/repomd.xml` and all referenced metadata blobs (`primary`, `filelists`, `other`, `modules`, etc.)
    if let Some((repomd_bytes, assets)) =
        fetch_upstream_repomd(&opts.source_url, is_http, client.as_ref())?
    {
        for asset in &assets {
            if asset.href.is_empty() || asset.href.contains("..") {
                continue;
            }
            let rel = asset.href.trim_start_matches('/');
            let dst = opts.dest_dir.join(rel);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }

            on_progress(MirrorProgress {
                phase: "repodata".to_string(),
                total_rpms: 0,
                processed_rpms: 0,
                downloaded_rpms: 0,
                skipped_existing_rpms: 0,
                bytes_written,
                current_item: rel.to_string(),
            });

            if opts.skip_existing && dst.is_file() && !asset.sha256.is_empty() {
                if let Ok(existing_bytes) = fs::read(&dst) {
                    let existing_sha = sha256_hex(&existing_bytes);
                    if existing_sha.eq_ignore_ascii_case(&asset.sha256) {
                        metadata_files += 1;
                        sha256_lines.push(format!("{}  {}", existing_sha, rel));
                        continue;
                    }
                }
            }

            let raw = fetch_relative_blob(&opts.source_url, rel, is_http, client.as_ref())?;
            let actual_sha = sha256_hex(&raw);
            if !asset.sha256.is_empty() && !actual_sha.eq_ignore_ascii_case(&asset.sha256) {
                return Err(anyhow!(
                    "metadata sha256 mismatch for {} ({}): expected {}, got {}",
                    rel,
                    asset.data_type,
                    asset.sha256,
                    actual_sha
                ));
            }
            atomic_write_file(&dst, &raw)?;
            bytes_written += raw.len() as u64;
            metadata_files += 1;
            sha256_lines.push(format!("{}  {}", actual_sha, rel));
        }

        // Write `repomd.xml` last so partial metadata syncs are never mistaken for complete
        let repomd_dst = repodata_dest.join("repomd.xml");
        let repomd_sha = sha256_hex(&repomd_bytes);
        atomic_write_file(&repomd_dst, &repomd_bytes)?;
        bytes_written += repomd_bytes.len() as u64;
        metadata_files += 1;
        sha256_lines.push(format!("{}  repodata/repomd.xml", repomd_sha));
    } else if !is_http {
        let clean_src = normalize_repo_base_url(
            opts.source_url
                .strip_prefix("file://")
                .unwrap_or(&opts.source_url),
        );
        let local_primary = Path::new(&clean_src).join("repodata/primary.xml");
        if let Ok(raw_xml) = fs::read(&local_primary) {
            let open_sha = sha256_hex(&raw_xml);
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&raw_xml)?;
            let gz_bytes = enc.finish()?;
            let gz_sha = sha256_hex(&gz_bytes);
            let gz_name = format!("{}-primary.xml.gz", &gz_sha[..12]);
            let gz_rel = format!("repodata/{}", gz_name);
            atomic_write_file(&opts.dest_dir.join(&gz_rel), &gz_bytes)?;
            bytes_written += gz_bytes.len() as u64;
            metadata_files += 1;
            sha256_lines.push(format!("{}  {}", gz_sha, gz_rel));

            let ts = Utc::now().timestamp();
            let synth_repomd = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd>\n  <revision>{}</revision>\n  <data type=\"primary\">\n    <checksum type=\"sha256\">{}</checksum>\n    <open-checksum type=\"sha256\">{}</open-checksum>\n    <location href=\"{}\"/>\n    <timestamp>{}</timestamp>\n    <size>{}</size>\n    <open-size>{}</open-size>\n  </data>\n</repomd>\n",
                ts,
                gz_sha,
                open_sha,
                gz_rel,
                ts,
                gz_bytes.len(),
                raw_xml.len()
            );
            let repomd_bytes = synth_repomd.into_bytes();
            let repomd_sha = sha256_hex(&repomd_bytes);
            atomic_write_file(&repodata_dest.join("repomd.xml"), &repomd_bytes)?;
            bytes_written += repomd_bytes.len() as u64;
            metadata_files += 1;
            sha256_lines.push(format!("{}  repodata/repomd.xml", repomd_sha));
        }
    }

    // 2. Enumerate candidate RPMs from `repocache.sqlite` for `opts.repo_id`
    let arch_norm = {
        let a = opts.arch_filter.trim();
        if a.eq_ignore_ascii_case("all") {
            ""
        } else {
            a
        }
    };

    let allowed_ids: Option<BTreeSet<i64>> = if !opts.package_filter.is_empty() {
        let closure_arch = if arch_norm.is_empty() {
            "x86_64"
        } else {
            arch_norm
        };
        let ids = if opts.include_deps {
            resolve_closure_pkg_ids(conn, &opts.package_filter, closure_arch)?
        } else {
            let mut set = BTreeSet::new();
            let mut s = conn.prepare(
                "SELECT pkg_id FROM repo_packages
                 WHERE repo_id = ?1 AND (name = ?2 OR nevra = ?2)",
            )?;
            for p in &opts.package_filter {
                for r in s.query_map(params![opts.repo_id, p], |row| row.get::<_, i64>(0))? {
                    set.insert(r?);
                }
            }
            set
        };
        Some(ids)
    } else {
        None
    };

    let mut stmt = conn.prepare(
        "SELECT pkg_id, name, arch, location_href, pkg_sha256, size_bytes
         FROM repo_packages
         WHERE repo_id = ?1
           AND (?2 = '' OR arch = ?2 OR arch = 'noarch')
         ORDER BY name ASC, arch ASC",
    )?;
    let rows = stmt.query_map(params![opts.repo_id, arch_norm], |r| {
        Ok(MirrorPkgRow {
            pkg_id: r.get(0)?,
            name: r.get(1)?,
            arch: r.get(2)?,
            location_href: r.get(3)?,
            pkg_sha256: r.get(4)?,
            size_bytes: r.get::<_, i64>(5)?.max(0) as u64,
        })
    })?;

    let mut selected_rpms: Vec<MirrorPkgRow> = Vec::new();
    for r in rows {
        let row = r?;
        if row.location_href.is_empty() || row.location_href.contains("..") {
            continue;
        }
        if let Some(ref allow) = allowed_ids {
            if !allow.contains(&row.pkg_id) {
                continue;
            }
        }
        selected_rpms.push(row);
        if opts.max_packages > 0 && selected_rpms.len() >= opts.max_packages {
            break;
        }
    }

    let total_rpms = if opts.metadata_only {
        0
    } else {
        selected_rpms.len()
    };
    let mut downloaded_rpms = 0usize;
    let mut reused_cache_rpms = 0usize;
    let mut skipped_existing_rpms = 0usize;

    // 3. Mirror `.rpm` payloads preserving exact `<location href="..."/>` layout
    if !opts.metadata_only {
        let pkg_cache_dir = cache_dir.join("packages").join(&opts.repo_id);
        for (idx, pkg) in selected_rpms.iter().enumerate() {
            let rel = pkg.location_href.trim_start_matches('/');
            let dst = opts.dest_dir.join(rel);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }

            on_progress(MirrorProgress {
                phase: "packages".to_string(),
                total_rpms,
                processed_rpms: idx,
                downloaded_rpms,
                skipped_existing_rpms,
                bytes_written,
                current_item: format!("{} ({})", pkg.name, pkg.arch),
            });

            // Check incremental skip if destination file already exists and matches digest/size
            if opts.skip_existing && dst.is_file() {
                if !pkg.pkg_sha256.is_empty() {
                    if let Ok(existing) = fs::read(&dst) {
                        let sha = sha256_hex(&existing);
                        if sha.eq_ignore_ascii_case(&pkg.pkg_sha256) {
                            skipped_existing_rpms += 1;
                            sha256_lines.push(format!("{}  {}", sha, rel));
                            continue;
                        }
                    }
                } else if let Ok(meta) = fs::metadata(&dst) {
                    if meta.len() > 0 && (pkg.size_bytes == 0 || meta.len() == pkg.size_bytes) {
                        if let Ok(existing) = fs::read(&dst) {
                            let sha = sha256_hex(&existing);
                            skipped_existing_rpms += 1;
                            sha256_lines.push(format!("{}  {}", sha, rel));
                            continue;
                        }
                    }
                }
            }

            // Check local `repocache/packages/<repo_id>/<filename>` before hitting network
            let fname = Path::new(rel)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let cached_file = pkg_cache_dir.join(fname);
            if !fname.is_empty() && cached_file.is_file() {
                if let Ok(cached_bytes) = fs::read(&cached_file) {
                    let c_sha = sha256_hex(&cached_bytes);
                    if pkg.pkg_sha256.is_empty() || c_sha.eq_ignore_ascii_case(&pkg.pkg_sha256) {
                        atomic_write_file(&dst, &cached_bytes)?;
                        bytes_written += cached_bytes.len() as u64;
                        reused_cache_rpms += 1;
                        sha256_lines.push(format!("{}  {}", c_sha, rel));
                        continue;
                    }
                }
            }

            let raw = fetch_relative_blob(&opts.source_url, rel, is_http, client.as_ref())?;
            let actual_sha = sha256_hex(&raw);
            if !pkg.pkg_sha256.is_empty() && !actual_sha.eq_ignore_ascii_case(&pkg.pkg_sha256) {
                return Err(anyhow!(
                    "RPM sha256 mismatch for {}: expected {}, got {}",
                    rel,
                    pkg.pkg_sha256,
                    actual_sha
                ));
            }
            atomic_write_file(&dst, &raw)?;
            bytes_written += raw.len() as u64;
            downloaded_rpms += 1;
            sha256_lines.push(format!("{}  {}", actual_sha, rel));
        }
    }

    let abs_dest = fs::canonicalize(&opts.dest_dir).unwrap_or_else(|_| opts.dest_dir.clone());
    let dest_str = abs_dest.to_string_lossy().to_string();
    let dnf_snippet = format!(
        "[internal-{id}]\nname=Internal Mirror - {id}\nbaseurl=file://{path}\nenabled=1\ngpgcheck=0\n",
        id = opts.repo_id,
        path = dest_str
    );

    if !sha256_lines.is_empty() {
        let sha_file = opts.dest_dir.join("SHA256SUMS");
        let _ = atomic_write_file(&sha_file, format!("{}\n", sha256_lines.join("\n")).as_bytes());
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let manifest_path = opts.dest_dir.join("mirror-manifest.json");
    let manifest_val = obj(vec![
        ("repo_id", JsonValue::String(opts.repo_id.clone())),
        ("source_url", JsonValue::String(opts.source_url.clone())),
        ("dest_dir", JsonValue::String(dest_str.clone())),
        (
            "arch_filter",
            JsonValue::String(if arch_norm.is_empty() {
                "all".to_string()
            } else {
                arch_norm.to_string()
            }),
        ),
        ("package_filter", str_array(&opts.package_filter)),
        ("metadata_only", JsonValue::Bool(opts.metadata_only)),
        ("metadata_files", JsonValue::Number(metadata_files as f64)),
        ("total_rpms", JsonValue::Number(total_rpms as f64)),
        ("downloaded_rpms", JsonValue::Number(downloaded_rpms as f64)),
        (
            "reused_cache_rpms",
            JsonValue::Number(reused_cache_rpms as f64),
        ),
        (
            "skipped_existing_rpms",
            JsonValue::Number(skipped_existing_rpms as f64),
        ),
        ("bytes_written", JsonValue::Number(bytes_written as f64)),
        ("elapsed_ms", JsonValue::Number(elapsed_ms as f64)),
        ("mirrored_at", JsonValue::String(Utc::now().to_rfc3339())),
        ("dnf_repo_snippet", JsonValue::String(dnf_snippet.clone())),
    ]);
    atomic_write_file(&manifest_path, manifest_val.to_json_pretty().as_bytes())?;

    on_progress(MirrorProgress {
        phase: "completed".to_string(),
        total_rpms,
        processed_rpms: total_rpms,
        downloaded_rpms,
        skipped_existing_rpms,
        bytes_written,
        current_item: "done".to_string(),
    });

    Ok(MirrorSummary {
        repo_id: opts.repo_id.clone(),
        source_url: opts.source_url.clone(),
        dest_dir: dest_str,
        arch_filter: if arch_norm.is_empty() {
            "all".to_string()
        } else {
            arch_norm.to_string()
        },
        metadata_files,
        total_rpms,
        downloaded_rpms,
        reused_cache_rpms,
        skipped_existing_rpms,
        bytes_written,
        elapsed_ms,
        manifest_path: manifest_path.to_string_lossy().to_string(),
        dnf_repo_snippet: dnf_snippet,
    })
}

/// Scans a root mirror directory (e.g. `data/mirrors`) for completed local mirror subdirectories
/// containing `mirror-manifest.json` or `repodata/repomd.xml`.
pub fn list_mirrored_directories(mirrors_root: &Path) -> JsonValue {
    let mut items = Vec::new();
    let Ok(entries) = fs::read_dir(mirrors_root) else {
        return JsonValue::Array(items);
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    for dir in dirs {
        let manifest_path = dir.join("mirror-manifest.json");
        if let Ok(raw) = fs::read_to_string(&manifest_path) {
            if let Ok(val) = json::parse(&raw) {
                items.push(val);
                continue;
            }
        }
        if dir.join("repodata/repomd.xml").is_file() {
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("mirror")
                .to_string();
            let abs = fs::canonicalize(&dir).unwrap_or(dir);
            let path_s = abs.to_string_lossy().to_string();
            items.push(obj(vec![
                ("repo_id", JsonValue::String(name.clone())),
                ("source_url", JsonValue::String(String::new())),
                ("dest_dir", JsonValue::String(path_s.clone())),
                ("arch_filter", JsonValue::String("all".to_string())),
                ("metadata_files", JsonValue::Number(1.0)),
                ("total_rpms", JsonValue::Number(count_rpms_under(&abs) as f64)),
                ("mirrored_at", JsonValue::String(String::new())),
                (
                    "dnf_repo_snippet",
                    JsonValue::String(format!(
                        "[internal-{}]\nname=Internal Mirror - {}\nbaseurl=file://{}\nenabled=1\ngpgcheck=0\n",
                        name, name, path_s
                    )),
                ),
            ]));
        }
    }
    JsonValue::Array(items)
}

fn count_rpms_under(root: &Path) -> usize {
    let mut cnt = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|s| s.to_str()) == Some("rpm") {
                cnt += 1;
            }
        }
    }
    cnt
}

fn fetch_upstream_repomd(
    source_url: &str,
    is_http: bool,
    client: Option<&reqwest::blocking::Client>,
) -> Result<Option<(Vec<u8>, Vec<RepomdAsset>)>> {
    let norm = normalize_repo_base_url(source_url);
    let source_url = norm.as_str();
    if is_http {
        let cli = client.ok_or_else(|| anyhow!("missing HTTP client"))?;
        let url = format!("{}/repodata/repomd.xml", source_url.trim_end_matches('/'));
        let bytes = cli
            .get(&url)
            .send()
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error from {url}"))?
            .bytes()?
            .to_vec();
        let assets = parse_all_repomd_assets(&bytes)?;
        Ok(Some((bytes, assets)))
    } else {
        let clean = source_url.strip_prefix("file://").unwrap_or(source_url);
        let p = Path::new(clean).join("repodata/repomd.xml");
        if !p.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(&p)?;
        let assets = parse_all_repomd_assets(&bytes)?;
        Ok(Some((bytes, assets)))
    }
}

fn fetch_relative_blob(
    source_url: &str,
    rel_href: &str,
    is_http: bool,
    client: Option<&reqwest::blocking::Client>,
) -> Result<Vec<u8>> {
    let norm = normalize_repo_base_url(source_url);
    let source_url = norm.as_str();
    let mut rel = rel_href.trim();
    while let Some(s) = rel.strip_prefix("./") {
        rel = s;
    }
    let rel = rel.trim_start_matches('/');
    if is_http {
        let cli = client.ok_or_else(|| anyhow!("missing HTTP client"))?;
        let url = format!("{}/{}", source_url.trim_end_matches('/'), rel);
        let bytes = cli
            .get(&url)
            .send()
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error from {url}"))?
            .bytes()?
            .to_vec();
        Ok(bytes)
    } else {
        let clean = source_url.strip_prefix("file://").unwrap_or(source_url);
        let src = Path::new(clean).join(rel);
        fs::read(&src).with_context(|| format!("read local source file {}", src.display()))
    }
}

fn parse_all_repomd_assets(bytes: &[u8]) -> Result<Vec<RepomdAsset>> {
    let mut xml = Reader::from_reader(bytes);
    xml.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut assets = Vec::new();
    let mut cur: Option<RepomdAsset> = None;
    let mut in_sha256 = false;

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => match e.local_name().as_ref() {
                b"data" => {
                    cur = Some(RepomdAsset {
                        data_type: xml_attr(e, b"type").unwrap_or_default(),
                        href: String::new(),
                        sha256: String::new(),
                    });
                }
                b"checksum" if cur.is_some() => {
                    in_sha256 = xml_attr(e, b"type").as_deref() == Some("sha256");
                }
                b"location" => {
                    if let Some(ref mut a) = cur {
                        a.href = xml_attr(e, b"href").unwrap_or_default();
                    }
                }
                _ => {}
            },
            Ok(Event::Empty(ref e)) => {
                if e.local_name().as_ref() == b"location" {
                    if let Some(ref mut a) = cur {
                        a.href = xml_attr(e, b"href").unwrap_or_default();
                    }
                }
            }
            Ok(Event::Text(ref e)) => {
                if in_sha256 {
                    if let (Some(ref mut a), Ok(t)) = (&mut cur, e.unescape()) {
                        a.sha256 = t.trim().to_string();
                    }
                }
            }
            Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                b"checksum" => in_sha256 = false,
                b"data" => {
                    if let Some(a) = cur.take() {
                        if !a.href.is_empty() {
                            assets.push(a);
                        }
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow!("repomd.xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(assets)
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

fn atomic_write_file(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("blob");
    let tmp = parent.join(format!(".{}.part", fname));
    fs::write(&tmp, data)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}
