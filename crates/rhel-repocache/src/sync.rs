//! Incremental repodata (`repomd.xml` + `primary.xml.gz/.zst`) fetcher, live upstream server probe,
//! local disk cache, streaming XML parser, and cross-repository dependency graph materializer.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use flate2::read::GzDecoder;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use rhel_core::json::{obj, str_array, JsonValue};
use rhel_core::rpmver::compare_evr;
use rhel_core::sha256::sha256_hex;
use rhel_secdb_core::rpmver::{check_evr_match, normalize_evr, parse_nevra};
use rusqlite::{params, Connection};

use crate::config::RepoConnectionSettings;

#[derive(Debug, Clone)]
pub struct RepoSourceSpec {
    pub repo_id: String,
    pub source_url: String,
    pub priority: i32,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub repo_id: String,
    pub cache_hit: bool,
    pub primary_sha256: String,
    pub pkg_count: usize,
}

pub fn build_http_client(settings: &RepoConnectionSettings) -> Result<reqwest::blocking::Client> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(settings.timeout_secs.max(3)))
        .danger_accept_invalid_certs(!settings.verify_tls)
        .user_agent(&settings.user_agent);

    if !settings.proxy_url.trim().is_empty() {
        let proxy = reqwest::Proxy::all(settings.proxy_url.trim())
            .with_context(|| format!("invalid proxy_url '{}'", settings.proxy_url))?;
        builder = builder.proxy(proxy);
    }
    Ok(builder.build()?)
}

/// Live-queries `<resolved_url>/repodata/repomd.xml` (external HTTP/HTTPS or local directory)
/// without downloading the full `primary.xml.gz` payload, returning upstream metadata health & checksums.
pub fn probe_repo_source(
    resolved_url: &str,
    settings: &RepoConnectionSettings,
) -> Result<JsonValue> {
    let started = Instant::now();
    let is_http = resolved_url.starts_with("http://") || resolved_url.starts_with("https://");
    let (repomd_bytes, endpoint) = if is_http {
        let client = build_http_client(settings)?;
        let url = format!("{}/repodata/repomd.xml", resolved_url.trim_end_matches('/'));
        let resp = client
            .get(&url)
            .send()
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error from {url}"))?;
        let b = resp.bytes()?.to_vec();
        (b, url)
    } else {
        let clean = resolved_url.strip_prefix("file://").unwrap_or(resolved_url);
        let p = Path::new(clean).join("repodata/repomd.xml");
        let b = fs::read(&p).with_context(|| format!("read local {}", p.display()))?;
        (b, p.to_string_lossy().to_string())
    };
    let latency_ms = started.elapsed().as_millis() as u64;

    let info = parse_repomd_detailed(&repomd_bytes)?;
    Ok(obj(vec![
        ("reachable", JsonValue::Bool(true)),
        ("kind", JsonValue::String(if is_http { "http" } else { "local" }.to_string())),
        ("resolved_url", JsonValue::String(resolved_url.to_string())),
        ("repomd_endpoint", JsonValue::String(endpoint)),
        ("latency_ms", JsonValue::Number(latency_ms as f64)),
        ("revision", JsonValue::String(info.revision)),
        ("metadata_types", str_array(&info.data_types)),
        ("primary_href", JsonValue::String(info.primary_href)),
        ("primary_sha256", JsonValue::String(info.primary_sha256)),
        ("primary_size_bytes", JsonValue::Number(info.primary_size as f64)),
        ("primary_open_size_bytes", JsonValue::Number(info.primary_open_size as f64)),
        ("primary_timestamp", JsonValue::String(info.primary_timestamp)),
    ]))
}

#[derive(Default)]
struct RepomdDetailed {
    revision: String,
    data_types: Vec<String>,
    primary_href: String,
    primary_sha256: String,
    primary_size: u64,
    primary_open_size: u64,
    primary_timestamp: String,
}

fn parse_repomd_detailed(bytes: &[u8]) -> Result<RepomdDetailed> {
    let mut xml = Reader::from_reader(bytes);
    xml.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut out = RepomdDetailed::default();

    let mut cur_data_type = String::new();
    let mut cur_tag = String::new();
    let mut is_sha256_chk = false;

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "data" => {
                        let dt = attr(e, b"type").unwrap_or_default();
                        if !dt.is_empty() && !out.data_types.contains(&dt) {
                            out.data_types.push(dt.clone());
                        }
                        cur_data_type = dt;
                    }
                    "checksum" => {
                        cur_tag = "checksum".to_string();
                        is_sha256_chk = attr(e, b"type").as_deref() == Some("sha256");
                    }
                    "location" if cur_data_type == "primary" => {
                        out.primary_href = attr(e, b"href").unwrap_or_default();
                    }
                    _ => cur_tag = local,
                }
            }
            Ok(Event::Empty(ref e)) => {
                if cur_data_type == "primary" && e.local_name().as_ref() == b"location" {
                    out.primary_href = attr(e, b"href").unwrap_or_default();
                }
            }
            Ok(Event::Text(ref e)) => {
                if let Ok(t) = e.unescape() {
                    let val = t.trim();
                    if cur_tag == "revision" && cur_data_type.is_empty() {
                        out.revision = val.to_string();
                    } else if cur_data_type == "primary" {
                        match cur_tag.as_str() {
                            "checksum" if is_sha256_chk => out.primary_sha256 = val.to_string(),
                            "size" => out.primary_size = val.parse().unwrap_or(0),
                            "open-size" => out.primary_open_size = val.parse().unwrap_or(0),
                            "timestamp" => out.primary_timestamp = val.to_string(),
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                b"data" => {
                    cur_data_type.clear();
                    cur_tag.clear();
                }
                b"checksum" => {
                    is_sha256_chk = false;
                    cur_tag.clear();
                }
                _ => cur_tag.clear(),
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow!("repomd.xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    if out.primary_href.is_empty() {
        return Err(anyhow!("repomd.xml missing <data type=\"primary\"> location"));
    }
    Ok(out)
}

pub fn sync_repo_source(
    conn: &mut Connection,
    raw_cache_root: &Path,
    spec: &RepoSourceSpec,
    force: bool,
) -> Result<SyncOutcome> {
    sync_repo_source_with_settings(
        conn,
        raw_cache_root,
        spec,
        &RepoConnectionSettings::default(),
        force,
    )
}

/// Syncs a single repository source into the raw cache directory and `repocache.sqlite`.
/// Skips re-downloading & re-parsing if `repomd.xml`'s `primary` SHA-256 matches the cached DB state.
pub fn sync_repo_source_with_settings(
    conn: &mut Connection,
    raw_cache_root: &Path,
    spec: &RepoSourceSpec,
    settings: &RepoConnectionSettings,
    force: bool,
) -> Result<SyncOutcome> {
    let is_http = spec.source_url.starts_with("http://") || spec.source_url.starts_with("https://");
    let kind = if is_http { "http" } else { "local" };

    let existing: Option<(String, i64)> = conn
        .query_row(
            "SELECT primary_sha256, pkg_count FROM repo_sources WHERE repo_id = ?1",
            params![spec.repo_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();

    let raw_repo_dir = raw_cache_root.join(&spec.repo_id).join("repodata");
    fs::create_dir_all(&raw_repo_dir)?;

    let (primary_file_path, primary_sha) = if is_http {
        fetch_http_repodata(
            &spec.source_url,
            &raw_repo_dir,
            existing.as_ref().map(|x| x.0.as_str()),
            settings,
            force,
        )?
    } else {
        resolve_local_repodata(&spec.source_url, &raw_repo_dir)?
    };

    if !force {
        if let Some((prev_sha, prev_cnt)) = &existing {
            if !prev_sha.is_empty() && prev_sha.eq_ignore_ascii_case(&primary_sha) {
                conn.execute(
                    "UPDATE repo_sources SET source_url = ?1, priority = ?2, enabled = ?3 WHERE repo_id = ?4",
                    params![spec.source_url, spec.priority, i32::from(spec.enabled), spec.repo_id],
                )?;
                return Ok(SyncOutcome {
                    repo_id: spec.repo_id.clone(),
                    cache_hit: true,
                    primary_sha256: primary_sha,
                    pkg_count: (*prev_cnt).max(0) as usize,
                });
            }
        }
    }

    let file = File::open(&primary_file_path)
        .with_context(|| format!("failed to open primary metadata {}", primary_file_path.display()))?;
    let fname = primary_file_path.to_string_lossy();
    let reader: Box<dyn Read> = if fname.ends_with(".gz") {
        Box::new(GzDecoder::new(BufReader::with_capacity(128 * 1024, file)))
    } else if fname.ends_with(".zst") {
        let dec = zstd::stream::Decoder::new(BufReader::with_capacity(128 * 1024, file))?;
        Box::new(dec)
    } else {
        Box::new(BufReader::with_capacity(128 * 1024, file))
    };

    let now_str = Utc::now().to_rfc3339();
    let pkg_count = ingest_repo_primary_into_sqlite(
        conn,
        spec,
        kind,
        &primary_sha,
        &now_str,
        reader,
    )?;

    Ok(SyncOutcome {
        repo_id: spec.repo_id.clone(),
        cache_hit: false,
        primary_sha256: primary_sha,
        pkg_count,
    })
}

fn fetch_http_repodata(
    base_url: &str,
    raw_repo_dir: &Path,
    cached_sha: Option<&str>,
    settings: &RepoConnectionSettings,
    force: bool,
) -> Result<(PathBuf, String)> {
    let client = build_http_client(settings)?;
    let base = base_url.trim_end_matches('/');
    let repomd_url = format!("{base}/repodata/repomd.xml");
    let repomd_bytes = client
        .get(&repomd_url)
        .send()
        .with_context(|| format!("GET {repomd_url}"))?
        .error_for_status()?
        .bytes()?;

    fs::write(raw_repo_dir.join("repomd.xml"), &repomd_bytes)?;
    let (href, declared_sha) = parse_repomd_primary(&repomd_bytes)?;
    let file_name = Path::new(&href)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("primary.xml.gz");
    let cached_primary_path = raw_repo_dir.join(file_name);

    if !force && cached_primary_path.is_file() {
        if let (Some(decl), Some(prev)) = (declared_sha.as_deref(), cached_sha) {
            if !decl.is_empty() && decl.eq_ignore_ascii_case(prev) {
                return Ok((cached_primary_path, decl.to_string()));
            }
        }
    }

    let primary_url = format!("{base}/{}", href.trim_start_matches('/'));
    let primary_bytes = client
        .get(&primary_url)
        .send()
        .with_context(|| format!("GET {primary_url}"))?
        .error_for_status()?
        .bytes()?;

    let actual_sha = sha256_hex(&primary_bytes);
    if let Some(exp) = declared_sha.filter(|s| !s.is_empty()) {
        if !actual_sha.eq_ignore_ascii_case(&exp) {
            return Err(anyhow!(
                "repomd sha256 mismatch for {}: expected {}, got {}",
                primary_url,
                exp,
                actual_sha
            ));
        }
    }
    fs::write(&cached_primary_path, &primary_bytes)?;
    Ok((cached_primary_path, actual_sha))
}

fn resolve_local_repodata(source_url: &str, raw_repo_dir: &Path) -> Result<(PathBuf, String)> {
    let clean = source_url.strip_prefix("file://").unwrap_or(source_url);
    let root = Path::new(clean);
    let repodata = root.join("repodata");
    if !repodata.is_dir() {
        return Err(anyhow!("local repo missing repodata directory: {}", repodata.display()));
    }

    let repomd_path = repodata.join("repomd.xml");
    let primary_src = if repomd_path.is_file() {
        let repomd_bytes = fs::read(&repomd_path)?;
        fs::write(raw_repo_dir.join("repomd.xml"), &repomd_bytes)?;
        let (href, declared_sha) = parse_repomd_primary(&repomd_bytes)?;
        let p = root.join(&href);
        let raw = fs::read(&p).with_context(|| format!("read {}", p.display()))?;
        let actual_sha = sha256_hex(&raw);
        if let Some(exp) = declared_sha.filter(|s| !s.is_empty()) {
            if !actual_sha.eq_ignore_ascii_case(&exp) {
                return Err(anyhow!(
                    "local repomd sha256 mismatch for {}: expected {}, got {}",
                    p.display(),
                    exp,
                    actual_sha
                ));
            }
        }
        let cached_copy = raw_repo_dir.join(
            p.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("primary.xml"),
        );
        if cached_copy != p {
            let _ = fs::write(&cached_copy, &raw);
        }
        return Ok((p, actual_sha));
    } else {
        let mut found = None;
        for entry in fs::read_dir(&repodata)? {
            let e = entry?;
            let fname = e.file_name().to_string_lossy().to_string();
            if fname.ends_with("primary.xml")
                || fname.ends_with("primary.xml.gz")
                || fname.ends_with("primary.xml.zst")
            {
                found = Some(e.path());
                break;
            }
        }
        found.ok_or_else(|| anyhow!("no primary.xml(.gz|.zst) found in {}", repodata.display()))?
    };

    let raw = fs::read(&primary_src)?;
    let actual_sha = sha256_hex(&raw);
    let cached_copy = raw_repo_dir.join(
        primary_src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("primary.xml"),
    );
    if cached_copy != primary_src {
        let _ = fs::write(&cached_copy, &raw);
    }
    Ok((primary_src, actual_sha))
}

fn parse_repomd_primary(bytes: &[u8]) -> Result<(String, Option<String>)> {
    let info = parse_repomd_detailed(bytes)?;
    let sha = if info.primary_sha256.is_empty() {
        None
    } else {
        Some(info.primary_sha256)
    };
    Ok((info.primary_href, sha))
}

#[derive(Default)]
struct CapEntry {
    name: String,
    flag: Option<String>,
    evr: String,
}

#[derive(Default)]
struct PkgBuilder {
    name: String,
    epoch: String,
    version: String,
    release: String,
    arch: String,
    srpm_name: String,
    location_href: String,
    pkg_sha256: String,
    size_bytes: i64,
    summary: String,
    provides: Vec<CapEntry>,
    requires: Vec<CapEntry>,
}

fn ingest_repo_primary_into_sqlite<R: Read>(
    conn: &mut Connection,
    spec: &RepoSourceSpec,
    kind: &str,
    primary_sha: &str,
    synced_at: &str,
    reader: R,
) -> Result<usize> {
    let mut xml = Reader::from_reader(BufReader::with_capacity(128 * 1024, reader));
    xml.config_mut().trim_text(true);
    let mut buf = Vec::with_capacity(8192);

    let tx = conn.transaction()?;

    tx.execute(
        "INSERT INTO repo_sources (repo_id, source_url, kind, priority, enabled, primary_sha256, pkg_count, synced_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)
         ON CONFLICT(repo_id) DO UPDATE SET
           source_url = excluded.source_url,
           kind = excluded.kind,
           priority = excluded.priority,
           enabled = excluded.enabled,
           primary_sha256 = excluded.primary_sha256,
           synced_at = excluded.synced_at",
        params![
            spec.repo_id,
            spec.source_url,
            kind,
            spec.priority,
            i32::from(spec.enabled),
            primary_sha,
            synced_at
        ],
    )?;
    tx.execute("DELETE FROM repo_packages WHERE repo_id = ?1", params![spec.repo_id])?;

    let mut count = 0usize;
    {
        let mut pkg_stmt = tx.prepare_cached(
            "INSERT OR REPLACE INTO repo_packages
               (repo_id, nevra, name, epoch, version, release, arch, srpm_name, location_href, pkg_sha256, size_bytes, summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             RETURNING pkg_id",
        )?;
        let mut prov_stmt = tx.prepare_cached(
            "INSERT INTO repo_provides (pkg_id, cap_name, flag, evr) VALUES (?1, ?2, ?3, ?4)",
        )?;
        let mut req_stmt = tx.prepare_cached(
            "INSERT INTO repo_requires (pkg_id, cap_name, flag, evr) VALUES (?1, ?2, ?3, ?4)",
        )?;

        let mut in_pkg = false;
        let mut in_prov = false;
        let mut in_req = false;
        let mut in_checksum = false;
        let mut cur_tag = String::new();
        let mut cur = PkgBuilder::default();

        loop {
            match xml.read_event_into(&mut buf) {
                Ok(Event::Start(ref e)) => {
                    let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                    match local.as_str() {
                        "package" => {
                            in_pkg = true;
                            cur = PkgBuilder {
                                epoch: "0".to_string(),
                                ..Default::default()
                            };
                        }
                        "provides" if in_pkg => in_prov = true,
                        "requires" if in_pkg => in_req = true,
                        "checksum" if in_pkg => {
                            in_checksum = attr(e, b"type").as_deref() == Some("sha256");
                        }
                        "version" if in_pkg => {
                            cur.epoch = attr(e, b"epoch").unwrap_or_else(|| "0".to_string());
                            cur.version = attr(e, b"ver").unwrap_or_default();
                            cur.release = attr(e, b"rel").unwrap_or_default();
                        }
                        "location" if in_pkg => {
                            cur.location_href = attr(e, b"href").unwrap_or_default();
                        }
                        "size" if in_pkg => {
                            cur.size_bytes = attr(e, b"package")
                                .and_then(|s| s.parse::<i64>().ok())
                                .unwrap_or(0);
                        }
                        "entry" if in_pkg && (in_prov || in_req) => {
                            if let Some(ce) = parse_cap_entry(e) {
                                if in_prov {
                                    cur.provides.push(ce);
                                } else {
                                    cur.requires.push(ce);
                                }
                            }
                        }
                        _ if in_pkg => cur_tag = local,
                        _ => {}
                    }
                }
                Ok(Event::Empty(ref e)) => {
                    if !in_pkg {
                        buf.clear();
                        continue;
                    }
                    match e.local_name().as_ref() {
                        b"version" => {
                            cur.epoch = attr(e, b"epoch").unwrap_or_else(|| "0".to_string());
                            cur.version = attr(e, b"ver").unwrap_or_default();
                            cur.release = attr(e, b"rel").unwrap_or_default();
                        }
                        b"location" => cur.location_href = attr(e, b"href").unwrap_or_default(),
                        b"size" => {
                            cur.size_bytes = attr(e, b"package")
                                .and_then(|s| s.parse::<i64>().ok())
                                .unwrap_or(0);
                        }
                        b"entry" if in_prov || in_req => {
                            if let Some(ce) = parse_cap_entry(e) {
                                if in_prov {
                                    cur.provides.push(ce);
                                } else {
                                    cur.requires.push(ce);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Event::Text(ref e)) => {
                    if in_pkg {
                        if let Ok(t) = e.unescape() {
                            if in_checksum {
                                cur.pkg_sha256 = t.trim().to_string();
                            } else {
                                match cur_tag.as_str() {
                                    "name" => cur.name = t.into_owned(),
                                    "arch" => cur.arch = t.into_owned(),
                                    "summary" => cur.summary = t.into_owned(),
                                    "sourcerpm" => {
                                        let s = t.into_owned();
                                        cur.srpm_name =
                                            parse_nevra(&s).map(|n| n.name).unwrap_or(s);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                    b"provides" => in_prov = false,
                    b"requires" => in_req = false,
                    b"checksum" => in_checksum = false,
                    b"package" if in_pkg => {
                        in_pkg = false;
                        // Skip debuginfo / debugsource packages to keep repo queries fast & clean
                        if !cur.name.is_empty()
                            && !cur.version.is_empty()
                            && cur.arch != "src"
                            && !cur.name.ends_with("-debuginfo")
                            && !cur.name.ends_with("-debugsource")
                        {
                            let ep = if cur.epoch.is_empty() { "0" } else { &cur.epoch };
                            let nevra = format!(
                                "{}-{}:{}-{}.{}",
                                cur.name, ep, cur.version, cur.release, cur.arch
                            );
                            let pkg_id: i64 = pkg_stmt.query_row(
                                params![
                                    spec.repo_id,
                                    nevra,
                                    cur.name,
                                    ep,
                                    cur.version,
                                    cur.release,
                                    cur.arch,
                                    cur.srpm_name,
                                    cur.location_href,
                                    cur.pkg_sha256,
                                    cur.size_bytes,
                                    cur.summary,
                                ],
                                |r| r.get(0),
                            )?;
                            count += 1;

                            let self_evr = normalize_evr(ep, &cur.version, &cur.release);
                            prov_stmt.execute(params![pkg_id, cur.name, Some("EQ"), self_evr])?;
                            for cap in &cur.provides {
                                prov_stmt.execute(params![
                                    pkg_id,
                                    cap.name,
                                    cap.flag.as_deref(),
                                    cap.evr
                                ])?;
                            }
                            for req in &cur.requires {
                                req_stmt.execute(params![
                                    pkg_id,
                                    req.name,
                                    req.flag.as_deref(),
                                    req.evr
                                ])?;
                            }
                        }
                    }
                    _ => cur_tag.clear(),
                },
                Ok(Event::Eof) => break,
                Err(e) => return Err(anyhow!("primary.xml stream error: {e}")),
                _ => {}
            }
            buf.clear();
        }
    }

    tx.execute(
        "UPDATE repo_sources SET pkg_count = ?1 WHERE repo_id = ?2",
        params![count as i64, spec.repo_id],
    )?;
    tx.commit()?;
    Ok(count)
}

/// Recomputes `repo_resolved_deps` and `repo_missing_deps` across ALL enabled repositories.
pub fn rebuild_cross_repo_graph(conn: &mut Connection) -> Result<(usize, usize)> {
    #[derive(Clone)]
    struct ProvCand {
        pkg_id: i64,
        arch: String,
        priority: i32,
        epoch: String,
        version: String,
        release: String,
        cap_evr: String,
    }

    let mut pkg_arch: HashMap<i64, String> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT p.pkg_id, p.arch
             FROM repo_packages p
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        for r in rows {
            let (id, arch) = r?;
            pkg_arch.insert(id, arch);
        }
    }

    let mut providers: HashMap<String, Vec<ProvCand>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT pp.pkg_id, pp.cap_name, pp.evr, p.arch, s.priority, p.epoch, p.version, p.release
             FROM repo_provides pp
             JOIN repo_packages p ON p.pkg_id = pp.pkg_id
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i32>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        for r in rows {
            let (pkg_id, cap_name, cap_evr, arch, priority, epoch, version, release) = r?;
            providers.entry(cap_name).or_default().push(ProvCand {
                pkg_id,
                arch,
                priority,
                epoch,
                version,
                release,
                cap_evr,
            });
        }
    }

    for list in providers.values_mut() {
        list.sort_by(|a, b| {
            a.priority.cmp(&b.priority).then_with(|| {
                compare_evr(
                    &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
                )
            })
        });
    }

    let mut resolved: Vec<(i64, i64, String)> = Vec::new();
    let mut missing: Vec<(i64, String, String, String)> = Vec::new();
    let mut seen_edges: HashSet<(i64, i64, String)> = HashSet::new();

    {
        let mut stmt = conn.prepare(
            "SELECT rq.pkg_id, rq.cap_name, COALESCE(rq.flag, ''), rq.evr
             FROM repo_requires rq
             JOIN repo_packages p ON p.pkg_id = rq.pkg_id
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;

        for r in rows {
            let (src_id, cap_name, flag, req_evr) = r?;
            if cap_name.starts_with("rpmlib(") {
                continue;
            }
            let Some(src_arch) = pkg_arch.get(&src_id) else {
                continue;
            };
            let flag_opt = if flag.is_empty() {
                None
            } else {
                Some(flag.as_str())
            };

            let mut matched = false;
            if let Some(cands) = providers.get(&cap_name) {
                for cand in cands {
                    if !arch_ok(src_arch, &cand.arch) {
                        continue;
                    }
                    if !check_evr_match(&cand.cap_evr, flag_opt, &req_evr) {
                        continue;
                    }
                    matched = true;
                    if cand.pkg_id != src_id {
                        let key = (src_id, cand.pkg_id, cap_name.clone());
                        if seen_edges.insert(key.clone()) {
                            resolved.push(key);
                        }
                    }
                    break;
                }
            }
            if !matched {
                missing.push((src_id, cap_name, flag, req_evr));
            }
        }
    }

    let tx = conn.transaction()?;
    tx.execute("DELETE FROM repo_resolved_deps", [])?;
    tx.execute("DELETE FROM repo_missing_deps", [])?;
    {
        let mut ins_res = tx.prepare_cached(
            "INSERT OR IGNORE INTO repo_resolved_deps (src_pkg_id, dst_pkg_id, via_cap) VALUES (?1, ?2, ?3)",
        )?;
        for (s, d, c) in &resolved {
            ins_res.execute(params![s, d, c])?;
        }
        let mut ins_mis = tx.prepare_cached(
            "INSERT OR IGNORE INTO repo_missing_deps (src_pkg_id, missing_cap, req_flag, req_evr) VALUES (?1, ?2, ?3, ?4)",
        )?;
        for (s, c, f, e) in &missing {
            ins_mis.execute(params![s, c, f, e])?;
        }
    }
    tx.commit()?;
    Ok((resolved.len(), missing.len()))
}

fn arch_ok(a: &str, b: &str) -> bool {
    a == b || a == "noarch" || b == "noarch" || a.is_empty() || b.is_empty()
}

fn parse_cap_entry(e: &BytesStart<'_>) -> Option<CapEntry> {
    let name = attr(e, b"name")?;
    if name.is_empty() || name.starts_with("rpmlib(") {
        return None;
    }
    let flag = attr(e, b"flags").filter(|f| !f.is_empty());
    let epoch = attr(e, b"epoch").unwrap_or_else(|| "0".to_string());
    let ver = attr(e, b"ver").unwrap_or_default();
    let rel = attr(e, b"rel").unwrap_or_default();
    let evr = if ver.is_empty() {
        String::new()
    } else {
        normalize_evr(&epoch, &ver, &rel)
    };
    Some(CapEntry { name, flag, evr })
}

fn attr(e: &BytesStart<'_>, key: &[u8]) -> Option<String> {
    for a in e.attributes().flatten() {
        if a.key.local_name().as_ref() == key {
            if let Ok(v) = a.unescape_value() {
                return Some(v.into_owned());
            }
        }
    }
    None
}
