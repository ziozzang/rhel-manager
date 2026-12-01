//! Red Hat CSAF 2.0 (VEX feed + Advisories) streaming `.tar.zst` ingestion
//! and high-speed `changes.csv` / `deletions.csv` incremental diff sync.

use crate::ingest_cpe::is_rhel_cpe_for_versions;
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use rhel_secdb_core::rpmver::parse_nevra;
use rusqlite::{params, Connection};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::io::Read;

pub const DEFAULT_VEX_FEED_BASE: &str = "https://security.access.redhat.com/data/csaf/v2/vex-feed/";
pub const DEFAULT_ADVISORIES_BASE: &str =
    "https://security.access.redhat.com/data/csaf/v2/advisories/";

#[derive(Debug, Default)]
pub struct CsafStats {
    pub files_scanned: usize,
    pub files_matched: usize,
    pub cves_upserted: usize,
    pub vuln_rows_upserted: usize,
    pub vuln_rows_replaced: usize,
    pub deletions_applied: usize,
}

#[derive(Debug, Default)]
pub struct RemoteDeltaPlan {
    pub baseline: String,
    pub newest_ts: String,
    pub pending_changes: Vec<(String, String)>,
    pub pending_deletions: Vec<(String, String)>,
}

impl RemoteDeltaPlan {
    pub fn is_empty(&self) -> bool {
        self.pending_changes.is_empty() && self.pending_deletions.is_empty()
    }
}

#[derive(Debug, Deserialize)]
struct CsafDocument {
    #[serde(default)]
    document: DocMeta,
    #[serde(default)]
    product_tree: Option<ProductTree>,
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Default, Deserialize)]
struct DocMeta {
    #[serde(default)]
    tracking: Tracking,
}

#[derive(Debug, Default, Deserialize)]
struct Tracking {
    #[serde(default)]
    id: String,
    #[serde(default)]
    initial_release_date: String,
    #[serde(default)]
    current_release_date: String,
}

#[derive(Debug, Default, Deserialize)]
struct ProductTree {
    #[serde(default)]
    branches: Vec<Branch>,
    #[serde(default)]
    relationships: Vec<Relationship>,
}

#[derive(Debug, Default, Deserialize)]
struct Branch {
    #[serde(default)]
    branches: Vec<Branch>,
    #[serde(default)]
    product: Option<FullProductName>,
}

#[derive(Debug, Default, Deserialize)]
struct FullProductName {
    #[serde(default)]
    product_id: String,
    #[serde(default)]
    product_identification_helper: Option<ProductHelper>,
}

#[derive(Debug, Default, Deserialize)]
struct ProductHelper {
    #[serde(default)]
    cpe: Option<String>,
    #[serde(default)]
    purl: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Relationship {
    #[serde(default)]
    product_reference: String,
    #[serde(default)]
    relates_to_product_reference: String,
    #[serde(default)]
    full_product_name: Option<FullProductName>,
}

#[derive(Debug, Default, Deserialize)]
struct Vulnerability {
    #[serde(default)]
    cve: String,
    #[serde(default)]
    cwe: Option<CweInfo>,
    #[serde(default)]
    release_date: String,
    #[serde(default)]
    discovery_date: String,
    #[serde(default)]
    scores: Vec<ScoreEntry>,
    #[serde(default)]
    threats: Vec<ThreatEntry>,
    #[serde(default)]
    product_status: Option<ProductStatus>,
    #[serde(default)]
    remediations: Vec<Remediation>,
}

#[derive(Debug, Default, Deserialize)]
struct CweInfo {
    #[serde(default)]
    id: String,
}

#[derive(Debug, Default, Deserialize)]
struct ScoreEntry {
    #[serde(default)]
    cvss_v3: Option<CvssV3>,
}

#[derive(Debug, Default, Deserialize)]
struct CvssV3 {
    #[serde(rename = "baseScore", default)]
    base_score: Option<f64>,
    #[serde(rename = "vectorString", default)]
    vector_string: String,
    #[serde(rename = "baseSeverity", default)]
    base_severity: String,
}

#[derive(Debug, Default, Deserialize)]
struct ThreatEntry {
    #[serde(default)]
    category: String,
    #[serde(default)]
    details: String,
}

#[derive(Debug, Default, Deserialize)]
struct ProductStatus {
    #[serde(default)]
    fixed: Vec<String>,
    #[serde(default)]
    known_affected: Vec<String>,
    #[serde(default)]
    known_not_affected: Vec<String>,
    #[serde(default)]
    under_investigation: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Remediation {
    #[serde(default)]
    category: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    product_ids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct ComponentInfo {
    cpe: String,
    pkg_name: String,
    module_stream: String,
    nevr: String,
}

/// Stream-ingest the latest `.tar.zst` archive from `base_url`, then immediately apply any
/// post-archive delta from `changes.csv` / `deletions.csv` so `sync_meta` is 100% caught up.
pub fn ingest_csaf_feed_remote(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    source_name: &str,
    base_url: &str,
    rhel_versions: &[u8],
    include_eus: bool,
) -> Result<CsafStats> {
    let base = base_url.trim_end_matches('/');
    let latest_url = format!("{base}/archive_latest.txt");

    let archive_name = client
        .get(&latest_url)
        .send()
        .with_context(|| format!("failed to fetch {latest_url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error fetching {latest_url}"))?
        .text()?
        .trim()
        .to_string();

    if archive_name.is_empty() {
        return Err(anyhow!("empty archive_latest.txt at {latest_url}"));
    }

    let archive_url = format!("{base}/{archive_name}");
    eprintln!("[{source_name}] Streaming archive: {archive_url}");

    let resp = client
        .get(&archive_url)
        .send()
        .with_context(|| format!("failed to stream {archive_url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error streaming {archive_url}"))?;

    let mut stats = ingest_csaf_tar_zst_reader(conn, resp, rhel_versions, include_eus)?;

    // Derive archive snapshot timestamp from archive filename (e.g. csaf_vex_2026-11-30.tar.zst -> 2026-11-30T00:00:00+00:00)
    let archive_ts = extract_archive_date_iso(&archive_name)
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    record_sync_meta(conn, source_name, &archive_ts, &archive_name)?;

    // Catch up any delta published after the archive snapshot was cut
    let delta = sync_csaf_incremental(
        conn,
        client,
        source_name,
        base_url,
        rhel_versions,
        include_eus,
        None,
    )?;
    stats.files_scanned += delta.files_scanned;
    stats.files_matched += delta.files_matched;
    stats.cves_upserted += delta.cves_upserted;
    stats.vuln_rows_upserted += delta.vuln_rows_upserted;
    stats.vuln_rows_replaced += delta.vuln_rows_replaced;
    stats.deletions_applied += delta.deletions_applied;

    Ok(stats)
}

fn extract_archive_date_iso(archive_name: &str) -> Option<String> {
    // Matches YYYY-MM-DD inside e.g. "csaf_vex_2026-11-30.tar.zst"
    let bytes = archive_name.as_bytes();
    for w in bytes.windows(10) {
        if w[4] == b'-'
            && w[7] == b'-'
            && w[0..4].iter().all(|c| c.is_ascii_digit())
            && w[5..7].iter().all(|c| c.is_ascii_digit())
            && w[8..10].iter().all(|c| c.is_ascii_digit())
        {
            let date_str = std::str::from_utf8(w).ok()?;
            return Some(format!("{date_str}T00:00:00+00:00"));
        }
    }
    None
}

pub fn ingest_csaf_tar_zst_reader<R: Read>(
    conn: &mut Connection,
    reader: R,
    rhel_versions: &[u8],
    include_eus: bool,
) -> Result<CsafStats> {
    let decoder = zstd::stream::Decoder::new(reader).context("failed to init zstd decoder")?;
    let mut archive = tar::Archive::new(decoder);

    let hints = build_version_hints(rhel_versions, include_eus);
    let mut total = CsafStats::default();
    let mut batch_buf: Vec<u8> = Vec::with_capacity(256 * 1024);

    let mut tx = conn.transaction()?;
    let mut docs_in_tx = 0usize;

    for entry_res in archive.entries().context("failed to read tar entries")? {
        let mut entry = entry_res.context("failed to read tar entry")?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !path_str.ends_with(".json") {
            continue;
        }

        total.files_scanned += 1;
        if total.files_scanned % 2500 == 0 {
            eprintln!(
                "      -> progress: scanned {} JSONs, matched {} docs, {} CVEs, {} status rows",
                total.files_scanned,
                total.files_matched,
                total.cves_upserted,
                total.vuln_rows_upserted
            );
        }
        batch_buf.clear();
        entry.read_to_end(&mut batch_buf)?;

        if !contains_any_hint(&batch_buf, &hints) {
            continue;
        }

        let s = ingest_csaf_json_in_tx(&tx, &batch_buf, rhel_versions, include_eus, false)?;
        total.files_matched += s.files_matched;
        total.cves_upserted += s.cves_upserted;
        total.vuln_rows_upserted += s.vuln_rows_upserted;
        docs_in_tx += 1;

        if docs_in_tx >= 500 {
            tx.commit()?;
            tx = conn.transaction()?;
            docs_in_tx = 0;
        }
    }

    tx.commit()?;
    Ok(total)
}

/// Parse and upsert a single CSAF 2.0 JSON payload (append/merge mode for initial loads).
pub fn ingest_csaf_json_bytes(
    conn: &mut Connection,
    json_bytes: &[u8],
    rhel_versions: &[u8],
    include_eus: bool,
) -> Result<CsafStats> {
    ingest_csaf_json_bytes_with_mode(conn, json_bytes, rhel_versions, include_eus, false)
}

/// Parse and apply a single CSAF 2.0 JSON payload as an incremental diff update:
/// replaces existing `vuln_status` rows for the updated CVE (VEX) or RHSA (Advisory).
pub fn apply_csaf_diff_json_bytes(
    conn: &mut Connection,
    json_bytes: &[u8],
    rhel_versions: &[u8],
    include_eus: bool,
) -> Result<CsafStats> {
    ingest_csaf_json_bytes_with_mode(conn, json_bytes, rhel_versions, include_eus, true)
}

fn ingest_csaf_json_bytes_with_mode(
    conn: &mut Connection,
    json_bytes: &[u8],
    rhel_versions: &[u8],
    include_eus: bool,
    replace_existing: bool,
) -> Result<CsafStats> {
    let tx = conn.transaction()?;
    let mut stats =
        ingest_csaf_json_in_tx(&tx, json_bytes, rhel_versions, include_eus, replace_existing)?;
    stats.files_scanned = 1;
    tx.commit()?;
    Ok(stats)
}

/// Check remote `changes.csv` + `deletions.csv` against a `baseline` timestamp without touching SQLite.
/// Allows zero-decompression fast-exit when nothing has changed upstream!
pub fn plan_remote_delta(
    client: &reqwest::blocking::Client,
    base_url: &str,
    baseline: &str,
) -> Result<RemoteDeltaPlan> {
    let base = base_url.trim_end_matches('/');
    let changes_url = format!("{base}/changes.csv");
    let csv_text = client
        .get(&changes_url)
        .send()
        .with_context(|| format!("failed to fetch {changes_url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error fetching {changes_url}"))?
        .text()?;

    let mut pending_changes: Vec<(String, String)> = Vec::new();
    let mut newest_ts = baseline.to_string();

    for line in csv_text.lines() {
        let Some((path, ts)) = parse_csv_pair(line) else {
            continue;
        };
        if !path.ends_with(".json") {
            continue;
        }
        if ts.as_str() > baseline {
            if ts.as_str() > newest_ts.as_str() {
                newest_ts = ts.clone();
            }
            pending_changes.push((path, ts));
        } else {
            // Red Hat changes.csv is ordered newest-first; once we pass baseline we can stop early
            // if timestamps are monotonically decreasing, though scanning all lines takes <5ms.
        }
    }

    pending_changes.sort_by(|a, b| a.1.cmp(&b.1));

    let mut pending_deletions: Vec<(String, String)> = Vec::new();
    if let Ok(del_resp) = client.get(format!("{base}/deletions.csv")).send() {
        if del_resp.status().is_success() {
            if let Ok(del_text) = del_resp.text() {
                for line in del_text.lines() {
                    let Some((path, ts)) = parse_csv_pair(line) else {
                        continue;
                    };
                    if ts.as_str() > baseline {
                        if ts.as_str() > newest_ts.as_str() {
                            newest_ts = ts.clone();
                        }
                        pending_deletions.push((path, ts));
                    }
                }
            }
        }
    }

    Ok(RemoteDeltaPlan {
        baseline: baseline.to_string(),
        newest_ts,
        pending_changes,
        pending_deletions,
    })
}

/// Execute an incremental diff sync against an open SQLite connection.
pub fn sync_csaf_incremental(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    source_name: &str,
    base_url: &str,
    rhel_versions: &[u8],
    include_eus: bool,
    since_override: Option<&str>,
) -> Result<CsafStats> {
    let baseline = if let Some(override_ts) = since_override.filter(|s| !s.trim().is_empty()) {
        override_ts.trim().to_string()
    } else {
        conn.query_row(
            "SELECT last_sync_timestamp FROM sync_meta WHERE source_name = ?1",
            params![source_name],
            |r| r.get::<_, String>(0),
        )
        .map_err(|_| {
            anyhow!(
                "no sync_meta baseline found for '{source_name}'; run `build-all` first or pass `--since <ISO-8601>`"
            )
        })?
    };

    let plan = plan_remote_delta(client, base_url, &baseline)?;
    apply_remote_delta_plan(
        conn,
        client,
        source_name,
        base_url,
        rhel_versions,
        include_eus,
        &plan,
    )
}

pub fn apply_remote_delta_plan(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    source_name: &str,
    base_url: &str,
    rhel_versions: &[u8],
    include_eus: bool,
    plan: &RemoteDeltaPlan,
) -> Result<CsafStats> {
    if plan.is_empty() {
        eprintln!(
            "[{source_name}] Already up-to-date (0 changes since {})",
            plan.baseline
        );
        return Ok(CsafStats::default());
    }

    let base = base_url.trim_end_matches('/');
    let worker_count = 24usize.min(plan.pending_changes.len().max(1));
    eprintln!(
        "[{source_name}] Incremental diff sync: {} changed, {} deleted since {} ({} parallel workers)",
        plan.pending_changes.len(),
        plan.pending_deletions.len(),
        plan.baseline,
        worker_count
    );

    let hints = build_version_hints(rhel_versions, include_eus);
    let mut total = CsafStats::default();
    let mut last_file = String::new();

    let downloaded: Vec<Option<Vec<u8>>> = if plan.pending_changes.is_empty() {
        Vec::new()
    } else {
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let done_cnt = std::sync::atomic::AtomicUsize::new(0);
        let results: Vec<std::sync::Mutex<Option<Vec<u8>>>> = (0..plan.pending_changes.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= plan.pending_changes.len() {
                        break;
                    }
                    let rel_path = &plan.pending_changes[idx].0;
                    let file_url = format!("{base}/{}", rel_path.trim_start_matches('/'));
                    if let Ok(resp) = client.get(&file_url).send() {
                        if resp.status().is_success() {
                            if let Ok(bytes) = resp.bytes() {
                                // Filter non-matching files right in worker threads to save memory!
                                if contains_any_hint(&bytes, &hints) {
                                    if let Ok(mut slot) = results[idx].lock() {
                                        *slot = Some(bytes.to_vec());
                                    }
                                }
                            }
                        }
                    }
                    let finished = done_cnt.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    if finished % 250 == 0 || finished == plan.pending_changes.len() {
                        eprintln!(
                            "      -> [{source_name}] fetched {finished}/{} changed files",
                            plan.pending_changes.len()
                        );
                    }
                });
            }
        });

        results
            .into_iter()
            .map(|m| m.into_inner().unwrap_or(None))
            .collect()
    };

    let tx = conn.transaction()?;
    for ((rel_path, _ts), maybe_bytes) in plan.pending_changes.iter().zip(downloaded.into_iter()) {
        total.files_scanned += 1;
        let Some(bytes) = maybe_bytes else {
            continue;
        };
        let s = ingest_csaf_json_in_tx(&tx, &bytes, rhel_versions, include_eus, true)?;
        total.files_matched += s.files_matched;
        total.cves_upserted += s.cves_upserted;
        total.vuln_rows_upserted += s.vuln_rows_upserted;
        total.vuln_rows_replaced += s.vuln_rows_replaced;
        last_file = rel_path.clone();
    }

    for (del_path, _ts) in &plan.pending_deletions {
        total.deletions_applied += apply_deletion_entry(&tx, del_path)?;
    }

    tx.commit()?;

    record_sync_meta(conn, source_name, &plan.newest_ts, &last_file)?;
    Ok(total)
}

fn parse_csv_pair(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (p, ts) = trimmed.split_once(',')?;
    let path = p.trim().trim_matches('"').to_string();
    let timestamp = ts.trim().trim_matches('"').to_string();
    if path.is_empty() || timestamp.is_empty() {
        return None;
    }
    Some((path, timestamp))
}

fn apply_deletion_entry(tx: &rusqlite::Transaction<'_>, rel_path: &str) -> Result<usize> {
    let stem = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .trim_end_matches(".json")
        .to_ascii_uppercase();

    if stem.starts_with("CVE-") {
        let deleted = tx.execute("DELETE FROM cves WHERE cve_id = ?1", params![stem])?;
        Ok(deleted)
    } else if stem.starts_with("RHSA-") || stem.starts_with("RHBA-") || stem.starts_with("RHEA-") {
        let normalized = stem.replacen('_', ":", 1);
        let deleted = tx.execute(
            "DELETE FROM vuln_status WHERE rhsa_id = ?1",
            params![normalized],
        )?;
        Ok(deleted)
    } else {
        Ok(0)
    }
}

fn record_sync_meta(
    conn: &Connection,
    source_name: &str,
    last_ts: &str,
    last_file: &str,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO sync_meta (source_name, last_sync_timestamp, last_file, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(source_name) DO UPDATE SET
           last_sync_timestamp = excluded.last_sync_timestamp,
           last_file = excluded.last_file,
           updated_at = excluded.updated_at",
        params![source_name, last_ts, last_file, now],
    )?;
    Ok(())
}

fn build_version_hints(versions: &[u8], include_eus: bool) -> Vec<Vec<u8>> {
    let mut hints = Vec::new();
    for &v in versions {
        hints.push(format!("enterprise_linux:{v}").into_bytes());
        if include_eus {
            hints.push(format!("rhel_eus:{v}").into_bytes());
            hints.push(format!("rhel_aus:{v}").into_bytes());
            hints.push(format!("rhel_e4s:{v}").into_bytes());
            hints.push(format!("rhel_tus:{v}").into_bytes());
        }
    }
    hints
}

fn contains_any_hint(bytes: &[u8], hints: &[Vec<u8>]) -> bool {
    if hints.is_empty() {
        return true;
    }
    hints
        .iter()
        .any(|pat| bytes.windows(pat.len()).any(|w| w == pat.as_slice()))
}

fn is_debug_rpm_name(pkg_name: &str) -> bool {
    pkg_name.ends_with("-debuginfo") || pkg_name.ends_with("-debugsource")
}

fn ingest_csaf_json_in_tx(
    tx: &rusqlite::Transaction<'_>,
    json_bytes: &[u8],
    rhel_versions: &[u8],
    include_eus: bool,
    replace_existing: bool,
) -> Result<CsafStats> {
    let doc: CsafDocument = match serde_json::from_slice(json_bytes) {
        Ok(d) => d,
        Err(_) => return Ok(CsafStats::default()),
    };

    let Some(tree) = doc.product_tree else {
        return Ok(CsafStats::default());
    };

    let mut id_to_info: HashMap<String, ComponentInfo> = HashMap::new();
    let mut has_target = false;
    collect_branches(
        &tree.branches,
        &mut id_to_info,
        rhel_versions,
        include_eus,
        &mut has_target,
    );

    for rel in &tree.relationships {
        let Some(fpn) = &rel.full_product_name else {
            continue;
        };
        let parent_info = id_to_info.get(&rel.relates_to_product_reference).cloned();
        let comp_info = id_to_info.get(&rel.product_reference).cloned();

        let cpe = parent_info
            .as_ref()
            .map(|p| p.cpe.clone())
            .unwrap_or_default();
        if is_rhel_cpe_for_versions(&cpe, rhel_versions, include_eus) {
            has_target = true;
        }

        let mut resolved = comp_info.unwrap_or_default();
        if !cpe.is_empty() {
            resolved.cpe = cpe;
        }
        if resolved.pkg_name.is_empty() {
            parse_component_ref(&rel.product_reference, &mut resolved);
        }
        id_to_info.insert(fpn.product_id.clone(), resolved);
    }

    if !has_target {
        return Ok(CsafStats::default());
    }

    let doc_rhsa = if doc.document.tracking.id.starts_with("RHSA-")
        || doc.document.tracking.id.starts_with("RHBA-")
        || doc.document.tracking.id.starts_with("RHEA-")
    {
        doc.document.tracking.id.clone()
    } else {
        String::new()
    };

    let doc_date = if !doc.document.tracking.initial_release_date.is_empty() {
        doc.document.tracking.initial_release_date.clone()
    } else {
        doc.document.tracking.current_release_date.clone()
    };

    let mut stats = CsafStats {
        files_scanned: 0,
        files_matched: 1,
        cves_upserted: 0,
        vuln_rows_upserted: 0,
        vuln_rows_replaced: 0,
        deletions_applied: 0,
    };

    if replace_existing && !doc_rhsa.is_empty() {
        stats.vuln_rows_replaced += tx.execute(
            "DELETE FROM vuln_status WHERE rhsa_id = ?1",
            params![doc_rhsa],
        )?;
    }

    let mut cve_stmt = tx.prepare_cached(
        "INSERT INTO cves (cve_id, cvss_v3_score, cvss_v3_vector, cwe, severity, published_date)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(cve_id) DO UPDATE SET
           cvss_v3_score = COALESCE(excluded.cvss_v3_score, cves.cvss_v3_score),
           cvss_v3_vector = CASE WHEN excluded.cvss_v3_vector != '' THEN excluded.cvss_v3_vector ELSE cves.cvss_v3_vector END,
           cwe = CASE WHEN excluded.cwe != '' THEN excluded.cwe ELSE cves.cwe END,
           severity = CASE WHEN excluded.severity != '' THEN excluded.severity ELSE cves.severity END,
           published_date = CASE WHEN excluded.published_date != '' THEN excluded.published_date ELSE cves.published_date END",
    )?;

    let mut vs_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO vuln_status
         (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;

    let has_stances_table = rhel_secdb_core::db::table_exists(tx, "rhel_vendor_stances");
    let mut stance_stmt = if has_stances_table {
        tx.prepare_cached(
            "INSERT OR REPLACE INTO rhel_vendor_stances
             (cve_id, cpe, pkg_name, disposition, rh_severity, rh_cvss_score, statement)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .ok()
    } else {
        None
    };

    let mut cves_seen: HashSet<String> = HashSet::new();

    for vuln in &doc.vulnerabilities {
        if vuln.cve.is_empty() {
            continue;
        }
        let Some(pstatus) = &vuln.product_status else {
            continue;
        };

        let mut prod_rhsa: HashMap<&str, String> = HashMap::new();
        let mut stance_by_pkg: HashMap<(String, String), (String, String)> = HashMap::new();
        for rem in &vuln.remediations {
            if rem.category == "vendor_fix" {
                if let Some(rhsa) = extract_rhsa_from_url(&rem.url) {
                    for pid in &rem.product_ids {
                        prod_rhsa.insert(pid.as_str(), rhsa.clone());
                    }
                }
            } else if rem.category == "no_fix_planned" || rem.category == "none_available" {
                let det_lower = rem.details.to_ascii_lowercase();
                let disp = if det_lower.contains("out of support") {
                    "out_of_support_scope"
                } else if det_lower.contains("defer") {
                    "fix_deferred"
                } else {
                    "wont_fix"
                };
                for pid in &rem.product_ids {
                    if let Some(info) = id_to_info.get(pid) {
                        if is_rhel_cpe_for_versions(&info.cpe, rhel_versions, include_eus)
                            && !info.pkg_name.is_empty()
                        {
                            stance_by_pkg.insert(
                                (info.cpe.clone(), info.pkg_name.clone()),
                                (disp.to_string(), rem.details.clone()),
                            );
                        }
                    }
                }
            }
        }

        let status_groups: [(&str, &[String]); 4] = [
            ("fixed", &pstatus.fixed),
            ("known_affected", &pstatus.known_affected),
            ("known_not_affected", &pstatus.known_not_affected),
            ("under_investigation", &pstatus.under_investigation),
        ];

        // Deduplicate within document using a HashSet so 4x per-arch identical NEVR rows collapse immediately
        let mut rows_to_insert: Vec<(String, String, String, &str, String, String)> = Vec::new();
        let mut row_dedup: HashSet<(String, String, String, &str, String, String)> = HashSet::new();

        for (status_label, pids) in status_groups {
            for pid in pids {
                let info = match id_to_info.get(pid) {
                    Some(i) => i,
                    None => continue,
                };
                if !is_rhel_cpe_for_versions(&info.cpe, rhel_versions, include_eus)
                    || info.pkg_name.is_empty()
                    || is_debug_rpm_name(&info.pkg_name)
                {
                    continue;
                }
                let fixed_nevr = if status_label == "fixed" {
                    info.nevr.clone()
                } else {
                    String::new()
                };
                let rhsa_id = prod_rhsa
                    .get(pid.as_str())
                    .cloned()
                    .unwrap_or_else(|| {
                        if status_label == "fixed" {
                            doc_rhsa.clone()
                        } else {
                            String::new()
                        }
                    });
                let tuple = (
                    info.cpe.clone(),
                    info.pkg_name.clone(),
                    info.module_stream.clone(),
                    status_label,
                    fixed_nevr,
                    rhsa_id,
                );
                if row_dedup.insert(tuple.clone()) {
                    rows_to_insert.push(tuple);
                }
            }
        }

        if rows_to_insert.is_empty() {
            continue;
        }

        if replace_existing && doc_rhsa.is_empty() {
            stats.vuln_rows_replaced += tx.execute(
                "DELETE FROM vuln_status WHERE cve_id = ?1",
                params![vuln.cve],
            )?;
        }

        let (cvss_score, cvss_vec, cvss_sev) = vuln
            .scores
            .iter()
            .find_map(|s| s.cvss_v3.as_ref())
            .map(|c| (c.base_score, c.vector_string.clone(), c.base_severity.clone()))
            .unwrap_or((None, String::new(), String::new()));

        let rh_impact = vuln
            .threats
            .iter()
            .find(|t| t.category == "impact")
            .map(|t| t.details.clone())
            .unwrap_or_default();
        let rh_statement = vuln
            .threats
            .iter()
            .find(|t| t.category != "impact" && !t.details.is_empty())
            .map(|t| t.details.clone())
            .unwrap_or_default();

        let severity = if !cvss_sev.is_empty() {
            cvss_sev
        } else {
            rh_impact.clone()
        };

        let cwe = vuln.cwe.as_ref().map(|c| c.id.clone()).unwrap_or_default();
        let pub_date = if !vuln.release_date.is_empty() {
            vuln.release_date.clone()
        } else if !vuln.discovery_date.is_empty() {
            vuln.discovery_date.clone()
        } else {
            doc_date.clone()
        };

        cve_stmt.execute(params![
            vuln.cve,
            cvss_score,
            cvss_vec,
            cwe,
            severity,
            pub_date,
        ])?;
        if cves_seen.insert(vuln.cve.clone()) {
            stats.cves_upserted += 1;
        }

        for (cpe, pkg_name, module_stream, status_label, fixed_nevr, rhsa_id) in rows_to_insert {
            stats.vuln_rows_upserted += vs_stmt.execute(params![
                vuln.cve,
                cpe,
                pkg_name,
                module_stream,
                status_label,
                fixed_nevr,
                rhsa_id,
            ])?;
            if let Some((disp, ref stmt_note)) = stance_by_pkg.get(&(cpe.clone(), pkg_name.clone())).cloned().or_else(|| {
                if matches!(status_label, "known_not_affected" | "under_investigation")
                    || matches!(rh_impact.to_ascii_lowercase().as_str(), "low" | "moderate")
                {
                    Some((status_label.to_string(), rh_statement.clone()))
                } else {
                    None
                }
            }) {
                if let Some(ref mut s_stmt) = stance_stmt {
                    let _ = s_stmt.execute(params![
                        vuln.cve,
                        cpe,
                        pkg_name,
                        disp,
                        rh_impact,
                        cvss_score,
                        stmt_note,
                    ]);
                }
            }
        }
    }

    Ok(stats)
}

fn collect_branches(
    branches: &[Branch],
    id_to_info: &mut HashMap<String, ComponentInfo>,
    rhel_versions: &[u8],
    include_eus: bool,
    has_target: &mut bool,
) {
    for b in branches {
        if let Some(prod) = &b.product {
            let mut info = ComponentInfo::default();
            if let Some(helper) = &prod.product_identification_helper {
                if let Some(cpe) = &helper.cpe {
                    if is_rhel_cpe_for_versions(cpe, rhel_versions, include_eus) {
                        *has_target = true;
                    }
                    info.cpe = cpe.clone();
                }
                if let Some(purl) = &helper.purl {
                    parse_rpm_purl(purl, &mut info);
                }
            }
            if info.pkg_name.is_empty() && !prod.product_id.is_empty() {
                parse_component_ref(&prod.product_id, &mut info);
            }
            if !prod.product_id.is_empty() {
                id_to_info.insert(prod.product_id.clone(), info);
            }
        }
        if !b.branches.is_empty() {
            collect_branches(
                &b.branches,
                id_to_info,
                rhel_versions,
                include_eus,
                has_target,
            );
        }
    }
}

/// Parse an RPM PURL into arch-neutral `NEVR` (`name-epoch:version-release`) so identical fixes
/// across `x86_64`, `aarch64`, `ppc64le`, `s390x`, and `src` deduplicate into a single row.
fn parse_rpm_purl(purl: &str, info: &mut ComponentInfo) {
    let Some(rest) = purl.strip_prefix("pkg:rpm/") else {
        return;
    };
    let (path_part, query_part) = match rest.split_once('?') {
        Some((p, q)) => (p, q),
        None => (rest, ""),
    };

    let name_ver = match path_part.rsplit_once('/') {
        Some((_, nv)) => nv,
        None => path_part,
    };

    let (pkg_name, ver_rel) = match name_ver.split_once('@') {
        Some((n, v)) => (n, v),
        None => (name_ver, ""),
    };
    if !pkg_name.is_empty() {
        info.pkg_name = pkg_name.to_string();
    }

    let mut epoch = "0".to_string();
    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "epoch" => {
                    if !v.is_empty() {
                        epoch = v.to_string();
                    }
                }
                "rpmmod" => {
                    let decoded = v.replace("%3A", ":").replace("%3a", ":");
                    let parts: Vec<&str> = decoded.split(':').collect();
                    if parts.len() >= 2 {
                        info.module_stream = format!("{}:{}", parts[0], parts[1]);
                    }
                }
                _ => {}
            }
        }
    }

    if !pkg_name.is_empty() && !ver_rel.is_empty() {
        info.nevr = format!("{pkg_name}-{epoch}:{ver_rel}");
    }
}

fn parse_component_ref(reference: &str, info: &mut ComponentInfo) {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return;
    }
    let comp = if let Some((mod_part, pkg_part)) = trimmed.split_once('/') {
        if mod_part.contains(':') && info.module_stream.is_empty() {
            let parts: Vec<&str> = mod_part.split(':').collect();
            if parts.len() >= 2 {
                info.module_stream = format!("{}:{}", parts[0], parts[1]);
            }
        }
        pkg_part
    } else {
        trimmed
    };

    if let Some(nevra) = parse_nevra(comp) {
        if info.pkg_name.is_empty() {
            info.pkg_name = nevra.name.clone();
        }
        if info.nevr.is_empty() {
            info.nevr = format!("{}-{}:{}-{}", nevra.name, nevra.epoch, nevra.version, nevra.release);
        }
    } else if !comp.contains(':') && !comp.contains(' ') && info.pkg_name.is_empty() {
        info.pkg_name = comp.to_string();
    }
}

fn extract_rhsa_from_url(url: &str) -> Option<String> {
    let token = url.trim_end_matches('/').rsplit('/').next()?;
    if token.starts_with("RHSA-") || token.starts_with("RHBA-") || token.starts_with("RHEA-") {
        Some(token.to_string())
    } else {
        None
    }
}
