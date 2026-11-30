//! Red Hat CSAF 2.0 (VEX feed + Advisories) streaming `.tar.zst` ingestion
//! and `changes.csv` / `deletions.csv`-based incremental diff sync for any set of RHEL major versions.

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
    url: String,
    #[serde(default)]
    product_ids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct ComponentInfo {
    cpe: String,
    pkg_name: String,
    module_stream: String,
    nevra: String,
}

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

    let stats = ingest_csaf_tar_zst_reader(conn, resp, rhel_versions, include_eus)?;

    let latest_ts = fetch_latest_changes_timestamp(client, base)
        .unwrap_or_else(|_| Utc::now().to_rfc3339());
    record_sync_meta(conn, source_name, &latest_ts, &archive_name)?;

    Ok(stats)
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
/// replaces existing `vuln_status` rows for the updated CVE (VEX) or RHSA (Advisory)
/// so status transitions (e.g. `known_affected` -> `fixed`, `under_investigation` -> `known_not_affected`)
/// never leave stale rows behind.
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

/// Incremental diff sync using Red Hat's `changes.csv` and `deletions.csv`.
/// - Uses `since_override` if provided, otherwise reads `sync_meta.last_sync_timestamp`.
/// - Fetches all modified JSON files strictly after the baseline snapshot and replaces
///   their existing `vuln_status` rows so updates to previously ingested CVEs/RHSAs
///   overwrite stale statuses cleanly.
/// - Also processes `deletions.csv` (when present) to remove retracted CVEs/RHSAs.
pub fn sync_csaf_incremental(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    source_name: &str,
    base_url: &str,
    rhel_versions: &[u8],
    include_eus: bool,
    since_override: Option<&str>,
) -> Result<CsafStats> {
    let base = base_url.trim_end_matches('/');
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

    let changes_url = format!("{base}/changes.csv");
    let csv_text = client
        .get(&changes_url)
        .send()
        .with_context(|| format!("failed to fetch {changes_url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error fetching {changes_url}"))?
        .text()?;

    let mut pending: Vec<(String, String)> = Vec::new();
    let mut newest_ts = baseline.clone();

    for line in csv_text.lines() {
        let Some((path, ts)) = parse_csv_pair(line) else {
            continue;
        };
        if !path.ends_with(".json") {
            continue;
        }
        if ts.as_str() > baseline.as_str() {
            if ts.as_str() > newest_ts.as_str() {
                newest_ts = ts.clone();
            }
            pending.push((path, ts));
        }
    }

    // Apply changes in chronological order (oldest -> newest) so newer revisions win
    pending.sort_by(|a, b| a.1.cmp(&b.1));

    eprintln!(
        "[{source_name}] Incremental diff sync: {} changed files since {baseline} (8 parallel workers)",
        pending.len()
    );

    let hints = build_version_hints(rhel_versions, include_eus);
    let mut total = CsafStats::default();
    let mut last_file = String::new();

    // Fetch changed JSON files in parallel (8 worker threads) while preserving chronological apply order
    let downloaded: Vec<Option<Vec<u8>>> = if pending.is_empty() {
        Vec::new()
    } else {
        let worker_count = 8usize.min(pending.len());
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let done_cnt = std::sync::atomic::AtomicUsize::new(0);
        let results: Vec<std::sync::Mutex<Option<Vec<u8>>>> =
            (0..pending.len()).map(|_| std::sync::Mutex::new(None)).collect();

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= pending.len() {
                        break;
                    }
                    let rel_path = &pending[idx].0;
                    let file_url = format!("{base}/{}", rel_path.trim_start_matches('/'));
                    if let Ok(resp) = client.get(&file_url).send() {
                        if resp.status().is_success() {
                            if let Ok(bytes) = resp.bytes() {
                                if let Ok(mut slot) = results[idx].lock() {
                                    *slot = Some(bytes.to_vec());
                                }
                            }
                        }
                    }
                    let finished = done_cnt.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    if finished % 100 == 0 || finished == pending.len() {
                        eprintln!(
                            "      -> [{source_name}] fetched {finished}/{} changed files",
                            pending.len()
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
    for ((rel_path, _ts), maybe_bytes) in pending.iter().zip(downloaded.into_iter()) {
        let Some(bytes) = maybe_bytes else {
            continue;
        };
        total.files_scanned += 1;
        if !contains_any_hint(&bytes, &hints) {
            continue;
        }
        // replace_existing = true ensures modified CVEs/RHSAs cleanly overwrite stale rows
        let s = ingest_csaf_json_in_tx(&tx, &bytes, rhel_versions, include_eus, true)?;
        total.files_matched += s.files_matched;
        total.cves_upserted += s.cves_upserted;
        total.vuln_rows_upserted += s.vuln_rows_upserted;
        total.vuln_rows_replaced += s.vuln_rows_replaced;
        last_file = rel_path.clone();
    }

    // Optionally process deletions.csv to purge retracted advisories/CVEs
    if let Ok(del_resp) = client.get(format!("{base}/deletions.csv")).send() {
        if del_resp.status().is_success() {
            if let Ok(del_text) = del_resp.text() {
                for line in del_text.lines() {
                    let Some((path, ts)) = parse_csv_pair(line) else {
                        continue;
                    };
                    if ts.as_str() <= baseline.as_str() {
                        continue;
                    }
                    if ts.as_str() > newest_ts.as_str() {
                        newest_ts = ts.clone();
                    }
                    total.deletions_applied += apply_deletion_entry(&tx, &path)?;
                }
            }
        }
    }

    tx.commit()?;

    if !pending.is_empty() || total.deletions_applied > 0 {
        record_sync_meta(conn, source_name, &newest_ts, &last_file)?;
    }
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
        // Red Hat filenames use underscores (rhsa-2024_1234.json -> RHSA-2024:1234)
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

fn fetch_latest_changes_timestamp(
    client: &reqwest::blocking::Client,
    base: &str,
) -> Result<String> {
    let url = format!("{base}/changes.csv");
    let text = client.get(&url).send()?.error_for_status()?.text()?;
    let mut latest: Option<String> = None;
    for line in text.lines() {
        if let Some((_path, ts)) = parse_csv_pair(line) {
            if ts.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                if latest.as_ref().map(|l| ts > *l).unwrap_or(true) {
                    latest = Some(ts);
                }
            }
        }
    }
    latest.ok_or_else(|| anyhow!("no timestamp found in changes.csv"))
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

    // In incremental diff mode, if this is an Advisory document, purge previous rows for this RHSA
    // before inserting the updated package list.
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

    let mut cves_seen: HashSet<String> = HashSet::new();

    for vuln in &doc.vulnerabilities {
        if vuln.cve.is_empty() {
            continue;
        }
        let Some(pstatus) = &vuln.product_status else {
            continue;
        };

        let mut prod_rhsa: HashMap<&str, String> = HashMap::new();
        for rem in &vuln.remediations {
            if rem.category == "vendor_fix" {
                if let Some(rhsa) = extract_rhsa_from_url(&rem.url) {
                    for pid in &rem.product_ids {
                        prod_rhsa.insert(pid.as_str(), rhsa.clone());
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

        let mut rows_to_insert: Vec<(String, String, String, &str, String, String)> = Vec::new();
        for (status_label, pids) in status_groups {
            for pid in pids {
                let info = match id_to_info.get(pid) {
                    Some(i) => i,
                    None => continue,
                };
                if !is_rhel_cpe_for_versions(&info.cpe, rhel_versions, include_eus)
                    || info.pkg_name.is_empty()
                {
                    continue;
                }
                let fixed_nevra = if status_label == "fixed" {
                    info.nevra.clone()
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
                rows_to_insert.push((
                    info.cpe.clone(),
                    info.pkg_name.clone(),
                    info.module_stream.clone(),
                    status_label,
                    fixed_nevra,
                    rhsa_id,
                ));
            }
        }

        if rows_to_insert.is_empty() {
            continue;
        }

        // In incremental diff mode for a VEX document (per-CVE authoritative snapshot),
        // replace all previous vuln_status rows for this CVE so status transitions
        // (e.g. known_affected -> fixed) never leave stale rows.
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

        let severity = if !cvss_sev.is_empty() {
            cvss_sev
        } else {
            vuln.threats
                .iter()
                .find(|t| t.category == "impact")
                .map(|t| t.details.clone())
                .unwrap_or_default()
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

        for (cpe, pkg_name, module_stream, status_label, fixed_nevra, rhsa_id) in rows_to_insert {
            stats.vuln_rows_upserted += vs_stmt.execute(params![
                vuln.cve,
                cpe,
                pkg_name,
                module_stream,
                status_label,
                fixed_nevra,
                rhsa_id,
            ])?;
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

    let mut arch = String::new();
    let mut epoch = "0".to_string();
    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "arch" => arch = v.to_string(),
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
        let nevra = if arch.is_empty() {
            format!("{pkg_name}-{epoch}:{ver_rel}")
        } else {
            format!("{pkg_name}-{epoch}:{ver_rel}.{arch}")
        };
        info.nevra = nevra;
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
        if info.nevra.is_empty() {
            info.nevra = nevra.canonical();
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
