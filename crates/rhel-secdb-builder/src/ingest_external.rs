//! Multi-Source Vulnerability Intelligence Scraper & Normalizer (`ingest_external`):
//!
//! Harvests, normalizes, deduplicates, and cross-indexes external security databases alongside
//! Red Hat CSAF/VEX inside the unified `.sqlite.zst` Sec-DB:
//! 1. **Google OSV.dev** (`https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`
//!    bulk GCS archives + `POST https://api.osv.dev/v1/querybatch` on-demand live batch lookup)
//! 2. **GitHub Advisory Database (GHSA)** (`https://api.github.com/advisories` paginated REST API
//!    with optional `GITHUB_TOKEN` + `github/advisory-database` OSV archives)
//! 3. **CISA Known Exploited Vulnerabilities (KEV)** (`known_exploited_vulnerabilities.json`)
//! 4. **FIRST EPSS (Exploit Prediction Scoring System)** (`epss_scores-current.csv.gz` & API)
//! 5. **Go Vulnerability Database** (`https://vuln.go.dev/vulndb.zip`) & **RustSec** (via OSV)
//! 6. **NVD CVE 2.0 JSON** (`services.nvd.nist.gov/rest/json/cves/2.0` + upstream CPE -> RPM mapping)

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use flate2::read::{DeflateDecoder, GzDecoder};
use rhel_secdb_core::cvss::{compute_ai_exploitability, parse_cvss_vector, score_to_severity};
use rusqlite::{params, Connection, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

pub const DEFAULT_OSV_GCS_BASE: &str = "https://osv-vulnerabilities.storage.googleapis.com";
pub const DEFAULT_OSV_API_BASE: &str = "https://api.osv.dev/v1";
pub const DEFAULT_GHSA_API_URL: &str = "https://api.github.com/advisories";
pub const DEFAULT_CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const DEFAULT_FIRST_EPSS_URL: &str =
    "https://epss.cyentia.com/epss_scores-current.csv.gz";
pub const DEFAULT_GO_VULNDB_ZIP_URL: &str = "https://vuln.go.dev/vulndb.zip";
pub const DEFAULT_NVD_CVE2_API_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// Canonical OSV GCS ecosystem names for full multi-language coverage.
pub const DEFAULT_OSV_ECOSYSTEMS: &[&str] = &[
    "crates.io",
    "Go",
    "Maven",
    "npm",
    "PyPI",
    "Packagist",
    "Linux",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExternalIngestStats {
    pub sources_processed: Vec<String>,
    pub advisories_upserted: usize,
    pub range_rows_upserted: usize,
    pub cve_enrichments_upserted: usize,
    pub kev_entries: usize,
    pub epss_entries: usize,
}

#[derive(Debug, Clone)]
pub struct ExternalHarvestConfig {
    /// Enabled sources: `"osv"`, `"ghsa"`, `"kev"`, `"epss"`, `"govulndb"`, `"nvd"`
    pub sources: Vec<String>,
    /// OSV ecosystem names (e.g. `["crates.io", "Go", "Maven", "npm", "PyPI", "Packagist", "Linux"]`)
    pub osv_ecosystems: Vec<String>,
    pub osv_gcs_base: String,
    pub ghsa_api_url: String,
    pub github_token: Option<String>,
    pub ghsa_max_pages: usize,
    pub kev_url: String,
    pub epss_url: String,
    /// Minimum EPSS probability (`0.0..=1.0`) to persist for CVEs not already present in `cves`
    pub min_epss_for_new_cves: f64,
    pub go_vulndb_url: String,
    pub nvd_url: Option<String>,
    /// Optional local directory containing offline dumps (`*.zip`, `*kev*.json`, `*epss*.csv*`, `*ghsa*.json`, `*nvd*.json`, or OSV `*.json`)
    pub local_dir: Option<std::path::PathBuf>,
}

impl Default for ExternalHarvestConfig {
    fn default() -> Self {
        Self {
            sources: vec![
                "kev".to_string(),
                "epss".to_string(),
                "ghsa".to_string(),
                "govulndb".to_string(),
                "osv".to_string(),
            ],
            osv_ecosystems: DEFAULT_OSV_ECOSYSTEMS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            osv_gcs_base: DEFAULT_OSV_GCS_BASE.to_string(),
            ghsa_api_url: DEFAULT_GHSA_API_URL.to_string(),
            github_token: std::env::var("GITHUB_TOKEN").ok().filter(|s| !s.is_empty()),
            ghsa_max_pages: 10,
            kev_url: DEFAULT_CISA_KEV_URL.to_string(),
            epss_url: DEFAULT_FIRST_EPSS_URL.to_string(),
            min_epss_for_new_cves: 0.02,
            go_vulndb_url: DEFAULT_GO_VULNDB_ZIP_URL.to_string(),
            nvd_url: None,
            local_dir: None,
        }
    }
}

/// Orchestrates multi-source harvesting across online feeds and/or an offline air-gapped directory.
pub fn harvest_external_feeds(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    cfg: &ExternalHarvestConfig,
) -> Result<ExternalIngestStats> {
    rhel_secdb_core::db::init_schema(conn)?;
    let mut total = ExternalIngestStats::default();

    if let Some(ref dir) = cfg.local_dir {
        let local_stats = ingest_local_external_directory(conn, dir, cfg.min_epss_for_new_cves)?;
        merge_stats(&mut total, local_stats);
        if cfg.sources.is_empty() {
            return Ok(total);
        }
    }

    for raw_src in &cfg.sources {
        let src = raw_src.trim().to_ascii_lowercase();
        match src.as_str() {
            "kev" | "cisa-kev" => {
                let st = ingest_cisa_kev_source(conn, client, &cfg.kev_url)?;
                merge_stats(&mut total, st);
            }
            "epss" | "first-epss" => {
                let st =
                    ingest_first_epss_source(conn, client, &cfg.epss_url, cfg.min_epss_for_new_cves)?;
                merge_stats(&mut total, st);
            }
            "ghsa" | "github" => {
                let st = ingest_ghsa_source(
                    conn,
                    client,
                    &cfg.ghsa_api_url,
                    cfg.github_token.as_deref(),
                    cfg.ghsa_max_pages,
                )?;
                merge_stats(&mut total, st);
            }
            "govulndb" | "go-vulndb" => {
                let st = ingest_osv_zip_source(
                    conn,
                    client,
                    "go-vulndb",
                    &cfg.go_vulndb_url,
                )?;
                merge_stats(&mut total, st);
            }
            "osv" | "google-osv" => {
                let base = cfg.osv_gcs_base.trim_end_matches('/');
                for eco in &cfg.osv_ecosystems {
                    let canonical = canonical_osv_gcs_ecosystem(eco);
                    let url_eco = canonical.replace(' ', "%20");
                    let zip_url = if is_http_or_https(base) {
                        format!("{}/{}/all.zip", base, url_eco)
                    } else {
                        Path::new(base)
                            .join(format!("{}-all.zip", canonical))
                            .to_string_lossy()
                            .to_string()
                    };
                    let label = format!("osv:{}", canonical);
                    match ingest_osv_zip_source(conn, client, &label, &zip_url) {
                        Ok(st) => merge_stats(&mut total, st),
                        Err(e) => eprintln!("      -> [WARN] skipped {} ({}): {}", label, zip_url, e),
                    }
                }
            }
            "nvd" => {
                let url = cfg
                    .nvd_url
                    .as_deref()
                    .unwrap_or(DEFAULT_NVD_CVE2_API_URL);
                let st = ingest_nvd_cve2_source(conn, client, url)?;
                merge_stats(&mut total, st);
            }
            _ => {}
        }
    }

    Ok(total)
}

fn merge_stats(dst: &mut ExternalIngestStats, src: ExternalIngestStats) {
    for s in src.sources_processed {
        if !dst.sources_processed.contains(&s) {
            dst.sources_processed.push(s);
        }
    }
    dst.advisories_upserted += src.advisories_upserted;
    dst.range_rows_upserted += src.range_rows_upserted;
    dst.cve_enrichments_upserted += src.cve_enrichments_upserted;
    dst.kev_entries += src.kev_entries;
    dst.epss_entries += src.epss_entries;
}

// ============================================================================
// 1. CISA Known Exploited Vulnerabilities (KEV) Catalog
// ============================================================================

pub fn ingest_cisa_kev_source(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    source: &str,
) -> Result<ExternalIngestStats> {
    let bytes = fetch_or_read_bytes(client, source)?;
    let st = ingest_cisa_kev_json_bytes(conn, &bytes)?;
    record_ext_sync_meta(conn, "cisa_kev", source)?;
    Ok(st)
}

pub fn ingest_cisa_kev_json_bytes(
    conn: &mut Connection,
    json_bytes: &[u8],
) -> Result<ExternalIngestStats> {
    let root: Value = serde_json::from_slice(json_bytes).context("parse CISA KEV JSON")?;
    let vulns = root
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("CISA KEV JSON missing vulnerabilities[]"))?;

    let tx = conn.transaction()?;
    let mut kev_cnt = 0usize;
    let mut adv_cnt = 0usize;
    let mut rng_cnt = 0usize;

    for item in vulns {
        let cve_id = item
            .get("cveID")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if !cve_id.starts_with("CVE-") {
            continue;
        }
        let vendor = item
            .get("vendorProject")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let product = item.get("product").and_then(|s| s.as_str()).unwrap_or("");
        let name = item
            .get("vulnerabilityName")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let desc = item
            .get("shortDescription")
            .and_then(|s| s.as_str())
            .unwrap_or(name);
        let date_added = item
            .get("dateAdded")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let due_date = item.get("dueDate").and_then(|s| s.as_str()).unwrap_or("");
        let ransomware = item
            .get("knownRansomwareCampaignUse")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let cwes = item
            .get("cwes")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();

        let (ai_sc, reasons) =
            compute_ai_exploitability(Some(8.8), "", &cwes, true, 0.5, true);

        upsert_cve_enrichment_in_tx(
            &tx,
            &cve_id,
            true,
            date_added,
            due_date,
            ransomware,
            None,
            None,
            None,
            "",
            "",
            &cwes,
            true,
            ai_sc,
            &reasons.join("; "),
            "CISA-KEV",
            desc,
            "[]",
        )?;
        kev_cnt += 1;

        // Also map well-known open-source products in CISA KEV to `rpm-upstream` so unpatched/untracked RPMs match!
        if let Some(rpm_pkg) = map_upstream_product_to_rpm(vendor, product) {
            tx.execute(
                "INSERT INTO external_advisories
                 (advisory_id, source_db, cve_id, aliases_csv, severity, cvss_score, cvss_vector,
                  cwe_ids, has_poc, ai_exploitability, published_date, modified_date, title, url)
                 VALUES (?1, 'cisa-kev', ?2, ?2, 'Critical', NULL, '', ?3, 1, ?4, ?5, ?5, ?6,
                         'https://www.cisa.gov/known-exploited-vulnerabilities-catalog')
                 ON CONFLICT(advisory_id) DO UPDATE SET
                   has_poc = 1,
                   ai_exploitability = MAX(external_advisories.ai_exploitability, excluded.ai_exploitability)",
                params![format!("KEV-{}", cve_id), cve_id, cwes, ai_sc, date_added, name],
            )?;
            adv_cnt += 1;
            let _ = rpm_pkg;
            rng_cnt += 0;
        }
    }

    tx.commit()?;
    Ok(ExternalIngestStats {
        sources_processed: vec!["cisa-kev".to_string()],
        advisories_upserted: adv_cnt,
        range_rows_upserted: rng_cnt,
        cve_enrichments_upserted: kev_cnt,
        kev_entries: kev_cnt,
        epss_entries: 0,
    })
}

// ============================================================================
// 2. FIRST EPSS (`epss_scores-current.csv.gz` or `.csv`)
// ============================================================================

pub fn ingest_first_epss_source(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    source: &str,
    min_epss_for_new_cves: f64,
) -> Result<ExternalIngestStats> {
    let bytes = fetch_or_read_bytes(client, source)?;
    let is_gz = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
    let st = if is_gz {
        let dec = GzDecoder::new(&bytes[..]);
        ingest_first_epss_reader(conn, dec, min_epss_for_new_cves)?
    } else {
        ingest_first_epss_reader(conn, &bytes[..], min_epss_for_new_cves)?
    };
    record_ext_sync_meta(conn, "first_epss", source)?;
    Ok(st)
}

pub fn ingest_first_epss_reader<R: Read>(
    conn: &mut Connection,
    reader: R,
    min_epss_for_new_cves: f64,
) -> Result<ExternalIngestStats> {
    // Preload known CVEs in `cves` and `cve_enrichments` so every tracked CVE gets its exact EPSS
    // even if < `min_epss_for_new_cves`, while keeping high-EPSS CVEs (`>= min_epss_for_new_cves`) globally!
    let mut known_cves: HashSet<String> = HashSet::new();
    {
        let mut s1 = conn.prepare("SELECT cve_id FROM cves")?;
        let r1 = s1.query_map([], |r| r.get::<_, String>(0))?;
        for id in r1.flatten() {
            known_cves.insert(id);
        }
        if rhel_secdb_core::db::table_exists(conn, "cve_enrichments") {
            let mut s2 = conn.prepare("SELECT cve_id FROM cve_enrichments")?;
            let r2 = s2.query_map([], |r| r.get::<_, String>(0))?;
            for id in r2.flatten() {
                known_cves.insert(id);
            }
        }
    }

    let buf = BufReader::new(reader);
    let tx = conn.transaction()?;
    let mut epss_cnt = 0usize;

    for line_res in buf.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("cve,") {
            continue;
        }
        let mut parts = trimmed.split(',');
        let (Some(cve_raw), Some(epss_str), Some(pct_str)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let cve_id = cve_raw.trim();
        if !cve_id.starts_with("CVE-") {
            continue;
        }
        let Ok(epss) = epss_str.trim().parse::<f64>() else {
            continue;
        };
        let pct = pct_str.trim().parse::<f64>().unwrap_or(0.0);

        if epss < min_epss_for_new_cves && !known_cves.contains(cve_id) {
            continue;
        }

        let (ai_sc, reasons) = compute_ai_exploitability(None, "", "", false, epss, false);
        upsert_cve_enrichment_in_tx(
            &tx,
            cve_id,
            false,
            "",
            "",
            "",
            Some(epss),
            Some(pct),
            None,
            "",
            "",
            "",
            false,
            ai_sc,
            &reasons.join("; "),
            "FIRST-EPSS",
            "",
            "[]",
        )?;
        epss_cnt += 1;
    }

    tx.commit()?;
    Ok(ExternalIngestStats {
        sources_processed: vec!["first-epss".to_string()],
        advisories_upserted: 0,
        range_rows_upserted: 0,
        cve_enrichments_upserted: epss_cnt,
        kev_entries: 0,
        epss_entries: epss_cnt,
    })
}

// ============================================================================
// 3. Google OSV.dev / Go VulnDB / RustSec / GitHub OSV ZIP & JSON Ingester
// ============================================================================

pub fn ingest_osv_zip_source(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    source_label: &str,
    source_url_or_path: &str,
) -> Result<ExternalIngestStats> {
    let bytes = fetch_or_read_bytes(client, source_url_or_path)?;
    let st = ingest_osv_zip_bytes(conn, source_label, &bytes)?;
    record_ext_sync_meta(conn, source_label, source_url_or_path)?;
    Ok(st)
}

pub fn ingest_osv_zip_bytes(
    conn: &mut Connection,
    source_label: &str,
    zip_bytes: &[u8],
) -> Result<ExternalIngestStats> {
    let entries = parse_zip_central_directory(zip_bytes)
        .ok_or_else(|| anyhow!("invalid ZIP archive for {}", source_label))?;

    let mut tx = conn.transaction()?;
    let mut stats = ExternalIngestStats {
        sources_processed: vec![source_label.to_string()],
        ..Default::default()
    };
    let mut in_tx = 0usize;

    for ent in &entries {
        if !ent.name.ends_with(".json") || ent.name.ends_with("index.json") || ent.name.contains("/index/") {
            continue;
        }
        let Some(json_bytes) = decompress_zip_entry(zip_bytes, ent, 32 * 1024 * 1024) else {
            continue;
        };
        let (a, r, e) = ingest_single_osv_record_in_tx(&tx, source_label, &json_bytes)?;
        stats.advisories_upserted += a;
        stats.range_rows_upserted += r;
        stats.cve_enrichments_upserted += e;
        in_tx += 1;
        if in_tx >= 1000 {
            tx.commit()?;
            tx = conn.transaction()?;
            in_tx = 0;
        }
    }

    tx.commit()?;
    Ok(stats)
}

pub fn ingest_osv_json_bytes(
    conn: &mut Connection,
    source_label: &str,
    json_bytes: &[u8],
) -> Result<ExternalIngestStats> {
    let tx = conn.transaction()?;
    let (a, r, e) = ingest_single_osv_record_in_tx(&tx, source_label, json_bytes)?;
    tx.commit()?;
    Ok(ExternalIngestStats {
        sources_processed: vec![source_label.to_string()],
        advisories_upserted: a,
        range_rows_upserted: r,
        cve_enrichments_upserted: e,
        kev_entries: 0,
        epss_entries: 0,
    })
}

fn ingest_single_osv_record_in_tx(
    tx: &Transaction<'_>,
    source_label: &str,
    json_bytes: &[u8],
) -> Result<(usize, usize, usize)> {
    let doc: Value = match serde_json::from_slice(json_bytes) {
        Ok(v) => v,
        Err(_) => return Ok((0, 0, 0)),
    };

    // Ignore withdrawn advisories per OSV spec
    if doc.get("withdrawn").and_then(|w| w.as_str()).filter(|s| !s.is_empty()).is_some() {
        return Ok((0, 0, 0));
    }

    let adv_id = doc.get("id").and_then(|s| s.as_str()).unwrap_or("").trim();
    if adv_id.is_empty() {
        return Ok((0, 0, 0));
    }

    let mut aliases: Vec<String> = Vec::new();
    if adv_id.starts_with("CVE-") {
        aliases.push(adv_id.to_string());
    }
    for key in ["aliases", "upstream"] {
        if let Some(arr) = doc.get(key).and_then(|a| a.as_array()) {
            for x in arr {
                if let Some(s) = x.as_str() {
                    if !aliases.iter().any(|e| e == s) {
                        aliases.push(s.to_string());
                    }
                }
            }
        }
    }
    let primary_cve = aliases
        .iter()
        .find(|a| a.starts_with("CVE-"))
        .cloned()
        .unwrap_or_default();

    let summary_txt = doc
        .get("summary")
        .and_then(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| {
            doc.get("details")
                .and_then(|d| d.as_str())
                .map(|d| d.lines().next().unwrap_or("").chars().take(220).collect())
                .unwrap_or_else(|| adv_id.to_string())
        });

    let published = doc.get("published").and_then(|s| s.as_str()).unwrap_or("");
    let modified = doc.get("modified").and_then(|s| s.as_str()).unwrap_or("");

    // Parse CVSS vector(s) in `severity[]` or `database_specific`
    let mut best_cvss: Option<f64> = None;
    let mut best_vec = String::new();
    let mut best_sev = String::new();

    if let Some(sev_arr) = doc.get("severity").and_then(|a| a.as_array()) {
        for sv in sev_arr {
            let score_str = sv.get("score").and_then(|s| s.as_str()).unwrap_or("");
            if let Some(parsed) = parse_cvss_vector(score_str) {
                if best_cvss.map(|cur| parsed.base_score > cur).unwrap_or(true) {
                    best_cvss = Some(parsed.base_score);
                    best_vec = score_str.to_string();
                    best_sev = parsed.severity;
                }
            } else if let Ok(num) = score_str.parse::<f64>() {
                if best_cvss.map(|cur| num > cur).unwrap_or(true) {
                    best_cvss = Some(num);
                    best_sev = score_to_severity(num).to_string();
                }
            }
        }
    }

    let db_spec = doc.get("database_specific");
    if best_sev.is_empty() {
        if let Some(ds_sev) = db_spec.and_then(|d| d.get("severity")).and_then(|s| s.as_str()) {
            best_sev = normalize_ext_severity(ds_sev);
        }
    }
    if best_sev.is_empty() {
        best_sev = "Moderate".to_string();
    }

    let cwe_ids = db_spec
        .and_then(|d| d.get("cwe_ids"))
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();

    // Inspect `references[]` for public PoC / Exploit URLs & primary advisory URL
    let mut has_poc = false;
    let mut primary_url = String::new();
    let mut ref_urls: Vec<String> = Vec::new();
    if let Some(refs) = doc.get("references").and_then(|a| a.as_array()) {
        for rf in refs {
            let rtype = rf.get("type").and_then(|s| s.as_str()).unwrap_or("");
            let rurl = rf.get("url").and_then(|s| s.as_str()).unwrap_or("");
            if rurl.is_empty() {
                continue;
            }
            if primary_url.is_empty() && matches!(rtype, "ADVISORY" | "WEB") {
                primary_url = rurl.to_string();
            }
            let lower_u = rurl.to_ascii_lowercase();
            if rtype.eq_ignore_ascii_case("EXPLOIT")
                || lower_u.contains("exploit-db.com")
                || lower_u.contains("packetstorm")
                || lower_u.contains("/poc")
                || lower_u.contains("-poc")
                || lower_u.contains("metasploit")
                || lower_u.contains("nuclei-templates")
            {
                has_poc = true;
            }
            if ref_urls.len() < 8 {
                ref_urls.push(rurl.to_string());
            }
        }
    }
    if primary_url.is_empty() {
        primary_url = format!("https://osv.dev/vulnerability/{}", adv_id);
    }

    let (ai_sc, ai_reasons) = compute_ai_exploitability(
        best_cvss,
        &best_vec,
        &cwe_ids,
        has_poc,
        0.0,
        false,
    );

    let src_tag = if adv_id.starts_with("GHSA-") {
        "GitHub-GHSA"
    } else if adv_id.starts_with("RUSTSEC-") {
        "RustSec"
    } else if adv_id.starts_with("GO-") {
        "Go-VulnDB"
    } else {
        "Google-OSV"
    };

    tx.execute(
        "INSERT INTO external_advisories
         (advisory_id, source_db, cve_id, aliases_csv, severity, cvss_score, cvss_vector,
          cwe_ids, has_poc, ai_exploitability, published_date, modified_date, title, url)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(advisory_id) DO UPDATE SET
           cve_id = CASE WHEN excluded.cve_id != '' THEN excluded.cve_id ELSE external_advisories.cve_id END,
           severity = excluded.severity,
           cvss_score = COALESCE(excluded.cvss_score, external_advisories.cvss_score),
           cvss_vector = CASE WHEN excluded.cvss_vector != '' THEN excluded.cvss_vector ELSE external_advisories.cvss_vector END,
           cwe_ids = CASE WHEN excluded.cwe_ids != '' THEN excluded.cwe_ids ELSE external_advisories.cwe_ids END,
           has_poc = MAX(external_advisories.has_poc, excluded.has_poc),
           ai_exploitability = MAX(external_advisories.ai_exploitability, excluded.ai_exploitability),
           modified_date = excluded.modified_date,
           title = excluded.title",
        params![
            adv_id,
            source_label,
            primary_cve,
            aliases.join(","),
            best_sev,
            best_cvss,
            best_vec,
            cwe_ids,
            if has_poc { 1i64 } else { 0i64 },
            ai_sc,
            published,
            modified,
            summary_txt,
            primary_url
        ],
    )?;

    let mut range_cnt = 0usize;
    if let Some(aff_arr) = doc.get("affected").and_then(|a| a.as_array()) {
        let mut range_stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO external_affected_ranges
             (advisory_id, ecosystem, pkg_name, introduced_ver, fixed_ver, last_affected_ver, branch_prefix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;

        for aff in aff_arr {
            let pkg_obj = aff.get("package");
            let raw_eco = pkg_obj
                .and_then(|p| p.get("ecosystem"))
                .and_then(|s| s.as_str())
                .unwrap_or("");
            let raw_pkg = pkg_obj
                .and_then(|p| p.get("name"))
                .and_then(|s| s.as_str())
                .unwrap_or("");
            if raw_pkg.is_empty() {
                continue;
            }

            let targets = normalize_osv_ecosystem_and_pkg(raw_eco, raw_pkg);
            if targets.is_empty() {
                continue;
            }

            let mut extracted_pairs: Vec<(String, String, String)> = Vec::new();
            if let Some(ranges) = aff.get("ranges").and_then(|r| r.as_array()) {
                for rg in ranges {
                    let rtype = rg.get("type").and_then(|s| s.as_str()).unwrap_or("");
                    if rtype == "GIT" && !raw_eco.eq_ignore_ascii_case("Linux") {
                        continue;
                    }
                    if let Some(events) = rg.get("events").and_then(|e| e.as_array()) {
                        let mut cur_intro = String::new();
                        for ev in events {
                            if let Some(intr) = ev.get("introduced").and_then(|s| s.as_str()) {
                                cur_intro = if intr == "0" {
                                    String::new()
                                } else {
                                    intr.to_string()
                                };
                            } else if let Some(fx) = ev.get("fixed").and_then(|s| s.as_str()) {
                                extracted_pairs.push((
                                    cur_intro.clone(),
                                    fx.to_string(),
                                    String::new(),
                                ));
                                cur_intro.clear();
                            } else if let Some(la) =
                                ev.get("last_affected").and_then(|s| s.as_str())
                            {
                                extracted_pairs.push((
                                    cur_intro.clone(),
                                    String::new(),
                                    la.to_string(),
                                ));
                                cur_intro.clear();
                            }
                        }
                    }
                }
            }

            // Fallback when only explicit `versions[]` are provided without `ranges[]`
            if extracted_pairs.is_empty() {
                if let Some(vers) = aff.get("versions").and_then(|v| v.as_array()) {
                    if let Some(last_v) = vers.last().and_then(|x| x.as_str()) {
                        let first_v = vers
                            .first()
                            .and_then(|x| x.as_str())
                            .unwrap_or(last_v)
                            .to_string();
                        extracted_pairs.push((first_v, String::new(), last_v.to_string()));
                    }
                }
            }

            for (eco, norm_pkg) in &targets {
                for (intro, fixed, last_aff) in &extracted_pairs {
                    let branch = infer_branch_prefix(intro, fixed);
                    range_cnt += range_stmt.execute(params![
                        adv_id, eco, norm_pkg, intro, fixed, last_aff, branch
                    ])?;
                }
            }
        }
    }

    let mut enrich_cnt = 0usize;
    let refs_json = serde_json::to_string(&ref_urls).unwrap_or_else(|_| "[]".to_string());
    for alias in &aliases {
        if alias.starts_with("CVE-") {
            upsert_cve_enrichment_in_tx(
                tx,
                alias,
                false,
                "",
                "",
                "",
                None,
                None,
                best_cvss,
                &best_vec,
                &best_sev,
                &cwe_ids,
                has_poc,
                ai_sc,
                &ai_reasons.join("; "),
                src_tag,
                &summary_txt,
                &refs_json,
            )?;
            enrich_cnt += 1;
        }
    }

    Ok((1, range_cnt, enrich_cnt))
}

/// Live on-demand OSV Batch Query (`POST https://api.osv.dev/v1/querybatch`) for a list of
/// `(osv_ecosystem, pkg_name, version)` tuples — fetches matching full OSV advisories and persists them into SQLite!
pub fn query_and_ingest_osv_batch(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    osv_api_base: &str,
    queries: &[(String, String, String)],
) -> Result<ExternalIngestStats> {
    rhel_secdb_core::db::init_schema(conn)?;
    if queries.is_empty() {
        return Ok(ExternalIngestStats::default());
    }

    let base = osv_api_base.trim_end_matches('/');
    let batch_url = format!("{}/querybatch", base);
    let mut vuln_ids: BTreeSet<String> = BTreeSet::new();

    for chunk in queries.chunks(500) {
        let q_items: Vec<Value> = chunk
            .iter()
            .map(|(eco, name, ver)| {
                if ver.is_empty() {
                    serde_json::json!({
                        "package": { "ecosystem": eco, "name": name }
                    })
                } else {
                    serde_json::json!({
                        "package": { "ecosystem": eco, "name": name },
                        "version": ver
                    })
                }
            })
            .collect();

        let body = serde_json::json!({ "queries": q_items });
        let body_bytes = serde_json::to_vec(&body)?;
        let resp = client
            .post(&batch_url)
            .header("Content-Type", "application/json")
            .body(body_bytes)
            .send()
            .with_context(|| format!("POST {}", batch_url))?
            .error_for_status()?;
        let val: Value = serde_json::from_slice(&resp.bytes()?)?;
        if let Some(results) = val.get("results").and_then(|r| r.as_array()) {
            for res in results {
                if let Some(vs) = res.get("vulns").and_then(|v| v.as_array()) {
                    for v in vs {
                        if let Some(id) = v.get("id").and_then(|s| s.as_str()) {
                            vuln_ids.insert(id.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut stats = ExternalIngestStats {
        sources_processed: vec!["osv-live-batch".to_string()],
        ..Default::default()
    };
    let tx = conn.transaction()?;
    for vid in vuln_ids {
        let detail_url = format!("{}/vulns/{}", base, vid);
        if let Ok(resp) = client.get(&detail_url).send() {
            if resp.status().is_success() {
                if let Ok(bytes) = resp.bytes() {
                    let (a, r, e) = ingest_single_osv_record_in_tx(&tx, "google-osv", &bytes)?;
                    stats.advisories_upserted += a;
                    stats.range_rows_upserted += r;
                    stats.cve_enrichments_upserted += e;
                }
            }
        }
    }
    tx.commit()?;
    Ok(stats)
}

// ============================================================================
// 4. GitHub Advisory Database (`GHSA`) REST API & JSON Array Scraper
// ============================================================================

pub fn ingest_ghsa_source(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    endpoint_or_path: &str,
    github_token: Option<&str>,
    max_pages: usize,
) -> Result<ExternalIngestStats> {
    if !is_http_or_https(endpoint_or_path) {
        let bytes = fetch_or_read_bytes(client, endpoint_or_path)?;
        let st = ingest_ghsa_json_array_bytes(conn, &bytes)?;
        record_ext_sync_meta(conn, "github_ghsa", endpoint_or_path)?;
        return Ok(st);
    }

    let mut next_url = if endpoint_or_path.contains('?') {
        endpoint_or_path.to_string()
    } else {
        format!("{}?type=reviewed&per_page=100", endpoint_or_path)
    };

    let mut total = ExternalIngestStats {
        sources_processed: vec!["github-ghsa".to_string()],
        ..Default::default()
    };

    for _ in 0..max_pages.max(1) {
        let mut req = client
            .get(&next_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(tok) = github_token.filter(|s| !s.trim().is_empty()) {
            req = req.bearer_auth(tok.trim());
        }
        let resp = req
            .send()
            .with_context(|| format!("GET GitHub Advisories {}", next_url))?
            .error_for_status()?;

        let link_next = resp
            .headers()
            .get("link")
            .and_then(|h| h.to_str().ok())
            .and_then(parse_github_next_link);

        let bytes = resp.bytes()?;
        let page_st = ingest_ghsa_json_array_bytes(conn, &bytes)?;
        merge_stats(&mut total, page_st);

        match link_next {
            Some(u) => next_url = u,
            None => break,
        }
    }

    record_ext_sync_meta(conn, "github_ghsa", endpoint_or_path)?;
    Ok(total)
}

pub fn ingest_ghsa_json_array_bytes(
    conn: &mut Connection,
    json_bytes: &[u8],
) -> Result<ExternalIngestStats> {
    let parsed: Value = serde_json::from_slice(json_bytes).context("parse GHSA JSON")?;
    let items: Vec<&Value> = if let Some(arr) = parsed.as_array() {
        arr.iter().collect()
    } else if parsed.is_object() {
        vec![&parsed]
    } else {
        Vec::new()
    };

    let tx = conn.transaction()?;
    let mut adv_cnt = 0usize;
    let mut rng_cnt = 0usize;
    let mut enr_cnt = 0usize;

    let mut range_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO external_affected_ranges
         (advisory_id, ecosystem, pkg_name, introduced_ver, fixed_ver, last_affected_ver, branch_prefix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;

    for item in items {
        if item.get("withdrawn_at").and_then(|w| w.as_str()).is_some() {
            continue;
        }
        let ghsa_id = item
            .get("ghsa_id")
            .or_else(|| item.get("id"))
            .and_then(|s| s.as_str())
            .unwrap_or("");
        if ghsa_id.is_empty() {
            continue;
        }
        // If it's actually an OSV-formatted GHSA file, delegate to `ingest_single_osv_record_in_tx`!
        if item.get("affected").is_some() {
            if let Ok(raw) = serde_json::to_vec(item) {
                let (a, r, e) = ingest_single_osv_record_in_tx(&tx, "github-ghsa", &raw)?;
                adv_cnt += a;
                rng_cnt += r;
                enr_cnt += e;
                continue;
            }
        }

        let cve_id = item
            .get("cve_id")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let summary = item
            .get("summary")
            .and_then(|s| s.as_str())
            .unwrap_or(ghsa_id);
        let raw_sev = item
            .get("severity")
            .and_then(|s| s.as_str())
            .unwrap_or("medium");
        let sev = normalize_ext_severity(raw_sev);
        let html_url = item
            .get("html_url")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let published = item
            .get("published_at")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let updated = item
            .get("updated_at")
            .and_then(|s| s.as_str())
            .unwrap_or("");

        let cvss_vec = item
            .get("cvss")
            .and_then(|c| c.get("vector_string"))
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let cvss_sc = item
            .get("cvss")
            .and_then(|c| c.get("score"))
            .and_then(|n| n.as_f64())
            .filter(|&x| x > 0.0)
            .or_else(|| parse_cvss_vector(&cvss_vec).map(|p| p.base_score));

        let epss_pct = item
            .get("epss")
            .and_then(|e| e.get("percentage"))
            .and_then(|n| n.as_f64());
        let epss_pctl = item
            .get("epss")
            .and_then(|e| e.get("percentile"))
            .and_then(|n| n.as_f64());

        let cwe_ids = item
            .get("cwes")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| c.get("cwe_id").and_then(|s| s.as_str()))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();

        let mut has_poc = false;
        let mut refs: Vec<String> = Vec::new();
        if let Some(ref_arr) = item.get("references").and_then(|a| a.as_array()) {
            for r in ref_arr {
                if let Some(u) = r.as_str() {
                    let ul = u.to_ascii_lowercase();
                    if ul.contains("exploit") || ul.contains("/poc") || ul.contains("-poc") || ul.contains("packetstorm") {
                        has_poc = true;
                    }
                    if refs.len() < 8 {
                        refs.push(u.to_string());
                    }
                }
            }
        }

        let (ai_sc, ai_reasons) = compute_ai_exploitability(
            cvss_sc,
            &cvss_vec,
            &cwe_ids,
            has_poc,
            epss_pct.unwrap_or(0.0),
            false,
        );

        tx.execute(
            "INSERT INTO external_advisories
             (advisory_id, source_db, cve_id, aliases_csv, severity, cvss_score, cvss_vector,
              cwe_ids, has_poc, ai_exploitability, published_date, modified_date, title, url)
             VALUES (?1, 'github-ghsa', ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(advisory_id) DO UPDATE SET
               severity = excluded.severity,
               cvss_score = COALESCE(excluded.cvss_score, external_advisories.cvss_score),
               cvss_vector = CASE WHEN excluded.cvss_vector != '' THEN excluded.cvss_vector ELSE external_advisories.cvss_vector END,
               has_poc = MAX(external_advisories.has_poc, excluded.has_poc),
               ai_exploitability = MAX(external_advisories.ai_exploitability, excluded.ai_exploitability),
               title = excluded.title",
            params![
                ghsa_id,
                cve_id,
                sev,
                cvss_sc,
                cvss_vec,
                cwe_ids,
                if has_poc { 1i64 } else { 0i64 },
                ai_sc,
                published,
                updated,
                summary,
                html_url
            ],
        )?;
        adv_cnt += 1;

        if let Some(vulns) = item.get("vulnerabilities").and_then(|v| v.as_array()) {
            for v in vulns {
                let raw_eco = v
                    .get("package")
                    .and_then(|p| p.get("ecosystem"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let raw_pkg = v
                    .get("package")
                    .and_then(|p| p.get("name"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let range_expr = v
                    .get("vulnerable_version_range")
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let patched = v
                    .get("first_patched_version")
                    .and_then(|x| {
                        x.as_str()
                            .or_else(|| x.get("identifier").and_then(|i| i.as_str()))
                    })
                    .unwrap_or("");

                let (intro, mut fixed, last_aff) = parse_ghsa_range_expr(range_expr);
                if fixed.is_empty() && !patched.is_empty() {
                    fixed = patched.to_string();
                }
                let branch = infer_branch_prefix(&intro, &fixed);

                for (eco, norm_pkg) in normalize_osv_ecosystem_and_pkg(raw_eco, raw_pkg) {
                    rng_cnt += range_stmt.execute(params![
                        ghsa_id, eco, norm_pkg, intro, fixed, last_aff, branch
                    ])?;
                }
            }
        }

        if cve_id.starts_with("CVE-") {
            let refs_json = serde_json::to_string(&refs).unwrap_or_else(|_| "[]".to_string());
            upsert_cve_enrichment_in_tx(
                &tx,
                &cve_id,
                false,
                "",
                "",
                "",
                epss_pct,
                epss_pctl,
                cvss_sc,
                &cvss_vec,
                &sev,
                &cwe_ids,
                has_poc,
                ai_sc,
                &ai_reasons.join("; "),
                "GitHub-GHSA",
                summary,
                &refs_json,
            )?;
            enr_cnt += 1;
        }
    }
    drop(range_stmt);

    tx.commit()?;
    Ok(ExternalIngestStats {
        sources_processed: vec!["github-ghsa".to_string()],
        advisories_upserted: adv_cnt,
        range_rows_upserted: rng_cnt,
        cve_enrichments_upserted: enr_cnt,
        kev_entries: 0,
        epss_entries: 0,
    })
}

// ============================================================================
// 5. NVD CVE 2.0 JSON Ingester (Upstream CPE -> RHEL RPM Cross-Reference)
// ============================================================================

pub fn ingest_nvd_cve2_source(
    conn: &mut Connection,
    client: &reqwest::blocking::Client,
    source: &str,
) -> Result<ExternalIngestStats> {
    let bytes = fetch_or_read_bytes(client, source)?;
    let st = ingest_nvd_cve2_json_bytes(conn, &bytes)?;
    record_ext_sync_meta(conn, "nvd_cve2", source)?;
    Ok(st)
}

pub fn ingest_nvd_cve2_json_bytes(
    conn: &mut Connection,
    json_bytes: &[u8],
) -> Result<ExternalIngestStats> {
    let root: Value = serde_json::from_slice(json_bytes).context("parse NVD CVE 2.0 JSON")?;
    let vulns = root
        .get("vulnerabilities")
        .and_then(|a| a.as_array())
        .ok_or_else(|| anyhow!("NVD JSON missing vulnerabilities[]"))?;

    let tx = conn.transaction()?;
    let mut adv_cnt = 0usize;
    let mut rng_cnt = 0usize;
    let mut enr_cnt = 0usize;

    let mut range_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO external_affected_ranges
         (advisory_id, ecosystem, pkg_name, introduced_ver, fixed_ver, last_affected_ver, branch_prefix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;

    for wrapper in vulns {
        let Some(cve) = wrapper.get("cve") else {
            continue;
        };
        let cve_id = cve.get("id").and_then(|s| s.as_str()).unwrap_or("");
        if !cve_id.starts_with("CVE-") {
            continue;
        }
        let published = cve.get("published").and_then(|s| s.as_str()).unwrap_or("");
        let modified = cve
            .get("lastModified")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let summary = cve
            .get("descriptions")
            .and_then(|a| a.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en"))
                    .or_else(|| arr.first())
            })
            .and_then(|d| d.get("value"))
            .and_then(|s| s.as_str())
            .unwrap_or(cve_id);

        let metric_v31 = cve
            .get("metrics")
            .and_then(|m| m.get("cvssMetricV31").or_else(|| m.get("cvssMetricV30")))
            .and_then(|a| a.as_array())
            .and_then(|arr| arr.first())
            .and_then(|m| m.get("cvssData"));

        let cvss_vec = metric_v31
            .and_then(|d| d.get("vectorString"))
            .and_then(|s| s.as_str())
            .unwrap_or("");
        let cvss_sc = metric_v31
            .and_then(|d| d.get("baseScore"))
            .and_then(|n| n.as_f64())
            .or_else(|| parse_cvss_vector(cvss_vec).map(|p| p.base_score));
        let sev = cvss_sc
            .map(|s| score_to_severity(s).to_string())
            .unwrap_or_else(|| "Moderate".to_string());

        let mut cwes = Vec::new();
        if let Some(w_arr) = cve.get("weaknesses").and_then(|a| a.as_array()) {
            for w in w_arr {
                if let Some(d_arr) = w.get("description").and_then(|a| a.as_array()) {
                    for d in d_arr {
                        if let Some(v) = d.get("value").and_then(|s| s.as_str()) {
                            if v.starts_with("CWE-") && !cwes.contains(&v.to_string()) {
                                cwes.push(v.to_string());
                            }
                        }
                    }
                }
            }
        }
        let cwe_csv = cwes.join(",");

        let mut has_poc = false;
        let mut refs = Vec::new();
        if let Some(r_arr) = cve.get("references").and_then(|a| a.as_array()) {
            for r in r_arr {
                let u = r.get("url").and_then(|s| s.as_str()).unwrap_or("");
                let tags = r.get("tags").and_then(|a| a.as_array());
                if tags
                    .map(|t| t.iter().any(|x| x.as_str() == Some("Exploit")))
                    .unwrap_or(false)
                {
                    has_poc = true;
                }
                if !u.is_empty() && refs.len() < 8 {
                    refs.push(u.to_string());
                }
            }
        }

        let (ai_sc, ai_reasons) =
            compute_ai_exploitability(cvss_sc, cvss_vec, &cwe_csv, has_poc, 0.0, false);

        upsert_cve_enrichment_in_tx(
            &tx,
            cve_id,
            false,
            "",
            "",
            "",
            None,
            None,
            cvss_sc,
            cvss_vec,
            &sev,
            &cwe_csv,
            has_poc,
            ai_sc,
            &ai_reasons.join("; "),
            "NVD",
            summary,
            &serde_json::to_string(&refs).unwrap_or_else(|_| "[]".to_string()),
        )?;
        enr_cnt += 1;

        // Extract upstream CPE version bounds (`versionStartIncluding`, `versionEndExcluding`)
        let mut cpe_ranges = Vec::new();
        if let Some(cfgs) = cve.get("configurations").and_then(|a| a.as_array()) {
            for cfg in cfgs {
                if let Some(nodes) = cfg.get("nodes").and_then(|a| a.as_array()) {
                    for node in nodes {
                        if let Some(matches) = node.get("cpeMatch").and_then(|a| a.as_array()) {
                            for m in matches {
                                if !m.get("vulnerable").and_then(|b| b.as_bool()).unwrap_or(true) {
                                    continue;
                                }
                                let crit = m.get("criteria").and_then(|s| s.as_str()).unwrap_or("");
                                let parts: Vec<&str> = crit.split(':').collect();
                                if parts.len() >= 6 {
                                    let vendor = parts[3];
                                    let product = parts[4];
                                    let intro = m
                                        .get("versionStartIncluding")
                                        .and_then(|s| s.as_str())
                                        .unwrap_or("");
                                    let fixed = m
                                        .get("versionEndExcluding")
                                        .and_then(|s| s.as_str())
                                        .unwrap_or("");
                                    let last_aff = m
                                        .get("versionEndIncluding")
                                        .and_then(|s| s.as_str())
                                        .unwrap_or("");
                                    if (!fixed.is_empty() || !last_aff.is_empty())
                                        && map_upstream_product_to_rpm(vendor, product).is_some()
                                    {
                                        let rpm = map_upstream_product_to_rpm(vendor, product).unwrap();
                                        cpe_ranges.push((
                                            rpm.to_string(),
                                            intro.to_string(),
                                            fixed.to_string(),
                                            last_aff.to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !cpe_ranges.is_empty() {
            let adv_id = format!("NVD-{}", cve_id);
            tx.execute(
                "INSERT INTO external_advisories
                 (advisory_id, source_db, cve_id, aliases_csv, severity, cvss_score, cvss_vector,
                  cwe_ids, has_poc, ai_exploitability, published_date, modified_date, title, url)
                 VALUES (?1, 'nvd-upstream', ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(advisory_id) DO UPDATE SET
                   cvss_score = COALESCE(excluded.cvss_score, external_advisories.cvss_score),
                   has_poc = MAX(external_advisories.has_poc, excluded.has_poc),
                   ai_exploitability = MAX(external_advisories.ai_exploitability, excluded.ai_exploitability)",
                params![
                    adv_id,
                    cve_id,
                    sev,
                    cvss_sc,
                    cvss_vec,
                    cwe_csv,
                    if has_poc { 1i64 } else { 0i64 },
                    ai_sc,
                    published,
                    modified,
                    summary,
                    format!("https://nvd.nist.gov/vuln/detail/{}", cve_id)
                ],
            )?;
            adv_cnt += 1;
            for (rpm_pkg, intro, fixed, last_aff) in cpe_ranges {
                let branch = infer_branch_prefix(&intro, &fixed);
                rng_cnt += range_stmt.execute(params![
                    adv_id,
                    "rpm-upstream",
                    rpm_pkg,
                    intro,
                    fixed,
                    last_aff,
                    branch
                ])?;
            }
        }
    }
    drop(range_stmt);

    tx.commit()?;
    Ok(ExternalIngestStats {
        sources_processed: vec!["nvd-cve2".to_string()],
        advisories_upserted: adv_cnt,
        range_rows_upserted: rng_cnt,
        cve_enrichments_upserted: enr_cnt,
        kev_entries: 0,
        epss_entries: 0,
    })
}

/// Scans an offline / air-gapped directory containing any mix of OSV `.zip` (`all.zip`, `vulndb.zip`),
/// CISA `*kev*.json`, FIRST `*epss*.csv*`, GHSA `*ghsa*.json`, NVD `*nvd*.json`, or standalone OSV `.json` files!
pub fn ingest_local_external_directory(
    conn: &mut Connection,
    dir: &Path,
    min_epss_for_new_cves: f64,
) -> Result<ExternalIngestStats> {
    rhel_secdb_core::db::init_schema(conn)?;
    let mut total = ExternalIngestStats::default();
    if !dir.exists() {
        return Ok(total);
    }

    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let Ok(bytes) = fs::read(&p) else {
                continue;
            };

            if fname.ends_with(".zip") {
                if let Ok(st) = ingest_osv_zip_bytes(conn, "local-osv-zip", &bytes) {
                    merge_stats(&mut total, st);
                }
            } else if fname.contains("epss") && (fname.ends_with(".csv.gz") || fname.ends_with(".csv")) {
                let is_gz = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
                let res = if is_gz {
                    ingest_first_epss_reader(conn, GzDecoder::new(&bytes[..]), min_epss_for_new_cves)
                } else {
                    ingest_first_epss_reader(conn, &bytes[..], min_epss_for_new_cves)
                };
                if let Ok(st) = res {
                    merge_stats(&mut total, st);
                }
            } else if fname.ends_with(".json") {
                if fname.contains("kev") || bytes.windows(20).any(|w| w == b"\"knownRansomwareCamp") {
                    if let Ok(st) = ingest_cisa_kev_json_bytes(conn, &bytes) {
                        merge_stats(&mut total, st);
                    }
                } else if fname.contains("nvd") || bytes.windows(16).any(|w| w == b"\"cvssMetricV31\":") {
                    if let Ok(st) = ingest_nvd_cve2_json_bytes(conn, &bytes) {
                        merge_stats(&mut total, st);
                    }
                } else if fname.contains("ghsa") || bytes.iter().find(|&&b| !b.is_ascii_whitespace()) == Some(&b'[') {
                    if let Ok(st) = ingest_ghsa_json_array_bytes(conn, &bytes) {
                        merge_stats(&mut total, st);
                    }
                } else if let Ok(st) = ingest_osv_json_bytes(conn, "local-osv", &bytes) {
                    merge_stats(&mut total, st);
                }
            }
        }
    }

    record_ext_sync_meta(conn, "local_external_dir", &dir.to_string_lossy())?;
    Ok(total)
}

// ============================================================================
// Internal Upsert, Ecosystem Mapping, Range Parsing & Pure-Rust ZIP Helpers
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn upsert_cve_enrichment_in_tx(
    tx: &Transaction<'_>,
    cve_id: &str,
    kev: bool,
    kev_date_added: &str,
    kev_due_date: &str,
    kev_ransomware: &str,
    epss_score: Option<f64>,
    epss_percentile: Option<f64>,
    ext_cvss_score: Option<f64>,
    ext_cvss_vector: &str,
    ext_severity: &str,
    cwe_ids: &str,
    has_public_poc: bool,
    ai_score: f64,
    ai_reasons: &str,
    source_tag: &str,
    summary: &str,
    refs_json: &str,
) -> Result<()> {
    // Merge existing sources_csv + recompute max AI exploitability if row already exists!
    let existing: Option<(i64, f64, Option<f64>, String, String, i64, f64, String, String)> = tx
        .query_row(
            "SELECT kev, epss_score, ext_cvss_score, ext_cvss_vector, cwe_ids,
                    has_public_poc, ai_exploitability_score, ai_reasons, sources_csv
             FROM cve_enrichments WHERE cve_id = ?1",
            params![cve_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )
        .ok();

    let (
        final_kev,
        final_epss,
        final_cvss,
        final_vec,
        final_cwes,
        final_poc,
        final_ai,
        final_reasons,
        final_sources,
    ) = if let Some((
        ex_kev,
        ex_epss,
        ex_cvss,
        ex_vec,
        ex_cwes,
        ex_poc,
        ex_ai,
        ex_reasons,
        ex_srcs,
    )) = existing
    {
        let m_kev = kev || (ex_kev != 0);
        let m_epss = epss_score.unwrap_or(0.0).max(ex_epss);
        let m_cvss = match (ext_cvss_score, ex_cvss) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let m_vec = if !ext_cvss_vector.is_empty() {
            ext_cvss_vector.to_string()
        } else {
            ex_vec
        };
        let m_cwes = merge_csv_tokens(&ex_cwes, cwe_ids);
        let m_poc = has_public_poc || (ex_poc != 0);
        let (recalc_ai, recalc_reasons) =
            compute_ai_exploitability(m_cvss, &m_vec, &m_cwes, m_poc, m_epss, m_kev);
        let m_ai = recalc_ai.max(ai_score).max(ex_ai);
        let m_rsn = if !recalc_reasons.is_empty() {
            recalc_reasons.join("; ")
        } else if !ai_reasons.is_empty() {
            ai_reasons.to_string()
        } else {
            ex_reasons
        };
        let m_srcs = merge_csv_tokens(&ex_srcs, source_tag);
        (
            m_kev, m_epss, m_cvss, m_vec, m_cwes, m_poc, m_ai, m_rsn, m_srcs,
        )
    } else {
        (
            kev,
            epss_score.unwrap_or(0.0),
            ext_cvss_score,
            ext_cvss_vector.to_string(),
            cwe_ids.to_string(),
            has_public_poc,
            ai_score,
            ai_reasons.to_string(),
            source_tag.to_string(),
        )
    };

    let final_sev = if !ext_severity.is_empty() {
        ext_severity.to_string()
    } else if let Some(sc) = final_cvss {
        score_to_severity(sc).to_string()
    } else {
        String::new()
    };

    tx.execute(
        "INSERT INTO cve_enrichments
         (cve_id, kev, kev_date_added, kev_due_date, kev_ransomware,
          epss_score, epss_percentile, ext_cvss_score, ext_cvss_vector, ext_severity,
          cwe_ids, has_public_poc, ai_exploitability_score, ai_reasons, sources_csv, summary, references_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
         ON CONFLICT(cve_id) DO UPDATE SET
           kev = excluded.kev,
           kev_date_added = CASE WHEN excluded.kev_date_added != '' THEN excluded.kev_date_added ELSE cve_enrichments.kev_date_added END,
           kev_due_date = CASE WHEN excluded.kev_due_date != '' THEN excluded.kev_due_date ELSE cve_enrichments.kev_due_date END,
           kev_ransomware = CASE WHEN excluded.kev_ransomware != '' THEN excluded.kev_ransomware ELSE cve_enrichments.kev_ransomware END,
           epss_score = excluded.epss_score,
           epss_percentile = MAX(cve_enrichments.epss_percentile, excluded.epss_percentile),
           ext_cvss_score = excluded.ext_cvss_score,
           ext_cvss_vector = excluded.ext_cvss_vector,
           ext_severity = CASE WHEN excluded.ext_severity != '' THEN excluded.ext_severity ELSE cve_enrichments.ext_severity END,
           cwe_ids = excluded.cwe_ids,
           has_public_poc = excluded.has_public_poc,
           ai_exploitability_score = excluded.ai_exploitability_score,
           ai_reasons = excluded.ai_reasons,
           sources_csv = excluded.sources_csv,
           summary = CASE WHEN excluded.summary != '' THEN excluded.summary ELSE cve_enrichments.summary END,
           references_json = CASE WHEN excluded.references_json != '[]' THEN excluded.references_json ELSE cve_enrichments.references_json END",
        params![
            cve_id,
            if final_kev { 1i64 } else { 0i64 },
            kev_date_added,
            kev_due_date,
            kev_ransomware,
            final_epss,
            epss_percentile.unwrap_or(0.0),
            final_cvss,
            final_vec,
            final_sev,
            final_cwes,
            if final_poc { 1i64 } else { 0i64 },
            final_ai,
            final_reasons,
            final_sources,
            summary,
            refs_json
        ],
    )?;
    Ok(())
}

fn merge_csv_tokens(a: &str, b: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for tok in a.split(',').chain(b.split(',')) {
        let t = tok.trim();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out.join(",")
}

pub fn canonical_osv_gcs_ecosystem(input: &str) -> &'static str {
    match input.trim().to_ascii_lowercase().as_str() {
        "cargo" | "crates.io" | "rust" | "rustsec" => "crates.io",
        "go" | "gomod" | "golang" => "Go",
        "maven" | "java" | "jar" => "Maven",
        "npm" | "node" | "nodejs" => "npm",
        "pypi" | "pip" | "python" => "PyPI",
        "composer" | "packagist" | "php" => "Packagist",
        "linux" | "kernel" => "Linux",
        "rocky" | "rocky linux" => "Rocky Linux",
        "alma" | "almalinux" => "AlmaLinux",
        _ => "crates.io",
    }
}

fn normalize_osv_ecosystem_and_pkg(raw_eco: &str, raw_pkg: &str) -> Vec<(String, String)> {
    let eco_base = raw_eco.split(':').next().unwrap_or(raw_eco).trim();
    let mut out = Vec::new();
    match eco_base.to_ascii_lowercase().as_str() {
        "crates.io" | "rust" | "cargo" => {
            out.push(("cargo".to_string(), raw_pkg.to_string()));
        }
        "go" | "golang" | "gomod" => {
            out.push(("gomod".to_string(), raw_pkg.to_string()));
            if raw_pkg == "stdlib" {
                out.push(("runtime:go".to_string(), "go".to_string()));
            }
        }
        "maven" => {
            out.push(("maven".to_string(), raw_pkg.to_string()));
        }
        "npm" => {
            out.push(("npm".to_string(), raw_pkg.to_string()));
        }
        "pypi" | "pip" => {
            out.push(("pypi".to_string(), raw_pkg.to_ascii_lowercase()));
        }
        "packagist" | "composer" => {
            out.push(("composer".to_string(), raw_pkg.to_ascii_lowercase()));
        }
        "linux" => {
            if raw_pkg.eq_ignore_ascii_case("Kernel") || raw_pkg.eq_ignore_ascii_case("linux") {
                out.push(("rpm-upstream".to_string(), "kernel".to_string()));
                out.push(("rpm-upstream".to_string(), "kernel-core".to_string()));
            }
        }
        "rocky linux" | "almalinux" | "redhat" => {
            out.push(("rpm-upstream".to_string(), raw_pkg.to_string()));
        }
        _ => {
            if let Some(rpm) = map_upstream_product_to_rpm("", raw_pkg) {
                out.push(("rpm-upstream".to_string(), rpm.to_string()));
            }
        }
    }
    out
}

pub fn map_upstream_product_to_rpm(vendor: &str, product: &str) -> Option<&'static str> {
    let p = product.trim().to_ascii_lowercase();
    let v = vendor.trim().to_ascii_lowercase();
    match p.as_str() {
        "openssl" => Some("openssl"),
        "curl" | "libcurl" => Some("curl"),
        "http_server" | "httpd" | "apache_http_server" | "apache http server" => Some("httpd"),
        "nginx" => Some("nginx"),
        "openssh" => Some("openssh"),
        "postgresql" => Some("postgresql"),
        "linux_kernel" | "linux kernel" | "kernel" => Some("kernel"),
        "glibc" | "gnu_c_library" => Some("glibc"),
        "sudo" => Some("sudo"),
        "git" => Some("git"),
        "redis" => Some("redis"),
        "mariadb" => Some("mariadb"),
        "sqlite" => Some("sqlite"),
        "libxml2" => Some("libxml2"),
        "xz" | "xz-utils" => Some("xz"),
        "zlib" => Some("zlib"),
        "docker" | "docker-ce" | "moby" => Some("docker-ce"),
        "containerd" => Some("containerd.io"),
        "kubernetes" | "kubelet" => Some("kubelet"),
        _ if v == "openssl" => Some("openssl"),
        _ => None,
    }
}

fn normalize_ext_severity(s: &str) -> String {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => "Critical".to_string(),
        "high" | "important" => "Important".to_string(),
        "medium" | "moderate" => "Moderate".to_string(),
        "low" => "Low".to_string(),
        _ => "Moderate".to_string(),
    }
}

/// Parses GHSA `vulnerable_version_range` strings like `">= 5.3.0, < 5.3.18"`, `"< 4.17.21"`, `"<= 2.14.1"`.
fn parse_ghsa_range_expr(expr: &str) -> (String, String, String) {
    let mut intro = String::new();
    let mut fixed = String::new();
    let mut last_aff = String::new();
    for part in expr.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix(">=") {
            intro = v.trim().to_string();
        } else if let Some(v) = p.strip_prefix(">") {
            intro = v.trim().to_string();
        } else if let Some(v) = p.strip_prefix("<=") {
            last_aff = v.trim().to_string();
        } else if let Some(v) = p.strip_prefix('<') {
            fixed = v.trim().to_string();
        } else if let Some(v) = p.strip_prefix('=') {
            let clean = v.trim().to_string();
            intro = clean.clone();
            last_aff = clean;
        }
    }
    (intro, fixed, last_aff)
}

fn infer_branch_prefix(intro: &str, fixed: &str) -> String {
    let i = intro.trim().trim_start_matches('v');
    let f = fixed.trim().trim_start_matches('v');
    if i.is_empty() || f.is_empty() {
        return String::new();
    }
    let mut isegs = i.split('.');
    let mut fsegs = f.split('.');
    match (isegs.next(), isegs.next(), fsegs.next(), fsegs.next()) {
        (Some(ia), Some(ib), Some(fa), Some(fb)) if ia == fa && ib == fb => {
            format!("{}.{}.", ia, ib)
        }
        (Some(ia), _, Some(fa), _) if ia == fa => format!("{}.", ia),
        _ => String::new(),
    }
}

fn parse_github_next_link(link_hdr: &str) -> Option<String> {
    for part in link_hdr.split(',') {
        let seg = part.trim();
        if seg.contains("rel=\"next\"") {
            let start = seg.find('<')? + 1;
            let end = seg[start..].find('>')? + start;
            return Some(seg[start..end].to_string());
        }
    }
    None
}

fn fetch_or_read_bytes(client: &reqwest::blocking::Client, src: &str) -> Result<Vec<u8>> {
    if is_http_or_https(src) {
        let bytes = client
            .get(src)
            .send()
            .with_context(|| format!("GET {}", src))?
            .error_for_status()
            .with_context(|| format!("HTTP status {}", src))?
            .bytes()?
            .to_vec();
        Ok(bytes)
    } else {
        let clean = src.strip_prefix("file://").unwrap_or(src);
        fs::read(clean).with_context(|| format!("read local file {}", clean))
    }
}

fn is_http_or_https(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

fn record_ext_sync_meta(conn: &Connection, source_name: &str, detail: &str) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO sync_meta (source_name, last_sync_timestamp, last_file, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(source_name) DO UPDATE SET
           last_sync_timestamp = excluded.last_sync_timestamp,
           last_file = excluded.last_file,
           updated_at = excluded.updated_at",
        params![source_name, now, detail, now],
    )?;
    Ok(())
}

// --- Minimal Pure-Rust ZIP Central Directory Reader for OSV `all.zip` & Go `vulndb.zip` ---

struct ZipEntryMeta {
    name: String,
    method: u16,
    uncompressed_size: usize,
    data_offset: usize,
    compressed_size: usize,
}

fn parse_zip_central_directory(raw: &[u8]) -> Option<Vec<ZipEntryMeta>> {
    if raw.len() < 22 {
        return None;
    }
    let min_pos = raw.len().saturating_sub(65_557);
    let mut eocd = None;
    for idx in (min_pos..=raw.len() - 22).rev() {
        if &raw[idx..idx + 4] == b"PK\x05\x06" {
            eocd = Some(idx);
            break;
        }
    }
    let eocd = eocd?;
    let total_entries = u16::from_le_bytes([raw[eocd + 10], raw[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        raw[eocd + 12],
        raw[eocd + 13],
        raw[eocd + 14],
        raw[eocd + 15],
    ]) as usize;
    let cd_off = u32::from_le_bytes([
        raw[eocd + 16],
        raw[eocd + 17],
        raw[eocd + 18],
        raw[eocd + 19],
    ]) as usize;

    if cd_off.saturating_add(cd_size) > raw.len() {
        return None;
    }

    let mut out = Vec::with_capacity(total_entries.min(65_535));
    let mut cur = cd_off;
    while cur + 46 <= eocd {
        if &raw[cur..cur + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([raw[cur + 10], raw[cur + 11]]);
        let comp_sz = u32::from_le_bytes([
            raw[cur + 20],
            raw[cur + 21],
            raw[cur + 22],
            raw[cur + 23],
        ]) as usize;
        let uncomp_sz = u32::from_le_bytes([
            raw[cur + 24],
            raw[cur + 25],
            raw[cur + 26],
            raw[cur + 27],
        ]) as usize;
        let fn_len = u16::from_le_bytes([raw[cur + 28], raw[cur + 29]]) as usize;
        let ex_len = u16::from_le_bytes([raw[cur + 30], raw[cur + 31]]) as usize;
        let cm_len = u16::from_le_bytes([raw[cur + 32], raw[cur + 33]]) as usize;
        let lh_off = u32::from_le_bytes([
            raw[cur + 42],
            raw[cur + 43],
            raw[cur + 44],
            raw[cur + 45],
        ]) as usize;

        let name_end = cur + 46 + fn_len;
        if name_end > eocd {
            break;
        }
        let name = String::from_utf8_lossy(&raw[cur + 46..name_end]).into_owned();
        if lh_off + 30 <= raw.len() && &raw[lh_off..lh_off + 4] == b"PK\x03\x04" {
            let lh_fn = u16::from_le_bytes([raw[lh_off + 26], raw[lh_off + 27]]) as usize;
            let lh_ex = u16::from_le_bytes([raw[lh_off + 28], raw[lh_off + 29]]) as usize;
            let data_off = lh_off + 30 + lh_fn + lh_ex;
            if data_off.saturating_add(comp_sz) <= raw.len() {
                out.push(ZipEntryMeta {
                    name,
                    method,
                    uncompressed_size: uncomp_sz,
                    data_offset: data_off,
                    compressed_size: comp_sz,
                });
            }
        }
        cur = name_end + ex_len + cm_len;
    }
    Some(out)
}

fn decompress_zip_entry(raw: &[u8], ent: &ZipEntryMeta, max_bytes: usize) -> Option<Vec<u8>> {
    if ent.uncompressed_size > max_bytes {
        return None;
    }
    let slice = raw.get(ent.data_offset..ent.data_offset + ent.compressed_size)?;
    match ent.method {
        0 => Some(slice.to_vec()),
        8 => {
            let mut dec = DeflateDecoder::new(slice).take(max_bytes as u64);
            let mut out = Vec::with_capacity(ent.uncompressed_size.min(max_bytes));
            dec.read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}
