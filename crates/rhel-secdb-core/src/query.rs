//! Vulnerability matching (`check_cve`) and reverse dependency Blast Radius traversal (`blast_radius`).

use crate::rpmver::{label_compare, parse_nevra};
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection};
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Verdict {
    Vulnerable,
    Fixed,
    NotAffected,
    UnderInvestigation,
    Unknown,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::Vulnerable => write!(f, "VULNERABLE"),
            Verdict::Fixed => write!(f, "FIXED"),
            Verdict::NotAffected => write!(f, "NOT_AFFECTED"),
            Verdict::UnderInvestigation => write!(f, "UNDER_INVESTIGATION"),
            Verdict::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CveCheckResult {
    pub cve_id: String,
    pub severity: String,
    pub cvss_v3_score: Option<f64>,
    pub pkg_name: String,
    pub installed_nevra: String,
    pub cpe: String,
    pub module_stream: String,
    pub verdict: Verdict,
    pub fixed_nevra: String,
    pub rhsa_id: String,
}

pub fn check_package_cve(
    conn: &Connection,
    installed_nevra_str: &str,
    cve_id: Option<&str>,
    cpe_filter: Option<&str>,
    module_stream: Option<&str>,
) -> Result<Vec<CveCheckResult>> {
    let installed = parse_nevra(installed_nevra_str)
        .ok_or_else(|| anyhow!("invalid NEVRA string: {installed_nevra_str}"))?;

    let mut sql = String::from(
        "SELECT v.cve_id, c.severity, c.cvss_v3_score, v.cpe, v.pkg_name,
                v.module_stream, v.status, v.fixed_nevra, v.rhsa_id
         FROM vuln_status v
         JOIN cves c ON c.cve_id = v.cve_id
         WHERE v.pkg_name = ?1",
    );
    let mut param_values: Vec<String> = vec![installed.name.clone()];

    if let Some(cid) = cve_id {
        param_values.push(cid.to_string());
        sql.push_str(&format!(" AND v.cve_id = ?{}", param_values.len()));
    }
    if let Some(cpe) = cpe_filter {
        param_values.push(cpe.to_string());
        sql.push_str(&format!(" AND v.cpe = ?{}", param_values.len()));
    }
    if let Some(ms) = module_stream {
        param_values.push(ms.to_string());
        sql.push_str(&format!(
            " AND (v.module_stream = '' OR v.module_stream = ?{})",
            param_values.len()
        ));
    }

    let mut stmt = conn.prepare(&sql)?;
    let params_ref: Vec<&dyn rusqlite::ToSql> = param_values
        .iter()
        .map(|s| s as &dyn rusqlite::ToSql)
        .collect();

    #[derive(Debug)]
    struct RawRow {
        cve_id: String,
        severity: String,
        cvss: Option<f64>,
        cpe: String,
        module_stream: String,
        status: String,
        fixed_nevra: String,
        rhsa_id: String,
    }

    let rows = stmt.query_map(params_ref.as_slice(), |r| {
        Ok(RawRow {
            cve_id: r.get(0)?,
            severity: r.get(1)?,
            cvss: r.get(2)?,
            cpe: r.get(3)?,
            module_stream: r.get(5)?,
            status: r.get(6)?,
            fixed_nevra: r.get(7)?,
            rhsa_id: r.get(8)?,
        })
    })?;

    let mut grouped: HashMap<(String, String, String), Vec<RawRow>> = HashMap::new();
    for r in rows {
        let row = r?;
        grouped
            .entry((
                row.cve_id.clone(),
                row.cpe.clone(),
                row.module_stream.clone(),
            ))
            .or_default()
            .push(row);
    }

    let mut results = Vec::new();
    for ((cid, cpe, ms), group) in grouped {
        let severity = group[0].severity.clone();
        let cvss = group[0].cvss;

        let fixed_records: Vec<&RawRow> = group
            .iter()
            .filter(|r| r.status == "fixed" && !r.fixed_nevra.is_empty())
            .collect();

        let (verdict, best_fixed, best_rhsa) = if !fixed_records.is_empty() {
            let arch_matched: Vec<&&RawRow> = fixed_records
                .iter()
                .filter(|r| {
                    parse_nevra(&r.fixed_nevra)
                        .map(|f| {
                            f.arch.is_empty()
                                || installed.arch.is_empty()
                                || f.arch == installed.arch
                                || f.arch == "noarch"
                        })
                        .unwrap_or(true)
                })
                .collect();

            let candidates = if arch_matched.is_empty() {
                fixed_records.iter().collect::<Vec<_>>()
            } else {
                arch_matched
            };

            let mut is_fixed = false;
            let mut chosen_fixed = String::new();
            let mut chosen_rhsa = String::new();

            for rec in candidates {
                if let Some(fnevra) = parse_nevra(&rec.fixed_nevra) {
                    let ord = label_compare(
                        (&installed.epoch, &installed.version, &installed.release),
                        (&fnevra.epoch, &fnevra.version, &fnevra.release),
                    );
                    if chosen_fixed.is_empty() {
                        chosen_fixed = rec.fixed_nevra.clone();
                        chosen_rhsa = rec.rhsa_id.clone();
                    }
                    if ord != Ordering::Less {
                        is_fixed = true;
                        chosen_fixed = rec.fixed_nevra.clone();
                        chosen_rhsa = rec.rhsa_id.clone();
                        break;
                    }
                }
            }

            if is_fixed {
                (Verdict::Fixed, chosen_fixed, chosen_rhsa)
            } else {
                (Verdict::Vulnerable, chosen_fixed, chosen_rhsa)
            }
        } else if group.iter().any(|r| r.status == "known_affected") {
            (Verdict::Vulnerable, String::new(), String::new())
        } else if group.iter().any(|r| r.status == "under_investigation") {
            (Verdict::UnderInvestigation, String::new(), String::new())
        } else if group.iter().any(|r| r.status == "known_not_affected") {
            (Verdict::NotAffected, String::new(), String::new())
        } else {
            (Verdict::Unknown, String::new(), String::new())
        };

        results.push(CveCheckResult {
            cve_id: cid,
            severity,
            cvss_v3_score: cvss,
            pkg_name: installed.name.clone(),
            installed_nevra: installed.canonical(),
            cpe,
            module_stream: ms,
            verdict,
            fixed_nevra: best_fixed,
            rhsa_id: best_rhsa,
        });
    }

    // Deduplicate generic parent CPEs (e.g. `cpe:/o:redhat:enterprise_linux:9` with no `::repo` suffix)
    // when a more specific sub-CPE (e.g. `cpe:/o:redhat:enterprise_linux:9::baseos`) already provides
    // a concrete `fixed_nevra` for the same (cve_id, module_stream).
    let fixed_parents: HashSet<(String, String, String)> = results
        .iter()
        .filter(|r| !r.fixed_nevra.is_empty() && r.cpe.contains("::"))
        .filter_map(|r| {
            r.cpe
                .split_once("::")
                .map(|(parent, _)| (r.cve_id.clone(), r.module_stream.clone(), parent.to_string()))
        })
        .collect();

    results.retain(|r| {
        if r.fixed_nevra.is_empty() && !r.cpe.contains("::") {
            !fixed_parents.contains(&(r.cve_id.clone(), r.module_stream.clone(), r.cpe.clone()))
        } else {
            true
        }
    });

    results.sort_by(|a, b| a.cve_id.cmp(&b.cve_id).then(a.cpe.cmp(&b.cpe)));
    Ok(results)
}

#[derive(Debug, Clone, Serialize)]
pub struct BlastNode {
    pub pkg_id: i64,
    pub nevra: String,
    pub name: String,
    pub depth: usize,
    pub via_cap_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlastRadiusResult {
    pub root_pkg_ids: Vec<i64>,
    pub root_packages: Vec<String>,
    pub total_impacted: usize,
    pub max_depth_reached: usize,
    pub elapsed_ms: f64,
    pub impacted: Vec<BlastNode>,
}

pub fn blast_radius_by_pkg_ids(
    conn: &Connection,
    seed_pkg_ids: &[i64],
    max_depth: Option<usize>,
) -> Result<BlastRadiusResult> {
    let started = Instant::now();
    if seed_pkg_ids.is_empty() {
        return Ok(BlastRadiusResult {
            root_pkg_ids: Vec::new(),
            root_packages: Vec::new(),
            total_impacted: 0,
            max_depth_reached: 0,
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            impacted: Vec::new(),
        });
    }

    let mut rev_stmt = conn.prepare_cached(
        "SELECT d.src_pkg_id, p.nevra, p.name, d.via_cap_name
         FROM pkg_dependencies d
         JOIN packages p ON p.pkg_id = d.src_pkg_id
         WHERE d.dst_pkg_id = ?1",
    )?;

    let mut root_stmt = conn.prepare_cached("SELECT nevra FROM packages WHERE pkg_id = ?1")?;
    let mut root_packages = Vec::new();
    for &id in seed_pkg_ids {
        if let Ok(nevra) = root_stmt.query_row(params![id], |r| r.get::<_, String>(0)) {
            root_packages.push(nevra);
        }
    }

    let mut visited: HashSet<i64> = HashSet::new();
    let mut queue: VecDeque<(i64, usize)> = VecDeque::new();
    for &id in seed_pkg_ids {
        if visited.insert(id) {
            queue.push_back((id, 0));
        }
    }

    let mut impacted: Vec<BlastNode> = Vec::new();
    let mut max_depth_reached = 0usize;

    while let Some((curr_id, depth)) = queue.pop_front() {
        if let Some(limit) = max_depth {
            if depth >= limit {
                continue;
            }
        }
        let next_depth = depth + 1;
        let rows = rev_stmt.query_map(params![curr_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;

        for row in rows {
            let (src_id, nevra, name, via_cap) = row?;
            if visited.insert(src_id) {
                if next_depth > max_depth_reached {
                    max_depth_reached = next_depth;
                }
                impacted.push(BlastNode {
                    pkg_id: src_id,
                    nevra,
                    name,
                    depth: next_depth,
                    via_cap_name: via_cap,
                });
                queue.push_back((src_id, next_depth));
            }
        }
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok(BlastRadiusResult {
        root_pkg_ids: seed_pkg_ids.to_vec(),
        root_packages,
        total_impacted: impacted.len(),
        max_depth_reached,
        elapsed_ms,
        impacted,
    })
}

pub fn find_pkg_ids_by_name_or_nevra(conn: &Connection, query: &str) -> Result<Vec<i64>> {
    let mut stmt = conn.prepare(
        "SELECT pkg_id FROM packages WHERE nevra = ?1 OR name = ?1 ORDER BY pkg_id",
    )?;
    let rows = stmt.query_map(params![query], |r| r.get::<_, i64>(0))?;
    let mut ids = Vec::new();
    for r in rows {
        ids.push(r?);
    }
    Ok(ids)
}

pub fn find_pkg_ids_by_cve(conn: &Connection, cve_id: &str) -> Result<Vec<i64>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT p.pkg_id
         FROM packages p
         JOIN vuln_status v ON v.pkg_name = p.name
         WHERE v.cve_id = ?1
           AND v.status IN ('fixed', 'known_affected')
         ORDER BY p.pkg_id",
    )?;
    let rows = stmt.query_map(params![cve_id], |r| r.get::<_, i64>(0))?;
    let mut ids = Vec::new();
    for r in rows {
        ids.push(r?);
    }
    Ok(ids)
}

// ============================================================================
// Layer 4: Multi-Source CVE Enrichments, External Ecosystem Advisories &
// Conservative RHEL Vendor Verdict Cross-Verification (`audit_rhel_disputes`)
// ============================================================================

#[derive(Debug, Clone, Default, Serialize)]
pub struct CveEnrichmentRecord {
    pub cve_id: String,
    pub kev: bool,
    pub kev_date_added: String,
    pub kev_due_date: String,
    pub kev_ransomware: String,
    pub epss_score: f64,
    pub epss_percentile: f64,
    pub ext_cvss_score: Option<f64>,
    pub ext_cvss_vector: String,
    pub ext_severity: String,
    pub cwe_ids: String,
    pub has_public_poc: bool,
    pub ai_exploitability_score: f64,
    pub ai_reasons: String,
    pub sources_csv: String,
    pub summary: String,
    pub references_json: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalAdvisoryRow {
    pub advisory_id: String,
    pub source_db: String,
    pub cve_id: String,
    pub aliases_csv: String,
    pub ecosystem: String,
    pub pkg_name: String,
    pub introduced_ver: String,
    pub fixed_ver: String,
    pub last_affected_ver: String,
    pub branch_prefix: String,
    pub severity: String,
    pub cvss_score: Option<f64>,
    pub cvss_vector: String,
    pub cwe_ids: String,
    pub has_poc: bool,
    pub ai_exploitability: f64,
    pub kev: bool,
    pub kev_date_added: String,
    pub epss_score: f64,
    pub sources_csv: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VendorDisputeRecord {
    pub cve_id: String,
    pub pkg_name: String,
    pub cpe: String,
    pub dispute_kind: String, // "rhel_wont_fix_exploitable" | "rhel_not_affected_disputed" | "rhel_severity_downrated" | "rhel_under_investigation_active"
    pub rhel_disposition: String,
    pub rhel_severity: String,
    pub rhel_cvss: Option<f64>,
    pub rhel_statement: String,
    pub ext_severity: String,
    pub ext_cvss: Option<f64>,
    pub ext_cvss_vector: String,
    pub kev: bool,
    pub epss_score: f64,
    pub has_public_poc: bool,
    pub ai_exploitability_score: f64,
    pub ai_reasons: String,
    pub external_sources: String,
    pub upstream_fixed_ver: String,
    pub summary: String,
}

pub fn lookup_cve_enrichment(
    conn: &Connection,
    cve_id: &str,
) -> Result<Option<CveEnrichmentRecord>> {
    if !crate::db::table_exists(conn, "cve_enrichments") {
        return Ok(None);
    }
    let mut stmt = conn.prepare_cached(
        "SELECT cve_id, kev, kev_date_added, kev_due_date, kev_ransomware,
                epss_score, epss_percentile, ext_cvss_score, ext_cvss_vector,
                ext_severity, cwe_ids, has_public_poc, ai_exploitability_score,
                ai_reasons, sources_csv, summary, references_json
         FROM cve_enrichments
         WHERE cve_id = ?1",
    )?;
    let mut rows = stmt.query(params![cve_id])?;
    if let Some(r) = rows.next()? {
        Ok(Some(CveEnrichmentRecord {
            cve_id: r.get(0)?,
            kev: r.get::<_, i64>(1)? != 0,
            kev_date_added: r.get(2)?,
            kev_due_date: r.get(3)?,
            kev_ransomware: r.get(4)?,
            epss_score: r.get(5)?,
            epss_percentile: r.get(6)?,
            ext_cvss_score: r.get(7)?,
            ext_cvss_vector: r.get(8)?,
            ext_severity: r.get(9)?,
            cwe_ids: r.get(10)?,
            has_public_poc: r.get::<_, i64>(11)? != 0,
            ai_exploitability_score: r.get(12)?,
            ai_reasons: r.get(13)?,
            sources_csv: r.get(14)?,
            summary: r.get(15)?,
            references_json: r.get(16)?,
        }))
    } else {
        Ok(None)
    }
}

pub fn query_external_advisories_for_pkg(
    conn: &Connection,
    ecosystem: &str,
    pkg_name: &str,
) -> Result<Vec<ExternalAdvisoryRow>> {
    if !crate::db::table_exists(conn, "external_affected_ranges") {
        return Ok(Vec::new());
    }
    let eco_lower = ecosystem.to_ascii_lowercase();
    let pkg_lower = pkg_name.to_ascii_lowercase();

    // Also allow matching bare Maven artifactId (e.g. `spring-beans` against `org.springframework:spring-beans`)
    let alt_pkg = pkg_lower
        .split_once(':')
        .map(|(_, a)| a.to_string())
        .unwrap_or_else(|| pkg_lower.clone());

    let mut stmt = conn.prepare_cached(
        "SELECT a.advisory_id, a.source_db, a.cve_id, a.aliases_csv,
                r.ecosystem, r.pkg_name, r.introduced_ver, r.fixed_ver,
                r.last_affected_ver, r.branch_prefix,
                a.severity, a.cvss_score, a.cvss_vector, a.cwe_ids,
                a.has_poc, a.ai_exploitability, a.title, a.url,
                COALESCE(e.kev, 0), COALESCE(e.kev_date_added, ''),
                COALESCE(e.epss_score, 0.0), COALESCE(e.sources_csv, a.source_db),
                COALESCE(e.ai_exploitability_score, a.ai_exploitability)
         FROM external_affected_ranges r
         JOIN external_advisories a ON a.advisory_id = r.advisory_id
         LEFT JOIN cve_enrichments e ON e.cve_id = a.cve_id AND a.cve_id != ''
         WHERE r.ecosystem = ?1
           AND (LOWER(r.pkg_name) = ?2 OR LOWER(r.pkg_name) = ?3)",
    )?;

    let rows = stmt.query_map(params![eco_lower, pkg_lower, alt_pkg], |r| {
        Ok(ExternalAdvisoryRow {
            advisory_id: r.get(0)?,
            source_db: r.get(1)?,
            cve_id: r.get(2)?,
            aliases_csv: r.get(3)?,
            ecosystem: r.get(4)?,
            pkg_name: r.get(5)?,
            introduced_ver: r.get(6)?,
            fixed_ver: r.get(7)?,
            last_affected_ver: r.get(8)?,
            branch_prefix: r.get(9)?,
            severity: r.get(10)?,
            cvss_score: r.get(11)?,
            cvss_vector: r.get(12)?,
            cwe_ids: r.get(13)?,
            has_poc: r.get::<_, i64>(14)? != 0,
            ai_exploitability: r.get::<_, f64>(22)?.max(r.get::<_, f64>(15)?),
            title: r.get(16)?,
            url: r.get(17)?,
            kev: r.get::<_, i64>(18)? != 0,
            kev_date_added: r.get(19)?,
            epss_score: r.get(20)?,
            sources_csv: r.get(21)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Cross-verifies Red Hat's conservative dispositions (`wont_fix`, `fix_deferred`,
/// `out_of_support_scope`, `known_not_affected`, `under_investigation`, or downrated `Low`/`Moderate`
/// severity) against external intelligence (`cve_enrichments` & `external_advisories`).
pub fn audit_rhel_disputes(
    conn: &Connection,
    pkg_filter: Option<&str>,
    min_ai_score: f64,
    limit: usize,
) -> Result<Vec<VendorDisputeRecord>> {
    if !crate::db::table_exists(conn, "cve_enrichments") {
        return Ok(Vec::new());
    }

    let mut out: Vec<VendorDisputeRecord> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    // 1. Check `rhel_vendor_stances` (`wont_fix`, `fix_deferred`, `out_of_support_scope`, `known_not_affected`, `under_investigation`, or severity downrating)
    if crate::db::table_exists(conn, "rhel_vendor_stances") {
        let mut sql = String::from(
            "SELECT s.cve_id, s.pkg_name, s.cpe, s.disposition, s.rh_severity,
                    s.rh_cvss_score, s.statement,
                    e.ext_severity, e.ext_cvss_score, e.ext_cvss_vector,
                    e.kev, e.epss_score, e.has_public_poc,
                    e.ai_exploitability_score, e.ai_reasons, e.sources_csv, e.summary,
                    COALESCE((
                        SELECT r.fixed_ver
                        FROM external_advisories a
                        JOIN external_affected_ranges r ON r.advisory_id = a.advisory_id
                        WHERE a.cve_id = s.cve_id
                          AND LOWER(r.pkg_name) = LOWER(s.pkg_name)
                          AND r.fixed_ver != ''
                        LIMIT 1
                    ), '')
             FROM rhel_vendor_stances s
             JOIN cve_enrichments e ON e.cve_id = s.cve_id
             WHERE (
                 e.kev = 1
                 OR e.ai_exploitability_score >= ?1
                 OR e.epss_score >= 0.10
                 OR COALESCE(e.ext_cvss_score, 0.0) >= 7.5
             )",
        );
        if pkg_filter.is_some() {
            sql.push_str(" AND s.pkg_name = ?2");
        }
        sql.push_str(" ORDER BY e.kev DESC, e.ai_exploitability_score DESC, e.epss_score DESC");

        let mut stmt = conn.prepare(&sql)?;
        let iter_fn = |r: &rusqlite::Row<'_>| -> rusqlite::Result<VendorDisputeRecord> {
            let cve_id: String = r.get(0)?;
            let pkg_name: String = r.get(1)?;
            let cpe: String = r.get(2)?;
            let disp: String = r.get(3)?;
            let rh_sev: String = r.get(4)?;
            let rh_cvss: Option<f64> = r.get(5)?;
            let stmt_txt: String = r.get(6)?;
            let ext_sev: String = r.get(7)?;
            let ext_cvss: Option<f64> = r.get(8)?;
            let ext_vec: String = r.get(9)?;
            let kev = r.get::<_, i64>(10)? != 0;
            let epss: f64 = r.get(11)?;
            let poc = r.get::<_, i64>(12)? != 0;
            let ai_sc: f64 = r.get(13)?;
            let ai_rsn: String = r.get(14)?;
            let srcs: String = r.get(15)?;
            let sum: String = r.get(16)?;
            let up_fix: String = r.get(17)?;

            let kind = classify_dispute_kind(&disp, &rh_sev, rh_cvss, ext_cvss);
            Ok(VendorDisputeRecord {
                cve_id,
                pkg_name,
                cpe,
                dispute_kind: kind,
                rhel_disposition: disp,
                rhel_severity: rh_sev,
                rhel_cvss: rh_cvss,
                rhel_statement: stmt_txt,
                ext_severity: ext_sev,
                ext_cvss,
                ext_cvss_vector: ext_vec,
                kev,
                epss_score: epss,
                has_public_poc: poc,
                ai_exploitability_score: ai_sc,
                ai_reasons: ai_rsn,
                external_sources: srcs,
                upstream_fixed_ver: up_fix,
                summary: sum,
            })
        };

        let rows = if let Some(pf) = pkg_filter {
            stmt.query_map(params![min_ai_score, pf], iter_fn)?
        } else {
            stmt.query_map(params![min_ai_score], iter_fn)?
        };

        for row in rows {
            let rec = row?;
            if !rec.dispute_kind.is_empty() && seen.insert((rec.cve_id.clone(), rec.pkg_name.clone())) {
                out.push(rec);
                if out.len() >= limit {
                    return Ok(out);
                }
            }
        }
    }

    // 2. Fallback scan over `vuln_status` (`known_not_affected` / `under_investigation`) or severity downrating in `cves`
    let mut sql2 = String::from(
        "SELECT v.cve_id, v.pkg_name, v.cpe, v.status, c.severity, c.cvss_v3_score,
                e.ext_severity, e.ext_cvss_score, e.ext_cvss_vector,
                e.kev, e.epss_score, e.has_public_poc,
                e.ai_exploitability_score, e.ai_reasons, e.sources_csv, e.summary
         FROM vuln_status v
         JOIN cves c ON c.cve_id = v.cve_id
         JOIN cve_enrichments e ON e.cve_id = v.cve_id
         WHERE (
             v.status IN ('known_not_affected', 'under_investigation')
             OR (LOWER(c.severity) IN ('low', 'moderate') AND COALESCE(e.ext_cvss_score, 0.0) >= 8.0)
         )
         AND (
             e.kev = 1
             OR e.ai_exploitability_score >= ?1
             OR e.epss_score >= 0.10
         )",
    );
    if pkg_filter.is_some() {
        sql2.push_str(" AND v.pkg_name = ?2");
    }
    sql2.push_str(" ORDER BY e.kev DESC, e.ai_exploitability_score DESC");

    let mut stmt2 = conn.prepare(&sql2)?;
    let map2 = |r: &rusqlite::Row<'_>| -> rusqlite::Result<VendorDisputeRecord> {
        let disp: String = r.get(3)?;
        let rh_sev: String = r.get(4)?;
        let rh_cvss: Option<f64> = r.get(5)?;
        let ext_cvss: Option<f64> = r.get(7)?;
        let kind = classify_dispute_kind(&disp, &rh_sev, rh_cvss, ext_cvss);
        Ok(VendorDisputeRecord {
            cve_id: r.get(0)?,
            pkg_name: r.get(1)?,
            cpe: r.get(2)?,
            dispute_kind: kind,
            rhel_disposition: disp,
            rhel_severity: rh_sev,
            rhel_cvss: rh_cvss,
            rhel_statement: String::new(),
            ext_severity: r.get(6)?,
            ext_cvss,
            ext_cvss_vector: r.get(8)?,
            kev: r.get::<_, i64>(9)? != 0,
            epss_score: r.get(10)?,
            has_public_poc: r.get::<_, i64>(11)? != 0,
            ai_exploitability_score: r.get(12)?,
            ai_reasons: r.get(13)?,
            external_sources: r.get(14)?,
            upstream_fixed_ver: String::new(),
            summary: r.get(15)?,
        })
    };

    let rows2 = if let Some(pf) = pkg_filter {
        stmt2.query_map(params![min_ai_score, pf], map2)?
    } else {
        stmt2.query_map(params![min_ai_score], map2)?
    };

    for row in rows2 {
        let rec = row?;
        if !rec.dispute_kind.is_empty() && seen.insert((rec.cve_id.clone(), rec.pkg_name.clone())) {
            out.push(rec);
            if out.len() >= limit {
                return Ok(out);
            }
        }
    }

    // 3. Untracked upstream RPM CVEs (`external_affected_ranges.ecosystem = 'rpm-upstream'` absent from `cves`)
    if crate::db::table_exists(conn, "external_affected_ranges") && out.len() < limit {
        let mut sql3 = String::from(
            "SELECT a.cve_id, r.pkg_name, a.severity, a.cvss_score, a.cvss_vector,
                    a.has_poc, a.ai_exploitability, a.source_db, a.title, r.fixed_ver,
                    COALESCE(e.kev, 0), COALESCE(e.epss_score, 0.0),
                    COALESCE(e.ai_exploitability_score, a.ai_exploitability),
                    COALESCE(e.ai_reasons, ''), COALESCE(e.sources_csv, a.source_db)
             FROM external_affected_ranges r
             JOIN external_advisories a ON a.advisory_id = r.advisory_id
             LEFT JOIN cve_enrichments e ON e.cve_id = a.cve_id AND a.cve_id != ''
             WHERE r.ecosystem = 'rpm-upstream'
               AND a.cve_id != ''
               AND NOT EXISTS (SELECT 1 FROM cves c WHERE c.cve_id = a.cve_id)
               AND (
                   COALESCE(e.kev, 0) = 1
                   OR COALESCE(e.ai_exploitability_score, a.ai_exploitability) >= ?1
                   OR COALESCE(e.epss_score, 0.0) >= 0.10
                   OR COALESCE(a.cvss_score, 0.0) >= 7.5
               )",
        );
        if pkg_filter.is_some() {
            sql3.push_str(" AND r.pkg_name = ?2");
        }
        sql3.push_str(" ORDER BY COALESCE(e.kev, 0) DESC, COALESCE(e.ai_exploitability_score, a.ai_exploitability) DESC");

        let mut stmt3 = conn.prepare(&sql3)?;
        let map3 = |r: &rusqlite::Row<'_>| -> rusqlite::Result<VendorDisputeRecord> {
            Ok(VendorDisputeRecord {
                cve_id: r.get(0)?,
                pkg_name: r.get(1)?,
                cpe: String::new(),
                dispute_kind: "rhel_untracked_upstream".to_string(),
                rhel_disposition: "untracked".to_string(),
                rhel_severity: String::new(),
                rhel_cvss: None,
                rhel_statement: "Red Hat CSAF/VEX 미등재 업스트림 CVE".to_string(),
                ext_severity: r.get(2)?,
                ext_cvss: r.get(3)?,
                ext_cvss_vector: r.get(4)?,
                kev: r.get::<_, i64>(10)? != 0,
                epss_score: r.get(11)?,
                has_public_poc: r.get::<_, i64>(5)? != 0,
                ai_exploitability_score: r.get::<_, f64>(12)?.max(r.get::<_, f64>(6)?),
                ai_reasons: r.get(13)?,
                external_sources: r.get(14)?,
                upstream_fixed_ver: r.get(9)?,
                summary: r.get(8)?,
            })
        };

        let rows3 = if let Some(pf) = pkg_filter {
            stmt3.query_map(params![min_ai_score, pf], map3)?
        } else {
            stmt3.query_map(params![min_ai_score], map3)?
        };

        for row in rows3 {
            let rec = row?;
            if seen.insert((rec.cve_id.clone(), rec.pkg_name.clone())) {
                out.push(rec);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(out)
}

fn classify_dispute_kind(
    disp: &str,
    rh_sev: &str,
    rh_cvss: Option<f64>,
    ext_cvss: Option<f64>,
) -> String {
    match disp {
        "wont_fix" | "no_fix_planned" | "fix_deferred" | "out_of_support_scope" => {
            "rhel_wont_fix_exploitable".to_string()
        }
        "known_not_affected" => "rhel_not_affected_disputed".to_string(),
        "under_investigation" => "rhel_under_investigation_active".to_string(),
        _ => {
            let rh_low = matches!(rh_sev.to_ascii_lowercase().as_str(), "low" | "moderate" | "");
            let gap = ext_cvss.unwrap_or(0.0) - rh_cvss.unwrap_or(4.0);
            if rh_low && ext_cvss.unwrap_or(0.0) >= 7.5 && gap >= 1.8 {
                "rhel_severity_downrated".to_string()
            } else {
                String::new()
            }
        }
    }
}
