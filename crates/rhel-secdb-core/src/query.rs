//! Vulnerability matching (`check_cve`) and reverse dependency Blast Radius traversal (`blast_radius`).

use crate::rpmver::{binary_rpm, label_compare};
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

/// Matches a CPE against a RHEL major marker such as `:enterprise_linux:9`,
/// also accepting Red Hat EUS/E4S/AUS/TUS minor streams (`:rhel_eus:9.2`, etc.)
/// for the same major version so backported EUS advisories are never dropped.
pub fn cpe_matches_os_major(cpe: &str, cpe_major_marker: &str) -> bool {
    if cpe.is_empty() || cpe_major_marker.is_empty() {
        return true;
    }
    if let Some(major) = cpe_major_marker.strip_prefix(":enterprise_linux:") {
        if !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit()) {
            let matches_prefix = |prefix: &str| {
                if let Some(idx) = cpe.find(prefix) {
                    let rest = &cpe[idx + prefix.len()..];
                    rest.is_empty()
                        || rest.starts_with(':')
                        || rest.starts_with('.')
                        || rest.starts_with('/')
                } else {
                    false
                }
            };
            return matches_prefix(&format!(":enterprise_linux:{major}"))
                || matches_prefix(&format!(":rhel_eus:{major}"))
                || matches_prefix(&format!(":rhel_e4s:{major}"))
                || matches_prefix(&format!(":rhel_aus:{major}"))
                || matches_prefix(&format!(":rhel_tus:{major}"));
        }
    }
    cpe.contains(cpe_major_marker)
}

/// Evaluates all CVEs for an installed binary RPM across legacy `vuln_status` and
/// active CSAF revisions, scoping CSAF checks by `cpe_major_marker` and module stream.
pub fn check_package_cve_for_scan(
    conn: &Connection,
    installed_nevra_str: &str,
    cpe_major_marker: Option<&str>,
    pkg_module_stream: Option<&str>,
) -> Result<Vec<CveCheckResult>> {
    let installed = binary_rpm(installed_nevra_str)
        .ok_or_else(|| anyhow!("invalid NEVRA string: {installed_nevra_str}"))?;
    let marker = cpe_major_marker.map(str::trim).filter(|s| !s.is_empty());

    let mut result = legacy_rows(conn, &installed, None, None, None)?;
    if let Some(m) = marker {
        result.retain(|r| cpe_matches_os_major(&r.cpe, m));
    }
    if !crate::db::has_source_schema(conn)? {
        return Ok(result);
    }

    let is_modular_pkg = installed.release.contains(".module");
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT r.vulnerability,p.cpe,p.module_stream
        FROM latest_revision r JOIN csaf_product p ON p.revision=r.id
        WHERE r.source='CSAF' AND r.withdrawn=0 AND p.package=?1 AND (p.arch IS NULL OR p.arch=?2)
        ORDER BY r.vulnerability,p.cpe,p.module_stream",
    )?;
    let mut rows = stmt.query(params![installed.name, installed.arch])?;
    let mut csaf_results = Vec::new();
    let mut metric_cache: HashMap<String, (String, Option<f64>)> = HashMap::new();
    while let Some(row) = rows.next()? {
        anyhow::ensure!(
            result.len() + csaf_results.len() < crate::evidence::MAX_ROWS,
            "too many package results"
        );
        let cid: String = row.get(0)?;
        let cpe: String = row.get(1)?;
        let stream: String = row.get(2)?;
        if let Some(m) = marker {
            if !cpe_matches_os_major(&cpe, m) {
                continue;
            }
        }
        match pkg_module_stream {
            Some(ms) if stream != ms => continue,
            None if !is_modular_pkg && !stream.is_empty() => continue,
            _ => {}
        }
        let assessment = crate::vendor::assess_current(conn, &installed, &cid, &cpe, &stream)?;
        let fixed = assessment.compared_fix.as_deref();
        let erratum = assessment
            .evidence
            .iter()
            .filter(|e| fixed.is_some() && e.product.fixed_nevra.as_deref() == fixed)
            .find_map(|e| e.product.erratum.clone().filter(|s| !s.is_empty()))
            .or_else(|| {
                assessment
                    .evidence
                    .iter()
                    .find_map(|e| e.product.erratum.clone().filter(|s| !s.is_empty()))
            })
            .unwrap_or_default();
        let (severity, cvss_v3_score) = if let Some(cached) = metric_cache.get(&cid) {
            cached.clone()
        } else {
            let m = vendor_metrics(conn, &cid)?;
            metric_cache.insert(cid.clone(), m.clone());
            m
        };
        csaf_results.push(CveCheckResult {
            cve_id: cid,
            pkg_name: installed.name.clone(),
            installed_nevra: installed.canonical(),
            cpe,
            module_stream: stream,
            verdict: assessment.verdict,
            fixed_nevra: assessment.compared_fix.unwrap_or_default(),
            rhsa_id: erratum,
            severity,
            cvss_v3_score,
        });
    }

    let concrete_repo_stems: HashSet<(String, String, String)> = csaf_results
        .iter()
        .filter(|r| {
            r.cpe.contains("::")
                && (!r.fixed_nevra.is_empty()
                    || r.verdict == Verdict::Fixed
                    || r.verdict == Verdict::NotAffected)
        })
        .map(|r| {
            (
                r.cve_id.clone(),
                r.module_stream.clone(),
                cpe_product_stem(&r.cpe).to_string(),
            )
        })
        .collect();
    csaf_results.retain(|r| {
        if r.fixed_nevra.is_empty() && !r.cpe.contains("::") {
            !concrete_repo_stems.contains(&(
                r.cve_id.clone(),
                r.module_stream.clone(),
                cpe_product_stem(&r.cpe).to_string(),
            ))
        } else {
            true
        }
    });

    result.extend(csaf_results);
    result.sort_by(|a, b| {
        (&a.cve_id, &a.cpe, &a.module_stream).cmp(&(&b.cve_id, &b.cpe, &b.module_stream))
    });
    Ok(result)
}

/// Legacy VEX lookups support discovery. Current publisher revisions require
/// exact product context before exposing a verdict through this compatibility API.
pub fn check_package_cve(
    conn: &Connection,
    installed_nevra_str: &str,
    cve_id: Option<&str>,
    cpe_filter: Option<&str>,
    module_stream: Option<&str>,
) -> Result<Vec<CveCheckResult>> {
    let key = cve_id.map(crate::evidence::vulnerability_key);
    let cve_id = key.as_deref();
    let installed = binary_rpm(installed_nevra_str)
        .ok_or_else(|| anyhow!("invalid NEVRA string: {installed_nevra_str}"))?;

    let mut result = legacy_rows(conn, &installed, cve_id, cpe_filter, module_stream)?;
    if !crate::db::has_source_schema(conn)? {
        return Ok(result);
    }

    let mut stmt = conn.prepare(
        "SELECT DISTINCT r.vulnerability,p.cpe,p.module_stream
        FROM latest_revision r JOIN csaf_product p ON p.revision=r.id
        WHERE r.source='CSAF' AND r.withdrawn=0 AND p.package=?1 AND (p.arch IS NULL OR p.arch=?2)
        AND (?3 IS NULL OR r.vulnerability=?3) AND (?4 IS NULL OR p.cpe=?4)
        AND (?5 IS NULL OR p.module_stream=?5)
        ORDER BY r.vulnerability,p.cpe,p.module_stream",
    )?;
    let mut rows = stmt.query(params![
        installed.name,
        installed.arch,
        cve_id,
        cpe_filter,
        module_stream
    ])?;
    while let Some(row) = rows.next()? {
        anyhow::ensure!(
            result.len() < crate::evidence::MAX_ROWS,
            "too many package results"
        );
        let cid: String = row.get(0)?;
        let cpe: String = row.get(1)?;
        let stream: String = row.get(2)?;
        let assessment = if cpe_filter.is_some() && module_stream.is_some() {
            crate::vendor::assess_current(conn, &installed, &cid, &cpe, &stream)?
        } else {
            crate::vendor::Assessment {
                verdict: Verdict::Unknown,
                available_fix: None,
                compared_fix: None,
                evidence: Vec::new(),
            }
        };
        let fixed = assessment.compared_fix.as_deref();
        let erratum = assessment
            .evidence
            .iter()
            .filter(|e| fixed.is_some() && e.product.fixed_nevra.as_deref() == fixed)
            .find_map(|e| e.product.erratum.clone().filter(|s| !s.is_empty()))
            .unwrap_or_default();
        let (severity, cvss_v3_score) = vendor_metrics(conn, &cid)?;
        result.push(CveCheckResult {
            cve_id: cid,
            pkg_name: installed.name.clone(),
            installed_nevra: installed.canonical(),
            cpe,
            module_stream: stream,
            verdict: assessment.verdict,
            fixed_nevra: assessment.compared_fix.unwrap_or_default(),
            rhsa_id: erratum,
            severity,
            cvss_v3_score,
        });
    }
    result.sort_by(|a, b| {
        (&a.cve_id, &a.cpe, &a.module_stream).cmp(&(&b.cve_id, &b.cpe, &b.module_stream))
    });
    Ok(result)
}

fn vendor_metrics(conn: &Connection, cve: &str) -> Result<(String, Option<f64>)> {
    let (severity,value,vector,legacy): (String,Option<String>,Option<String>,Option<f64>) =
        conn.query_row("WITH metrics AS (
            SELECT m.*,r.modified_us,r.advisory FROM current_revision r
            JOIN source_metric m ON m.revision=r.id
            WHERE r.source='CSAF' AND r.withdrawn=0 AND r.vulnerability=?1
        ), score AS (
            SELECT value,vector FROM metrics WHERE (instr(lower(kind),'cvss')>0 OR vector GLOB 'CVSS:*')
            AND (version IN ('3.0','3.1') OR vector GLOB 'CVSS:3.[01]/*')
            ORDER BY modified_us DESC,advisory,value,vector LIMIT 1
        )
        SELECT COALESCE((SELECT value FROM metrics WHERE lower(kind)='severity' AND value IS NOT NULL
                         ORDER BY modified_us DESC,advisory,value LIMIT 1),
                        (SELECT severity FROM cves WHERE cve_id=?1),''),
               (SELECT value FROM score),(SELECT vector FROM score),
               (SELECT cvss_v3_score FROM cves WHERE cve_id=?1)",
        [cve],|row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
    let score = match (value, vector) {
        (Some(value), _) => {
            let score = value.parse::<f64>()?;
            anyhow::ensure!(
                (0.0..=10.0).contains(&score),
                "invalid stored CVSS v3 score"
            );
            Some(score)
        }
        (None, Some(vector)) => Some(crate::cvss::base_score(&vector)?),
        (None, None) => legacy,
    };
    Ok((severity, score))
}

pub(crate) fn legacy_rows(
    conn: &Connection,
    installed: &crate::rpmver::Nevra,
    cve_id: Option<&str>,
    cpe_filter: Option<&str>,
    module_stream: Option<&str>,
) -> Result<Vec<CveCheckResult>> {
    let mut sql = String::from(
        "SELECT v.cve_id, c.severity, c.cvss_v3_score, v.cpe, v.pkg_name,
                v.module_stream, v.status, v.fixed_nevra, v.rhsa_id
         FROM vuln_status v
         JOIN cves c ON c.cve_id = v.cve_id
         WHERE v.pkg_name = ?1",
    );
    if crate::db::has_source_schema(conn)? {
        sql.push_str(" AND NOT EXISTS(SELECT 1 FROM observed_revision r WHERE r.source='CSAF' AND r.vulnerability=v.cve_id)");
    }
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
        sql.push_str(&format!(" AND v.module_stream = ?{}", param_values.len()));
    }

    let mut stmt = conn.prepare_cached(&sql)?;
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
    for (index, r) in rows.enumerate() {
        anyhow::ensure!(index < crate::evidence::MAX_ROWS, "too many legacy rows");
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

        let parsed_fixes: Vec<(&RawRow, crate::rpmver::Nevra)> = group
            .iter()
            .filter(|r| r.status == "fixed")
            .filter_map(|r| {
                let fixed = crate::rpmver::parse_nevra(&r.fixed_nevra)?;
                // The legacy builder stores NEVR (without architecture) in its
                // discovery index. Only the unscoped compatibility lookup uses it.
                let compatible = fixed.arch == installed.arch
                    || (module_stream.is_none() && fixed.arch.is_empty());
                (fixed.name == installed.name && compatible).then_some((r, fixed))
            })
            .collect();
        // Legacy CSAF feeds occasionally emit both the binary epoch and an
        // SRPM-inherited epoch for the exact same (version, release) build
        // (e.g. `perl-AutoLoader-0:5.74-481.el9` and `perl-AutoLoader-4:5.74-481.el9`).
        // When a candidate matching `installed.epoch` exists for the same
        // (version, release), drop the mismatched-epoch duplicate so it cannot
        // falsely outrank the real binary epoch.
        let same_epoch_vr: HashSet<(&str, &str)> = parsed_fixes
            .iter()
            .filter(|(_, f)| f.epoch == installed.epoch)
            .map(|(_, f)| (f.version.as_str(), f.release.as_str()))
            .collect();
        let selected_fix = parsed_fixes
            .iter()
            .filter(|(_, f)| {
                f.epoch == installed.epoch
                    || !same_epoch_vr.contains(&(f.version.as_str(), f.release.as_str()))
            })
            .max_by(|(a, x), (b, y)| {
                crate::vendor::fix_priority(installed, x, y)
                    .then_with(|| a.fixed_nevra.cmp(&b.fixed_nevra))
                    .then_with(|| a.rhsa_id.cmp(&b.rhsa_id))
            })
            .map(|(r, f)| (*r, f));

        let has_affected = group.iter().any(|r| r.status == "known_affected");
        let has_not_affected = group.iter().any(|r| r.status == "known_not_affected");
        let has_investigating = group.iter().any(|r| r.status == "under_investigation");

        let (verdict, best_fixed, best_rhsa) = if let Some((record, fixed)) = selected_fix {
            let comparison = label_compare(
                (&installed.epoch, &installed.version, &installed.release),
                (&fixed.epoch, &fixed.version, &fixed.release),
            );
            let verdict = if comparison == Ordering::Less {
                Verdict::Vulnerable
            } else {
                Verdict::Fixed
            };
            (verdict, record.fixed_nevra.clone(), record.rhsa_id.clone())
        } else if has_affected && has_not_affected {
            // Align with `vendor::Scope::evaluate`: contradictory VEX assertions
            // on the exact same (cve, cpe, pkg, module_stream) cannot produce a
            // definite Vulnerable verdict.
            (Verdict::Unknown, String::new(), String::new())
        } else if has_affected {
            (Verdict::Vulnerable, String::new(), String::new())
        } else if has_investigating {
            (Verdict::UnderInvestigation, String::new(), String::new())
        } else if has_not_affected {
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

    // Deduplicate generic parent CPEs (e.g. `cpe:/o:redhat:enterprise_linux:9` or
    // `cpe:/a:redhat:enterprise_linux:9` with no `::repo` suffix) when a more
    // specific repo CPE for the same product stem (e.g. `::baseos`, `::appstream`,
    // `::crb`) already provides a concrete `fixed_nevra`, `Fixed`, or `NotAffected`
    // verdict for the same `(cve_id, module_stream)`.
    let concrete_repo_stems: HashSet<(String, String, String)> = results
        .iter()
        .filter(|r| {
            r.cpe.contains("::")
                && (!r.fixed_nevra.is_empty()
                    || r.verdict == Verdict::Fixed
                    || r.verdict == Verdict::NotAffected)
        })
        .map(|r| {
            (
                r.cve_id.clone(),
                r.module_stream.clone(),
                cpe_product_stem(&r.cpe).to_string(),
            )
        })
        .collect();

    results.retain(|r| {
        if r.fixed_nevra.is_empty() && !r.cpe.contains("::") {
            !concrete_repo_stems.contains(&(
                r.cve_id.clone(),
                r.module_stream.clone(),
                cpe_product_stem(&r.cpe).to_string(),
            ))
        } else {
            true
        }
    });

    results.sort_by(|a, b| {
        a.cve_id
            .cmp(&b.cve_id)
            .then(a.cpe.cmp(&b.cpe))
            .then(a.module_stream.cmp(&b.module_stream))
    });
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
    let mut stmt =
        conn.prepare("SELECT pkg_id FROM packages WHERE nevra = ?1 OR name = ?1 ORDER BY pkg_id")?;
    let rows = stmt.query_map(params![query], |r| r.get::<_, i64>(0))?;
    let mut ids = Vec::new();
    for r in rows {
        ids.push(r?);
    }
    Ok(ids)
}

pub fn find_pkg_ids_by_cve(conn: &Connection, cve_id: &str) -> Result<Vec<i64>> {
    let key = crate::evidence::vulnerability_key(cve_id);
    let cve_id = key.as_ref();
    if crate::vendor::has_csaf_revision(conn, cve_id)? {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT p.pkg_id,p.nevra,c.cpe,p.module_stream
            FROM current_revision r JOIN csaf_product v ON v.revision=r.id
            JOIN packages p ON p.name=v.package AND (v.arch IS NULL OR v.arch=p.arch)
                AND v.module_stream=p.module_stream
            JOIN repo_cpe c ON c.repo_id=p.repo_id AND c.cpe=v.cpe
            WHERE r.source='CSAF' AND r.withdrawn=0 AND r.vulnerability=?1 ORDER BY p.name,p.arch,c.cpe,p.module_stream,p.pkg_id",
        )?;
        let mut rows = stmt.query([cve_id])?;
        let mut ids = std::collections::BTreeSet::new();
        let mut previous = None;
        while let Some(row) = rows.next()? {
            let Some(rpm) = binary_rpm(&row.get::<_, String>(1)?) else {
                continue;
            };
            let key = (
                rpm.name.clone(),
                rpm.arch.clone(),
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            );
            if previous.as_ref().is_none_or(|(scope, _)| scope != &key) {
                let facts = crate::vendor::load_scope(conn, &rpm, cve_id, &key.2, &key.3)?;
                previous = Some((key, facts));
            }
            if let Some((_, facts)) = &previous {
                if facts.evaluate(&rpm)?.0 != Verdict::Vulnerable {
                    continue;
                }
                ids.insert(row.get::<_, i64>(0)?);
            }
        }
        return Ok(ids.into_iter().collect());
    }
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

fn cpe_product_stem(cpe: &str) -> &str {
    let parent = cpe.split_once("::").map(|(p, _)| p).unwrap_or(cpe);
    parent
        .strip_prefix("cpe:/o:")
        .or_else(|| parent.strip_prefix("cpe:/a:"))
        .unwrap_or(parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_schema;

    fn open_mem_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    #[test]
    fn legacy_cross_cpe_fixed_supersedes_generic_known_affected() {
        let conn = open_mem_db();
        conn.execute(
            "INSERT INTO cves (cve_id, severity, cvss_v3_score) VALUES ('CVE-2022-3602', 'Important', 7.5)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
             VALUES ('CVE-2022-3602', 'cpe:/a:redhat:enterprise_linux:9', 'openssl-libs', '', 'known_affected', '', '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
             VALUES ('CVE-2022-3602', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'openssl-libs', '', 'fixed', 'openssl-libs-1:3.0.1-43.el9_0', 'RHSA-2022:7288')",
            [],
        )
        .unwrap();

        let res = check_package_cve(
            &conn,
            "openssl-libs-1:3.5.9-1.el9_9.x86_64",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].verdict, Verdict::Fixed);
        assert_eq!(res[0].rhsa_id, "RHSA-2022:7288");
    }

    #[test]
    fn legacy_conflicting_affected_and_not_affected_is_not_vulnerable() {
        let conn = open_mem_db();
        conn.execute(
            "INSERT INTO cves (cve_id, severity, cvss_v3_score) VALUES ('CVE-2021-35942', 'Critical', 9.8)",
            [],
        )
        .unwrap();
        for status in ["known_affected", "known_not_affected"] {
            conn.execute(
                "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
                 VALUES ('CVE-2021-35942', 'cpe:/o:redhat:enterprise_linux:9', 'glibc', '', ?1, '', '')",
                [status],
            )
            .unwrap();
        }

        let res =
            check_package_cve(&conn, "glibc-0:2.34-290.el9_9.x86_64", None, None, None).unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].verdict, Verdict::Unknown);
    }

    #[test]
    fn legacy_repo_not_affected_supersedes_generic_parent_affected() {
        let conn = open_mem_db();
        conn.execute(
            "INSERT INTO cves (cve_id, severity, cvss_v3_score) VALUES ('CVE-2023-47038', 'Important', 7.8)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
             VALUES ('CVE-2023-47038', 'cpe:/o:redhat:enterprise_linux:9', 'perl-Pod-Escapes', '', 'known_affected', '', '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
             VALUES ('CVE-2023-47038', 'cpe:/a:redhat:enterprise_linux:9::appstream', 'perl-Pod-Escapes', '', 'known_not_affected', '', '')",
            [],
        )
        .unwrap();

        let res = check_package_cve(
            &conn,
            "perl-Pod-Escapes-1:1.07-460.el9.noarch",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].verdict, Verdict::NotAffected);
    }

    #[test]
    fn legacy_duplicate_epoch_prefers_matching_binary_epoch_without_masking_real_epoch_bump() {
        let conn = open_mem_db();
        conn.execute(
            "INSERT INTO cves (cve_id, severity, cvss_v3_score) VALUES ('CVE-2023-47038', 'Important', 7.8)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
             VALUES ('CVE-2023-47038', 'cpe:/a:redhat:enterprise_linux:9::appstream', 'perl-AutoLoader', '', 'fixed', 'perl-AutoLoader-0:5.74-481.el9', 'RHSA-2024:2228')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
             VALUES ('CVE-2023-47038', 'cpe:/a:redhat:enterprise_linux:9::appstream', 'perl-AutoLoader', '', 'fixed', 'perl-AutoLoader-4:5.74-481.el9', 'RHSA-2024:2228')",
            [],
        )
        .unwrap();

        // Patched binary (epoch 0, rel 484.el9_8 > 481.el9) must be Fixed.
        let fixed_res = check_package_cve(
            &conn,
            "perl-AutoLoader-0:5.74-484.el9_8.noarch",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(fixed_res.len(), 1);
        assert_eq!(fixed_res[0].verdict, Verdict::Fixed);

        // Older binary (epoch 0, rel 480.el9 < 481.el9) must still be Vulnerable.
        let vuln_res = check_package_cve(
            &conn,
            "perl-AutoLoader-0:5.74-480.el9.noarch",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(vuln_res.len(), 1);
        assert_eq!(vuln_res[0].verdict, Verdict::Vulnerable);

        // Genuine epoch bump (only epoch 1 exists) must still flag epoch 0 as Vulnerable.
        conn.execute(
            "INSERT INTO cves (cve_id, severity, cvss_v3_score) VALUES ('CVE-2025-99999', 'Important', 7.5)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id)
             VALUES ('CVE-2025-99999', 'cpe:/a:redhat:enterprise_linux:9::appstream', 'foo', '', 'fixed', 'foo-1:2.0-1.el9', 'RHSA-2025:0001')",
            [],
        )
        .unwrap();
        let bump_res =
            check_package_cve(&conn, "foo-0:2.0-5.el9.x86_64", None, None, None).unwrap();
        assert_eq!(bump_res.len(), 1);
        assert_eq!(bump_res[0].verdict, Verdict::Vulnerable);
    }
}
