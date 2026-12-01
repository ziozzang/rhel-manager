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
            r.cpe.split_once("::").map(|(parent, _)| {
                (
                    r.cve_id.clone(),
                    r.module_stream.clone(),
                    parent.to_string(),
                )
            })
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
