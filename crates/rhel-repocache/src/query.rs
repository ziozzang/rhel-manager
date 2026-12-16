//! SQL query & patch bundle planning engine over `repocache.sqlite`.
//!
//!Serves as the single optimized source of truth for:
//! - Fast indexed package search (`search_packages`)
//! - Repository overview & health telemetry (`query_catalog_stats`, `query_repos_overview`)
//! - Cross-repository transitive dependency & blast-radius resolution (`query_dependency_plan`, `analyze_multi_repo_deps`)
//! - Host-aware offline patch bundle planning & on-demand RPM payload caching (`plan_host_bundle`)

use rhel_core::storage_path::{safe_join, StorageName};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use rhel_core::json::{obj, str_array, JsonValue};
use rhel_core::model::{BundlePackageItem, BundlePlan, HostScan, InstalledPackage};
use rhel_core::rpmver::compare_evr;
use rhel_core::sha256::sha256_hex;
use rhel_secdb_core::rpmver::check_evr_match;
use rusqlite::{params, Connection};

use crate::config::RepoConnectionSettings;
use crate::sync::{arch_ok, build_payload_http_client};

#[derive(Debug, Clone)]
pub struct RepoCatalogStats {
    pub enabled_repos: Vec<String>,
    pub total_packages: usize,
    pub capability_count: usize,
    pub resolved_edges: usize,
    pub missing_deps: usize,
    pub module_streams_count: usize,
    pub advisories_count: usize,
    pub db_size_bytes: u64,
}

fn format_build_time_iso(build_time: i64) -> String {
    if build_time <= 0 {
        return String::new();
    }
    jiff::Timestamp::from_second(build_time)
        .map(|ts| ts.to_string())
        .unwrap_or_default()
}

pub fn query_catalog_stats(conn: &Connection, db_path: &Path) -> Result<RepoCatalogStats> {
    let mut enabled_repos = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT repo_id FROM repo_sources WHERE enabled = 1 ORDER BY priority ASC, repo_id ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for r in rows {
            enabled_repos.push(r?);
        }
    }
    let total_packages: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM repo_packages p JOIN repo_sources s ON s.repo_id = p.repo_id WHERE s.enabled = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let capability_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM repo_capabilities", [], |r| r.get(0))
        .unwrap_or(0);
    let resolved_edges: i64 = conn
        .query_row("SELECT COUNT(*) FROM repo_resolved_deps", [], |r| r.get(0))
        .unwrap_or(0);
    let missing_deps: i64 = conn
        .query_row("SELECT COUNT(*) FROM repo_missing_deps", [], |r| r.get(0))
        .unwrap_or(0);
    let module_streams_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM repo_module_streams m JOIN repo_sources s ON s.repo_id = m.repo_id WHERE s.enabled = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let advisories_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM repo_advisories a JOIN repo_sources s ON s.repo_id = a.repo_id WHERE s.enabled = 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let db_size_bytes = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);

    Ok(RepoCatalogStats {
        enabled_repos,
        total_packages: total_packages.max(0) as usize,
        capability_count: capability_count.max(0) as usize,
        resolved_edges: resolved_edges.max(0) as usize,
        missing_deps: missing_deps.max(0) as usize,
        module_streams_count: module_streams_count.max(0) as usize,
        advisories_count: advisories_count.max(0) as usize,
        db_size_bytes,
    })
}

pub fn query_sources(conn: &Connection) -> Result<JsonValue> {
    let mut stmt = conn.prepare(
        "SELECT s.repo_id, s.source_url, s.kind, s.priority, s.enabled,
                s.primary_sha256, s.modules_sha256, s.updateinfo_sha256,
                s.pkg_count, s.synced_at,
                (SELECT COUNT(*) FROM repo_module_streams m WHERE m.repo_id = s.repo_id),
                (SELECT COUNT(*) FROM repo_advisories a WHERE a.repo_id = s.repo_id)
         FROM repo_sources s
         ORDER BY s.priority ASC, s.repo_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(obj(vec![
            ("repo_id", JsonValue::String(r.get(0)?)),
            ("source_url", JsonValue::String(r.get(1)?)),
            ("kind", JsonValue::String(r.get(2)?)),
            ("priority", JsonValue::Number(r.get::<_, i32>(3)? as f64)),
            ("enabled", JsonValue::Bool(r.get::<_, i32>(4)? != 0)),
            ("primary_sha256", JsonValue::String(r.get(5)?)),
            ("modules_sha256", JsonValue::String(r.get(6)?)),
            ("updateinfo_sha256", JsonValue::String(r.get(7)?)),
            ("pkg_count", JsonValue::Number(r.get::<_, i64>(8)? as f64)),
            ("synced_at", JsonValue::String(r.get(9)?)),
            (
                "module_streams_count",
                JsonValue::Number(r.get::<_, i64>(10)? as f64),
            ),
            (
                "advisories_count",
                JsonValue::Number(r.get::<_, i64>(11)? as f64),
            ),
        ]))
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(JsonValue::Array(out))
}

/// Serves `GET /api/v1/repos` directly from `repocache.sqlite` without re-parsing XML into RAM.
pub fn query_repos_overview(
    conn: &Connection,
    root_dir: &str,
    db_path: &Path,
    limit: usize,
) -> Result<JsonValue> {
    let stats = query_catalog_stats(conn, db_path)?;
    let mut stmt = conn.prepare(
        "SELECT p.pkg_id, p.repo_id, p.name, p.epoch, p.version, p.release, p.arch,
                p.location_href, p.size_bytes, p.pkg_sha256, p.build_time
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE s.enabled = 1
         ORDER BY s.priority ASC, p.name ASC
         LIMIT ?1",
    )?;
    let mut prov_stmt = conn.prepare_cached(
        "SELECT c.name, c.flag, c.evr
         FROM repo_pkg_provides pp
         JOIN repo_capabilities c ON c.cap_id = pp.cap_id
         WHERE pp.pkg_id = ?1",
    )?;
    let mut req_stmt = conn.prepare_cached(
        "SELECT c.name, c.flag, c.evr
         FROM repo_pkg_requires pr
         JOIN repo_capabilities c ON c.cap_id = pr.cap_id
         WHERE pr.pkg_id = ?1",
    )?;

    type PackageRow = (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        String,
        i64,
    );
    let raw_rows: Vec<PackageRow> = stmt
        .query_map(params![limit.max(1) as i64], |r| {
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
                r.get(9)?,
                r.get(10)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut pkgs = Vec::with_capacity(raw_rows.len());
    for (pid, repo_id, name, epoch, version, release, arch, href, sz, sha, build_time) in raw_rows {
        let mut provides = Vec::new();
        for pr in prov_stmt.query_map(params![pid], |r| {
            Ok(format_cap_display(
                &r.get::<_, String>(0)?,
                &r.get::<_, String>(1)?,
                &r.get::<_, String>(2)?,
            ))
        })? {
            provides.push(pr?);
        }
        let mut requires = Vec::new();
        for rq in req_stmt.query_map(params![pid], |r| {
            Ok(format_cap_display(
                &r.get::<_, String>(0)?,
                &r.get::<_, String>(1)?,
                &r.get::<_, String>(2)?,
            ))
        })? {
            requires.push(rq?);
        }
        pkgs.push(obj(vec![
            ("repo_name", JsonValue::String(repo_id)),
            ("name", JsonValue::String(name)),
            ("epoch", JsonValue::String(epoch)),
            ("version", JsonValue::String(version)),
            ("release", JsonValue::String(release)),
            ("arch", JsonValue::String(arch)),
            ("relative_path", JsonValue::String(href)),
            ("size_bytes", JsonValue::Number(sz as f64)),
            ("sha256", JsonValue::String(sha)),
            ("build_time", JsonValue::Number(build_time as f64)),
            (
                "build_time_iso",
                JsonValue::String(format_build_time_iso(build_time)),
            ),
            ("provides", str_array(&provides)),
            ("requires", str_array(&requires)),
        ]));
    }

    Ok(obj(vec![
        ("root_dir", JsonValue::String(root_dir.to_string())),
        (
            "sqlite_path",
            JsonValue::String(db_path.to_string_lossy().to_string()),
        ),
        (
            "sqlite_size_bytes",
            JsonValue::Number(stats.db_size_bytes as f64),
        ),
        (
            "total_indexed_packages",
            JsonValue::Number(stats.total_packages as f64),
        ),
        (
            "capability_dictionary_size",
            JsonValue::Number(stats.capability_count as f64),
        ),
        (
            "resolved_dependency_edges",
            JsonValue::Number(stats.resolved_edges as f64),
        ),
        (
            "module_streams_count",
            JsonValue::Number(stats.module_streams_count as f64),
        ),
        (
            "advisories_count",
            JsonValue::Number(stats.advisories_count as f64),
        ),
        ("repos", str_array(&stats.enabled_repos)),
        ("packages", JsonValue::Array(pkgs)),
    ]))
}

fn fuzzy_score(query: &str, name: &str, srpm: &str, nevra: &str, summary: &str) -> Option<i32> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Some(1);
    }
    let name_l = name.to_ascii_lowercase();
    let srpm_l = srpm.to_ascii_lowercase();
    let nevra_l = nevra.to_ascii_lowercase();
    let sum_l = summary.to_ascii_lowercase();

    if name_l == q {
        return Some(10_000);
    }
    if name_l.starts_with(&q) {
        return Some(8_000 - (name_l.len() as i32).min(500));
    }
    if let Some(pos) = name_l.find(&q) {
        let boundary_bonus = if pos == 0
            || matches!(
                name_l.as_bytes().get(pos.saturating_sub(1)),
                Some(b'-' | b'_' | b'.')
            ) {
            400
        } else {
            0
        };
        return Some(6_500 + boundary_bonus - (pos as i32 * 10) - (name_l.len() as i32).min(300));
    }

    // Multi-token AND match (e.g. "cuda 12", "python ssl", "kube api").
    let tokens: Vec<&str> = q
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '/'))
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() > 1 {
        let in_name = tokens.iter().all(|t| name_l.contains(t));
        if in_name {
            return Some(5_500 - (name_l.len() as i32).min(300));
        }
        let in_meta = tokens
            .iter()
            .all(|t| name_l.contains(t) || srpm_l.contains(t) || sum_l.contains(t));
        if in_meta {
            return Some(4_200 - (name_l.len() as i32).min(300));
        }
    }

    if srpm_l.contains(&q) || nevra_l.contains(&q) {
        return Some(4_000 - (name_l.len() as i32).min(300));
    }

    // Ordered character subsequence match on package name (e.g. "ossl" -> "openssl").
    if let Some(sub) = subsequence_score(&q, &name_l) {
        return Some(3_000 + sub - (name_l.len() as i32).min(300));
    }

    // Small typo tolerance (Levenshtein distance <= 2 for queries >= 4 chars).
    if q.len() >= 4 {
        let dist = bounded_edit_distance(&q, &name_l, 2);
        if dist <= 2 {
            return Some(2_500 - (dist as i32 * 400) - (name_l.len() as i32).min(200));
        }
        // Also check prefix of name for typos like "opensl" -> "openssl-libs".
        if name_l.len() > q.len() {
            let prefix_len = (q.len() + 1).min(name_l.len());
            let pdist = bounded_edit_distance(&q, &name_l[..prefix_len], 1);
            if pdist <= 1 {
                return Some(2_200 - (name_l.len() as i32).min(200));
            }
        }
    }

    if q.len() >= 3 && sum_l.contains(&q) {
        return Some(1_500 - (name_l.len() as i32).min(300));
    }
    None
}

fn subsequence_score(needle: &str, haystack: &str) -> Option<i32> {
    let nb = needle.as_bytes();
    let hb = haystack.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    let mut ni = 0usize;
    let mut score: i32 = 0;
    let mut prev_match: Option<usize> = None;
    for (hi, &ch) in hb.iter().enumerate() {
        if ch == nb[ni] {
            if hi == 0 || matches!(hb[hi - 1], b'-' | b'_' | b'.') {
                score += 25;
            }
            if prev_match == Some(hi.saturating_sub(1)) {
                score += 20;
            }
            prev_match = Some(hi);
            ni += 1;
            if ni == nb.len() {
                return Some(score - (hi as i32 * 2));
            }
        }
    }
    None
}

fn bounded_edit_distance(a: &str, b: &str, max_dist: usize) -> usize {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len().abs_diff(bb.len()) > max_dist {
        return max_dist + 1;
    }
    let mut prev: Vec<usize> = (0..=bb.len()).collect();
    let mut curr = vec![0usize; bb.len() + 1];
    for (i, &ac) in ab.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, &bc) in bb.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
            row_min = row_min.min(curr[j + 1]);
        }
        if row_min > max_dist {
            return max_dist + 1;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bb.len()]
}

/// Parses a target RHEL OS version string such as `"9.4"`, `"9"`, `"rhel9.4"`, or `"el9_4"`
/// into `(major, Option<minor>)`.
pub fn parse_target_os_version(raw: &str) -> Option<(u32, Option<u32>)> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("rhel")
        .or_else(|| trimmed.strip_prefix("el"))
        .unwrap_or(&trimmed)
        .trim_start_matches(['-', '_', ' ']);
    if let Some((maj, min)) = stripped.split_once(['.', '_']) {
        let major = maj.parse::<u32>().ok()?;
        let minor_part = min.split(['.', '_', '-', '+']).next()?;
        let minor = minor_part.parse::<u32>().ok()?;
        Some((major, Some(minor)))
    } else {
        let major = stripped.parse::<u32>().ok()?;
        Some((major, None))
    }
}

/// Extracts `(major, Option<minor>)` from an RPM release string, supporting both
/// standard dist tags (`el9_4`, `el9_4.1`, `el9`) and modular dist tags
/// (`module+el9.4.0+21292+f76c4bf2`).
pub fn extract_release_el_version(release: &str) -> Option<(u32, Option<u32>)> {
    let lower = release.to_ascii_lowercase();
    // 1. Modular release tag: `module+el9.4.0+...` or `module_el9.4.0+...`
    if let Some(idx) = lower.find("module+el").or_else(|| lower.find("module_el")) {
        let rest = &lower[idx + "module+el".len()..];
        let mut parts = rest.split(['.', '_', '+', '-']);
        if let Some(maj) = parts.next().and_then(|s| s.parse::<u32>().ok()) {
            let min = parts.next().and_then(|s| s.parse::<u32>().ok());
            return Some((maj, min));
        }
    }
    // 2. Standard dist tag: `.el9_4`, `.el9_4.1`, `.el9`, `el9_4`
    for part in lower.split(['.', '+']) {
        let Some(rest) = part.strip_prefix("el") else {
            continue;
        };
        if let Some((maj, min)) = rest.split_once('_') {
            if !maj.is_empty()
                && !min.is_empty()
                && maj.bytes().all(|b| b.is_ascii_digit())
                && min.bytes().all(|b| b.is_ascii_digit())
            {
                return Some((maj.parse().ok()?, Some(min.parse().ok()?)));
            }
        } else if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some((rest.parse().ok()?, None));
        }
    }
    None
}

/// Computes release priority rank (lower is better) for an RPM `release` relative to an
/// optional target RHEL `(major, Option<minor>)`:
/// - `0` (`"exact"`): exact minor backport/z-stream match (e.g. `el9_4` or `module+el9.4.0` for RHEL 9.4)
/// - `1` (`"compatible"`): earlier minor / GA in same major (`el9_0`..`el9_3`, `el9`) or vendor-neutral RPM
/// - `2` (`"newer"`): newer minor in same major (`el9_5`..`el9_9`) when no `<= target` build exists
/// - `3` (`"other_major"`): different RHEL major version (`el8`, `el10`, ...)
pub fn release_match_rank(
    release: &str,
    target_os: Option<(u32, Option<u32>)>,
) -> (u8, &'static str) {
    let Some((t_maj, t_min_opt)) = target_os else {
        return (0, "");
    };
    let Some((r_maj, r_min_opt)) = extract_release_el_version(release) else {
        return (1, "compatible");
    };
    if r_maj != t_maj {
        return (3, "other_major");
    }
    match (t_min_opt, r_min_opt) {
        (Some(tm), Some(rm)) if rm == tm => (0, "exact"),
        (Some(tm), Some(rm)) if rm < tm => (1, "compatible"),
        (Some(_), None) => (1, "compatible"),
        (Some(_), Some(_)) => (2, "newer"),
        (None, _) => (0, "exact"),
    }
}

pub fn search_packages(
    conn: &Connection,
    query: &str,
    repo_filter: Option<&str>,
    arch_filter: Option<&str>,
    limit: usize,
) -> Result<JsonValue> {
    search_packages_with_os(conn, query, repo_filter, arch_filter, None, limit)
}

pub fn search_packages_with_os(
    conn: &Connection,
    query: &str,
    repo_filter: Option<&str>,
    arch_filter: Option<&str>,
    os_version: Option<&str>,
    limit: usize,
) -> Result<JsonValue> {
    let q = query.trim();
    let repo_f = repo_filter.unwrap_or("").trim();
    let arch_f = arch_filter.unwrap_or("").trim();
    let target_os = os_version.and_then(parse_target_os_version);
    let limit = limit.max(1);

    let mut stmt = conn.prepare(
        "SELECT p.pkg_id, p.repo_id, p.nevra, p.name, p.epoch, p.version, p.release, p.arch,
                p.srpm_name, p.location_href, p.pkg_sha256, p.size_bytes, p.summary, s.source_url,
                s.priority, p.build_time
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE s.enabled = 1
           AND (?1 = '' OR p.repo_id = ?1)
           AND (?2 = '' OR p.arch = ?2 OR p.arch = 'noarch')",
    )?;

    struct ScoredRow {
        fuzzy: i32,
        rel_rank: u8,
        priority: i32,
        name: String,
        epoch: String,
        version: String,
        release: String,
        item: JsonValue,
    }

    let mut scored: Vec<ScoredRow> = Vec::new();
    let rows = stmt.query_map(params![repo_f, arch_f], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, String>(9)?,
            r.get::<_, String>(10)?,
            r.get::<_, i64>(11)?,
            r.get::<_, String>(12)?,
            r.get::<_, String>(13)?,
            r.get::<_, i32>(14)?,
            r.get::<_, i64>(15)?,
        ))
    })?;

    for row in rows {
        let (
            pkg_id,
            repo_id,
            nevra,
            name,
            epoch,
            version,
            release,
            arch,
            srpm_name,
            href,
            sha256,
            size_bytes,
            summary,
            src_url,
            priority,
            build_time,
        ) = row?;
        let fuzzy = if q.is_empty() {
            1
        } else {
            let Some(score) = fuzzy_score(q, &name, &srpm_name, &nevra, &summary) else {
                continue;
            };
            score
        };
        let (rel_rank, rel_label) = release_match_rank(&release, target_os);
        let download_url = join_download_url(&src_url, &href);
        let item = obj(vec![
            ("pkg_id", JsonValue::Number(pkg_id as f64)),
            ("repo_id", JsonValue::String(repo_id)),
            ("nevra", JsonValue::String(nevra)),
            ("name", JsonValue::String(name.clone())),
            ("epoch", JsonValue::String(epoch.clone())),
            ("version", JsonValue::String(version.clone())),
            ("release", JsonValue::String(release.clone())),
            ("arch", JsonValue::String(arch)),
            ("srpm_name", JsonValue::String(srpm_name)),
            ("location_href", JsonValue::String(href)),
            ("download_url", JsonValue::String(download_url)),
            ("pkg_sha256", JsonValue::String(sha256)),
            ("size_bytes", JsonValue::Number(size_bytes as f64)),
            ("build_time", JsonValue::Number(build_time as f64)),
            (
                "build_time_iso",
                JsonValue::String(format_build_time_iso(build_time)),
            ),
            ("summary", JsonValue::String(summary)),
            ("score", JsonValue::Number(fuzzy as f64)),
            ("release_match", JsonValue::String(rel_label.to_string())),
        ]);
        scored.push(ScoredRow {
            fuzzy,
            rel_rank,
            priority,
            name,
            epoch,
            version,
            release,
            item,
        });
    }

    if q.is_empty() {
        // Browse mode: group by package name first to pick each package's best
        // (release-matched, then latest EVR) version, then place target-release matches
        // at the top followed by alphabetical order.
        scored.sort_by(|a, b| {
            a.rel_rank
                .cmp(&b.rel_rank)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| {
                    compare_evr(
                        &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
                    )
                })
                .then_with(|| a.priority.cmp(&b.priority))
        });
    } else {
        // Search mode: best fuzzy match first; for same relevance or multiple versions of the
        // same package, prioritize target-release backport (`rel_rank`), then latest EVR
        // (`compare_evr` descending), then repository priority.
        scored.sort_by(|a, b| {
            b.fuzzy
                .cmp(&a.fuzzy)
                .then_with(|| a.rel_rank.cmp(&b.rel_rank))
                .then_with(|| {
                    compare_evr(
                        &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
                    )
                })
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.name.cmp(&b.name))
        });
    }

    // Prefer distinct package names first (each showing its release-matched / latest version)
    // so historical builds of one package do not crowd out other matching packages.
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    for row in scored {
        if seen_names.insert(row.name) {
            primary.push(row.item);
        } else {
            secondary.push(row.item);
        }
    }
    primary.extend(secondary);
    primary.truncate(limit);
    Ok(JsonValue::Array(primary))
}

/// Computes a full cross-repository transitive resolution plan, exact download manifest
/// (`download_url`, `pkg_sha256`, `size_bytes`), reverse blast radius, and missing dependencies
/// directly from the indexed `repocache.sqlite` tables.
pub fn query_dependency_plan(
    conn: &Connection,
    targets: &[String],
    arch: &str,
) -> Result<JsonValue> {
    query_dependency_plan_for_os(conn, targets, arch, None)
}

pub fn query_dependency_plan_for_os(
    conn: &Connection,
    targets: &[String],
    arch: &str,
    os_version: Option<&str>,
) -> Result<JsonValue> {
    let arch = if arch.trim().is_empty() {
        "x86_64"
    } else {
        arch.trim()
    };

    let mut enabled_repos = Vec::new();
    {
        let mut s_stmt = conn
            .prepare("SELECT repo_id FROM repo_sources WHERE enabled = 1 ORDER BY priority ASC")?;
        for r in s_stmt.query_map([], |row| row.get::<_, String>(0))? {
            enabled_repos.push(r?);
        }
    }

    let mut seed_ids: Vec<(i64, String)> = Vec::new();
    let mut not_found: Vec<String> = Vec::new();

    for t in targets {
        if let Some(best_id) = pick_best_pkg_id_for_os(conn, t, arch, os_version)? {
            seed_ids.push((best_id, "target".to_string()));
        } else {
            not_found.push(t.clone());
        }
    }

    let mut visited: BTreeSet<i64> = BTreeSet::new();
    let mut reason_map = HashMap::new();
    let mut queue: VecDeque<i64> = VecDeque::new();
    for (id, reason) in &seed_ids {
        if visited.insert(*id) {
            reason_map.insert(*id, reason.clone());
            queue.push_back(*id);
        }
    }

    let mut edges: Vec<JsonValue> = Vec::new();
    let mut missing: Vec<JsonValue> = Vec::new();
    for nf in &not_found {
        missing.push(obj(vec![
            ("package", JsonValue::String(nf.clone())),
            ("repo_id", JsonValue::String(String::new())),
            ("repo_name", JsonValue::String(String::new())),
            (
                "missing_capability",
                JsonValue::String("(package not found in any enabled repo)".to_string()),
            ),
            ("flag", JsonValue::String(String::new())),
            ("evr", JsonValue::String(String::new())),
        ]));
    }

    let mut dep_stmt = conn.prepare_cached(
        "SELECT d.dst_pkg_id, d.via_cap,
                sp.name, sp.repo_id,
                dp.name, dp.repo_id
         FROM repo_resolved_deps d
         JOIN repo_packages sp ON sp.pkg_id = d.src_pkg_id
         JOIN repo_packages dp ON dp.pkg_id = d.dst_pkg_id
         WHERE d.src_pkg_id = ?1
           AND (dp.arch = ?2 OR dp.arch = 'noarch' OR dp.arch = '')",
    )?;

    let mut mis_stmt = conn.prepare_cached(
        "SELECT p.name, p.repo_id, m.missing_cap, m.req_flag, m.req_evr
         FROM repo_missing_deps m
         JOIN repo_packages p ON p.pkg_id = m.src_pkg_id
         WHERE m.src_pkg_id = ?1",
    )?;

    while let Some(curr_id) = queue.pop_front() {
        let dep_rows = dep_stmt.query_map(params![curr_id, arch], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        for r in dep_rows {
            let (dst_id, via_cap, s_name, s_repo, d_name, d_repo) = r?;
            edges.push(obj(vec![
                ("from", JsonValue::String(s_name)),
                ("from_repo", JsonValue::String(s_repo)),
                ("to", JsonValue::String(d_name)),
                ("to_repo", JsonValue::String(d_repo)),
                ("capability", JsonValue::String(via_cap.clone())),
                ("via_capability", JsonValue::String(via_cap)),
            ]));
            if visited.insert(dst_id) {
                reason_map.insert(dst_id, "dependency".to_string());
                queue.push_back(dst_id);
            }
        }

        let mis_rows = mis_stmt.query_map(params![curr_id], |r| {
            let r_id: String = r.get(1)?;
            Ok(obj(vec![
                ("package", JsonValue::String(r.get(0)?)),
                ("repo_id", JsonValue::String(r_id.clone())),
                ("repo_name", JsonValue::String(r_id)),
                ("missing_capability", JsonValue::String(r.get(2)?)),
                ("flag", JsonValue::String(r.get(3)?)),
                ("evr", JsonValue::String(r.get(4)?)),
            ]))
        })?;
        for m in mis_rows {
            missing.push(m?);
        }
    }

    let mut pkg_stmt = conn.prepare_cached(
        "SELECT p.pkg_id, p.repo_id, p.nevra, p.name, p.epoch, p.version, p.release, p.arch,
                p.srpm_name, p.location_href, p.pkg_sha256, p.size_bytes, s.source_url, p.build_time
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE p.pkg_id = ?1",
    )?;

    let mut manifest = Vec::new();
    let mut resolved_packages = Vec::new();
    let mut total_bytes: i64 = 0;
    for &pid in &visited {
        let reason = reason_map
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| "dependency".to_string());
        let (item, res_item) = pkg_stmt.query_row(params![pid], |r| {
            let repo_id: String = r.get(1)?;
            let nevra: String = r.get(2)?;
            let name: String = r.get(3)?;
            let epoch: String = r.get(4)?;
            let ver: String = r.get(5)?;
            let rel: String = r.get(6)?;
            let p_arch: String = r.get(7)?;
            let srpm: String = r.get(8)?;
            let href: String = r.get(9)?;
            let sha: String = r.get(10)?;
            let sz: i64 = r.get(11)?;
            let src_url: String = r.get(12)?;
            let build_time: i64 = r.get(13)?;
            let build_time_iso = format_build_time_iso(build_time);
            total_bytes += sz;
            let evr_str = format!("{}:{}-{}", epoch, ver, rel);

            let m_obj = obj(vec![
                ("pkg_id", JsonValue::Number(r.get::<_, i64>(0)? as f64)),
                ("repo_id", JsonValue::String(repo_id.clone())),
                ("nevra", JsonValue::String(nevra)),
                ("name", JsonValue::String(name.clone())),
                ("srpm_name", JsonValue::String(srpm)),
                ("reason", JsonValue::String(reason.clone())),
                ("location_href", JsonValue::String(href.clone())),
                (
                    "download_url",
                    JsonValue::String(join_download_url(&src_url, &href)),
                ),
                ("pkg_sha256", JsonValue::String(sha)),
                ("size_bytes", JsonValue::Number(sz as f64)),
                ("build_time", JsonValue::Number(build_time as f64)),
                ("build_time_iso", JsonValue::String(build_time_iso.clone())),
            ]);
            let r_obj = obj(vec![
                ("name", JsonValue::String(name)),
                ("repo_name", JsonValue::String(repo_id)),
                ("evr", JsonValue::String(evr_str)),
                ("arch", JsonValue::String(p_arch)),
                ("reason", JsonValue::String(reason.clone())),
                ("build_time", JsonValue::Number(build_time as f64)),
                ("build_time_iso", JsonValue::String(build_time_iso)),
            ]);
            Ok((m_obj, r_obj))
        })?;
        manifest.push(item);
        resolved_packages.push(res_item);
    }

    // Reverse blast radius across all enabled repos using covering index idx_rdep_dst_src
    let mut rev_blast = Vec::new();
    let mut seen_rev = BTreeSet::new();
    let mut rev_stmt = conn.prepare_cached(
        "SELECT sp.pkg_id, sp.name, sp.repo_id, sp.nevra, sp.epoch, sp.version, sp.release, d.via_cap
         FROM repo_resolved_deps d
         JOIN repo_packages sp ON sp.pkg_id = d.src_pkg_id
         WHERE d.dst_pkg_id = ?1
           AND (sp.arch = ?2 OR sp.arch = 'noarch' OR sp.arch = '')",
    )?;
    let seed_set: BTreeSet<i64> = seed_ids.iter().map(|(id, _)| *id).collect();
    let mut rev_queue: VecDeque<(i64, usize)> = seed_set.iter().map(|&id| (id, 0)).collect();
    let mut rev_visited = seed_set;

    while let Some((cid, depth)) = rev_queue.pop_front() {
        if depth >= 6 {
            continue;
        }
        let rows = rev_stmt.query_map(params![cid, arch], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        for r in rows {
            let (sid, name, repo_id, nevra, ep, ver, rel, via_cap) = r?;
            if rev_visited.insert(sid) {
                rev_queue.push_back((sid, depth + 1));
                if seen_rev.insert(nevra.clone()) {
                    rev_blast.push(obj(vec![
                        ("name", JsonValue::String(name)),
                        ("repo_id", JsonValue::String(repo_id.clone())),
                        ("repo_name", JsonValue::String(repo_id)),
                        ("nevra", JsonValue::String(nevra)),
                        ("evr", JsonValue::String(format!("{}:{}-{}", ep, ver, rel))),
                        ("depth", JsonValue::Number((depth + 1) as f64)),
                        ("via_capability", JsonValue::String(via_cap)),
                    ]));
                }
            }
        }
    }

    Ok(obj(vec![
        ("repos", str_array(&enabled_repos)),
        ("requested_packages", str_array(targets)),
        ("not_found_targets", str_array(&not_found)),
        (
            "total_download_bytes",
            JsonValue::Number(total_bytes as f64),
        ),
        ("resolved_packages", JsonValue::Array(resolved_packages)),
        ("download_manifest", JsonValue::Array(manifest)),
        ("cross_repo_edges", JsonValue::Array(edges)),
        ("reverse_blast_radius", JsonValue::Array(rev_blast)),
        ("missing_dependencies", JsonValue::Array(missing.clone())),
        ("missing_providers", JsonValue::Array(missing)),
    ]))
}

/// Look up direct resolved dependency package names from enabled repos to enrich SBOM scans
/// that only record installed packages without RPM requires edges.
pub fn query_direct_dep_names(
    conn: &Connection,
    names: &[String],
    arch: &str,
) -> Result<HashMap<String, Vec<String>>> {
    let arch = if arch.trim().is_empty() {
        "x86_64"
    } else {
        arch.trim()
    };
    let mut out = HashMap::new();
    let mut dep_stmt = conn.prepare_cached(
        "SELECT DISTINCT dp.name
         FROM repo_resolved_deps d
         JOIN repo_packages dp ON dp.pkg_id = d.dst_pkg_id
         WHERE d.src_pkg_id = ?1
           AND (dp.arch = ?2 OR dp.arch = 'noarch' OR dp.arch = '')",
    )?;
    for name in names {
        if out.contains_key(name) {
            continue;
        }
        let Some(pkg_id) = pick_best_pkg_id(conn, name, arch)? else {
            continue;
        };
        let mut deps = Vec::new();
        for dep in dep_stmt
            .query_map(params![pkg_id, arch], |r| r.get::<_, String>(0))?
            .flatten()
        {
            if dep != *name {
                deps.push(dep);
            }
        }
        if !deps.is_empty() {
            deps.sort();
            deps.dedup();
            out.insert(name.clone(), deps);
        }
    }
    Ok(out)
}

#[derive(Clone)]
struct SqlitePkgCandidate {
    pkg_id: i64,
    repo_id: String,
    source_url: String,
    kind: String,
    priority: i32,
    name: String,
    epoch: String,
    version: String,
    release: String,
    arch: String,
    location_href: String,
    pkg_sha256: String,
    size_bytes: u64,
}

impl SqlitePkgCandidate {
    fn evr(&self) -> String {
        let ep = if self.epoch.is_empty() {
            "0"
        } else {
            &self.epoch
        };
        format!("{}:{}-{}", ep, self.version, self.release)
    }
}

/// Computes a host-specific `BundlePlan` directly from `repocache.sqlite`.
/// When `materialize_rpms` is `true`, ensures every resolved `.rpm` exists locally
/// (either in the local repository directory or downloaded & SHA-256 verified into
/// `<cache_dir>/packages/<repo_id>/<filename>`).
pub fn plan_host_bundle(
    conn: &Connection,
    cache_dir: &Path,
    scan: &HostScan,
    target_pkgs: &[String],
    materialize_rpms: bool,
    settings: &RepoConnectionSettings,
) -> Result<BundlePlan> {
    plan_host_bundle_with_mirror(
        conn,
        cache_dir,
        scan,
        target_pkgs,
        materialize_rpms,
        settings,
        None,
    )
}

pub fn plan_host_bundle_with_mirror(
    conn: &Connection,
    cache_dir: &Path,
    scan: &HostScan,
    target_pkgs: &[String],
    materialize_rpms: bool,
    settings: &RepoConnectionSettings,
    mirror_root: Option<&Path>,
) -> Result<BundlePlan> {
    let host_arch = if scan.arch.trim().is_empty() {
        "x86_64"
    } else {
        scan.arch.trim()
    };
    let installed: HashMap<&str, &InstalledPackage> =
        scan.packages.iter().map(|p| (p.name.as_str(), p)).collect();

    let mut selected: BTreeMap<String, (SqlitePkgCandidate, BundlePackageItem)> = BTreeMap::new();
    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, String)> = target_pkgs
        .iter()
        .map(|t| (t.clone(), "target".to_string()))
        .collect();

    let mut req_stmt = conn.prepare_cached(
        "SELECT c.name, c.flag, c.evr
         FROM repo_pkg_requires pr
         JOIN repo_capabilities c ON c.cap_id = pr.cap_id
         WHERE pr.pkg_id = ?1",
    )?;

    let scan_os = (!scan.os_version.trim().is_empty()).then_some(scan.os_version.as_str());
    while let Some((pkg_name, reason)) = queue.pop_front() {
        if !visited.insert(pkg_name.clone()) {
            continue;
        }
        let Some(cand) = best_candidate_from_sqlite_for_os(conn, &pkg_name, host_arch, scan_os)?
        else {
            if !installed.contains_key(pkg_name.as_str()) || reason == "target" {
                missing_set.insert(pkg_name);
            }
            continue;
        };

        let (needs_bundle, action, inst_evr) = match installed.get(cand.name.as_str()) {
            Some(inst) => {
                let cmp = compare_evr(
                    &inst.epoch,
                    &inst.version,
                    &inst.release,
                    &cand.epoch,
                    &cand.version,
                    &cand.release,
                );
                (cmp == Ordering::Less, "upgrade".to_string(), inst.evr())
            }
            None => (true, "install".to_string(), String::new()),
        };

        if !needs_bundle {
            continue;
        }

        let filename = Path::new(&cand.location_href)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                format!(
                    "{}-{}-{}.{}.rpm",
                    cand.name, cand.version, cand.release, cand.arch
                )
            });

        let tentative_path = if cand.kind == "local" {
            let clean = cand
                .source_url
                .strip_prefix("file://")
                .unwrap_or(&cand.source_url);
            Path::new(clean)
                .join(&cand.location_href)
                .to_string_lossy()
                .to_string()
        } else {
            StorageName::new(&cand.repo_id)?
                .under(&cache_dir.join("packages"), &[&filename])?
                .to_string_lossy()
                .to_string()
        };

        // Traverse requires via SQLite normalized tables
        let reqs: Vec<(String, String, String)> = req_stmt
            .query_map(params![cand.pkg_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        for (cap_name, flag, req_evr) in reqs {
            if cap_name.is_empty() || cap_name.starts_with("rpmlib(") {
                continue;
            }
            let flag_opt = if flag.is_empty() {
                None
            } else {
                Some(flag.as_str())
            };
            if let Some(dep_pkg) =
                best_provider_from_sqlite(conn, &cap_name, flag_opt, &req_evr, host_arch)?
            {
                if dep_pkg.name != cand.name && !visited.contains(&dep_pkg.name) {
                    queue.push_back((dep_pkg.name, "dependency".to_string()));
                }
            } else if !host_satisfies_cap(&scan.packages, &cap_name, flag_opt, &req_evr) {
                missing_set.insert(cap_name);
            }
        }

        let item = BundlePackageItem {
            name: cand.name.clone(),
            repo_name: cand.repo_id.clone(),
            action,
            installed_evr: inst_evr,
            target_evr: cand.evr(),
            reason: reason.clone(),
            filename,
            size_bytes: cand.size_bytes,
            sha256: cand.pkg_sha256.clone(),
            full_path: tentative_path,
        };
        selected.insert(cand.name.clone(), (cand, item));
    }

    let mut items: Vec<BundlePackageItem> = Vec::with_capacity(selected.len());
    let mut payload_client: Option<reqwest::blocking::Client> = None;
    for (_, (cand, mut item)) in selected {
        if materialize_rpms {
            let (local_file, sha, sz) = ensure_cached_rpm_payload(
                cache_dir,
                &cand,
                &item.filename,
                settings,
                mirror_root,
                &mut payload_client,
            )?;
            item.full_path = local_file.to_string_lossy().to_string();
            if !sha.is_empty() {
                item.sha256 = sha;
            }
            if sz > 0 {
                item.size_bytes = sz;
            }
        } else if Path::new(&item.full_path).is_file() && item.sha256.is_empty() {
            if let Ok(b) = fs::read(&item.full_path) {
                item.sha256 = sha256_hex(&b);
                if item.size_bytes == 0 {
                    item.size_bytes = b.len() as u64;
                }
            }
        }
        items.push(item);
    }

    items.sort_by(|a, b| {
        let ra = if a.reason == "dependency" { 0 } else { 1 };
        let rb = if b.reason == "dependency" { 0 } else { 1 };
        ra.cmp(&rb).then_with(|| a.name.cmp(&b.name))
    });

    let total_size_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();

    Ok(BundlePlan {
        scan_id: scan.scan_id.clone(),
        hostname: scan.hostname.clone(),
        requested_packages: target_pkgs.to_vec(),
        resolved_items: items,
        missing_deps: missing_set.into_iter().collect(),
        total_size_bytes,
        dry_run_command:
            "tar -xzf rhel-patch-bundle.tar.gz && cd rhel-patch-bundle && sudo ./install.sh --dry-run"
                .to_string(),
        install_command:
            "tar -xzf rhel-patch-bundle.tar.gz && cd rhel-patch-bundle && sudo ./install.sh"
                .to_string(),
    })
}

fn find_mirror_cas_rpm(mirror_root: Option<&Path>, expected_sha: &str) -> Option<PathBuf> {
    let root = mirror_root?;
    let sha = expected_sha.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let p = root
        .join("pool")
        .join("sha256")
        .join(&sha[..2])
        .join(format!("{sha}.rpm"));
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

fn ensure_cached_rpm_payload(
    cache_dir: &Path,
    cand: &SqlitePkgCandidate,
    filename: &str,
    settings: &RepoConnectionSettings,
    mirror_root: Option<&Path>,
    payload_client: &mut Option<reqwest::blocking::Client>,
) -> Result<(PathBuf, String, u64)> {
    if cand.kind == "local" {
        let clean = cand
            .source_url
            .strip_prefix("file://")
            .unwrap_or(&cand.source_url);
        let direct = Path::new(clean).join(&cand.location_href);
        let p = if direct.is_file() {
            direct
        } else if let Some(cas) = find_mirror_cas_rpm(mirror_root, &cand.pkg_sha256) {
            cas
        } else {
            direct
        };
        let bytes = fs::read(&p)
            .with_context(|| format!("local RPM payload missing at {}", p.display()))?;
        let sha = sha256_hex(&bytes);
        if !cand.pkg_sha256.is_empty() && !sha.eq_ignore_ascii_case(&cand.pkg_sha256) {
            return Err(anyhow!(
                "local RPM sha256 mismatch for {}: expected {}, got {}",
                p.display(),
                cand.pkg_sha256,
                sha
            ));
        }
        return Ok((p, sha, bytes.len() as u64));
    }

    let pkg_dir = StorageName::new(&cand.repo_id)?.under(&cache_dir.join("packages"), &[])?;
    fs::create_dir_all(&pkg_dir)?;
    let dest = safe_join(&pkg_dir, [filename])?;

    if dest.is_file() {
        let bytes = fs::read(&dest)?;
        let sha = sha256_hex(&bytes);
        if cand.pkg_sha256.is_empty() || sha.eq_ignore_ascii_case(&cand.pkg_sha256) {
            return Ok((dest, sha, bytes.len() as u64));
        }
    }

    // Air-gap / local NAS mirror fast-path: match exact SHA-256 in `<mirror_root>/pool/sha256/`
    // before touching the network.
    if let Some(cas_path) = find_mirror_cas_rpm(mirror_root, &cand.pkg_sha256) {
        if let Ok(bytes) = fs::read(&cas_path) {
            let sha = sha256_hex(&bytes);
            if sha.eq_ignore_ascii_case(&cand.pkg_sha256) {
                return Ok((cas_path, sha, bytes.len() as u64));
            }
        }
    }

    let url = join_download_url(&cand.source_url, &cand.location_href);
    if payload_client.is_none() {
        *payload_client = Some(build_payload_http_client(settings)?);
    }
    let client = payload_client.as_ref().unwrap();
    let mut last_err: Option<anyhow::Error> = None;
    let mut downloaded: Option<Vec<u8>> = None;
    for attempt in 1..=3 {
        let res = client
            .get(&url)
            .send()
            .with_context(|| format!("download RPM {filename} ({url}) [attempt {attempt}/3]"))
            .and_then(|resp| {
                resp.error_for_status()
                    .with_context(|| format!("HTTP error fetching RPM {filename} ({url})"))
            })
            .and_then(|resp| {
                resp.bytes()
                    .map(|b| b.to_vec())
                    .with_context(|| format!("reading RPM body for {filename} ({url})"))
            });
        match res {
            Ok(bytes) => {
                downloaded = Some(bytes);
                break;
            }
            Err(e) => {
                last_err = Some(e);
                if attempt < 3 {
                    std::thread::sleep(std::time::Duration::from_millis(800 * attempt as u64));
                }
            }
        }
    }
    let bytes = match downloaded {
        Some(b) => b,
        None => {
            return Err(last_err.unwrap_or_else(|| anyhow!("failed to download RPM {url}")));
        }
    };

    let sha = sha256_hex(&bytes);
    if !cand.pkg_sha256.is_empty() && !sha.eq_ignore_ascii_case(&cand.pkg_sha256) {
        return Err(anyhow!(
            "downloaded RPM sha256 mismatch for {}: expected {}, got {}",
            url,
            cand.pkg_sha256,
            sha
        ));
    }
    let tmp_name = dest.with_extension("rpm.tmp");
    let tmp = safe_join(
        &pkg_dir,
        [tmp_name
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("invalid RPM name"))?],
    )?;
    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, &dest)?;
    Ok((dest, sha, bytes.len() as u64))
}

fn best_candidate_from_sqlite_for_os(
    conn: &Connection,
    name_or_nevra: &str,
    arch: &str,
    os_version: Option<&str>,
) -> Result<Option<SqlitePkgCandidate>> {
    let target_os = os_version.and_then(parse_target_os_version);
    let mut stmt = conn.prepare_cached(
        "SELECT p.pkg_id, p.repo_id, s.source_url, s.kind, s.priority,
                p.name, p.epoch, p.version, p.release, p.arch,
                p.location_href, p.pkg_sha256, p.size_bytes
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE s.enabled = 1
           AND (p.name = ?1 OR p.nevra = ?1)
           AND (p.arch = ?2 OR p.arch = 'noarch' OR ?2 = '')",
    )?;
    let mut cands: Vec<SqlitePkgCandidate> = stmt
        .query_map(params![name_or_nevra, arch], |r| {
            Ok(SqlitePkgCandidate {
                pkg_id: r.get(0)?,
                repo_id: r.get(1)?,
                source_url: r.get(2)?,
                kind: r.get(3)?,
                priority: r.get(4)?,
                name: r.get(5)?,
                epoch: r.get(6)?,
                version: r.get(7)?,
                release: r.get(8)?,
                arch: r.get(9)?,
                location_href: r.get(10)?,
                pkg_sha256: r.get(11)?,
                size_bytes: r.get::<_, i64>(12)?.max(0) as u64,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    cands.sort_by(|a, b| {
        release_match_rank(&a.release, target_os)
            .0
            .cmp(&release_match_rank(&b.release, target_os).0)
            .then_with(|| {
                compare_evr(
                    &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
                )
            })
            .then_with(|| a.priority.cmp(&b.priority))
    });
    Ok(cands.into_iter().next())
}

fn best_provider_from_sqlite(
    conn: &Connection,
    cap_name: &str,
    req_flag: Option<&str>,
    req_evr: &str,
    arch: &str,
) -> Result<Option<SqlitePkgCandidate>> {
    let mut stmt = conn.prepare_cached(
        "SELECT p.pkg_id, p.repo_id, s.source_url, s.kind, s.priority,
                p.name, p.epoch, p.version, p.release, p.arch,
                p.location_href, p.pkg_sha256, p.size_bytes, c.evr
         FROM repo_capabilities c
         JOIN repo_pkg_provides pp ON pp.cap_id = c.cap_id
         JOIN repo_packages p ON p.pkg_id = pp.pkg_id
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE s.enabled = 1 AND c.name = ?1",
    )?;
    let rows = stmt.query_map(params![cap_name], |r| {
        Ok((
            SqlitePkgCandidate {
                pkg_id: r.get(0)?,
                repo_id: r.get(1)?,
                source_url: r.get(2)?,
                kind: r.get(3)?,
                priority: r.get(4)?,
                name: r.get(5)?,
                epoch: r.get(6)?,
                version: r.get(7)?,
                release: r.get(8)?,
                arch: r.get(9)?,
                location_href: r.get(10)?,
                pkg_sha256: r.get(11)?,
                size_bytes: r.get::<_, i64>(12)?.max(0) as u64,
            },
            r.get::<_, String>(13)?,
        ))
    })?;

    let mut matching = Vec::new();
    for r in rows {
        let (cand, prov_evr) = r?;
        if !arch_ok(arch, &cand.arch) {
            continue;
        }
        if !check_evr_match(&prov_evr, req_flag, req_evr) {
            continue;
        }
        matching.push(cand);
    }

    matching.sort_by(|a, b| {
        a.priority.cmp(&b.priority).then_with(|| {
            compare_evr(
                &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
            )
        })
    });
    Ok(matching.into_iter().next())
}

fn host_satisfies_cap(
    pkgs: &[InstalledPackage],
    cap_name: &str,
    req_flag: Option<&str>,
    req_evr: &str,
) -> bool {
    for p in pkgs {
        if p.name == cap_name && check_evr_match(&p.evr(), req_flag, req_evr) {
            return true;
        }
        for pr in &p.provides {
            let (pname, pevr) = split_cap_str(pr);
            if pname == cap_name && check_evr_match(&pevr, req_flag, req_evr) {
                return true;
            }
        }
    }
    false
}

fn split_cap_str(s: &str) -> (String, String) {
    let s = s.trim();
    for sep in [" >= ", " <= ", " = ", " > ", " < "] {
        if let Some((left, right)) = s.split_once(sep) {
            let raw_evr = right.trim();
            let norm = if raw_evr.contains(':') {
                raw_evr.to_string()
            } else {
                format!("0:{}", raw_evr)
            };
            return (left.trim().to_string(), norm);
        }
    }
    (s.to_string(), String::new())
}

fn format_cap_display(name: &str, flag: &str, evr: &str) -> String {
    if flag.is_empty() || evr.is_empty() {
        return name.to_string();
    }
    let op = match flag {
        "GE" => ">=",
        "LE" => "<=",
        "GT" => ">",
        "LT" => "<",
        _ => "=",
    };
    let clean_evr = evr.strip_prefix("0:").unwrap_or(evr);
    format!("{} {} {}", name, op, clean_evr)
}

fn pick_best_pkg_id(conn: &Connection, name_or_nevra: &str, arch: &str) -> Result<Option<i64>> {
    pick_best_pkg_id_for_os(conn, name_or_nevra, arch, None)
}

fn pick_best_pkg_id_for_os(
    conn: &Connection,
    name_or_nevra: &str,
    arch: &str,
    os_version: Option<&str>,
) -> Result<Option<i64>> {
    Ok(best_candidate_from_sqlite_for_os(conn, name_or_nevra, arch, os_version)?.map(|c| c.pkg_id))
}

fn join_download_url(source_url: &str, href: &str) -> String {
    if href.is_empty() {
        return String::new();
    }
    format!(
        "{}/{}",
        source_url.trim_end_matches('/'),
        href.trim_start_matches('/')
    )
}

/// Returns rich metadata (`summary`, `description`, `url`, `license`, `srpm_name`,
/// direct dependencies, direct reverse dependents, provides/requires, and other
/// available versions) for a single package identified by name or NEVRA.
pub fn query_package_detail(
    conn: &Connection,
    name_or_nevra: &str,
    arch: &str,
    os_version: Option<&str>,
) -> Result<Option<JsonValue>> {
    let query = name_or_nevra.trim();
    if query.is_empty() {
        return Ok(None);
    }
    let arch = if arch.trim().is_empty() {
        "x86_64"
    } else {
        arch.trim()
    };
    let Some(cand) = best_candidate_from_sqlite_for_os(conn, query, arch, os_version)? else {
        return Ok(None);
    };

    let (srpm_name, summary, description, url, license, nevra, build_time, file_time): (
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        i64,
    ) = conn.query_row(
        "SELECT srpm_name, summary, description, url, license, nevra, build_time, file_time
         FROM repo_packages
         WHERE pkg_id = ?1",
        params![cand.pkg_id],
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
            ))
        },
    )?;

    let target_os = os_version.and_then(parse_target_os_version);
    let (_, rel_label) = release_match_rank(&cand.release, target_os);

    // Direct forward dependencies (grouped by target package name, keeping ALL via_capabilities + EVR/arch/size).
    struct DepGroup {
        repo_id: String,
        nevra: String,
        evr: String,
        arch: String,
        size_bytes: i64,
        caps: BTreeSet<String>,
    }
    let mut direct_dep_map: BTreeMap<String, DepGroup> = BTreeMap::new();
    let mut cap_to_providers: HashMap<String, Vec<(String, String, String, String)>> =
        HashMap::new();
    let mut direct_dst_ids: Vec<i64> = Vec::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT dp.pkg_id, dp.name, dp.repo_id, dp.nevra, dp.epoch, dp.version, dp.release, dp.arch, dp.size_bytes, d.via_cap
             FROM repo_resolved_deps d
             JOIN repo_packages dp ON dp.pkg_id = d.dst_pkg_id
             WHERE d.src_pkg_id = ?1
               AND (dp.arch = ?2 OR dp.arch = 'noarch' OR dp.arch = '')
             ORDER BY dp.name ASC",
        )?;
        let rows = stmt.query_map(params![cand.pkg_id, arch], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, String>(9)?,
            ))
        })?;
        for r in rows {
            let (dpid, dname, drepo, dnevra, dep, dver, drel, darch, dsize, via_cap) = r?;
            if dname == cand.name {
                continue;
            }
            let devr = format!("{dep}:{dver}-{drel}");
            direct_dst_ids.push(dpid);
            let provs = cap_to_providers.entry(via_cap.clone()).or_default();
            if !provs.iter().any(|p| p.0 == dname && p.1 == devr) {
                provs.push((dname.clone(), devr.clone(), drepo.clone(), dnevra.clone()));
            }
            let entry = direct_dep_map.entry(dname).or_insert_with(|| DepGroup {
                repo_id: drepo,
                nevra: dnevra,
                evr: devr,
                arch: darch,
                size_bytes: dsize,
                caps: BTreeSet::new(),
            });
            if !via_cap.is_empty() {
                entry.caps.insert(via_cap);
            }
        }
    }
    let direct_deps: Vec<JsonValue> = direct_dep_map
        .into_iter()
        .map(|(dname, g)| {
            let caps_vec: Vec<String> = g.caps.into_iter().collect();
            let first_cap = caps_vec.first().cloned().unwrap_or_default();
            obj(vec![
                ("name", JsonValue::String(dname)),
                ("repo_id", JsonValue::String(g.repo_id)),
                ("nevra", JsonValue::String(g.nevra)),
                ("evr", JsonValue::String(g.evr)),
                ("arch", JsonValue::String(g.arch)),
                ("size_bytes", JsonValue::Number(g.size_bytes as f64)),
                ("via_capability", JsonValue::String(first_cap)),
                ("via_capabilities", str_array(&caps_vec)),
            ])
        })
        .collect();

    // Direct 1-hop reverse dependents (grouped by source package name, keeping ALL via_capabilities).
    let mut reverse_dep_map: BTreeMap<String, DepGroup> = BTreeMap::new();
    let mut direct_src_ids: Vec<i64> = Vec::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT sp.pkg_id, sp.name, sp.repo_id, sp.nevra, sp.epoch, sp.version, sp.release, sp.arch, sp.size_bytes, d.via_cap
             FROM repo_resolved_deps d
             JOIN repo_packages sp ON sp.pkg_id = d.src_pkg_id
             WHERE d.dst_pkg_id = ?1
               AND (sp.arch = ?2 OR sp.arch = 'noarch' OR sp.arch = '')
             ORDER BY sp.name ASC",
        )?;
        let rows = stmt.query_map(params![cand.pkg_id, arch], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, String>(9)?,
            ))
        })?;
        for r in rows {
            let (spid, sname, srepo, snevra, sep, sver, srel, sarch, ssize, via_cap) = r?;
            if sname == cand.name {
                continue;
            }
            let sevr = format!("{sep}:{sver}-{srel}");
            direct_src_ids.push(spid);
            let entry = reverse_dep_map.entry(sname).or_insert_with(|| DepGroup {
                repo_id: srepo,
                nevra: snevra,
                evr: sevr,
                arch: sarch,
                size_bytes: ssize,
                caps: BTreeSet::new(),
            });
            if !via_cap.is_empty() {
                entry.caps.insert(via_cap);
            }
        }
    }
    let reverse_total_count = reverse_dep_map.len();
    let reverse_deps: Vec<JsonValue> = reverse_dep_map
        .into_iter()
        .take(100)
        .map(|(sname, g)| {
            let caps_vec: Vec<String> = g.caps.into_iter().collect();
            let first_cap = caps_vec.first().cloned().unwrap_or_default();
            obj(vec![
                ("name", JsonValue::String(sname)),
                ("repo_id", JsonValue::String(g.repo_id)),
                ("nevra", JsonValue::String(g.nevra)),
                ("evr", JsonValue::String(g.evr)),
                ("arch", JsonValue::String(g.arch)),
                ("size_bytes", JsonValue::Number(g.size_bytes as f64)),
                ("via_capability", JsonValue::String(first_cap)),
                ("via_capabilities", str_array(&caps_vec)),
            ])
        })
        .collect();

    // Missing / unresolved capabilities precomputed for this package.
    let mut missing_caps: BTreeSet<String> = BTreeSet::new();
    let mut missing_deps_json: Vec<JsonValue> = Vec::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT missing_cap, req_flag, req_evr
             FROM repo_missing_deps
             WHERE src_pkg_id = ?1
             ORDER BY missing_cap ASC",
        )?;
        for r in stmt.query_map(params![cand.pkg_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (mcap, mflag, mevr) = r?;
            missing_caps.insert(mcap.clone());
            let disp = format_cap_display(&mcap, &mflag, &mevr);
            missing_deps_json.push(obj(vec![
                ("capability", JsonValue::String(mcap)),
                ("flag", JsonValue::String(mflag)),
                ("evr", JsonValue::String(mevr)),
                ("display", JsonValue::String(disp)),
            ]));
        }
    }

    // Provides & Requires capabilities (plus resolved provider mapping for each Require).
    let mut provides: Vec<String> = Vec::new();
    let mut provide_names: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT c.name, c.flag, c.evr
             FROM repo_pkg_provides pp
             JOIN repo_capabilities c ON c.cap_id = pp.cap_id
             WHERE pp.pkg_id = ?1
             ORDER BY c.name ASC",
        )?;
        for r in stmt.query_map(params![cand.pkg_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (cname, cflag, cevr) = r?;
            provide_names.insert(cname.clone());
            provides.push(format_cap_display(&cname, &cflag, &cevr));
        }
    }
    let provides_total = provides.len();
    provides.truncate(150);

    let mut requires: Vec<String> = Vec::new();
    let mut requires_resolved: Vec<JsonValue> = Vec::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT c.name, c.flag, c.evr
             FROM repo_pkg_requires pr
             JOIN repo_capabilities c ON c.cap_id = pr.cap_id
             WHERE pr.pkg_id = ?1
             ORDER BY c.name ASC",
        )?;
        for r in stmt.query_map(params![cand.pkg_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (cname, cflag, cevr) = r?;
            let disp = format_cap_display(&cname, &cflag, &cevr);
            requires.push(disp.clone());
            if requires_resolved.len() < 150 {
                let kind = if cname.starts_with("rpmlib(") {
                    "rpmlib"
                } else if cname.starts_with('/') {
                    "file"
                } else if cname.contains(".so") {
                    "library"
                } else if cname.starts_with('(') {
                    "rich"
                } else {
                    "package"
                };
                let providers_json: Vec<JsonValue> = cap_to_providers
                    .get(&cname)
                    .map(|list| {
                        list.iter()
                            .take(6)
                            .map(|(pn, pevr, prepo, pnevra)| {
                                obj(vec![
                                    ("name", JsonValue::String(pn.clone())),
                                    ("evr", JsonValue::String(pevr.clone())),
                                    ("repo_id", JsonValue::String(prepo.clone())),
                                    ("nevra", JsonValue::String(pnevra.clone())),
                                ])
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let status = if kind == "rpmlib" {
                    "builtin"
                } else if missing_caps.contains(&cname) {
                    "missing"
                } else if !providers_json.is_empty() {
                    "resolved"
                } else if provide_names.contains(&cname) {
                    "self"
                } else {
                    "resolved"
                };
                requires_resolved.push(obj(vec![
                    ("capability", JsonValue::String(disp)),
                    ("name", JsonValue::String(cname)),
                    ("kind", JsonValue::String(kind.to_string())),
                    ("status", JsonValue::String(status.to_string())),
                    ("providers", JsonValue::Array(providers_json)),
                ]));
            }
        }
    }
    let requires_total = requires.len();
    requires.truncate(150);

    // Bounded 3-hop transitive BFS summary (fast indexed queries, max 400 visited packages per direction).
    let bfs_summary = |forward: bool, seeds: &[i64]| -> Result<(usize, Vec<usize>, bool)> {
        let max_depth: usize = 3;
        let max_nodes: usize = 400;
        let mut visited_ids: BTreeSet<i64> = BTreeSet::new();
        let mut visited_names: BTreeSet<String> = BTreeSet::new();
        visited_ids.insert(cand.pkg_id);
        visited_names.insert(cand.name.clone());
        let mut by_depth: Vec<usize> = vec![0; max_depth];
        let mut queue: VecDeque<(i64, usize)> = VecDeque::new();
        let mut truncated = false;

        let mut stmt_name = conn.prepare_cached("SELECT name FROM repo_packages WHERE pkg_id = ?1")?;
        for &sid in seeds {
            if visited_ids.insert(sid) {
                if let Ok(nm) = stmt_name.query_row(params![sid], |r| r.get::<_, String>(0)) {
                    if visited_names.insert(nm) {
                        by_depth[0] += 1;
                    }
                }
                queue.push_back((sid, 1));
                if visited_ids.len() >= max_nodes {
                    truncated = true;
                    break;
                }
            }
        }
        let sql = if forward {
            "SELECT dp.pkg_id, dp.name
             FROM repo_resolved_deps d
             JOIN repo_packages dp ON dp.pkg_id = d.dst_pkg_id
             WHERE d.src_pkg_id = ?1
               AND (dp.arch = ?2 OR dp.arch = 'noarch' OR dp.arch = '')"
        } else {
            "SELECT sp.pkg_id, sp.name
             FROM repo_resolved_deps d
             JOIN repo_packages sp ON sp.pkg_id = d.src_pkg_id
             WHERE d.dst_pkg_id = ?1
               AND (sp.arch = ?2 OR sp.arch = 'noarch' OR sp.arch = '')"
        };
        let mut stmt = conn.prepare_cached(sql)?;
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth || truncated {
                continue;
            }
            let next_rows = stmt.query_map(params![cur, arch], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })?;
            for nr in next_rows {
                let (nid, nname) = nr?;
                if visited_ids.insert(nid) {
                    if visited_names.insert(nname) {
                        by_depth[depth] += 1;
                    }
                    queue.push_back((nid, depth + 1));
                    if visited_ids.len() >= max_nodes {
                        truncated = true;
                        break;
                    }
                }
            }
        }
        let total = visited_names.len().saturating_sub(1);
        Ok((total, by_depth, truncated))
    };
    let (fwd_total, fwd_depths, fwd_trunc) = bfs_summary(true, &direct_dst_ids)?;
    let (rev_trans_total, rev_depths, rev_trunc) = bfs_summary(false, &direct_src_ids)?;
    let systemd_units = query_systemd_units_for_packages(conn, std::slice::from_ref(&cand.name))?
        .remove(&cand.name)
        .unwrap_or_default();

    // Other available versions of the same package name in enabled repos.
    let mut all_versions: Vec<(u8, String, String, String, i32, JsonValue)> = Vec::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT p.pkg_id, p.repo_id, p.nevra, p.epoch, p.version, p.release, p.arch, s.priority, p.build_time
             FROM repo_packages p
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1
               AND p.name = ?1
               AND (p.arch = ?2 OR p.arch = 'noarch' OR ?2 = '')",
        )?;
        let rows = stmt.query_map(params![cand.name, arch], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i32>(7)?,
                r.get::<_, i64>(8)?,
            ))
        })?;
        for r in rows {
            let (pid, repo_id, v_nevra, ep, ver, rel, v_arch, prio, v_bt) = r?;
            let (r_rank, r_lbl) = release_match_rank(&rel, target_os);
            let item = obj(vec![
                ("pkg_id", JsonValue::Number(pid as f64)),
                ("repo_id", JsonValue::String(repo_id)),
                ("nevra", JsonValue::String(v_nevra)),
                ("evr", JsonValue::String(format!("{ep}:{ver}-{rel}"))),
                ("arch", JsonValue::String(v_arch)),
                ("release_match", JsonValue::String(r_lbl.to_string())),
                ("build_time", JsonValue::Number(v_bt as f64)),
                (
                    "build_time_iso",
                    JsonValue::String(format_build_time_iso(v_bt)),
                ),
                ("selected", JsonValue::Bool(pid == cand.pkg_id)),
            ]);
            all_versions.push((r_rank, ep, ver, rel, prio, item));
        }
    }
    all_versions.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| compare_evr(&b.1, &b.2, &b.3, &a.1, &a.2, &a.3))
            .then_with(|| a.4.cmp(&b.4))
    });
    let total_versions = all_versions.len();
    let other_versions: Vec<JsonValue> = all_versions
        .into_iter()
        .take(15)
        .map(|(_, _, _, _, _, item)| item)
        .collect();

    let download_url = join_download_url(&cand.source_url, &cand.location_href);

    Ok(Some(obj(vec![
        ("pkg_id", JsonValue::Number(cand.pkg_id as f64)),
        ("repo_id", JsonValue::String(cand.repo_id.clone())),
        ("nevra", JsonValue::String(nevra)),
        ("name", JsonValue::String(cand.name.clone())),
        ("epoch", JsonValue::String(cand.epoch.clone())),
        ("version", JsonValue::String(cand.version.clone())),
        ("release", JsonValue::String(cand.release.clone())),
        ("evr", JsonValue::String(cand.evr())),
        ("arch", JsonValue::String(cand.arch.clone())),
        ("srpm_name", JsonValue::String(srpm_name)),
        ("size_bytes", JsonValue::Number(cand.size_bytes as f64)),
        ("build_time", JsonValue::Number(build_time as f64)),
        (
            "build_time_iso",
            JsonValue::String(format_build_time_iso(build_time)),
        ),
        ("file_time", JsonValue::Number(file_time as f64)),
        ("pkg_sha256", JsonValue::String(cand.pkg_sha256.clone())),
        (
            "location_href",
            JsonValue::String(cand.location_href.clone()),
        ),
        ("download_url", JsonValue::String(download_url)),
        ("release_match", JsonValue::String(rel_label.to_string())),
        ("summary", JsonValue::String(summary)),
        ("description", JsonValue::String(description)),
        ("url", JsonValue::String(url)),
        ("license", JsonValue::String(license)),
        ("direct_dependencies", JsonValue::Array(direct_deps)),
        ("reverse_dependents", JsonValue::Array(reverse_deps)),
        (
            "reverse_total_count",
            JsonValue::Number(reverse_total_count as f64),
        ),
        ("missing_dependencies", JsonValue::Array(missing_deps_json)),
        ("requires_resolved", JsonValue::Array(requires_resolved)),
        ("systemd_units", str_array(&systemd_units)),
        (
            "transitive_summary",
            obj(vec![
                ("forward_total", JsonValue::Number(fwd_total as f64)),
                (
                    "forward_by_depth",
                    JsonValue::Array(
                        fwd_depths
                            .into_iter()
                            .map(|n| JsonValue::Number(n as f64))
                            .collect(),
                    ),
                ),
                ("forward_truncated", JsonValue::Bool(fwd_trunc)),
                ("reverse_total", JsonValue::Number(rev_trans_total as f64)),
                (
                    "reverse_by_depth",
                    JsonValue::Array(
                        rev_depths
                            .into_iter()
                            .map(|n| JsonValue::Number(n as f64))
                            .collect(),
                    ),
                ),
                ("reverse_truncated", JsonValue::Bool(rev_trunc)),
            ]),
        ),
        ("provides", str_array(&provides)),
        ("provides_total", JsonValue::Number(provides_total as f64)),
        (
            "files",
            str_array(
                &provide_names
                    .iter()
                    .filter(|s| s.starts_with('/'))
                    .cloned()
                    .collect::<Vec<_>>(),
            ),
        ),
        ("requires", str_array(&requires)),
        ("requires_total", JsonValue::Number(requires_total as f64)),
        ("available_versions", JsonValue::Array(other_versions)),
        ("total_versions", JsonValue::Number(total_versions as f64)),
    ])))
}

/// Discovers systemd `.service` unit names shipped under `/etc/systemd/system/` or
/// `/usr/lib/systemd/system/` by the given package names in enabled repositories.
pub fn query_systemd_units_for_packages(
    conn: &Connection,
    pkg_names: &[String],
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT c.name
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         JOIN repo_pkg_provides pp ON pp.pkg_id = p.pkg_id
         JOIN repo_capabilities c ON c.cap_id = pp.cap_id
         WHERE s.enabled = 1
           AND p.name = ?1
           AND c.name LIKE '%/systemd/system/%.service%'",
    )?;
    for name in pkg_names {
        if out.contains_key(name) {
            continue;
        }
        let rows = stmt.query_map(params![name], |r| r.get::<_, String>(0))?;
        for cap in rows.flatten() {
            if let Some(after) = cap.split("/systemd/system/").nth(1) {
                let first_seg = after.split('/').next().unwrap_or("");
                let unit = first_seg.strip_suffix(".d").unwrap_or(first_seg);
                if unit.ends_with(".service") && !unit.contains('@') {
                    out.entry(name.clone())
                        .or_default()
                        .insert(unit.to_string());
                }
            }
        }
    }
    Ok(out
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect())
}

pub fn classify_file_kind(path: &str) -> &'static str {
    let p = path.trim();
    if p.contains("/systemd/system/") && (p.ends_with(".service") || p.ends_with(".socket") || p.ends_with(".timer")) {
        "service"
    } else if p.starts_with("/usr/bin/")
        || p.starts_with("/usr/sbin/")
        || p.starts_with("/bin/")
        || p.starts_with("/sbin/")
        || p.starts_with("/usr/libexec/")
    {
        "executable"
    } else if p.starts_with("/etc/") {
        "config"
    } else if p.contains(".so") {
        "library"
    } else {
        "file"
    }
}

/// Reverse lookup (`rpm -qf` style): finds enabled repository packages owning or providing a
/// file path, executable name (e.g. `curl` or `/usr/bin/curl`), config file, or shared library.
pub fn query_file_owners(
    conn: &Connection,
    path_query: &str,
    arch: &str,
    os_version: Option<&str>,
    limit: usize,
) -> Result<JsonValue> {
    let q = path_query.trim();
    if q.is_empty() {
        return Ok(obj(vec![
            ("query", JsonValue::String(String::new())),
            ("total", JsonValue::Number(0.0)),
            ("matches", JsonValue::Array(Vec::new())),
        ]));
    }
    let arch = if arch.trim().is_empty() {
        "x86_64"
    } else {
        arch.trim()
    };
    let target_os = os_version.and_then(parse_target_os_version);
    let max_rows = limit.clamp(1, 200);

    // Build exact candidate paths (including UsrMove aliases and bare command names).
    let mut exact_paths: Vec<String> = vec![q.to_string()];
    if q.starts_with('/') {
        if let Some(rest) = q.strip_prefix("/usr/") {
            if rest.starts_with("bin/")
                || rest.starts_with("sbin/")
                || rest.starts_with("lib/")
                || rest.starts_with("lib64/")
            {
                exact_paths.push(format!("/{rest}"));
            }
        } else if q.starts_with("/bin/")
            || q.starts_with("/sbin/")
            || q.starts_with("/lib/")
            || q.starts_with("/lib64/")
        {
            exact_paths.push(format!("/usr{q}"));
        }
    } else if !q.contains('/') && !q.contains(".so") {
        exact_paths.push(format!("/usr/bin/{q}"));
        exact_paths.push(format!("/usr/sbin/{q}"));
        exact_paths.push(format!("/bin/{q}"));
        exact_paths.push(format!("/sbin/{q}"));
    }

    struct RawMatch {
        rank: u8,
        rel_rank: u8,
        file_path: String,
        name: String,
        epoch: String,
        version: String,
        release: String,
        arch: String,
        repo_id: String,
        nevra: String,
        prio: i32,
    }

    let mut found: Vec<RawMatch> = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();

    // 1. Exact capability / file path lookup (uses idx on repo_capabilities.name)
    {
        let mut stmt = conn.prepare_cached(
            "SELECT c.name, p.name, p.epoch, p.version, p.release, p.arch, p.repo_id, p.nevra, s.priority
             FROM repo_capabilities c
             JOIN repo_pkg_provides pp ON pp.cap_id = c.cap_id
             JOIN repo_packages p ON p.pkg_id = pp.pkg_id
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1
               AND c.name = ?1
               AND (p.arch = ?2 OR p.arch = 'noarch' OR ?2 = '')
             LIMIT 120",
        )?;
        for cand_path in &exact_paths {
            let rows = stmt.query_map(params![cand_path, arch], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i32>(8)?,
                ))
            })?;
            for row in rows {
                let (fp, pn, ep, ver, rel, pa, rid, nevra, prio) = row?;
                if seen.insert((fp.clone(), pn.clone(), rid.clone())) {
                    let (rr, _) = release_match_rank(&rel, target_os);
                    found.push(RawMatch {
                        rank: if fp == q { 0 } else { 1 },
                        rel_rank: rr,
                        file_path: fp,
                        name: pn,
                        epoch: ep,
                        version: ver,
                        release: rel,
                        arch: pa,
                        repo_id: rid,
                        nevra,
                        prio,
                    });
                }
            }
        }
    }

    // 2. Substring fallback across indexed files & shared libraries
    if found.len() < max_rows {
        let like_pat = if q.starts_with('/') || q.contains(".so") {
            format!("%{q}%")
        } else {
            format!("%/{q}%")
        };
        let mut stmt = conn.prepare_cached(
            "SELECT c.name, p.name, p.epoch, p.version, p.release, p.arch, p.repo_id, p.nevra, s.priority
             FROM repo_capabilities c
             JOIN repo_pkg_provides pp ON pp.cap_id = c.cap_id
             JOIN repo_packages p ON p.pkg_id = pp.pkg_id
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1
               AND (c.name LIKE '/%' OR c.name LIKE '%.so%')
               AND c.name LIKE ?1
               AND (p.arch = ?2 OR p.arch = 'noarch' OR ?2 = '')
             LIMIT 250",
        )?;
        let rows = stmt.query_map(params![like_pat, arch], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i32>(8)?,
            ))
        })?;
        for row in rows {
            let (fp, pn, ep, ver, rel, pa, rid, nevra, prio) = row?;
            if seen.insert((fp.clone(), pn.clone(), rid.clone())) {
                let (rr, _) = release_match_rank(&rel, target_os);
                let is_exec = classify_file_kind(&fp) == "executable";
                found.push(RawMatch {
                    rank: if is_exec { 2 } else { 3 },
                    rel_rank: rr,
                    file_path: fp,
                    name: pn,
                    epoch: ep,
                    version: ver,
                    release: rel,
                    arch: pa,
                    repo_id: rid,
                    nevra,
                    prio,
                });
            }
        }
    }

    found.sort_by(|a, b| {
        a.rank
            .cmp(&b.rank)
            .then_with(|| a.rel_rank.cmp(&b.rel_rank))
            .then_with(|| a.file_path.len().cmp(&b.file_path.len()))
            .then_with(|| compare_evr(&b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release))
            .then_with(|| a.prio.cmp(&b.prio))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Deduplicate to best EVR per (file_path, pkg_name)
    let mut best_per_pair: Vec<JsonValue> = Vec::new();
    let mut emitted_pair: BTreeSet<(String, String)> = BTreeSet::new();
    for m in found {
        if !emitted_pair.insert((m.file_path.clone(), m.name.clone())) {
            continue;
        }
        let kind = classify_file_kind(&m.file_path);
        let evr = format!("{}:{}-{}", m.epoch, m.version, m.release);
        best_per_pair.push(obj(vec![
            ("file_path", JsonValue::String(m.file_path)),
            ("kind", JsonValue::String(kind.to_string())),
            ("name", JsonValue::String(m.name)),
            ("evr", JsonValue::String(evr)),
            ("arch", JsonValue::String(m.arch)),
            ("repo_id", JsonValue::String(m.repo_id)),
            ("nevra", JsonValue::String(m.nevra)),
            ("source", JsonValue::String("repocache".to_string())),
        ]));
        if best_per_pair.len() >= max_rows {
            break;
        }
    }

    Ok(obj(vec![
        ("query", JsonValue::String(q.to_string())),
        ("total", JsonValue::Number(best_per_pair.len() as f64)),
        ("matches", JsonValue::Array(best_per_pair)),
    ]))
}

pub fn query_module_streams(conn: &Connection, repo_id_filter: Option<&str>) -> Result<JsonValue> {
    let repo_f = repo_id_filter.unwrap_or("").trim();
    let mut stmt = conn.prepare(
        "SELECT m.repo_id, m.module_name, m.stream, m.version, m.context, m.arch, m.is_default
         FROM repo_module_streams m
         JOIN repo_sources s ON s.repo_id = m.repo_id
         WHERE s.enabled = 1
           AND (?1 = '' OR m.repo_id = ?1)
         ORDER BY m.module_name ASC, m.stream ASC, m.version DESC, m.repo_id ASC",
    )?;
    let mut art_stmt = conn.prepare_cached(
        "SELECT nevra FROM repo_module_artifacts
         WHERE repo_id = ?1 AND module_name = ?2 AND stream = ?3
           AND version = ?4 AND context = ?5 AND arch = ?6
         ORDER BY nevra ASC",
    )?;

    let rows: Vec<(String, String, String, String, String, String, i32)> = stmt
        .query_map(params![repo_f], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut out = Vec::with_capacity(rows.len());
    for (repo_id, module_name, stream, version, context, arch, is_default) in rows {
        let artifacts: Vec<String> = art_stmt
            .query_map(
                params![repo_id, module_name, stream, version, context, arch],
                |r| r.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out.push(obj(vec![
            ("repo_id", JsonValue::String(repo_id)),
            ("module_name", JsonValue::String(module_name)),
            ("stream", JsonValue::String(stream)),
            ("version", JsonValue::String(version)),
            ("context", JsonValue::String(context)),
            ("arch", JsonValue::String(arch)),
            ("is_default", JsonValue::Bool(is_default != 0)),
            ("artifact_count", JsonValue::Number(artifacts.len() as f64)),
            ("artifacts", str_array(&artifacts)),
        ]));
    }
    Ok(JsonValue::Array(out))
}

pub fn query_advisories(
    conn: &Connection,
    repo_id_filter: Option<&str>,
    cve_filter: Option<&str>,
    limit: usize,
) -> Result<JsonValue> {
    let repo_f = repo_id_filter.unwrap_or("").trim();
    let cve_f = cve_filter.unwrap_or("").trim();
    let eff_limit = if limit == 0 { 100 } else { limit.min(5000) };

    let mut stmt = conn.prepare(
        "SELECT a.repo_id, a.advisory_id, a.adv_type, a.severity, a.title, a.issued_at, a.updated_at
         FROM repo_advisories a
         JOIN repo_sources s ON s.repo_id = a.repo_id
         WHERE s.enabled = 1
           AND (?1 = '' OR a.repo_id = ?1)
           AND (?2 = '' OR EXISTS (
               SELECT 1 FROM repo_advisory_cves c
               WHERE c.repo_id = a.repo_id
                 AND c.advisory_id = a.advisory_id
                 AND UPPER(c.cve_id) = UPPER(?2)
           ))
         ORDER BY a.updated_at DESC, a.issued_at DESC, a.advisory_id DESC
         LIMIT ?3",
    )?;
    let mut cve_stmt = conn.prepare_cached(
        "SELECT cve_id FROM repo_advisory_cves
         WHERE repo_id = ?1 AND advisory_id = ?2
         ORDER BY cve_id ASC",
    )?;
    let mut pkg_stmt = conn.prepare_cached(
        "SELECT pkg_name, epoch, version, release, arch, filename
         FROM repo_advisory_packages
         WHERE repo_id = ?1 AND advisory_id = ?2
         ORDER BY pkg_name ASC, arch ASC, filename ASC",
    )?;

    let rows: Vec<(String, String, String, String, String, String, String)> = stmt
        .query_map(params![repo_f, cve_f, eff_limit as i64], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut out = Vec::with_capacity(rows.len());
    for (repo_id, advisory_id, adv_type, severity, title, issued_at, updated_at) in rows {
        let cves: Vec<String> = cve_stmt
            .query_map(params![repo_id, advisory_id], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let packages: Vec<JsonValue> = pkg_stmt
            .query_map(params![repo_id, advisory_id], |r| {
                Ok(obj(vec![
                    ("pkg_name", JsonValue::String(r.get(0)?)),
                    ("epoch", JsonValue::String(r.get(1)?)),
                    ("version", JsonValue::String(r.get(2)?)),
                    ("release", JsonValue::String(r.get(3)?)),
                    ("arch", JsonValue::String(r.get(4)?)),
                    ("filename", JsonValue::String(r.get(5)?)),
                ]))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        out.push(obj(vec![
            ("repo_id", JsonValue::String(repo_id)),
            ("advisory_id", JsonValue::String(advisory_id)),
            ("adv_type", JsonValue::String(adv_type)),
            ("severity", JsonValue::String(severity)),
            ("title", JsonValue::String(title)),
            ("issued_at", JsonValue::String(issued_at)),
            ("updated_at", JsonValue::String(updated_at)),
            ("cves", str_array(&cves)),
            ("packages", JsonValue::Array(packages)),
        ]));
    }
    Ok(JsonValue::Array(out))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRepoProfile {
    pub os_version: String,
    pub major: u32,
    pub minor: Option<u32>,
    pub eus: bool,
    pub arch: String,
    pub extra_tags: Vec<String>,
    pub repo_ids: Vec<String>,
    pub core_repos: Vec<String>,
    pub addon_repos: Vec<String>,
    pub fallback_used: bool,
    pub notes: Vec<String>,
}

impl HostRepoProfile {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("os_version", JsonValue::String(self.os_version.clone())),
            ("major", JsonValue::Number(self.major as f64)),
            (
                "minor",
                self.minor
                    .map(|m| JsonValue::Number(m as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("eus", JsonValue::Bool(self.eus)),
            ("arch", JsonValue::String(self.arch.clone())),
            ("extra_tags", str_array(&self.extra_tags)),
            ("repo_ids", str_array(&self.repo_ids)),
            ("core_repos", str_array(&self.core_repos)),
            ("addon_repos", str_array(&self.addon_repos)),
            ("fallback_used", JsonValue::Bool(self.fallback_used)),
            ("notes", str_array(&self.notes)),
        ])
    }
}

fn is_core_rhel_repo(repo_id: &str) -> bool {
    let lower = repo_id.to_ascii_lowercase();
    lower.starts_with("rhel-")
        && (lower.contains("-baseos-")
            || lower.contains("-appstream-")
            || lower.contains("-codeready-builder-"))
}

fn extract_repo_el_major_minor(repo_id: &str) -> Option<(u32, Option<u32>)> {
    let lower = repo_id.to_ascii_lowercase();
    for seg in lower.split('-') {
        if let Some(rest) = seg.strip_prefix("rhel").or_else(|| seg.strip_prefix("el")) {
            if !rest.is_empty() {
                if let Some((maj, min)) = rest.split_once('.') {
                    if let (Ok(m), Ok(n)) = (maj.parse::<u32>(), min.parse::<u32>()) {
                        return Some((m, Some(n)));
                    }
                } else if let Ok(m) = rest.parse::<u32>() {
                    return Some((m, None));
                }
            }
        }
    }
    // Check `epel-9-x86_64` or `rhel-9-...` style where major is its own hyphen segment.
    let segs: Vec<&str> = lower.split('-').collect();
    for win in segs.windows(2) {
        if matches!(win[0], "epel" | "rhel" | "el") {
            if let Ok(m) = win[1].parse::<u32>() {
                return Some((m, None));
            }
        }
    }
    None
}

fn is_addon_compatible_with_os(
    repo_id: &str,
    major: u32,
    minor_opt: Option<u32>,
    arch: &str,
) -> bool {
    if is_core_rhel_repo(repo_id) {
        return false;
    }
    let lower = repo_id.to_ascii_lowercase();
    let known_arches = ["x86_64", "aarch64", "ppc64le", "s390x"];
    let has_known_arch = known_arches
        .iter()
        .any(|a| lower.ends_with(&format!("-{a}")) || lower.contains(&format!("-{a}-")));
    if has_known_arch {
        let arch_l = arch.to_ascii_lowercase();
        if !lower.ends_with(&format!("-{arch_l}")) && !lower.contains(&format!("-{arch_l}-")) {
            return false;
        }
    }
    if let Some((r_maj, r_min_opt)) = extract_repo_el_major_minor(&lower) {
        if r_maj != major {
            return false;
        }
        if let Some(r_min) = r_min_opt {
            if minor_opt != Some(r_min) {
                return false;
            }
        }
    }
    true
}

fn normalize_profile_tag(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    for prefix in ["addon:", "addon=", "repo:", "repo=", "product=", "product:"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            return rest.trim().to_string();
        }
    }
    lower
}

fn addon_matches_tag(repo_id: &str, tag: &str) -> bool {
    if tag.is_empty() {
        return false;
    }
    if tag == "*" || tag == "all" || tag == "addons" || tag == "all-addons" {
        return true;
    }
    let lower = repo_id.to_ascii_lowercase();
    match tag {
        "epel" => lower.starts_with("epel-"),
        "cuda" | "gpu" => lower.starts_with("cuda-"),
        "nvidia" => lower.starts_with("cuda-") || lower.starts_with("nvidia-"),
        "docker" | "docker-ce" => lower.starts_with("docker-"),
        "doca" => lower.starts_with("doca-"),
        "k8s" | "kubernetes" => lower.starts_with("k8s-"),
        "pgdg" | "postgres" | "postgresql" => lower.starts_with("pgdg-"),
        "temurin" | "java" | "jdk" => lower.starts_with("temurin-"),
        "nodesource" | "nodejs" => lower.starts_with("nodesource-"),
        _ => {
            lower == tag
                || lower.starts_with(&format!("{tag}-"))
                || lower.contains(&format!("-{tag}-"))
                || (tag.starts_with("node") && lower.starts_with(&format!("nodesource-{tag}")))
        }
    }
}

pub fn resolve_host_repo_profile(
    conn: &Connection,
    os_version: &str,
    eus: bool,
    extra_tags: &[String],
) -> Result<HostRepoProfile> {
    let (major, minor_opt) = parse_target_os_version(os_version)
        .ok_or_else(|| anyhow!("invalid os_version '{}'", os_version))?;

    let mut arch = "x86_64".to_string();
    let mut normalized_tags = Vec::new();
    for raw in extra_tags {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(a) = lower
            .strip_prefix("arch=")
            .or_else(|| lower.strip_prefix("arch:"))
        {
            if !a.trim().is_empty() {
                arch = a.trim().to_string();
                continue;
            }
        }
        normalized_tags.push(normalize_profile_tag(trimmed));
    }

    let enabled_repos: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT repo_id FROM repo_sources WHERE enabled = 1 ORDER BY priority ASC, repo_id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    let enabled_set: BTreeSet<&str> = enabled_repos.iter().map(String::as_str).collect();

    let pick_first = |candidates: Vec<String>| -> Option<String> {
        candidates
            .into_iter()
            .find(|c| enabled_set.contains(c.as_str()))
    };

    let mut core_repos = Vec::new();
    let mut notes = Vec::new();
    let mut fallback_used = false;

    let (baseos_cands, appstream_cands, crb_cands) = match minor_opt {
        Some(minor) if eus => (
            vec![
                format!("rhel-{major}.{minor}-eus-baseos-{arch}"),
                format!("rhel-{major}.{minor}-baseos-{arch}"),
                format!("rhel-{major}-baseos-{arch}"),
            ],
            vec![
                format!("rhel-{major}.{minor}-eus-appstream-{arch}"),
                format!("rhel-{major}.{minor}-appstream-{arch}"),
                format!("rhel-{major}-appstream-{arch}"),
            ],
            vec![
                format!("rhel-{major}.{minor}-eus-codeready-builder-{arch}"),
                format!("rhel-{major}.{minor}-codeready-builder-{arch}"),
                format!("rhel-{major}-codeready-builder-{arch}"),
            ],
        ),
        Some(minor) => (
            vec![
                format!("rhel-{major}.{minor}-baseos-{arch}"),
                format!("rhel-{major}-baseos-{arch}"),
            ],
            vec![
                format!("rhel-{major}.{minor}-appstream-{arch}"),
                format!("rhel-{major}-appstream-{arch}"),
            ],
            vec![
                format!("rhel-{major}.{minor}-codeready-builder-{arch}"),
                format!("rhel-{major}-codeready-builder-{arch}"),
            ],
        ),
        None => (
            vec![format!("rhel-{major}-baseos-{arch}")],
            vec![format!("rhel-{major}-appstream-{arch}")],
            vec![format!("rhel-{major}-codeready-builder-{arch}")],
        ),
    };

    if let Some(chosen) = pick_first(baseos_cands.clone()) {
        if chosen != baseos_cands[0] {
            fallback_used = true;
            notes.push(format!(
                "BaseOS fell back from {} to {}",
                baseos_cands[0], chosen
            ));
        }
        core_repos.push(chosen);
    }
    if let Some(chosen) = pick_first(appstream_cands.clone()) {
        if chosen != appstream_cands[0] {
            fallback_used = true;
            notes.push(format!(
                "AppStream fell back from {} to {}",
                appstream_cands[0], chosen
            ));
        }
        core_repos.push(chosen);
    }
    if let Some(chosen) = pick_first(crb_cands) {
        core_repos.push(chosen);
    }

    let mut addon_repos = Vec::new();
    if !normalized_tags.is_empty() {
        for repo_id in &enabled_repos {
            if !is_addon_compatible_with_os(repo_id, major, minor_opt, &arch) {
                continue;
            }
            if normalized_tags
                .iter()
                .any(|t| addon_matches_tag(repo_id, t))
            {
                addon_repos.push(repo_id.clone());
            }
        }
    }

    let mut repo_ids = core_repos.clone();
    for a in &addon_repos {
        if !repo_ids.contains(a) {
            repo_ids.push(a.clone());
        }
    }

    Ok(HostRepoProfile {
        os_version: os_version.trim().to_string(),
        major,
        minor: minor_opt,
        eus,
        arch,
        extra_tags: extra_tags.to_vec(),
        repo_ids,
        core_repos,
        addon_repos,
        fallback_used,
        notes,
    })
}
