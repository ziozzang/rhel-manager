//! SQL query helpers over `repocache.sqlite` for fast search, cross-repo dependency planning,
//! download manifest generation, and broken/unmirrored dependency auditing.

use std::collections::{BTreeSet, VecDeque};

use anyhow::Result;
use rhel_core::json::{obj, str_array, JsonValue};
use rhel_core::rpmver::compare_evr;
use rusqlite::{params, Connection};

pub fn query_sources(conn: &Connection) -> Result<JsonValue> {
    let mut stmt = conn.prepare(
        "SELECT repo_id, source_url, kind, priority, enabled, primary_sha256, pkg_count, synced_at
         FROM repo_sources
         ORDER BY priority ASC, repo_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(obj(vec![
            ("repo_id", JsonValue::String(r.get(0)?)),
            ("source_url", JsonValue::String(r.get(1)?)),
            ("kind", JsonValue::String(r.get(2)?)),
            ("priority", JsonValue::Number(r.get::<_, i32>(3)? as f64)),
            ("enabled", JsonValue::Bool(r.get::<_, i32>(4)? != 0)),
            ("primary_sha256", JsonValue::String(r.get(5)?)),
            ("pkg_count", JsonValue::Number(r.get::<_, i64>(6)? as f64)),
            ("synced_at", JsonValue::String(r.get(7)?)),
        ]))
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(JsonValue::Array(out))
}

pub fn search_packages(
    conn: &Connection,
    query: &str,
    repo_filter: Option<&str>,
    arch_filter: Option<&str>,
    limit: usize,
) -> Result<JsonValue> {
    let like_pat = format!("%{}%", query.trim());
    let repo_f = repo_filter.unwrap_or("").trim();
    let arch_f = arch_filter.unwrap_or("").trim();

    let mut stmt = conn.prepare(
        "SELECT p.pkg_id, p.repo_id, p.nevra, p.name, p.epoch, p.version, p.release, p.arch,
                p.srpm_name, p.location_href, p.pkg_sha256, p.size_bytes, p.summary, s.source_url
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE s.enabled = 1
           AND (?1 = '%%' OR p.name LIKE ?1 OR p.srpm_name LIKE ?1 OR p.nevra LIKE ?1)
           AND (?2 = '' OR p.repo_id = ?2)
           AND (?3 = '' OR p.arch = ?3 OR p.arch = 'noarch')
         ORDER BY s.priority ASC, p.name ASC
         LIMIT ?4",
    )?;

    let rows = stmt.query_map(
        params![like_pat, repo_f, arch_f, limit.max(1) as i64],
        |r| {
            let href: String = r.get(9)?;
            let src_url: String = r.get(13)?;
            let download_url = join_download_url(&src_url, &href);
            Ok(obj(vec![
                ("pkg_id", JsonValue::Number(r.get::<_, i64>(0)? as f64)),
                ("repo_id", JsonValue::String(r.get(1)?)),
                ("nevra", JsonValue::String(r.get(2)?)),
                ("name", JsonValue::String(r.get(3)?)),
                ("epoch", JsonValue::String(r.get(4)?)),
                ("version", JsonValue::String(r.get(5)?)),
                ("release", JsonValue::String(r.get(6)?)),
                ("arch", JsonValue::String(r.get(7)?)),
                ("srpm_name", JsonValue::String(r.get(8)?)),
                ("location_href", JsonValue::String(href)),
                ("download_url", JsonValue::String(download_url)),
                ("pkg_sha256", JsonValue::String(r.get(10)?)),
                ("size_bytes", JsonValue::Number(r.get::<_, i64>(11)? as f64)),
                ("summary", JsonValue::String(r.get(12)?)),
            ]))
        },
    )?;

    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(JsonValue::Array(out))
}

/// Computes a full cross-repository transitive resolution plan, exact download manifest
/// (`download_url`, `pkg_sha256`, `size_bytes`), reverse blast radius, and missing dependencies
/// directly from the indexed `repocache.sqlite` tables.
pub fn query_dependency_plan(
    conn: &Connection,
    targets: &[String],
    arch: &str,
) -> Result<JsonValue> {
    let arch = if arch.trim().is_empty() { "x86_64" } else { arch.trim() };

    let mut seed_ids: Vec<(i64, String)> = Vec::new();
    let mut not_found: Vec<String> = Vec::new();

    for t in targets {
        if let Some(best_id) = pick_best_pkg_id(conn, t, arch)? {
            seed_ids.push((best_id, "target".to_string()));
        } else {
            not_found.push(t.clone());
        }
    }

    let mut visited: BTreeSet<i64> = BTreeSet::new();
    let mut reason_map = std::collections::HashMap::new();
    let mut queue: VecDeque<i64> = VecDeque::new();
    for (id, reason) in &seed_ids {
        if visited.insert(*id) {
            reason_map.insert(*id, reason.clone());
            queue.push_back(*id);
        }
    }

    let mut edges: Vec<JsonValue> = Vec::new();
    let mut missing: Vec<JsonValue> = Vec::new();

    let mut dep_stmt = conn.prepare_cached(
        "SELECT d.dst_pkg_id, d.via_cap,
                sp.name, sp.repo_id,
                dp.name, dp.repo_id
         FROM repo_resolved_deps d
         JOIN repo_packages sp ON sp.pkg_id = d.src_pkg_id
         JOIN repo_packages dp ON dp.pkg_id = d.dst_pkg_id
         WHERE d.src_pkg_id = ?1",
    )?;

    let mut mis_stmt = conn.prepare_cached(
        "SELECT p.name, p.repo_id, m.missing_cap, m.req_flag, m.req_evr
         FROM repo_missing_deps m
         JOIN repo_packages p ON p.pkg_id = m.src_pkg_id
         WHERE m.src_pkg_id = ?1",
    )?;

    while let Some(curr_id) = queue.pop_front() {
        let dep_rows = dep_stmt.query_map(params![curr_id], |r| {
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
                ("via_capability", JsonValue::String(via_cap)),
            ]));
            if visited.insert(dst_id) {
                reason_map.insert(dst_id, "dependency".to_string());
                queue.push_back(dst_id);
            }
        }

        let mis_rows = mis_stmt.query_map(params![curr_id], |r| {
            Ok(obj(vec![
                ("package", JsonValue::String(r.get(0)?)),
                ("repo_id", JsonValue::String(r.get(1)?)),
                ("missing_capability", JsonValue::String(r.get(2)?)),
                ("flag", JsonValue::String(r.get(3)?)),
                ("evr", JsonValue::String(r.get(4)?)),
            ]))
        })?;
        for m in mis_rows {
            missing.push(m?);
        }
    }

    // Build download manifest for all visited pkg_ids
    let mut pkg_stmt = conn.prepare_cached(
        "SELECT p.pkg_id, p.repo_id, p.nevra, p.name, p.srpm_name, p.location_href,
                p.pkg_sha256, p.size_bytes, s.source_url
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE p.pkg_id = ?1",
    )?;

    let mut manifest = Vec::new();
    let mut total_bytes: i64 = 0;
    for &pid in &visited {
        let reason = reason_map
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| "dependency".to_string());
        let item = pkg_stmt.query_row(params![pid], |r| {
            let href: String = r.get(5)?;
            let src_url: String = r.get(8)?;
            let sz: i64 = r.get(7)?;
            total_bytes += sz;
            Ok(obj(vec![
                ("pkg_id", JsonValue::Number(r.get::<_, i64>(0)? as f64)),
                ("repo_id", JsonValue::String(r.get(1)?)),
                ("nevra", JsonValue::String(r.get(2)?)),
                ("name", JsonValue::String(r.get(3)?)),
                ("srpm_name", JsonValue::String(r.get(4)?)),
                ("reason", JsonValue::String(reason.clone())),
                ("location_href", JsonValue::String(href.clone())),
                ("download_url", JsonValue::String(join_download_url(&src_url, &href))),
                ("pkg_sha256", JsonValue::String(r.get(6)?)),
                ("size_bytes", JsonValue::Number(sz as f64)),
            ]))
        })?;
        manifest.push(item);
    }

    // Reverse blast radius across all enabled repos for the seed targets
    let mut rev_blast = Vec::new();
    let mut seen_rev = BTreeSet::new();
    let mut rev_stmt = conn.prepare_cached(
        "SELECT sp.pkg_id, sp.name, sp.repo_id, sp.nevra, d.via_cap
         FROM repo_resolved_deps d
         JOIN repo_packages sp ON sp.pkg_id = d.src_pkg_id
         WHERE d.dst_pkg_id = ?1",
    )?;
    let seed_set: BTreeSet<i64> = seed_ids.iter().map(|(id, _)| *id).collect();
    let mut rev_queue: VecDeque<(i64, usize)> = seed_set.iter().map(|&id| (id, 0)).collect();
    let mut rev_visited = seed_set.clone();

    while let Some((cid, depth)) = rev_queue.pop_front() {
        if depth >= 6 {
            continue;
        }
        let rows = rev_stmt.query_map(params![cid], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        for r in rows {
            let (sid, name, repo_id, nevra, via_cap) = r?;
            if rev_visited.insert(sid) {
                rev_queue.push_back((sid, depth + 1));
                if seen_rev.insert(nevra.clone()) {
                    rev_blast.push(obj(vec![
                        ("name", JsonValue::String(name)),
                        ("repo_id", JsonValue::String(repo_id)),
                        ("nevra", JsonValue::String(nevra)),
                        ("depth", JsonValue::Number((depth + 1) as f64)),
                        ("via_capability", JsonValue::String(via_cap)),
                    ]));
                }
            }
        }
    }

    Ok(obj(vec![
        ("requested_packages", str_array(targets)),
        ("not_found_targets", str_array(&not_found)),
        ("total_download_bytes", JsonValue::Number(total_bytes as f64)),
        ("download_manifest", JsonValue::Array(manifest)),
        ("cross_repo_edges", JsonValue::Array(edges)),
        ("reverse_blast_radius", JsonValue::Array(rev_blast)),
        ("missing_dependencies", JsonValue::Array(missing)),
    ]))
}

fn pick_best_pkg_id(conn: &Connection, name_or_nevra: &str, arch: &str) -> Result<Option<i64>> {
    let mut stmt = conn.prepare(
        "SELECT p.pkg_id, s.priority, p.epoch, p.version, p.release
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE s.enabled = 1
           AND (p.name = ?1 OR p.nevra = ?1)
           AND (p.arch = ?2 OR p.arch = 'noarch')
         ORDER BY s.priority ASC",
    )?;
    let rows = stmt.query_map(params![name_or_nevra, arch], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i32>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    let mut cands = Vec::new();
    for r in rows {
        cands.push(r?);
    }
    cands.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| compare_evr(&b.2, &b.3, &b.4, &a.2, &a.3, &a.4))
    });
    Ok(cands.first().map(|c| c.0))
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
