//! SQL query & patch bundle planning engine over `repocache.sqlite`.
//!
//!Serves as the single optimized source of truth for:
//! - Fast indexed package search (`search_packages`)
//! - Repository overview & health telemetry (`query_catalog_stats`, `query_repos_overview`)
//! - Cross-repository transitive dependency & blast-radius resolution (`query_dependency_plan`, `analyze_multi_repo_deps`)
//! - Host-aware offline patch bundle planning & on-demand RPM payload caching (`plan_host_bundle`)

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Mutex;
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use rhel_core::json::{obj, str_array, JsonValue};
use rhel_core::model::{BundlePackageItem, BundlePlan, HostScan, InstalledPackage};
use rhel_core::rpmver::compare_evr;
use rhel_core::sha256::{sha256_hex, Sha256Hasher};
use rhel_secdb_core::rpmver::check_evr_match;
use rusqlite::{params, Connection};

use crate::config::{normalize_repo_base_url, RepoConnectionSettings};
use crate::sync::{arch_ok, build_http_client};

pub const PARALLEL_RPM_DOWNLOAD_WORKERS: usize = 8;

#[derive(Debug, Clone)]
pub struct RepoCatalogStats {
    pub enabled_repos: Vec<String>,
    pub total_packages: usize,
    pub capability_count: usize,
    pub resolved_edges: usize,
    pub missing_deps: usize,
    pub db_size_bytes: u64,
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
    let db_size_bytes = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);

    Ok(RepoCatalogStats {
        enabled_repos,
        total_packages: total_packages.max(0) as usize,
        capability_count: capability_count.max(0) as usize,
        resolved_edges: resolved_edges.max(0) as usize,
        missing_deps: missing_deps.max(0) as usize,
        db_size_bytes,
    })
}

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
                p.location_href, p.size_bytes, p.pkg_sha256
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

    let raw_rows: Vec<(i64, String, String, String, String, String, String, String, i64, String)> =
        stmt.query_map(params![limit.max(1) as i64], |r| {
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
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut pkgs = Vec::with_capacity(raw_rows.len());
    for (pid, repo_id, name, epoch, version, release, arch, href, sz, sha) in raw_rows {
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
        ("repos", str_array(&stats.enabled_repos)),
        ("packages", JsonValue::Array(pkgs)),
    ]))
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
    let arch = if arch.trim().is_empty() {
        "x86_64"
    } else {
        arch.trim()
    };

    let mut enabled_repos = Vec::new();
    {
        let mut s_stmt =
            conn.prepare("SELECT repo_id FROM repo_sources WHERE enabled = 1 ORDER BY priority ASC")?;
        for r in s_stmt.query_map([], |row| row.get::<_, String>(0))? {
            enabled_repos.push(r?);
        }
    }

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
                p.srpm_name, p.location_href, p.pkg_sha256, p.size_bytes, s.source_url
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
            ]);
            let r_obj = obj(vec![
                ("name", JsonValue::String(name)),
                ("repo_name", JsonValue::String(repo_id)),
                ("evr", JsonValue::String(evr_str)),
                ("arch", JsonValue::String(p_arch)),
                ("reason", JsonValue::String(reason.clone())),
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
         WHERE d.dst_pkg_id = ?1",
    )?;
    let seed_set: BTreeSet<i64> = seed_ids.iter().map(|(id, _)| *id).collect();
    let mut rev_queue: VecDeque<(i64, usize)> = seed_set.iter().map(|&id| (id, 0)).collect();
    let mut rev_visited = seed_set;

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
        ("total_download_bytes", JsonValue::Number(total_bytes as f64)),
        ("resolved_packages", JsonValue::Array(resolved_packages)),
        ("download_manifest", JsonValue::Array(manifest)),
        ("cross_repo_edges", JsonValue::Array(edges)),
        ("reverse_blast_radius", JsonValue::Array(rev_blast)),
        ("missing_dependencies", JsonValue::Array(missing.clone())),
        ("missing_providers", JsonValue::Array(missing)),
    ]))
}

#[derive(Clone, Debug)]
pub struct SqlitePkgCandidate {
    pub pkg_id: i64,
    pub repo_id: String,
    pub source_url: String,
    pub kind: String,
    pub priority: i32,
    pub name: String,
    pub epoch: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub location_href: String,
    pub pkg_sha256: String,
    pub size_bytes: u64,
}

impl SqlitePkgCandidate {
    pub fn evr(&self) -> String {
        let ep = if self.epoch.is_empty() {
            "0"
        } else {
            &self.epoch
        };
        format!("{}:{}-{}", ep, self.version, self.release)
    }
}

/// Pre-indexed host capability lookup (`O(1)` hash map instead of `O(N*M)` linear scans).
struct HostCapIndex {
    by_cap: HashMap<String, Vec<String>>,
}

impl HostCapIndex {
    fn from_packages(pkgs: &[InstalledPackage]) -> Self {
        let mut by_cap: HashMap<String, Vec<String>> = HashMap::with_capacity(pkgs.len() * 3);
        for p in pkgs {
            by_cap.entry(p.name.clone()).or_default().push(p.evr());
            for pr in &p.provides {
                let (pname, pevr) = split_cap_str(pr);
                if !pname.is_empty() {
                    by_cap.entry(pname).or_default().push(pevr);
                }
            }
        }
        Self { by_cap }
    }

    #[inline]
    fn satisfies(&self, cap_name: &str, req_flag: Option<&str>, req_evr: &str) -> bool {
        let Some(evrs) = self.by_cap.get(cap_name) else {
            return false;
        };
        evrs.iter().any(|evr| check_evr_match(evr, req_flag, req_evr))
    }
}

/// Standard RHEL 9/10 minimal OS core packages present on every booted RHEL host.
/// Skipping recursion into these when `mode == "addon_only"` prevents a 6-RPM `docker-ce` or
/// `cuda` bundle from pulling 180+ `glibc`/`systemd`/`coreutils` base OS packages.
pub fn is_standard_rhel_base_os_pkg(pkg_name: &str, repo_id: &str) -> bool {
    let repo_low = repo_id.to_ascii_lowercase();
    let is_3rd_party = repo_low.contains("docker")
        || repo_low.contains("cuda")
        || repo_low.contains("nvidia")
        || repo_low.contains("k8s")
        || repo_low.contains("kubernetes")
        || repo_low.contains("epel");
    if is_3rd_party {
        return false;
    }

    const EXACT_BASE: &[&str] = &[
        "basesystem", "filesystem", "setup", "redhat-release", "centos-stream-release",
        "rocky-release", "almalinux-release", "glibc", "glibc-common", "glibc-minimal-langpack",
        "glibc-langpack-en", "glibc-all-langpacks", "libgcc", "libstdc++", "libgomp",
        "bash", "coreutils", "coreutils-single", "coreutils-common", "systemd", "systemd-libs",
        "systemd-pam", "systemd-udev", "dbus", "dbus-libs", "dbus-common", "dbus-broker",
        "zlib", "xz-libs", "zstd", "libzstd", "bzip2-libs", "lz4-libs", "openssl-libs",
        "crypto-policies", "ca-certificates", "p11-kit", "p11-kit-trust", "krb5-libs",
        "keyutils-libs", "libcom_err", "libverto", "pam", "shadow-utils", "libpwquality",
        "libxcrypt", "libselinux", "libsepol", "libsemanage", "pcre2", "pcre", "audit-libs",
        "libcap", "libcap-ng", "libacl", "libattr", "util-linux", "util-linux-core",
        "libblkid", "libmount", "libuuid", "libsmartcols", "libfdisk", "rpm", "rpm-libs",
        "popt", "lua-libs", "sqlite-libs", "elfutils-libelf", "elfutils-libs",
        "elfutils-default-yama-scope", "ncurses-libs", "ncurses-base", "readline",
        "sed", "grep", "gawk", "tar", "gzip", "findutils", "chkconfig", "initscripts-service",
        "libffi", "gmp", "mpfr", "libtasn1", "libunistring", "libidn2", "curl", "libcurl",
        "libcurl-minimal", "libnghttp2", "openldap", "cyrus-sasl-lib", "expat", "libxml2",
        "glib2", "json-c", "kmod", "kmod-libs", "dracut", "procps-ng", "iproute",
    ];
    EXACT_BASE.contains(&pkg_name)
}

/// Resolves `BundlePlan` + candidate metadata under SQLite lock (no network I/O).
pub fn resolve_host_bundle_plan(
    conn: &Connection,
    cache_dir: &Path,
    scan: &HostScan,
    target_pkgs: &[String],
) -> Result<(BundlePlan, Vec<SqlitePkgCandidate>)> {
    let host_arch = if scan.arch.trim().is_empty() {
        "x86_64"
    } else {
        scan.arch.trim()
    };
    let installed: HashMap<&str, &InstalledPackage> =
        scan.packages.iter().map(|p| (p.name.as_str(), p)).collect();
    let host_caps = HostCapIndex::from_packages(&scan.packages);

    let mut cand_memo: HashMap<String, Option<SqlitePkgCandidate>> = HashMap::new();
    let mut prov_memo: HashMap<(String, String, String), Option<SqlitePkgCandidate>> = HashMap::new();
    let mut selected: BTreeMap<String, (SqlitePkgCandidate, BundlePackageItem)> = BTreeMap::new();
    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queued: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, String)> = VecDeque::new();
    for t in target_pkgs {
        let t = t.trim();
        if !t.is_empty() && queued.insert(t.to_string()) {
            queue.push_back((t.to_string(), "target".to_string()));
        }
    }

    let mut req_stmt = conn.prepare_cached(
        "SELECT c.name, c.flag, c.evr
         FROM repo_pkg_requires pr
         JOIN repo_capabilities c ON c.cap_id = pr.cap_id
         WHERE pr.pkg_id = ?1",
    )?;

    while let Some((pkg_name, reason)) = queue.pop_front() {
        if !visited.insert(pkg_name.clone()) {
            continue;
        }
        let cand_opt = if let Some(cached) = cand_memo.get(&pkg_name) {
            cached.clone()
        } else {
            let c = best_candidate_from_sqlite(conn, &pkg_name, host_arch)?;
            cand_memo.insert(pkg_name.clone(), c.clone());
            c
        };
        let Some(cand) = cand_opt else {
            if !installed.contains_key(pkg_name.as_str()) || reason == "target" {
                missing_set.insert(pkg_name);
            }
            continue;
        };
        visited.insert(cand.name.clone());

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

        let filename = extract_rpm_filename(&cand);
        let tentative_path = tentative_rpm_path(cache_dir, &cand, &filename);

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
            let key = (cap_name.clone(), flag.clone(), req_evr.clone());
            let dep_opt = if let Some(cached) = prov_memo.get(&key) {
                cached.clone()
            } else {
                let d = best_provider_from_sqlite(conn, &cap_name, flag_opt, &req_evr, host_arch)?;
                prov_memo.insert(key, d.clone());
                d
            };
            if let Some(dep_pkg) = dep_opt {
                if dep_pkg.name != cand.name
                    && !visited.contains(&dep_pkg.name)
                    && queued.insert(dep_pkg.name.clone())
                {
                    queue.push_back((dep_pkg.name, "dependency".to_string()));
                }
            } else if !host_caps.satisfies(&cap_name, flag_opt, &req_evr) {
                missing_set.insert(cap_name);
            }
        }

        let item = BundlePackageItem {
            name: cand.name.clone(),
            repo_name: cand.repo_id.clone(),
            action,
            installed_evr: inst_evr,
            target_evr: cand.evr(),
            reason,
            filename,
            size_bytes: cand.size_bytes,
            sha256: cand.pkg_sha256.clone(),
            full_path: tentative_path,
        };
        selected.insert(cand.name.clone(), (cand, item));
    }

    let mut pairs: Vec<(SqlitePkgCandidate, BundlePackageItem)> = selected.into_values().collect();
    pairs.sort_by(|a, b| {
        let ra = if a.1.reason == "dependency" { 0 } else { 1 };
        let rb = if b.1.reason == "dependency" { 0 } else { 1 };
        ra.cmp(&rb).then_with(|| a.1.name.cmp(&b.1.name))
    });

    let mut cands = Vec::with_capacity(pairs.len());
    let mut items = Vec::with_capacity(pairs.len());
    for (cand, mut item) in pairs {
        populate_fast_local_metadata(&mut item);
        cands.push(cand);
        items.push(item);
    }

    let total_size_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
    let plan = BundlePlan {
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
    };
    Ok((plan, cands))
}

pub fn plan_host_bundle(
    conn: &Connection,
    cache_dir: &Path,
    scan: &HostScan,
    target_pkgs: &[String],
    materialize_rpms: bool,
    settings: &RepoConnectionSettings,
) -> Result<BundlePlan> {
    let (mut plan, cands) = resolve_host_bundle_plan(conn, cache_dir, scan, target_pkgs)?;
    if materialize_rpms {
        materialize_bundle_items_parallel(cache_dir, &mut plan, &cands, settings)?;
    }
    Ok(plan)
}

fn extract_rpm_filename(cand: &SqlitePkgCandidate) -> String {
    Path::new(&cand.location_href)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            format!(
                "{}-{}-{}.{}.rpm",
                cand.name, cand.version, cand.release, cand.arch
            )
        })
}

fn tentative_rpm_path(cache_dir: &Path, cand: &SqlitePkgCandidate, filename: &str) -> String {
    if cand.kind == "local" {
        let clean = cand
            .source_url
            .strip_prefix("file://")
            .unwrap_or(&cand.source_url);
        Path::new(clean)
            .join(&cand.location_href)
            .to_string_lossy()
            .to_string()
    } else {
        cache_dir
            .join("packages")
            .join(&cand.repo_id)
            .join(filename)
            .to_string_lossy()
            .to_string()
    }
}

fn populate_fast_local_metadata(item: &mut BundlePackageItem) {
    if let Ok(meta) = fs::metadata(&item.full_path) {
        if meta.is_file() {
            if item.size_bytes == 0 {
                item.size_bytes = meta.len();
            }
            if item.sha256.is_empty() {
                let sidecar = format!("{}.sha256", item.full_path);
                if let Ok(s) = fs::read_to_string(&sidecar) {
                    let t = s.trim();
                    if t.len() == 64 {
                        item.sha256 = t.to_string();
                        return;
                    }
                }
                if let Ok(b) = fs::read(&item.full_path) {
                    item.sha256 = sha256_hex(&b);
                }
            }
        }
    }
}

/// Downloads & SHA-256 verifies all resolved RPMs concurrently across up to
/// `PARALLEL_RPM_DOWNLOAD_WORKERS` threads sharing ONE keep-alive HTTP connection pool,
/// with `O(1)` `.sha256` sidecar + file-size cache hits (zero redundant disk rehashing).
pub fn materialize_bundle_items_parallel(
    cache_dir: &Path,
    plan: &mut BundlePlan,
    cands: &[SqlitePkgCandidate],
    settings: &RepoConnectionSettings,
) -> Result<()> {
    if plan.resolved_items.is_empty() {
        return Ok(());
    }

    let has_remote = cands.iter().any(|c| c.kind != "local");
    let shared_client = if has_remote {
        Some(build_http_client(settings)?)
    } else {
        None
    };

    let total = plan.resolved_items.len();
    let worker_count = total.min(PARALLEL_RPM_DOWNLOAD_WORKERS).max(1);
    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, PathBuf, String, u64)>> = Mutex::new(Vec::with_capacity(total));
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);

    let filenames: Vec<String> = plan.resolved_items.iter().map(|i| i.filename.clone()).collect();

    std::thread::scope(|s| {
        for worker_id in 0..worker_count {
            let idx_ref = &next_idx;
            let res_ref = &results;
            let err_ref = &first_err;
            let client_ref = shared_client.as_ref();
            let fnames_ref = &filenames;
            s.spawn(move || loop {
                if err_ref.lock().unwrap().is_some() {
                    break;
                }
                let i = idx_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if i >= total {
                    break;
                }
                match ensure_cached_rpm_payload_with_client(
                    cache_dir,
                    &cands[i],
                    &fnames_ref[i],
                    settings,
                    client_ref,
                    worker_id,
                ) {
                    Ok((p, sha, sz)) => {
                        res_ref.lock().unwrap().push((i, p, sha, sz));
                    }
                    Err(e) => {
                        let mut guard = err_ref.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(e);
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }

    for (idx, local_file, sha, sz) in results.into_inner().unwrap() {
        let item = &mut plan.resolved_items[idx];
        item.full_path = local_file.to_string_lossy().to_string();
        if !sha.is_empty() {
            item.sha256 = sha;
        }
        if sz > 0 {
            item.size_bytes = sz;
        }
    }
    plan.total_size_bytes = plan.resolved_items.iter().map(|i| i.size_bytes).sum();
    Ok(())
}

pub fn ensure_cached_rpm_payload(
    cache_dir: &Path,
    cand: &SqlitePkgCandidate,
    filename: &str,
    settings: &RepoConnectionSettings,
) -> Result<(PathBuf, String, u64)> {
    ensure_cached_rpm_payload_with_client(cache_dir, cand, filename, settings, None, 0)
}

fn hash_file_streaming(path: &Path) -> Result<(String, u64)> {
    let mut f = File::open(path)
        .with_context(|| format!("open RPM at {}", path.display()))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize_hex(), total))
}

fn ensure_cached_rpm_payload_with_client(
    cache_dir: &Path,
    cand: &SqlitePkgCandidate,
    filename: &str,
    settings: &RepoConnectionSettings,
    shared_client: Option<&reqwest::blocking::Client>,
    worker_id: usize,
) -> Result<(PathBuf, String, u64)> {
    if cand.kind == "local" {
        let clean = cand
            .source_url
            .strip_prefix("file://")
            .unwrap_or(&cand.source_url);
        let p = Path::new(clean).join(&cand.location_href);
        let meta = fs::metadata(&p)
            .with_context(|| format!("local RPM payload missing at {}", p.display()))?;
        if cand.pkg_sha256.len() == 64 && cand.size_bytes > 0 && meta.len() == cand.size_bytes {
            return Ok((p, cand.pkg_sha256.clone(), meta.len()));
        }
        let (sha, sz) = hash_file_streaming(&p)?;
        if !cand.pkg_sha256.is_empty() && !sha.eq_ignore_ascii_case(&cand.pkg_sha256) {
            return Err(anyhow!(
                "local RPM sha256 mismatch for {}: expected {}, got {}",
                p.display(),
                cand.pkg_sha256,
                sha
            ));
        }
        return Ok((p, sha, sz));
    }

    let pkg_dir = cache_dir.join("packages").join(&cand.repo_id);
    fs::create_dir_all(&pkg_dir)?;
    let dest = pkg_dir.join(filename);
    let sidecar = pkg_dir.join(format!("{}.sha256", filename));

    // Fast O(1) cache hit without reading/rehashing multi-hundred-MB cached RPMs!
    if let Ok(meta) = fs::metadata(&dest) {
        if meta.is_file() && meta.len() > 0 {
            let size_matches = cand.size_bytes == 0 || meta.len() == cand.size_bytes;
            if size_matches {
                if let Ok(saved_sha) = fs::read_to_string(&sidecar) {
                    let saved = saved_sha.trim();
                    if saved.len() == 64
                        && (cand.pkg_sha256.is_empty()
                            || saved.eq_ignore_ascii_case(&cand.pkg_sha256))
                    {
                        return Ok((dest, saved.to_string(), meta.len()));
                    }
                }
                // Pre-existing cached file without sidecar: verify once via streaming and write sidecar
                let (sha, sz) = hash_file_streaming(&dest)?;
                if cand.pkg_sha256.is_empty() || sha.eq_ignore_ascii_case(&cand.pkg_sha256) {
                    let _ = fs::write(&sidecar, &sha);
                    return Ok((dest, sha, sz));
                }
            }
        }
    }

    let url = join_download_url(&cand.source_url, &cand.location_href);
    let owned_client;
    let client = match shared_client {
        Some(c) => c,
        None => {
            owned_client = build_http_client(settings)?;
            &owned_client
        }
    };

    let mut resp = client
        .get(&url)
        .send()
        .with_context(|| format!("download RPM {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error fetching RPM {url}"))?;

    let tmp = pkg_dir.join(format!(".{}.w{}.tmp", filename, worker_id));
    let mut out_file = BufWriter::with_capacity(
        128 * 1024,
        File::create(&tmp).with_context(|| format!("create temp RPM {}", tmp.display()))?,
    );
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut downloaded: u64 = 0;
    loop {
        let n = resp
            .read(&mut buf)
            .with_context(|| format!("stream RPM {url}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out_file.write_all(&buf[..n])?;
        downloaded += n as u64;
    }
    out_file.flush()?;
    drop(out_file);

    let sha = hasher.finalize_hex();
    if !cand.pkg_sha256.is_empty() && !sha.eq_ignore_ascii_case(&cand.pkg_sha256) {
        let _ = fs::remove_file(&tmp);
        return Err(anyhow!(
            "downloaded RPM sha256 mismatch for {}: expected {}, got {}",
            url,
            cand.pkg_sha256,
            sha
        ));
    }
    fs::rename(&tmp, &dest)?;
    let _ = fs::write(&sidecar, &sha);
    Ok((dest, sha, downloaded))
}

/// Fast B-Tree indexed lookup (`idx_rp_name_arch_repo` first; `idx_rp_nevra` fallback only if needed).
/// Eliminates the `OR` clause full-table scan across 30,000+ rows!
fn best_candidate_from_sqlite(
    conn: &Connection,
    name_or_nevra: &str,
    arch: &str,
) -> Result<Option<SqlitePkgCandidate>> {
    let mut by_name_stmt = conn.prepare_cached(
        "SELECT p.pkg_id, p.repo_id, s.source_url, s.kind, s.priority,
                p.name, p.epoch, p.version, p.release, p.arch,
                p.location_href, p.pkg_sha256, p.size_bytes
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE s.enabled = 1
           AND p.name = ?1
           AND (p.arch = ?2 OR p.arch = 'noarch' OR ?2 = '')",
    )?;
    let mut cands: Vec<SqlitePkgCandidate> = by_name_stmt
        .query_map(params![name_or_nevra, arch], map_candidate_row)?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    if cands.is_empty() && name_or_nevra.contains('-') {
        let mut by_nevra_stmt = conn.prepare_cached(
            "SELECT p.pkg_id, p.repo_id, s.source_url, s.kind, s.priority,
                    p.name, p.epoch, p.version, p.release, p.arch,
                    p.location_href, p.pkg_sha256, p.size_bytes
             FROM repo_packages p
             JOIN repo_sources s ON s.repo_id = p.repo_id
             WHERE s.enabled = 1
               AND p.nevra = ?1
               AND (p.arch = ?2 OR p.arch = 'noarch' OR ?2 = '')",
        )?;
        cands = by_nevra_stmt
            .query_map(params![name_or_nevra, arch], map_candidate_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
    }

    cands.sort_by(|a, b| {
        a.priority.cmp(&b.priority).then_with(|| {
            compare_evr(
                &b.epoch, &b.version, &b.release, &a.epoch, &a.version, &a.release,
            )
        })
    });
    Ok(cands.into_iter().next())
}

fn map_candidate_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SqlitePkgCandidate> {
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
        Ok((map_candidate_row(r)?, r.get::<_, String>(13)?))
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

#[allow(dead_code)]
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
    if let Some(c) = best_candidate_from_sqlite(conn, name_or_nevra, arch)? {
        return Ok(Some(c.pkg_id));
    }
    Ok(best_provider_from_sqlite(conn, name_or_nevra, None, "", arch)?.map(|c| c.pkg_id))
}

fn join_download_url(source_url: &str, href: &str) -> String {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    let mut clean_href = trimmed;
    while let Some(stripped) = clean_href.strip_prefix("./") {
        clean_href = stripped;
    }
    let clean_base = normalize_repo_base_url(source_url);
    format!(
        "{}/{}",
        clean_base.trim_end_matches('/'),
        clean_href.trim_start_matches('/')
    )
}

/// Resolves the full transitive set of `pkg_id`s in `repocache.sqlite` for `targets` + all
/// transitive dependencies (used by selective repository mirroring & full-closure bundling).
pub fn resolve_closure_pkg_ids(
    conn: &Connection,
    targets: &[String],
    arch: &str,
) -> Result<BTreeSet<i64>> {
    let arch = if arch.trim().is_empty() {
        "x86_64"
    } else {
        arch.trim()
    };
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for t in targets {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(pid) = pick_best_pkg_id(conn, t, arch)? {
            if visited.insert(pid) {
                queue.push_back(pid);
            }
        }
    }

    let mut dep_stmt =
        conn.prepare_cached("SELECT dst_pkg_id FROM repo_resolved_deps WHERE src_pkg_id = ?1")?;
    while let Some(cur) = queue.pop_front() {
        for r in dep_stmt.query_map(params![cur], |row| row.get::<_, i64>(0))? {
            let dst = r?;
            if visited.insert(dst) {
                queue.push_back(dst);
            }
        }
    }
    Ok(visited)
}

pub struct PreparedAutoBundle {
    pub plan: BundlePlan,
    pub candidates: Vec<SqlitePkgCandidate>,
    pub depths: Vec<usize>,
    pub required_by_map: BTreeMap<String, BTreeSet<String>>,
    pub edges: Vec<JsonValue>,
    pub mode: String,
    pub eff_arch: String,
    pub bundle_filename: String,
    pub skipped_base_os_count: usize,
    pub resolve_ms: u64,
}

/// Phase 1 (under SQLite lock, < 5 ms): resolves arbitrary packages + transitive dependencies
/// using B-Tree indexes & memoization, supporting 4 speed/scope modes:
/// - `"addon_only"` (fast standalone): bundles requested packages + add-on dependencies while
///   skipping standard RHEL minimal BaseOS system packages (`glibc`, `systemd`, `bash`, etc.).
/// - `"host_delta"`: diffs against `baseline_scan`, bundling only missing/upgradable packages.
/// - `"direct_only"`: bundles only the explicitly requested target package(s) (`depth == 0`).
/// - `"full_closure"`: bundles 100% of transitive packages including BaseOS.
pub fn resolve_auto_bundle_plan(
    conn: &Connection,
    cache_dir: &Path,
    target_pkgs: &[String],
    arch: &str,
    baseline_scan: Option<&HostScan>,
    mode_override: Option<&str>,
) -> Result<PreparedAutoBundle> {
    let t0 = Instant::now();
    let eff_arch = if !arch.trim().is_empty() {
        arch.trim().to_string()
    } else if let Some(s) = baseline_scan.filter(|s| !s.arch.trim().is_empty()) {
        s.arch.trim().to_string()
    } else {
        "x86_64".to_string()
    };

    let req_mode = mode_override.unwrap_or("").trim();
    let mode = match req_mode {
        "addon_only" | "skip_base_os" | "fast" => "addon_only",
        "direct_only" | "no_deps" => "direct_only",
        "full_closure" => "full_closure",
        _ if baseline_scan.is_some() => "host_delta",
        _ => "full_closure",
    };

    let effective_scan = if mode == "host_delta" {
        baseline_scan
    } else {
        None
    };
    let installed: HashMap<&str, &InstalledPackage> = effective_scan
        .map(|s| s.packages.iter().map(|p| (p.name.as_str(), p)).collect())
        .unwrap_or_default();
    let host_caps = effective_scan.map(|s| HostCapIndex::from_packages(&s.packages));

    let mut cand_memo: HashMap<String, Option<SqlitePkgCandidate>> = HashMap::new();
    let mut prov_memo: HashMap<(String, String, String), Option<SqlitePkgCandidate>> = HashMap::new();
    let mut selected: BTreeMap<String, (SqlitePkgCandidate, BundlePackageItem, usize)> =
        BTreeMap::new();
    let mut required_by_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut edges: Vec<JsonValue> = Vec::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queued: HashSet<String> = HashSet::new();
    let mut skipped_base_os_set: HashSet<String> = HashSet::new();

    let explicit_targets: HashSet<String> = target_pkgs
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();

    let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
    for t in target_pkgs {
        let t = t.trim();
        if !t.is_empty() && queued.insert(t.to_string()) {
            queue.push_back((t.to_string(), "target".to_string(), 0usize));
        }
    }

    let mut req_stmt = conn.prepare_cached(
        "SELECT c.name, c.flag, c.evr
         FROM repo_pkg_requires pr
         JOIN repo_capabilities c ON c.cap_id = pr.cap_id
         WHERE pr.pkg_id = ?1",
    )?;

    while let Some((query_token, reason, depth)) = queue.pop_front() {
        let cand_opt = if let Some(cached) = cand_memo.get(&query_token) {
            cached.clone()
        } else {
            let c = match best_candidate_from_sqlite(conn, &query_token, &eff_arch)? {
                Some(c) => Some(c),
                None => best_provider_from_sqlite(conn, &query_token, None, "", &eff_arch)?,
            };
            cand_memo.insert(query_token.clone(), c.clone());
            c
        };
        let Some(cand) = cand_opt else {
            if !installed.contains_key(query_token.as_str()) || reason == "target" {
                missing_set.insert(query_token);
            }
            continue;
        };

        if !visited.insert(cand.name.clone()) {
            if let Some(entry) = selected.get_mut(&cand.name) {
                if depth > entry.2 {
                    entry.2 = depth;
                }
            }
            continue;
        }

        if mode == "addon_only"
            && depth > 0
            && !explicit_targets.contains(&cand.name)
            && is_standard_rhel_base_os_pkg(&cand.name, &cand.repo_id)
        {
            skipped_base_os_set.insert(cand.name.clone());
            continue;
        }

        let (needs_bundle, action, inst_evr) =
            if let Some(scan_inst) = installed.get(cand.name.as_str()) {
                let cmp = compare_evr(
                    &scan_inst.epoch,
                    &scan_inst.version,
                    &scan_inst.release,
                    &cand.epoch,
                    &cand.version,
                    &cand.release,
                );
                (cmp == Ordering::Less, "upgrade".to_string(), scan_inst.evr())
            } else {
                (true, "install".to_string(), String::new())
            };

        if !needs_bundle {
            continue;
        }

        let filename = extract_rpm_filename(&cand);
        let tentative_path = tentative_rpm_path(cache_dir, &cand, &filename);

        if mode != "direct_only" {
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
                let key = (cap_name.clone(), flag.clone(), req_evr.clone());
                let dep_opt = if let Some(cached) = prov_memo.get(&key) {
                    cached.clone()
                } else {
                    let d = best_provider_from_sqlite(conn, &cap_name, flag_opt, &req_evr, &eff_arch)?;
                    prov_memo.insert(key, d.clone());
                    d
                };
                if let Some(dep_pkg) = dep_opt {
                    if dep_pkg.name != cand.name {
                        if mode == "addon_only"
                            && !explicit_targets.contains(&dep_pkg.name)
                            && is_standard_rhel_base_os_pkg(&dep_pkg.name, &dep_pkg.repo_id)
                        {
                            skipped_base_os_set.insert(dep_pkg.name);
                            continue;
                        }
                        required_by_map
                            .entry(dep_pkg.name.clone())
                            .or_default()
                            .insert(cand.name.clone());
                        if seen_edges.insert((
                            cand.name.clone(),
                            dep_pkg.name.clone(),
                            cap_name.clone(),
                        )) {
                            edges.push(obj(vec![
                                ("from", JsonValue::String(cand.name.clone())),
                                ("from_repo", JsonValue::String(cand.repo_id.clone())),
                                ("to", JsonValue::String(dep_pkg.name.clone())),
                                ("to_repo", JsonValue::String(dep_pkg.repo_id.clone())),
                                ("capability", JsonValue::String(cap_name)),
                            ]));
                        }
                        if !visited.contains(&dep_pkg.name) && queued.insert(dep_pkg.name.clone()) {
                            queue.push_back((dep_pkg.name, "dependency".to_string(), depth + 1));
                        }
                    }
                } else if host_caps
                    .as_ref()
                    .map(|hc| !hc.satisfies(&cap_name, flag_opt, &req_evr))
                    .unwrap_or(mode == "full_closure")
                {
                    missing_set.insert(cap_name);
                }
            }
        }

        let item = BundlePackageItem {
            name: cand.name.clone(),
            repo_name: cand.repo_id.clone(),
            action,
            installed_evr: inst_evr,
            target_evr: cand.evr(),
            reason,
            filename,
            size_bytes: cand.size_bytes,
            sha256: cand.pkg_sha256.clone(),
            full_path: tentative_path,
        };
        selected.insert(cand.name.clone(), (cand, item, depth));
    }

    let mut ordered: Vec<(SqlitePkgCandidate, BundlePackageItem, usize)> =
        selected.into_values().collect();
    ordered.sort_by(|a, b| {
        let ra = if a.1.reason == "dependency" { 0 } else { 1 };
        let rb = if b.1.reason == "dependency" { 0 } else { 1 };
        ra.cmp(&rb)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.1.name.cmp(&b.1.name))
    });

    let mut candidates = Vec::with_capacity(ordered.len());
    let mut plan_items = Vec::with_capacity(ordered.len());
    let mut depths = Vec::with_capacity(ordered.len());
    for (cand, mut item, depth) in ordered {
        populate_fast_local_metadata(&mut item);
        candidates.push(cand);
        plan_items.push(item);
        depths.push(depth);
    }

    let total_size_bytes: u64 = plan_items.iter().map(|i| i.size_bytes).sum();
    let slug = target_pkgs
        .first()
        .map(|s| {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "packages".to_string());
    let bundle_filename = format!("rhel-bundle-{}-{}.tar.gz", slug, eff_arch);

    let host_label = effective_scan
        .map(|s| s.hostname.clone())
        .unwrap_or_else(|| format!("standalone-{}", eff_arch));
    let scan_label = effective_scan
        .map(|s| s.scan_id.clone())
        .unwrap_or_else(|| mode.to_string());

    let missing_vec: Vec<String> = missing_set.into_iter().collect();
    let dry_cmd = format!(
        "tar -xzf {} && cd rhel-patch-bundle && sudo ./install.sh --dry-run",
        bundle_filename
    );
    let inst_cmd = format!(
        "tar -xzf {} && cd rhel-patch-bundle && sudo ./install.sh",
        bundle_filename
    );

    let plan = BundlePlan {
        scan_id: scan_label,
        hostname: host_label,
        requested_packages: target_pkgs.to_vec(),
        resolved_items: plan_items,
        missing_deps: missing_vec,
        total_size_bytes,
        dry_run_command: dry_cmd,
        install_command: inst_cmd,
    };

    Ok(PreparedAutoBundle {
        plan,
        candidates,
        depths,
        required_by_map,
        edges,
        mode: mode.to_string(),
        eff_arch,
        bundle_filename,
        skipped_base_os_count: skipped_base_os_set.len(),
        resolve_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Phase 2 (outside SQLite lock): optionally downloads uncached RPMs in parallel across 8 threads
/// and assembles the rich JSON telemetry response.
pub fn finish_auto_bundle_plan(
    cache_dir: &Path,
    mut prep: PreparedAutoBundle,
    materialize_rpms: bool,
    settings: &RepoConnectionSettings,
) -> Result<(BundlePlan, JsonValue)> {
    let pre_cached: Vec<bool> = prep
        .plan
        .resolved_items
        .iter()
        .map(|it| Path::new(&it.full_path).is_file())
        .collect();

    let dl_start = Instant::now();
    if materialize_rpms {
        materialize_bundle_items_parallel(cache_dir, &mut prep.plan, &prep.candidates, settings)?;
    }
    let download_ms = if materialize_rpms {
        dl_start.elapsed().as_millis() as u64
    } else {
        0
    };

    let mut rich_items = Vec::with_capacity(prep.plan.resolved_items.len());
    let mut cached_count = 0usize;
    let mut remote_fetch_count = 0usize;
    let mut install_count = 0usize;
    let mut upgrade_count = 0usize;

    for (idx, item) in prep.plan.resolved_items.iter().enumerate() {
        let cand = &prep.candidates[idx];
        let depth = prep.depths[idx];
        let was_cached = pre_cached.get(idx).copied().unwrap_or(false);
        let is_now_cached = Path::new(&item.full_path).is_file();
        if was_cached {
            cached_count += 1;
        } else {
            remote_fetch_count += 1;
        }
        if item.action == "install" {
            install_count += 1;
        } else {
            upgrade_count += 1;
        }
        let req_by: Vec<String> = prep
            .required_by_map
            .get(&item.name)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        let dl_url = join_download_url(&cand.source_url, &cand.location_href);

        rich_items.push(obj(vec![
            ("name", JsonValue::String(item.name.clone())),
            ("repo_name", JsonValue::String(item.repo_name.clone())),
            ("arch", JsonValue::String(cand.arch.clone())),
            ("action", JsonValue::String(item.action.clone())),
            ("installed_evr", JsonValue::String(item.installed_evr.clone())),
            ("target_evr", JsonValue::String(item.target_evr.clone())),
            ("reason", JsonValue::String(item.reason.clone())),
            ("depth", JsonValue::Number(depth as f64)),
            ("required_by", str_array(&req_by)),
            ("filename", JsonValue::String(item.filename.clone())),
            ("size_bytes", JsonValue::Number(item.size_bytes as f64)),
            ("sha256", JsonValue::String(item.sha256.clone())),
            ("cached_locally", JsonValue::Bool(is_now_cached)),
            ("download_url", JsonValue::String(dl_url)),
        ]));
    }

    let total_rpms = prep.plan.resolved_items.len();
    let plan_json = prep.plan.to_json();
    let detail_json = obj(vec![
        ("mode", JsonValue::String(prep.mode)),
        ("arch", JsonValue::String(prep.eff_arch)),
        ("baseline_scan_id", JsonValue::String(prep.plan.scan_id.clone())),
        ("baseline_hostname", JsonValue::String(prep.plan.hostname.clone())),
        ("bundle_filename", JsonValue::String(prep.bundle_filename)),
        ("requested_packages", str_array(&prep.plan.requested_packages)),
        ("total_rpms", JsonValue::Number(total_rpms as f64)),
        ("resolved_items", JsonValue::Array(rich_items)),
        ("plan", plan_json),
        ("dependency_edges", JsonValue::Array(prep.edges)),
        ("missing_deps", str_array(&prep.plan.missing_deps)),
        ("missing_dependencies", str_array(&prep.plan.missing_deps)),
        ("total_size_bytes", JsonValue::Number(prep.plan.total_size_bytes as f64)),
        ("cached_count", JsonValue::Number(cached_count as f64)),
        ("remote_fetch_count", JsonValue::Number(remote_fetch_count as f64)),
        ("skipped_base_os_count", JsonValue::Number(prep.skipped_base_os_count as f64)),
        ("resolve_ms", JsonValue::Number(prep.resolve_ms as f64)),
        ("download_ms", JsonValue::Number(download_ms as f64)),
        ("parallel_workers", JsonValue::Number(PARALLEL_RPM_DOWNLOAD_WORKERS as f64)),
        ("install_count", JsonValue::Number(install_count as f64)),
        ("upgrade_count", JsonValue::Number(upgrade_count as f64)),
        ("dry_run_command", JsonValue::String(prep.plan.dry_run_command.clone())),
        ("install_command", JsonValue::String(prep.plan.install_command.clone())),
    ]);

    Ok((prep.plan, detail_json))
}

pub fn plan_auto_bundle(
    conn: &Connection,
    cache_dir: &Path,
    target_pkgs: &[String],
    arch: &str,
    baseline_scan: Option<&HostScan>,
    materialize_rpms: bool,
    settings: &RepoConnectionSettings,
) -> Result<(BundlePlan, JsonValue)> {
    let prep = resolve_auto_bundle_plan(conn, cache_dir, target_pkgs, arch, baseline_scan, None)?;
    finish_auto_bundle_plan(cache_dir, prep, materialize_rpms, settings)
}

pub fn lookup_rpm_candidate_by_repo_and_file(
    conn: &Connection,
    repo_id: &str,
    rpm_filename: &str,
) -> Result<SqlitePkgCandidate> {
    if rpm_filename.is_empty()
        || rpm_filename.contains("..")
        || rpm_filename.contains('/')
        || rpm_filename.contains('\\')
    {
        return Err(anyhow!("invalid RPM filename '{}'", rpm_filename));
    }
    let like_suffix = format!("%/{}", rpm_filename);
    conn.query_row(
        "SELECT p.pkg_id, p.repo_id, s.source_url, s.kind, s.priority,
                p.name, p.epoch, p.version, p.release, p.arch,
                p.location_href, p.pkg_sha256, p.size_bytes
         FROM repo_packages p
         JOIN repo_sources s ON s.repo_id = p.repo_id
         WHERE p.repo_id = ?1
           AND (p.location_href = ?2 OR p.location_href LIKE ?3)
         ORDER BY p.pkg_id DESC
         LIMIT 1",
        params![repo_id, rpm_filename, like_suffix],
        map_candidate_row,
    )
    .with_context(|| format!("RPM '{}' not found in repo '{}'", rpm_filename, repo_id))
}

pub fn materialize_rpm_by_repo_and_file(
    conn: &Connection,
    cache_dir: &Path,
    repo_id: &str,
    rpm_filename: &str,
    settings: &RepoConnectionSettings,
) -> Result<(PathBuf, String, u64)> {
    let cand = lookup_rpm_candidate_by_repo_and_file(conn, repo_id, rpm_filename)?;
    ensure_cached_rpm_payload(cache_dir, &cand, rpm_filename, settings)
}

/// Builds a layered interactive DAG graph (`nodes`, `edges`, reverse blast radius, forward closure,
/// and optional host installation overlay) for ANY arbitrary package(s) in `repocache.sqlite`
/// (including uninstalled 3rd-party packages like `docker-ce`, `cuda`, `kubelet`, `nginx`).
pub fn query_repo_dependency_graph(
    conn: &Connection,
    targets: &[String],
    arch: &str,
    baseline_scan: Option<&HostScan>,
    include_base_os: bool,
    max_depth: usize,
) -> Result<JsonValue> {
    let t0 = Instant::now();
    let eff_arch = if !arch.trim().is_empty() {
        arch.trim()
    } else if let Some(s) = baseline_scan.filter(|s| !s.arch.trim().is_empty()) {
        s.arch.trim()
    } else {
        "x86_64"
    };
    let max_depth = max_depth.clamp(1, 8);

    let installed: HashMap<&str, &InstalledPackage> = baseline_scan
        .map(|s| s.packages.iter().map(|p| (p.name.as_str(), p)).collect())
        .unwrap_or_default();

    let mut cand_memo: HashMap<String, Option<SqlitePkgCandidate>> = HashMap::new();
    let mut prov_memo: HashMap<(String, String, String), Option<SqlitePkgCandidate>> = HashMap::new();

    #[derive(Clone)]
    struct GraphPkgNode {
        cand: SqlitePkgCandidate,
        role: String, // "reverse" | "target" | "dependency"
        rel_depth: i32,
        installed_evr: String,
        host_status: String, // "installed_ok" | "upgradable" | "not_installed"
    }

    let classify_host = |cand: &SqlitePkgCandidate| -> (String, String) {
        if let Some(inst) = installed.get(cand.name.as_str()) {
            let cmp = compare_evr(
                &inst.epoch,
                &inst.version,
                &inst.release,
                &cand.epoch,
                &cand.version,
                &cand.release,
            );
            let st = if cmp == Ordering::Less {
                "upgradable"
            } else {
                "installed_ok"
            };
            (inst.evr(), st.to_string())
        } else {
            (String::new(), "not_installed".to_string())
        }
    };

    let mut node_map: BTreeMap<String, GraphPkgNode> = BTreeMap::new();
    let mut edge_list: Vec<(String, String, String, String, bool)> = Vec::new();
    let mut seen_edges: HashSet<(String, String)> = HashSet::new();
    let mut not_found: Vec<String> = Vec::new();
    let mut target_cands: Vec<SqlitePkgCandidate> = Vec::new();
    let mut explicit_names: HashSet<String> = HashSet::new();

    for raw_t in targets {
        let tok = raw_t.trim();
        if tok.is_empty() {
            continue;
        }
        let cand_opt = match best_candidate_from_sqlite(conn, tok, eff_arch)? {
            Some(c) => Some(c),
            None => best_provider_from_sqlite(conn, tok, None, "", eff_arch)?,
        };
        if let Some(c) = cand_opt {
            cand_memo.insert(c.name.clone(), Some(c.clone()));
            explicit_names.insert(c.name.clone());
            let (inst_evr, h_stat) = classify_host(&c);
            node_map.insert(
                c.name.clone(),
                GraphPkgNode {
                    cand: c.clone(),
                    role: "target".to_string(),
                    rel_depth: 0,
                    installed_evr: inst_evr,
                    host_status: h_stat,
                },
            );
            target_cands.push(c);
        } else {
            not_found.push(tok.to_string());
        }
    }

    // 1. Reverse Dependents (`repo_resolved_deps` where `dst_pkg_id == target.pkg_id`)
    let mut rev_stmt = conn.prepare_cached(
        "SELECT sp.pkg_id, sp.repo_id, s.source_url, s.kind, s.priority,
                sp.name, sp.epoch, sp.version, sp.release, sp.arch,
                sp.location_href, sp.pkg_sha256, sp.size_bytes, d.via_cap
         FROM repo_resolved_deps d
         JOIN repo_packages sp ON sp.pkg_id = d.src_pkg_id
         JOIN repo_sources s ON s.repo_id = sp.repo_id
         WHERE s.enabled = 1 AND d.dst_pkg_id = ?1",
    )?;

    let mut total_rev_names: HashSet<String> = HashSet::new();
    const MAX_REVERSE_VISUAL_NODES: usize = 24;
    for t_cand in &target_cands {
        let rows = rev_stmt.query_map(params![t_cand.pkg_id], |r| {
            Ok((map_candidate_row(r)?, r.get::<_, String>(13)?))
        })?;
        for r in rows {
            let (rcand, via_cap) = r?;
            if !arch_ok(eff_arch, &rcand.arch) || explicit_names.contains(&rcand.name) {
                continue;
            }
            total_rev_names.insert(rcand.name.clone());
            if node_map.len() < target_cands.len() + MAX_REVERSE_VISUAL_NODES
                || node_map.contains_key(&rcand.name)
            {
                node_map.entry(rcand.name.clone()).or_insert_with(|| {
                    let (inst_evr, h_stat) = classify_host(&rcand);
                    GraphPkgNode {
                        cand: rcand.clone(),
                        role: "reverse".to_string(),
                        rel_depth: -1,
                        installed_evr: inst_evr,
                        host_status: h_stat,
                    }
                });
                if seen_edges.insert((rcand.name.clone(), t_cand.name.clone())) {
                    let cross = rcand.repo_id != t_cand.repo_id;
                    edge_list.push((
                        rcand.name,
                        t_cand.name.clone(),
                        via_cap,
                        "reverse".to_string(),
                        cross,
                    ));
                }
            }
        }
    }

    // 2. Forward Transitive Dependencies (`depth = 1..=max_depth`)
    let mut req_stmt = conn.prepare_cached(
        "SELECT c.name, c.flag, c.evr
         FROM repo_pkg_requires pr
         JOIN repo_capabilities c ON c.cap_id = pr.cap_id
         WHERE pr.pkg_id = ?1",
    )?;

    let mut queue: VecDeque<(SqlitePkgCandidate, usize)> =
        target_cands.iter().cloned().map(|c| (c, 0usize)).collect();
    let mut visited_fwd: HashSet<String> = target_cands.iter().map(|c| c.name.clone()).collect();
    let mut skipped_base_os: HashSet<String> = HashSet::new();
    let mut missing_caps: BTreeSet<String> = BTreeSet::new();
    const MAX_FORWARD_VISUAL_NODES: usize = 75;
    let mut fwd_added = 0usize;

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        let reqs: Vec<(String, String, String)> = req_stmt
            .query_map(params![cur.pkg_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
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
            let key = (cap_name.clone(), flag.clone(), req_evr.clone());
            let dep_opt = if let Some(cached) = prov_memo.get(&key) {
                cached.clone()
            } else {
                let d = best_provider_from_sqlite(conn, &cap_name, flag_opt, &req_evr, eff_arch)?;
                prov_memo.insert(key, d.clone());
                d
            };

            if let Some(dep_pkg) = dep_opt {
                if dep_pkg.name == cur.name {
                    continue;
                }
                if !include_base_os
                    && !explicit_names.contains(&dep_pkg.name)
                    && is_standard_rhel_base_os_pkg(&dep_pkg.name, &dep_pkg.repo_id)
                {
                    skipped_base_os.insert(dep_pkg.name);
                    continue;
                }

                let next_depth = (depth + 1) as i32;
                let can_insert = node_map.contains_key(&dep_pkg.name)
                    || fwd_added < MAX_FORWARD_VISUAL_NODES;
                if !can_insert {
                    continue;
                }

                if let Some(existing) = node_map.get_mut(&dep_pkg.name) {
                    if existing.role == "dependency" && next_depth > existing.rel_depth {
                        existing.rel_depth = next_depth;
                    }
                } else {
                    let (inst_evr, h_stat) = classify_host(&dep_pkg);
                    node_map.insert(
                        dep_pkg.name.clone(),
                        GraphPkgNode {
                            cand: dep_pkg.clone(),
                            role: "dependency".to_string(),
                            rel_depth: next_depth,
                            installed_evr: inst_evr,
                            host_status: h_stat,
                        },
                    );
                    fwd_added += 1;
                }

                if seen_edges.insert((cur.name.clone(), dep_pkg.name.clone())) {
                    let cross = cur.repo_id != dep_pkg.repo_id;
                    edge_list.push((
                        cur.name.clone(),
                        dep_pkg.name.clone(),
                        cap_name,
                        "forward".to_string(),
                        cross,
                    ));
                }

                if visited_fwd.insert(dep_pkg.name.clone()) {
                    queue.push_back((dep_pkg, depth + 1));
                }
            } else {
                missing_caps.insert(cap_name);
            }
        }
    }

    let has_reverse = node_map.values().any(|n| n.rel_depth < 0);
    let layer_shift = if has_reverse { 1 } else { 0 };

    let mut repos_involved: BTreeSet<String> = BTreeSet::new();
    let mut total_install_bytes: u64 = 0;
    let mut nodes_json: Vec<JsonValue> = Vec::with_capacity(node_map.len());

    for node in node_map.values() {
        repos_involved.insert(node.cand.repo_id.clone());
        if node.role != "reverse" && node.host_status != "installed_ok" {
            total_install_bytes += node.cand.size_bytes;
        }
        let layer = (node.rel_depth + layer_shift).max(0) as usize;
        nodes_json.push(obj(vec![
            ("id", JsonValue::String(node.cand.name.clone())),
            ("name", JsonValue::String(node.cand.name.clone())),
            ("repo_id", JsonValue::String(node.cand.repo_id.clone())),
            ("evr", JsonValue::String(node.cand.evr())),
            ("arch", JsonValue::String(node.cand.arch.clone())),
            ("size_bytes", JsonValue::Number(node.cand.size_bytes as f64)),
            ("layer", JsonValue::Number(layer as f64)),
            ("role", JsonValue::String(node.role.clone())),
            ("host_status", JsonValue::String(node.host_status.clone())),
            ("installed_evr", JsonValue::String(node.installed_evr.clone())),
        ]));
    }

    let edges_json: Vec<JsonValue> = edge_list
        .into_iter()
        .filter(|(f, t, _, _, _)| node_map.contains_key(f) && node_map.contains_key(t))
        .map(|(from, to, cap, kind, cross_repo)| {
            obj(vec![
                ("from", JsonValue::String(from)),
                ("to", JsonValue::String(to)),
                ("capability", JsonValue::String(cap)),
                ("kind", JsonValue::String(kind)),
                ("cross_repo", JsonValue::Bool(cross_repo)),
            ])
        })
        .collect();

    let missing_vec: Vec<String> = missing_caps.into_iter().collect();
    let repos_vec: Vec<String> = repos_involved.into_iter().collect();

    Ok(obj(vec![
        ("mode", JsonValue::String("repo_graph".to_string())),
        ("arch", JsonValue::String(eff_arch.to_string())),
        ("include_base_os", JsonValue::Bool(include_base_os)),
        ("resolve_ms", JsonValue::Number(t0.elapsed().as_millis() as f64)),
        ("requested_packages", str_array(targets)),
        ("not_found_targets", str_array(&not_found)),
        ("repos_involved", str_array(&repos_vec)),
        ("total_reverse_dependents", JsonValue::Number(total_rev_names.len() as f64)),
        ("skipped_base_os_count", JsonValue::Number(skipped_base_os.len() as f64)),
        ("total_install_bytes", JsonValue::Number(total_install_bytes as f64)),
        ("missing_capabilities", str_array(&missing_vec)),
        ("nodes", JsonValue::Array(nodes_json)),
        ("edges", JsonValue::Array(edges_json)),
    ]))
}

