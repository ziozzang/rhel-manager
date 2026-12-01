use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{
    Advisory, AffectedEntry, CVEInfo, DetectedRuntime, ExternalArtifact, Finding, HostScan,
    InstalledPackage, ScanSummary, SecDB,
};
use rhel_core::rpmver::compare_evr;
use rhel_core::vercmp::compare_ecosystem_versions;
use rhel_secdb_core::archive::resolve_readable_db;
use rhel_secdb_core::cvss::compute_ai_exploitability;
use rhel_secdb_core::db::{get_sync_timestamps, get_table_counts, open_connection};
use rhel_secdb_core::query::{
    audit_rhel_disputes, blast_radius_by_pkg_ids, check_package_cve, find_pkg_ids_by_cve,
    find_pkg_ids_by_name_or_nevra, lookup_cve_enrichment, query_external_advisories_for_pkg,
    Verdict,
};
use rhel_secdb_core::rpmver::parse_nevra;
use rusqlite::Connection;
use tempfile::TempDir;

enum SecDbBackend {
    Json(SecDB),
    Sqlite {
        _temp_guard: Option<TempDir>,
        conn: Mutex<Connection>,
    },
}

pub struct Matcher {
    pub version: String,
    pub advisory_count: usize,
    pub backend_kind: String,
    backend: SecDbBackend,
    external_advisories: Vec<Advisory>,
}

impl Matcher {
    /// Loads either a `.sqlite` / `.sqlite.zst` database built by `rhel-secdb-builder`
    /// OR a `.json` Sec-DB file seamlessly, enriched with multi-ecosystem external advisory rules.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let p = path.as_ref();
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let is_sqlite = fname.ends_with(".sqlite")
            || fname.ends_with(".sqlite.zst")
            || fname.ends_with(".db")
            || is_sqlite_magic(p);

        if is_sqlite {
            Self::load_sqlite(p)
        } else {
            Self::load_json(p)
        }
    }

    fn load_sqlite(path: &Path) -> Result<Self, String> {
        let (temp_guard, readable_path) =
            resolve_readable_db(path).map_err(|e| format!("resolve sqlite secdb: {}", e))?;
        let conn = open_connection(&readable_path, false)
            .map_err(|e| format!("open sqlite secdb: {}", e))?;

        let cve_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM cves", [], |r| r.get(0))
            .unwrap_or(0);
        let ext_adv_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM external_advisories", [], |r| r.get(0))
            .unwrap_or(0);
        let sync_ver: String = conn
            .query_row(
                "SELECT COALESCE(MAX(last_sync_timestamp), 'sqlite-secdb') FROM sync_meta",
                [],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "sqlite-secdb".to_string());

        let kind = if temp_guard.is_some() {
            "sqlite.zst"
        } else {
            "sqlite"
        };

        Ok(Self {
            version: format!("{}:{}", kind, sync_ver),
            advisory_count: (cve_count.max(0) + ext_adv_count.max(0)) as usize,
            backend_kind: kind.to_string(),
            backend: SecDbBackend::Sqlite {
                _temp_guard: temp_guard,
                conn: Mutex::new(conn),
            },
            external_advisories: builtin_external_advisories(),
        })
    }

    fn load_json(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read sec-db {}: {}", path.display(), e))?;
        let val = json::parse(&raw).map_err(|e| format!("parse sec-db json: {}", e))?;
        let db = SecDB::from_json(&val)?;
        let version = db.version.clone();
        let advisory_count = db.advisories.len();
        Ok(Self {
            version,
            advisory_count,
            backend_kind: "json".to_string(),
            backend: SecDbBackend::Json(db),
            external_advisories: builtin_external_advisories(),
        })
    }

    /// Creates a standalone `Matcher` loaded with built-in multi-ecosystem & runtime CVE advisories.
    pub fn empty_with_builtins() -> Self {
        Self {
            version: "builtin-external-v1".to_string(),
            advisory_count: 0,
            backend_kind: "json".to_string(),
            backend: SecDbBackend::Json(SecDB {
                version: "builtin-external-v1".to_string(),
                updated_at: String::new(),
                advisories: Vec::new(),
            }),
            external_advisories: builtin_external_advisories(),
        }
    }

    pub fn analyze(&self, scan: &HostScan) -> ScanSummary {
        let mut summary = match &self.backend {
            SecDbBackend::Json(db) => analyze_json(db, scan),
            SecDbBackend::Sqlite { conn, .. } => {
                let guard = conn.lock().unwrap();
                analyze_sqlite(&guard, scan)
            }
        };

        // Evaluate non-RPM External Artifacts (`cargo`, `gomod`, `maven`, `npm`, `pypi`, `composer`, `c-lib`)
        // AND Detected Runtimes (`jdk`, `jre`, `python`, `nodejs`, `npm`, `php`, `go`)
        // across BOTH SQLite `external_advisories` (OSV / GHSA / Go VulnDB / RustSec) AND curated builtins!
        let mut all_ext_advs: Vec<&Advisory> = self.external_advisories.iter().collect();
        if let SecDbBackend::Json(db) = &self.backend {
            for adv in &db.advisories {
                if adv.affected.iter().any(|a| !a.ecosystem.is_empty() && a.ecosystem != "rpm") {
                    all_ext_advs.push(adv);
                }
            }
        }

        let sqlite_conn = match &self.backend {
            SecDbBackend::Sqlite { conn, .. } => Some(conn.lock().unwrap()),
            SecDbBackend::Json(_) => None,
        };
        evaluate_external_and_runtimes(&mut summary, scan, &all_ext_advs, sqlite_conn.as_deref());

        recompute_summary_rollups(&mut summary);
        sort_findings(&mut summary.findings);
        summary
    }

    /// Audits conservative Red Hat vendor verdicts (`wont_fix`, `known_not_affected`,
    /// `under_investigation`, or downrated `Low`/`Moderate` severity) against external DBs
    /// (Google OSV, GitHub GHSA, CISA KEV, FIRST EPSS, NVD) and AI Auto-Exploitability metrics.
    pub fn audit_disputes(
        &self,
        pkg_filter: Option<&str>,
        min_ai_score: f64,
        limit: usize,
    ) -> Result<JsonValue, String> {
        let SecDbBackend::Sqlite { conn, .. } = &self.backend else {
            return Ok(obj(vec![
                ("backend", JsonValue::String(self.backend_kind.clone())),
                ("total_disputes", JsonValue::Number(0.0)),
                ("disputes", JsonValue::Array(Vec::new())),
            ]));
        };
        let guard = conn.lock().unwrap();
        let records = audit_rhel_disputes(&guard, pkg_filter, min_ai_score, limit)
            .map_err(|e| format!("audit_rhel_disputes failed: {}", e))?;

        let arr: Vec<JsonValue> = records
            .iter()
            .map(|r| {
                obj(vec![
                    ("cve_id", JsonValue::String(r.cve_id.clone())),
                    ("pkg_name", JsonValue::String(r.pkg_name.clone())),
                    ("cpe", JsonValue::String(r.cpe.clone())),
                    ("dispute_kind", JsonValue::String(r.dispute_kind.clone())),
                    (
                        "rhel_disposition",
                        JsonValue::String(r.rhel_disposition.clone()),
                    ),
                    ("rhel_severity", JsonValue::String(r.rhel_severity.clone())),
                    (
                        "rhel_cvss",
                        r.rhel_cvss
                            .map(JsonValue::Number)
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "rhel_statement",
                        JsonValue::String(r.rhel_statement.clone()),
                    ),
                    ("ext_severity", JsonValue::String(r.ext_severity.clone())),
                    (
                        "ext_cvss",
                        r.ext_cvss
                            .map(JsonValue::Number)
                            .unwrap_or(JsonValue::Null),
                    ),
                    (
                        "ext_cvss_vector",
                        JsonValue::String(r.ext_cvss_vector.clone()),
                    ),
                    ("kev", JsonValue::Bool(r.kev)),
                    ("epss_score", JsonValue::Number(r.epss_score)),
                    ("has_public_poc", JsonValue::Bool(r.has_public_poc)),
                    (
                        "ai_exploitability_score",
                        JsonValue::Number(r.ai_exploitability_score),
                    ),
                    ("ai_reasons", JsonValue::String(r.ai_reasons.clone())),
                    (
                        "external_sources",
                        JsonValue::String(r.external_sources.clone()),
                    ),
                    (
                        "upstream_fixed_ver",
                        JsonValue::String(r.upstream_fixed_ver.clone()),
                    ),
                    ("summary", JsonValue::String(r.summary.clone())),
                ])
            })
            .collect();

        Ok(obj(vec![
            ("backend", JsonValue::String(self.backend_kind.clone())),
            ("total_disputes", JsonValue::Number(arr.len() as f64)),
            ("disputes", JsonValue::Array(arr)),
        ]))
    }

    /// Returns multi-source Sec-DB table counts and per-feed synchronization timestamps.
    pub fn multi_source_stats(&self) -> JsonValue {
        match &self.backend {
            SecDbBackend::Json(db) => obj(vec![
                ("backend", JsonValue::String("json".to_string())),
                ("version", JsonValue::String(db.version.clone())),
                (
                    "advisories",
                    JsonValue::Number(db.advisories.len() as f64),
                ),
                (
                    "builtin_external_rules",
                    JsonValue::Number(self.external_advisories.len() as f64),
                ),
            ]),
            SecDbBackend::Sqlite { conn, .. } => {
                let guard = conn.lock().unwrap();
                let counts = get_table_counts(&guard).unwrap_or_default();
                let syncs = get_sync_timestamps(&guard).unwrap_or_default();
                let counts_obj = obj(counts
                    .iter()
                    .map(|(k, v)| (k.as_str(), JsonValue::Number(*v as f64)))
                    .collect());
                let syncs_obj = obj(syncs
                    .iter()
                    .map(|(k, v)| (k.as_str(), JsonValue::String(v.clone())))
                    .collect());
                obj(vec![
                    ("backend", JsonValue::String(self.backend_kind.clone())),
                    ("version", JsonValue::String(self.version.clone())),
                    ("table_counts", counts_obj),
                    ("sync_sources", syncs_obj),
                    (
                        "builtin_external_rules",
                        JsonValue::Number(self.external_advisories.len() as f64),
                    ),
                ])
            }
        }
    }

    /// Queries repository-wide reverse dependency Blast Radius from `rhel-secdb-core` SQLite Layer 1.
    pub fn repo_blast_radius(
        &self,
        pkg_query: Option<&str>,
        cve_id: Option<&str>,
        max_depth: Option<usize>,
    ) -> Result<JsonValue, String> {
        let SecDbBackend::Sqlite { conn, .. } = &self.backend else {
            return Err("repository-wide SQLite blast-radius requires a .sqlite or .sqlite.zst Sec-DB".to_string());
        };
        let guard = conn.lock().unwrap();
        let mut seed_ids = Vec::new();
        if let Some(pq) = pkg_query.filter(|s| !s.trim().is_empty()) {
            let ids = find_pkg_ids_by_name_or_nevra(&guard, pq.trim())
                .map_err(|e| format!("find pkg ids: {}", e))?;
            seed_ids.extend(ids);
        }
        if let Some(cid) = cve_id.filter(|s| !s.trim().is_empty()) {
            let ids = find_pkg_ids_by_cve(&guard, cid.trim())
                .map_err(|e| format!("find cve pkg ids: {}", e))?;
            seed_ids.extend(ids);
        }
        seed_ids.sort_unstable();
        seed_ids.dedup();

        let br = blast_radius_by_pkg_ids(&guard, &seed_ids, max_depth)
            .map_err(|e| format!("blast_radius query failed: {}", e))?;

        Ok(obj(vec![
            ("root_packages", str_array(&br.root_packages)),
            ("total_impacted", JsonValue::Number(br.total_impacted as f64)),
            ("max_depth_reached", JsonValue::Number(br.max_depth_reached as f64)),
            ("elapsed_ms", JsonValue::Number((br.elapsed_ms * 100.0).round() / 100.0)),
            (
                "impacted",
                JsonValue::Array(
                    br.impacted
                        .into_iter()
                        .map(|n| {
                            obj(vec![
                                ("pkg_id", JsonValue::Number(n.pkg_id as f64)),
                                ("nevra", JsonValue::String(n.nevra)),
                                ("name", JsonValue::String(n.name)),
                                ("depth", JsonValue::Number(n.depth as f64)),
                                ("via_cap_name", JsonValue::String(n.via_cap_name)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]))
    }
}

fn is_sqlite_magic(path: &Path) -> bool {
    if let Ok(bytes) = fs::read(path) {
        bytes.len() >= 16 && &bytes[0..16] == b"SQLite format 3\0"
    } else {
        false
    }
}

fn analyze_sqlite(conn: &Connection, scan: &HostScan) -> ScanSummary {
    let os_major = scan.os_version.trim().split('.').next().unwrap_or("");
    let cpe_major_marker = if os_major.is_empty() {
        String::new()
    } else {
        format!(":enterprise_linux:{}", os_major)
    };

    let mut grouped: BTreeMap<(String, String), Vec<rhel_secdb_core::query::CveCheckResult>> =
        BTreeMap::new();
    let mut fixed_or_reported_cves_by_pkg: HashMap<String, HashSet<String>> = HashMap::new();
    let mut pkg_lookup: HashMap<&str, &InstalledPackage> = HashMap::new();

    for pkg in &scan.packages {
        pkg_lookup.insert(pkg.name.as_str(), pkg);
        let ep = if pkg.epoch.is_empty() || pkg.epoch == "(none)" {
            "0"
        } else {
            &pkg.epoch
        };
        let arch = if pkg.arch.is_empty() {
            if scan.arch.is_empty() { "x86_64" } else { &scan.arch }
        } else {
            &pkg.arch
        };
        let nevra = format!("{}-{}:{}-{}.{}", pkg.name, ep, pkg.version, pkg.release, arch);

        let Ok(checks) = check_package_cve(conn, &nevra, None, None, None) else {
            continue;
        };

        for chk in checks {
            if !cpe_major_marker.is_empty()
                && !chk.cpe.is_empty()
                && !chk.cpe.contains(&cpe_major_marker)
            {
                continue;
            }
            if chk.verdict == Verdict::Fixed {
                fixed_or_reported_cves_by_pkg
                    .entry(pkg.name.clone())
                    .or_default()
                    .insert(chk.cve_id.clone());
                continue;
            }
            if chk.verdict != Verdict::Vulnerable {
                continue;
            }
            fixed_or_reported_cves_by_pkg
                .entry(pkg.name.clone())
                .or_default()
                .insert(chk.cve_id.clone());

            let adv_key = if !chk.rhsa_id.is_empty() {
                chk.rhsa_id.clone()
            } else {
                chk.cve_id.clone()
            };
            grouped
                .entry((pkg.name.clone(), adv_key))
                .or_default()
                .push(chk);
        }
    }

    let mut findings = Vec::new();
    let mut vuln_pkgs = HashSet::new();

    for ((pkg_name, adv_id), items) in grouped {
        let Some(pkg) = pkg_lookup.get(pkg_name.as_str()) else {
            continue;
        };
        let mut max_cvss = 0.0f64;
        let mut max_epss = 0.0f64;
        let mut has_kev = false;
        let mut max_ai_score = 0.0f64;
        let mut chosen_sev = "Moderate".to_string();
        let mut fixed_evr = String::new();
        let mut cves = Vec::new();
        let mut seen_cves = HashSet::new();
        let mut ext_sources: Vec<String> = vec!["RedHat-CSAF".to_string()];
        let mut dispute_status = String::new();
        let mut rhel_stance = String::new();

        for it in &items {
            let rh_sc = it.cvss_v3_score.unwrap_or(0.0);
            let enrich = lookup_cve_enrichment(conn, &it.cve_id).ok().flatten();

            let ext_sc = enrich
                .as_ref()
                .and_then(|e| e.ext_cvss_score)
                .unwrap_or(0.0);
            let effective_sc = rh_sc.max(ext_sc);
            if effective_sc > max_cvss {
                max_cvss = effective_sc;
            }

            let rh_sev_norm = normalize_sev(&it.severity);
            if sev_rank(&rh_sev_norm) > sev_rank(&chosen_sev) {
                chosen_sev = rh_sev_norm.clone();
            }

            let mut cve_vec = String::new();
            let mut cve_kev = false;
            let mut cve_kev_date = String::new();
            let mut cve_epss = 0.0f64;
            let mut note = format!("CPE: {}", it.cpe);
            let mut sum_txt = format!("{} ({})", it.cve_id, it.rhsa_id);

            if let Some(enr) = enrich {
                cve_kev = enr.kev;
                cve_kev_date = enr.kev_date_added.clone();
                cve_epss = enr.epss_score;
                cve_vec = enr.ext_cvss_vector.clone();
                if enr.kev {
                    has_kev = true;
                }
                if enr.epss_score > max_epss {
                    max_epss = enr.epss_score;
                }
                if enr.ai_exploitability_score > max_ai_score {
                    max_ai_score = enr.ai_exploitability_score;
                }
                if !enr.ext_severity.is_empty()
                    && sev_rank(&enr.ext_severity) > sev_rank(&chosen_sev)
                {
                    chosen_sev = normalize_sev(&enr.ext_severity);
                }
                if matches!(it.severity.to_ascii_lowercase().as_str(), "low" | "moderate")
                    && ext_sc >= 7.5
                    && (ext_sc - rh_sc) >= 1.8
                {
                    dispute_status = "rhel_severity_downrated".to_string();
                    rhel_stance = format!("RHEL {} (CVSS {:.1})", it.severity, rh_sc);
                }
                for s in enr.sources_csv.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                    if !ext_sources.iter().any(|ex| ex == s) {
                        ext_sources.push(s.to_string());
                    }
                }
                if !enr.ai_reasons.is_empty() {
                    note = format!("{} | AI분석: {}", note, enr.ai_reasons);
                }
                if !enr.summary.is_empty() {
                    sum_txt = enr.summary;
                }
            } else {
                let (ai_est, _) = compute_ai_exploitability(Some(rh_sc), "", "", false, 0.0, false);
                if ai_est > max_ai_score {
                    max_ai_score = ai_est;
                }
            }

            if fixed_evr.is_empty() && !it.fixed_nevra.is_empty() {
                fixed_evr = parse_nevra(&it.fixed_nevra)
                    .map(|n| format!("{}:{}-{}", n.epoch, n.version, n.release))
                    .unwrap_or_else(|| it.fixed_nevra.clone());
            }
            if seen_cves.insert(it.cve_id.clone()) {
                cves.push(CVEInfo {
                    id: it.cve_id.clone(),
                    cvss_score: effective_sc,
                    cvss_vector: cve_vec,
                    kev: cve_kev,
                    kev_date_added: cve_kev_date,
                    exploit_note: note,
                    epss: cve_epss,
                    summary: sum_txt,
                });
            }
        }

        let adv_type = if adv_id.starts_with("RHSA") {
            "RHSA"
        } else if adv_id.starts_with("RHEA") {
            "RHEA"
        } else {
            "CVE"
        }
        .to_string();

        let risk = compute_risk_score_ext(max_cvss, max_epss, has_kev, max_ai_score, &chosen_sev);
        vuln_pkgs.insert(pkg_name.clone());

        let rem = if !fixed_evr.is_empty() {
            format!("dnf upgrade -y {}", pkg_name)
        } else {
            rhel_stance = if rhel_stance.is_empty() {
                "RHEL 패치 미제공(known_affected / wont_fix)".to_string()
            } else {
                format!("{} / 패치 미제공(wont_fix)", rhel_stance)
            };
            if has_kev || max_ai_score >= 65.0 {
                dispute_status = "rhel_wont_fix_exploitable".to_string();
            }
            format!(
                "RHEL 공식 패치 미발행 — 상위 업스트림 완화 설정 적용 또는 컨테이너/외부 최신 빌드 교체 검토 ({})",
                pkg_name
            )
        };

        findings.push(Finding {
            package_name: pkg_name.clone(),
            installed_evr: pkg.evr(),
            fixed_evr,
            advisory_id: adv_id,
            advisory_type: adv_type,
            severity: chosen_sev.clone(),
            title: format!("{}: {} security update", chosen_sev, pkg_name),
            max_cvss,
            max_epss,
            has_kev,
            cves,
            risk_score: risk,
            ecosystem: "rpm".to_string(),
            location: "/var/lib/rpm/rpmdb.sqlite".to_string(),
            purl: format!("pkg:rpm/redhat/{}@{}", pkg_name, pkg.evr()),
            remediation: rem,
            ai_exploitability: max_ai_score,
            dispute_status,
            rhel_stance,
            external_sources: ext_sources,
        });
    }

    // Cross-Verification Pass: Surface Conservative RHEL `wont_fix` / `known_not_affected` /
    // `under_investigation` AND Untracked Upstream RPM Advisories when external DBs show real risk!
    for pkg in &scan.packages {
        // 1) Check `audit_rhel_disputes` for this installed package (`min_ai_score = 55.0` or KEV or EPSS >= 10%)
        if let Ok(disputes) = audit_rhel_disputes(conn, Some(&pkg.name), 55.0, 50) {
            for d in disputes {
                if !cpe_major_marker.is_empty()
                    && !d.cpe.is_empty()
                    && !d.cpe.contains(&cpe_major_marker)
                {
                    continue;
                }
                let already = fixed_or_reported_cves_by_pkg
                    .get(&pkg.name)
                    .map(|s| s.contains(&d.cve_id))
                    .unwrap_or(false);
                if already {
                    continue;
                }
                // If an upstream fixed version is known and installed upstream version is already >= fixed, skip!
                if !d.upstream_fixed_ver.is_empty()
                    && compare_ecosystem_versions(&pkg.version, &d.upstream_fixed_ver)
                        != Ordering::Less
                {
                    continue;
                }

                fixed_or_reported_cves_by_pkg
                    .entry(pkg.name.clone())
                    .or_default()
                    .insert(d.cve_id.clone());
                vuln_pkgs.insert(pkg.name.clone());

                let cvss = d.ext_cvss.or(d.rhel_cvss).unwrap_or(7.5);
                let sev = if !d.ext_severity.is_empty() {
                    normalize_sev(&d.ext_severity)
                } else {
                    "Important".to_string()
                };
                let risk = compute_risk_score_ext(
                    cvss,
                    d.epss_score,
                    d.kev,
                    d.ai_exploitability_score,
                    &sev,
                );
                let srcs: Vec<String> = d
                    .external_sources
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let rhel_note = format!(
                    "RHEL 판정: {} (심각도: {}) {}",
                    d.rhel_disposition,
                    if d.rhel_severity.is_empty() {
                        "미지정"
                    } else {
                        &d.rhel_severity
                    },
                    d.rhel_statement
                )
                .trim()
                .to_string();

                findings.push(Finding {
                    package_name: pkg.name.clone(),
                    installed_evr: pkg.evr(),
                    fixed_evr: if d.upstream_fixed_ver.is_empty() {
                        "upstream-mitigation".to_string()
                    } else {
                        format!("upstream>={}", d.upstream_fixed_ver)
                    },
                    advisory_id: d.cve_id.clone(),
                    advisory_type: "DISPUTED-EXT".to_string(),
                    severity: sev.clone(),
                    title: format!(
                        "[교차검증 경고] {}: {} (RHEL '{}' vs 외부 고위험)",
                        d.cve_id, pkg.name, d.rhel_disposition
                    ),
                    max_cvss: cvss,
                    max_epss: d.epss_score,
                    has_kev: d.kev,
                    cves: vec![CVEInfo {
                        id: d.cve_id.clone(),
                        cvss_score: cvss,
                        cvss_vector: d.ext_cvss_vector,
                        kev: d.kev,
                        kev_date_added: String::new(),
                        exploit_note: format!("{} | {}", rhel_note, d.ai_reasons),
                        epss: d.epss_score,
                        summary: d.summary,
                    }],
                    risk_score: risk,
                    ecosystem: "rpm".to_string(),
                    location: "/var/lib/rpm/rpmdb.sqlite".to_string(),
                    purl: format!("pkg:rpm/redhat/{}@{}", pkg.name, pkg.evr()),
                    remediation: format!(
                        "RHEL 보수 판정({})으로 공식 RPM 패치가 생략됨 — 외부 DB({}) 및 AI 공격성({:.0}점) 기준 방화벽/설정 완화 또는 상위 버전 적용 권고",
                        d.rhel_disposition, d.external_sources, d.ai_exploitability_score
                    ),
                    ai_exploitability: d.ai_exploitability_score,
                    dispute_status: d.dispute_kind,
                    rhel_stance: rhel_note,
                    external_sources: srcs,
                });
            }
        }

        // 2) Check `rpm-upstream` ranges (NVD / OSV Linux / GHSA upstream advisories completely missing from Red Hat CSAF!)
        if let Ok(up_rows) = query_external_advisories_for_pkg(conn, "rpm-upstream", &pkg.name) {
            for row in up_rows {
                let cid = if !row.cve_id.is_empty() {
                    row.cve_id.clone()
                } else {
                    row.advisory_id.clone()
                };
                let already = fixed_or_reported_cves_by_pkg
                    .get(&pkg.name)
                    .map(|s| s.contains(&cid))
                    .unwrap_or(false);
                if already {
                    continue;
                }
                if !version_in_range(
                    &pkg.version,
                    &row.introduced_ver,
                    &row.fixed_ver,
                    &row.last_affected_ver,
                    &row.branch_prefix,
                ) {
                    continue;
                }

                fixed_or_reported_cves_by_pkg
                    .entry(pkg.name.clone())
                    .or_default()
                    .insert(cid.clone());
                vuln_pkgs.insert(pkg.name.clone());

                let cvss = row.cvss_score.unwrap_or(7.5);
                let sev = normalize_sev(&row.severity);
                let risk = compute_risk_score_ext(
                    cvss,
                    row.epss_score,
                    row.kev,
                    row.ai_exploitability,
                    &sev,
                );
                let srcs: Vec<String> = row
                    .sources_csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();

                findings.push(Finding {
                    package_name: pkg.name.clone(),
                    installed_evr: pkg.evr(),
                    fixed_evr: if row.fixed_ver.is_empty() {
                        "upstream-unpatched".to_string()
                    } else {
                        format!("upstream>={}", row.fixed_ver)
                    },
                    advisory_id: row.advisory_id,
                    advisory_type: "UPSTREAM-CVE".to_string(),
                    severity: sev,
                    title: format!("[RHEL 미등재 업스트림] {}: {}", cid, row.title),
                    max_cvss: cvss,
                    max_epss: row.epss_score,
                    has_kev: row.kev,
                    cves: vec![CVEInfo {
                        id: cid,
                        cvss_score: cvss,
                        cvss_vector: row.cvss_vector,
                        kev: row.kev,
                        kev_date_added: row.kev_date_added,
                        exploit_note: format!("출처: {} ({})", row.sources_csv, row.url),
                        epss: row.epss_score,
                        summary: row.title,
                    }],
                    risk_score: risk,
                    ecosystem: "rpm".to_string(),
                    location: "/var/lib/rpm/rpmdb.sqlite".to_string(),
                    purl: format!("pkg:rpm/redhat/{}@{}", pkg.name, pkg.evr()),
                    remediation: format!(
                        "RHEL Sec-DB 미등재 업스트림 취약점 — 백포트 패치 여부 확인 또는 상위 버전({}) 검토",
                        row.fixed_ver
                    ),
                    ai_exploitability: row.ai_exploitability,
                    dispute_status: "rhel_untracked_upstream".to_string(),
                    rhel_stance: "RHEL CSAF 미등재".to_string(),
                    external_sources: srcs,
                });
            }
        }
    }

    ScanSummary {
        scan_id: scan.scan_id.clone(),
        hostname: scan.hostname.clone(),
        os_name: scan.os_name.clone(),
        os_version: scan.os_version.clone(),
        arch: scan.arch.clone(),
        scanned_at: scan.scanned_at.clone(),
        meta: scan.meta.clone(),
        total_packages: scan.packages.len(),
        vulnerable_packages: vuln_pkgs.len(),
        total_artifacts: scan.artifacts.len(),
        vulnerable_artifacts: 0,
        total_runtimes: scan.runtimes.len(),
        vulnerable_runtimes: 0,
        total_findings: findings.len(),
        findings,
        ..Default::default()
    }
}

fn analyze_json(db: &SecDB, scan: &HostScan) -> ScanSummary {
    let os_major = scan.os_version.trim().split('.').next().unwrap_or("");
    let mut installed: HashMap<&str, &InstalledPackage> = HashMap::new();
    for p in &scan.packages {
        installed.insert(p.name.as_str(), p);
    }

    let mut findings = Vec::new();
    let mut vuln_pkgs = HashSet::new();

    for adv in &db.advisories {
        for aff in &adv.affected {
            if !aff.ecosystem.is_empty() && aff.ecosystem != "rpm" {
                continue;
            }
            if !aff.os_major.is_empty() && !os_major.is_empty() && aff.os_major != os_major {
                continue;
            }
            let Some(pkg) = installed.get(aff.package_name.as_str()) else {
                continue;
            };
            if compare_evr(
                &pkg.epoch,
                &pkg.version,
                &pkg.release,
                &aff.fixed_epoch,
                &aff.fixed_version,
                &aff.fixed_release,
            ) == Ordering::Less
            {
                let (max_cvss, max_epss, has_kev) = summarize_cves(&adv.cves);
                let first_vec = adv
                    .cves
                    .first()
                    .map(|c| c.cvss_vector.as_str())
                    .unwrap_or("");
                let (ai_sc, _) = compute_ai_exploitability(
                    Some(max_cvss),
                    first_vec,
                    "",
                    has_kev,
                    max_epss,
                    has_kev,
                );
                let risk =
                    compute_risk_score_ext(max_cvss, max_epss, has_kev, ai_sc, &adv.severity);
                let fixed_ep = if aff.fixed_epoch.is_empty() {
                    "0"
                } else {
                    &aff.fixed_epoch
                };
                findings.push(Finding {
                    package_name: pkg.name.clone(),
                    installed_evr: pkg.evr(),
                    fixed_evr: format!("{}:{}-{}", fixed_ep, aff.fixed_version, aff.fixed_release),
                    advisory_id: adv.id.clone(),
                    advisory_type: adv.adv_type.clone(),
                    severity: adv.severity.clone(),
                    title: adv.title.clone(),
                    max_cvss,
                    max_epss,
                    has_kev,
                    cves: adv.cves.clone(),
                    risk_score: risk,
                    ecosystem: "rpm".to_string(),
                    location: "/var/lib/rpm/rpmdb.sqlite".to_string(),
                    purl: format!("pkg:rpm/redhat/{}@{}", pkg.name, pkg.evr()),
                    remediation: format!("dnf upgrade -y {}", pkg.name),
                    ai_exploitability: ai_sc,
                    dispute_status: String::new(),
                    rhel_stance: String::new(),
                    external_sources: vec!["SecDB-JSON".to_string()],
                });
                vuln_pkgs.insert(pkg.name.clone());
            }
        }
    }

    ScanSummary {
        scan_id: scan.scan_id.clone(),
        hostname: scan.hostname.clone(),
        os_name: scan.os_name.clone(),
        os_version: scan.os_version.clone(),
        arch: scan.arch.clone(),
        scanned_at: scan.scanned_at.clone(),
        meta: scan.meta.clone(),
        total_packages: scan.packages.len(),
        vulnerable_packages: vuln_pkgs.len(),
        total_artifacts: scan.artifacts.len(),
        total_runtimes: scan.runtimes.len(),
        total_findings: findings.len(),
        findings,
        ..Default::default()
    }
}

fn evaluate_external_and_runtimes(
    summary: &mut ScanSummary,
    scan: &HostScan,
    advisories: &[&Advisory],
    sqlite_conn: Option<&Connection>,
) {
    let mut vuln_art_ids = HashSet::new();
    let mut vuln_rt_keys = HashSet::new();
    let mut seen_finding_keys = HashSet::new();

    // 1. Evaluate SQLite `external_affected_ranges` (harvested from Google OSV, GitHub GHSA, Go VulnDB, RustSec)
    if let Some(conn) = sqlite_conn {
        for art in &scan.artifacts {
            let Ok(rows) = query_external_advisories_for_pkg(conn, &art.ecosystem, &art.name) else {
                continue;
            };
            for row in rows {
                if (row.cve_id == "CVE-2021-44228" || row.aliases_csv.contains("CVE-2021-44228"))
                    && art.metadata.get("jndi_lookup_class").map(|s| s.as_str()) == Some("removed")
                {
                    continue;
                }
                if !version_in_range(
                    &art.version,
                    &row.introduced_ver,
                    &row.fixed_ver,
                    &row.last_affected_ver,
                    &row.branch_prefix,
                ) {
                    continue;
                }

                let canonical_vuln = if !row.cve_id.is_empty() {
                    row.cve_id.clone()
                } else {
                    row.advisory_id.clone()
                };
                let dedup_k = format!("{}|{}", canonical_vuln, art.artifact_id);
                if !seen_finding_keys.insert(dedup_k) {
                    continue;
                }
                vuln_art_ids.insert(art.artifact_id.clone());

                let cvss = row.cvss_score.unwrap_or(7.0);
                let sev = normalize_sev(&row.severity);
                let risk = compute_risk_score_ext(
                    cvss,
                    row.epss_score,
                    row.kev,
                    row.ai_exploitability,
                    &sev,
                );
                let srcs: Vec<String> = row
                    .sources_csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let fix_disp = if !row.fixed_ver.is_empty() {
                    row.fixed_ver.clone()
                } else if !row.last_affected_ver.is_empty() {
                    format!(">{}", row.last_affected_ver)
                } else {
                    "unpatched".to_string()
                };

                summary.findings.push(Finding {
                    package_name: format!("{}:{}", art.ecosystem, art.name),
                    installed_evr: art.version.clone(),
                    fixed_evr: fix_disp.clone(),
                    advisory_id: row.advisory_id.clone(),
                    advisory_type: row.source_db.to_ascii_uppercase(),
                    severity: sev,
                    title: row.title.clone(),
                    max_cvss: cvss,
                    max_epss: row.epss_score,
                    has_kev: row.kev,
                    cves: vec![CVEInfo {
                        id: canonical_vuln,
                        cvss_score: cvss,
                        cvss_vector: row.cvss_vector,
                        kev: row.kev,
                        kev_date_added: row.kev_date_added,
                        exploit_note: row.url,
                        epss: row.epss_score,
                        summary: row.title,
                    }],
                    risk_score: risk,
                    ecosystem: art.ecosystem.clone(),
                    location: art.location.clone(),
                    purl: art.purl.clone(),
                    remediation: build_artifact_remediation(art, &fix_disp, &scan.runtimes),
                    ai_exploitability: row.ai_exploitability,
                    dispute_status: String::new(),
                    rhel_stance: String::new(),
                    external_sources: srcs,
                });
            }
        }
    }

    // 2. Evaluate in-memory / builtin external advisories (deduplicated against SQLite matches via `seen_finding_keys`)
    for art in &scan.artifacts {
        for adv in advisories {
            for aff in &adv.affected {
                if !aff.ecosystem.eq_ignore_ascii_case(&art.ecosystem) {
                    continue;
                }
                if !artifact_name_matches(&art.name, &aff.package_name) {
                    continue;
                }
                if !aff.os_major.is_empty()
                    && !art.version.trim_start_matches('v').starts_with(&aff.os_major)
                {
                    continue;
                }
                if adv.cves.iter().any(|c| c.id == "CVE-2021-44228")
                    && art.metadata.get("jndi_lookup_class").map(|s| s.as_str()) == Some("removed")
                {
                    continue;
                }

                if compare_ecosystem_versions(&art.version, &aff.fixed_version) == Ordering::Less {
                    let canonical_vuln = adv
                        .cves
                        .first()
                        .map(|c| c.id.clone())
                        .unwrap_or_else(|| adv.id.clone());
                    let dedup_k = format!("{}|{}", canonical_vuln, art.artifact_id);
                    if !seen_finding_keys.insert(dedup_k) {
                        continue;
                    }
                    vuln_art_ids.insert(art.artifact_id.clone());
                    let (max_cvss, max_epss, has_kev) = summarize_cves(&adv.cves);
                    let vec_str = adv
                        .cves
                        .first()
                        .map(|c| c.cvss_vector.as_str())
                        .unwrap_or("");
                    let (ai_sc, _) = compute_ai_exploitability(
                        Some(max_cvss),
                        vec_str,
                        "",
                        has_kev,
                        max_epss,
                        has_kev,
                    );
                    let risk =
                        compute_risk_score_ext(max_cvss, max_epss, has_kev, ai_sc, &adv.severity);
                    summary.findings.push(Finding {
                        package_name: format!("{}:{}", art.ecosystem, art.name),
                        installed_evr: art.version.clone(),
                        fixed_evr: aff.fixed_version.clone(),
                        advisory_id: adv.id.clone(),
                        advisory_type: adv.adv_type.clone(),
                        severity: adv.severity.clone(),
                        title: adv.title.clone(),
                        max_cvss,
                        max_epss,
                        has_kev,
                        cves: adv.cves.clone(),
                        risk_score: risk,
                        ecosystem: art.ecosystem.clone(),
                        location: art.location.clone(),
                        purl: art.purl.clone(),
                        remediation: build_artifact_remediation(
                            art,
                            &aff.fixed_version,
                            &scan.runtimes,
                        ),
                        ai_exploitability: ai_sc,
                        dispute_status: String::new(),
                        rhel_stance: String::new(),
                        external_sources: vec![adv.adv_type.clone()],
                    });
                }
            }
        }
    }

    for rt in &scan.runtimes {
        let rt_eco = format!("runtime:{}", rt.runtime_type.to_ascii_lowercase());
        let rt_key = format!("{}:{}@{}", rt.runtime_type, rt.version, rt.install_path);

        // SQLite `runtime:*` advisories (e.g. `runtime:go` from Go VulnDB `stdlib`)
        if let Some(conn) = sqlite_conn {
            let query_eco = if matches!(rt.runtime_type.as_str(), "jdk" | "jre" | "java") {
                "runtime:java"
            } else {
                rt_eco.as_str()
            };
            if let Ok(rows) = query_external_advisories_for_pkg(conn, query_eco, &rt.runtime_type) {
                for row in rows {
                    if !version_in_range(
                        &rt.version,
                        &row.introduced_ver,
                        &row.fixed_ver,
                        &row.last_affected_ver,
                        &row.branch_prefix,
                    ) {
                        continue;
                    }
                    let cid = if !row.cve_id.is_empty() {
                        row.cve_id.clone()
                    } else {
                        row.advisory_id.clone()
                    };
                    let dedup_k = format!("{}|{}", cid, rt_key);
                    if !seen_finding_keys.insert(dedup_k) {
                        continue;
                    }
                    vuln_rt_keys.insert(rt_key.clone());
                    let cvss = row.cvss_score.unwrap_or(7.5);
                    let sev = normalize_sev(&row.severity);
                    let risk = compute_risk_score_ext(
                        cvss,
                        row.epss_score,
                        row.kev,
                        row.ai_exploitability,
                        &sev,
                    );
                    summary.findings.push(Finding {
                        package_name: format!("runtime:{}:{}", rt.runtime_type, rt.manager),
                        installed_evr: rt.version.clone(),
                        fixed_evr: row.fixed_ver.clone(),
                        advisory_id: row.advisory_id,
                        advisory_type: row.source_db.to_ascii_uppercase(),
                        severity: sev,
                        title: row.title.clone(),
                        max_cvss: cvss,
                        max_epss: row.epss_score,
                        has_kev: row.kev,
                        cves: vec![CVEInfo {
                            id: cid,
                            cvss_score: cvss,
                            cvss_vector: row.cvss_vector,
                            kev: row.kev,
                            kev_date_added: row.kev_date_added,
                            exploit_note: row.url,
                            epss: row.epss_score,
                            summary: row.title,
                        }],
                        risk_score: risk,
                        ecosystem: rt_eco.clone(),
                        location: if !rt.install_path.is_empty() {
                            rt.install_path.clone()
                        } else {
                            rt.config_source.clone()
                        },
                        purl: format!("pkg:generic/{}@{}", rt.runtime_type, rt.version),
                        remediation: build_runtime_remediation(rt, &row.fixed_ver),
                        ai_exploitability: row.ai_exploitability,
                        dispute_status: String::new(),
                        rhel_stance: String::new(),
                        external_sources: vec![row.sources_csv],
                    });
                }
            }
        }

        for adv in advisories {
            for aff in &adv.affected {
                let eco_match = aff.ecosystem.eq_ignore_ascii_case(&rt_eco)
                    || (matches!(rt.runtime_type.as_str(), "jdk" | "jre" | "java")
                        && aff.ecosystem == "runtime:java");
                if !eco_match {
                    continue;
                }
                if !aff.os_major.is_empty() && !rt.version.starts_with(&aff.os_major) {
                    continue;
                }
                if compare_ecosystem_versions(&rt.version, &aff.fixed_version) == Ordering::Less {
                    let cid = adv
                        .cves
                        .first()
                        .map(|c| c.id.clone())
                        .unwrap_or_else(|| adv.id.clone());
                    let dedup_k = format!("{}|{}", cid, rt_key);
                    if !seen_finding_keys.insert(dedup_k) {
                        continue;
                    }
                    vuln_rt_keys.insert(rt_key.clone());
                    let (max_cvss, max_epss, has_kev) = summarize_cves(&adv.cves);
                    let vec_str = adv
                        .cves
                        .first()
                        .map(|c| c.cvss_vector.as_str())
                        .unwrap_or("");
                    let (ai_sc, _) = compute_ai_exploitability(
                        Some(max_cvss),
                        vec_str,
                        "",
                        has_kev,
                        max_epss,
                        has_kev,
                    );
                    let risk =
                        compute_risk_score_ext(max_cvss, max_epss, has_kev, ai_sc, &adv.severity);
                    summary.findings.push(Finding {
                        package_name: format!("runtime:{}:{}", rt.runtime_type, rt.manager),
                        installed_evr: rt.version.clone(),
                        fixed_evr: aff.fixed_version.clone(),
                        advisory_id: adv.id.clone(),
                        advisory_type: adv.adv_type.clone(),
                        severity: adv.severity.clone(),
                        title: adv.title.clone(),
                        max_cvss,
                        max_epss,
                        has_kev,
                        cves: adv.cves.clone(),
                        risk_score: risk,
                        ecosystem: rt_eco.clone(),
                        location: if !rt.install_path.is_empty() {
                            rt.install_path.clone()
                        } else {
                            rt.config_source.clone()
                        },
                        purl: format!("pkg:generic/{}@{}", rt.runtime_type, rt.version),
                        remediation: build_runtime_remediation(rt, &aff.fixed_version),
                        ai_exploitability: ai_sc,
                        dispute_status: String::new(),
                        rhel_stance: String::new(),
                        external_sources: vec![adv.adv_type.clone()],
                    });
                }
            }
        }
    }

    summary.vulnerable_artifacts = vuln_art_ids.len();
    summary.vulnerable_runtimes = vuln_rt_keys.len();
}

fn version_in_range(
    installed: &str,
    introduced: &str,
    fixed: &str,
    last_affected: &str,
    branch_prefix: &str,
) -> bool {
    let inst_clean = installed.trim().trim_start_matches('v');
    if inst_clean.is_empty() {
        return false;
    }
    if !branch_prefix.is_empty() && !inst_clean.starts_with(branch_prefix) {
        return false;
    }
    if !introduced.is_empty()
        && introduced != "0"
        && compare_ecosystem_versions(installed, introduced) == Ordering::Less
    {
        return false;
    }
    if !fixed.is_empty() {
        return compare_ecosystem_versions(installed, fixed) == Ordering::Less;
    }
    if !last_affected.is_empty() {
        return compare_ecosystem_versions(installed, last_affected) != Ordering::Greater;
    }
    false
}

fn recompute_summary_rollups(summary: &mut ScanSummary) {
    summary.total_findings = summary.findings.len();
    summary.critical_count = 0;
    summary.important_count = 0;
    summary.moderate_count = 0;
    summary.kev_count = 0;
    summary.disputed_count = 0;
    summary.ai_exploitable_count = 0;

    for f in &summary.findings {
        match f.severity.to_ascii_lowercase().as_str() {
            "critical" => summary.critical_count += 1,
            "important" | "high" => summary.important_count += 1,
            "moderate" | "medium" => summary.moderate_count += 1,
            _ => {}
        }
        if f.has_kev {
            summary.kev_count += 1;
        }
        if !f.dispute_status.is_empty() {
            summary.disputed_count += 1;
        }
        if f.ai_exploitability >= 65.0 {
            summary.ai_exploitable_count += 1;
        }
    }
}

fn artifact_name_matches(art_name: &str, adv_pkg: &str) -> bool {
    if art_name.eq_ignore_ascii_case(adv_pkg) {
        return true;
    }
    if let Some((_, aid)) = art_name.split_once(':') {
        if aid.eq_ignore_ascii_case(adv_pkg) {
            return true;
        }
    }
    false
}

fn build_artifact_remediation(
    art: &ExternalArtifact,
    fixed_ver: &str,
    runtimes: &[DetectedRuntime],
) -> String {
    match art.ecosystem.as_str() {
        "maven" => {
            if art.name.ends_with("log4j-core") {
                format!(
                    "Upgrade {} to {} (or execute agent job `patch-external` with strategy=`jar-mitigate-jndi` / `jar-replace-nested` on {})",
                    art.name, fixed_ver, art.location
                )
            } else {
                format!(
                    "Upgrade Maven dependency {} -> >= {} and replace JAR at {}",
                    art.name, fixed_ver, art.location
                )
            }
        }
        "cargo" => format!(
            "Rebuild Rust binary ({}) after `cargo update -p {} --precise {}` and deploy via `patch-external` (`binary-replace`)",
            art.location, art.name, fixed_ver
        ),
        "gomod" => format!(
            "Rebuild Go binary ({}) after `go get {}@{}` (or upgrade Go toolchain) and deploy via `patch-external` (`binary-replace`)",
            art.location, art.name, fixed_ver
        ),
        "npm" => {
            let npm_bin = runtimes
                .iter()
                .find(|r| r.runtime_type == "npm" && !r.binary_path.is_empty())
                .map(|r| r.binary_path.as_str())
                .unwrap_or("npm");
            if art.source_kind.contains("binary") || art.source_kind.contains("bundle") {
                format!(
                    "Upgrade `{}@{}` via `{}` and rebuild JS bundle/SEA binary at {}",
                    art.name, fixed_ver, npm_bin, art.location
                )
            } else {
                format!(
                    "{} install {}@{} --save-exact (at {})",
                    npm_bin, art.name, fixed_ver, art.location
                )
            }
        }
        "pypi" => {
            let py_bin = runtimes
                .iter()
                .find(|r| r.runtime_type == "python" && !r.binary_path.is_empty())
                .map(|r| r.binary_path.as_str())
                .unwrap_or("python3");
            format!(
                "{} -m pip install --upgrade '{}>={}'",
                py_bin, art.name, fixed_ver
            )
        }
        "composer" => format!(
            "composer require '{}:>={}' (at {})",
            art.name, fixed_ver, art.location
        ),
        _ => format!(
            "Upgrade {} to >= {} and replace {}",
            art.name, fixed_ver, art.location
        ),
    }
}

fn build_runtime_remediation(rt: &DetectedRuntime, fixed_ver: &str) -> String {
    match rt.manager.as_str() {
        "pyenv" | "pyenv-virtualenv" => format!(
            "pyenv install {} && pyenv global {} (update {})",
            fixed_ver, fixed_ver, rt.config_source
        ),
        "nvm" => format!("nvm install {} && nvm alias default {}", fixed_ver, fixed_ver),
        "fnm" => format!("fnm install {} && fnm default {}", fixed_ver, fixed_ver),
        "volta" | "volta-pin" => format!("volta install {}@{}", rt.runtime_type, fixed_ver),
        "sdkman" => format!("sdk install java {}-tem", fixed_ver),
        "phpenv" => format!("phpenv install {} && phpenv global {}", fixed_ver, fixed_ver),
        _ => format!(
            "Upgrade {} runtime at {} to >= {}",
            rt.runtime_type, rt.install_path, fixed_ver
        ),
    }
}

fn summarize_cves(cves: &[CVEInfo]) -> (f64, f64, bool) {
    let mut max_cvss = 0.0f64;
    let mut max_epss = 0.0f64;
    let mut has_kev = false;
    for c in cves {
        if c.cvss_score > max_cvss {
            max_cvss = c.cvss_score;
        }
        if c.epss > max_epss {
            max_epss = c.epss;
        }
        if c.kev {
            has_kev = true;
        }
    }
    (max_cvss, max_epss, has_kev)
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.has_kev
            .cmp(&a.has_kev)
            .then_with(|| {
                b.risk_score
                    .partial_cmp(&a.risk_score)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| {
                b.ai_exploitability
                    .partial_cmp(&a.ai_exploitability)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| {
                b.max_cvss
                    .partial_cmp(&a.max_cvss)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.package_name.cmp(&b.package_name))
    });
}

fn sev_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "important" | "high" => 3,
        "moderate" | "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn normalize_sev(s: &str) -> String {
    match s.to_ascii_lowercase().as_str() {
        "critical" => "Critical".to_string(),
        "important" | "high" => "Important".to_string(),
        "moderate" | "medium" => "Moderate".to_string(),
        "low" => "Low".to_string(),
        _ => "Moderate".to_string(),
    }
}

fn compute_risk_score_ext(
    cvss: f64,
    epss: f64,
    kev: bool,
    ai_exploitability: f64,
    severity: &str,
) -> f64 {
    let mut score = cvss * 6.5;
    if kev {
        score += 20.0;
    }
    score += epss * 8.0;
    score += (ai_exploitability * 0.12).min(12.0);
    if cvss == 0.0 {
        score = if severity.eq_ignore_ascii_case("moderate") {
            35.0
        } else {
            20.0
        };
    }
    if score > 100.0 {
        score = 100.0;
    }
    (score * 10.0).round() / 10.0
}

/// Built-in curated high-impact security advisories across Maven/JAR, Go, Rust/Cargo,
/// Node/NPM, Python/PyPI, PHP/Composer, and JDK/Python/Node/PHP runtimes.
fn builtin_external_advisories() -> Vec<Advisory> {
    vec![
        Advisory {
            id: "GHSA-jfh8-c2jp-5v3q".to_string(),
            adv_type: "GHSA".to_string(),
            severity: "Critical".to_string(),
            title: "Critical: Apache Log4j2 JNDI Remote Code Execution (Log4Shell)".to_string(),
            issued_date: "2021-12-10".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2021-44228".to_string(),
                cvss_score: 10.0,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H".to_string(),
                kev: true,
                kev_date_added: "2021-12-10".to_string(),
                exploit_note: "JNDI Lookup RCE (CISA KEV). Nested JAR 및 Shaded JAR 모두 탐지·패치 대상".to_string(),
                epss: 0.975,
                summary: "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features allow unauthenticated RCE.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "maven".to_string(),
                os_major: "2.".to_string(),
                package_name: "org.apache.logging.log4j:log4j-core".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "2.17.1".to_string(),
                fixed_release: String::new(),
            }],
        },
        Advisory {
            id: "GHSA-36p3-wjmg-h94x".to_string(),
            adv_type: "GHSA".to_string(),
            severity: "Critical".to_string(),
            title: "Critical: Spring Framework Spring4Shell RCE".to_string(),
            issued_date: "2022-03-31".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2022-22965".to_string(),
                cvss_score: 9.8,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string(),
                kev: true,
                kev_date_added: "2022-04-04".to_string(),
                exploit_note: "JDK 9+ 환경에서 DataBinder 클래스 로더 조작을 통한 원격 코드 실행".to_string(),
                epss: 0.97,
                summary: "Spring MVC / Spring WebFlux RCE via data binding on JDK 9+.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "maven".to_string(),
                os_major: "5.3.".to_string(),
                package_name: "org.springframework:spring-beans".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "5.3.18".to_string(),
                fixed_release: String::new(),
            }],
        },
        Advisory {
            id: "GO-2023-2102".to_string(),
            adv_type: "GO-VULN".to_string(),
            severity: "Important".to_string(),
            title: "Important: golang.org/x/net HTTP/2 Rapid Reset & HTML DoS".to_string(),
            issued_date: "2023-10-10".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2023-44487".to_string(),
                cvss_score: 7.5,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H".to_string(),
                kev: true,
                kev_date_added: "2023-10-10".to_string(),
                exploit_note: "Go 정적 컴파일 바이너리 내장 x/net/http2 모듈 취약점".to_string(),
                epss: 0.97,
                summary: "Unbounded concurrent HTTP/2 stream resets in golang.org/x/net/http2.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "gomod".to_string(),
                os_major: String::new(),
                package_name: "golang.org/x/net".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "v0.17.0".to_string(),
                fixed_release: String::new(),
            }],
        },
        Advisory {
            id: "RUSTSEC-2023-0034".to_string(),
            adv_type: "RUSTSEC".to_string(),
            severity: "Important".to_string(),
            title: "Important: h2 / hyper HTTP/2 Rapid Reset & CONTINUATION Flood".to_string(),
            issued_date: "2024-04-03".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2024-32650".to_string(),
                cvss_score: 7.5,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H".to_string(),
                kev: false,
                kev_date_added: String::new(),
                exploit_note: "Rust 바이너리 내장 h2/rustls 크레이트 DoS 취약점".to_string(),
                epss: 0.15,
                summary: "Denial of service in Rust h2 / rustls stream handling.".to_string(),
            }],
            affected: vec![
                AffectedEntry {
                    ecosystem: "cargo".to_string(),
                    os_major: "0.3.".to_string(),
                    package_name: "h2".to_string(),
                    fixed_epoch: "0".to_string(),
                    fixed_version: "0.3.26".to_string(),
                    fixed_release: String::new(),
                },
                AffectedEntry {
                    ecosystem: "cargo".to_string(),
                    os_major: "0.21.".to_string(),
                    package_name: "rustls".to_string(),
                    fixed_epoch: "0".to_string(),
                    fixed_version: "0.21.11".to_string(),
                    fixed_release: String::new(),
                },
            ],
        },
        Advisory {
            id: "GHSA-35jh-r3h4-6jhm".to_string(),
            adv_type: "GHSA".to_string(),
            severity: "Critical".to_string(),
            title: "Critical: lodash Command Injection & Prototype Pollution".to_string(),
            issued_date: "2021-02-15".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2021-23337".to_string(),
                cvss_score: 7.2,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H".to_string(),
                kev: false,
                kev_date_added: String::new(),
                exploit_note: "lodash template() 커맨드 인젝션 — Node SEA/pkg 바이너리 및 번들 JS 내 빈발".to_string(),
                epss: 0.84,
                summary: "Command injection via template function in lodash < 4.17.21.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "npm".to_string(),
                os_major: "4.".to_string(),
                package_name: "lodash".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "4.17.21".to_string(),
                fixed_release: String::new(),
            }],
        },
        Advisory {
            id: "GHSA-v845-jxx5-vc9f".to_string(),
            adv_type: "GHSA".to_string(),
            severity: "Moderate".to_string(),
            title: "Moderate: urllib3 Authorization Header Leak on Cross-Origin Redirect".to_string(),
            issued_date: "2023-10-02".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2023-43804".to_string(),
                cvss_score: 8.1,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N".to_string(),
                kev: false,
                kev_date_added: String::new(),
                exploit_note: "Python venv / pyenv / PyInstaller 환경 내 urllib3 쿠키·토큰 유출".to_string(),
                epss: 0.12,
                summary: "Cookie HTTP header not stripped on cross-origin redirect in urllib3.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "pypi".to_string(),
                os_major: "1.26.".to_string(),
                package_name: "urllib3".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "1.26.17".to_string(),
                fixed_release: String::new(),
            }],
        },
        Advisory {
            id: "GHSA-f5x3-32g6-8665".to_string(),
            adv_type: "GHSA".to_string(),
            severity: "Important".to_string(),
            title: "Important: Guzzle Cross-Domain Cookie/Auth Leakage".to_string(),
            issued_date: "2022-06-09".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2022-31042".to_string(),
                cvss_score: 7.5,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".to_string(),
                kev: false,
                kev_date_added: String::new(),
                exploit_note: "PHP Composer guzzlehttp/guzzle 리다이렉트 헤더 유출".to_string(),
                epss: 0.09,
                summary: "Sensitive header disclosure on host redirect in guzzlehttp/guzzle.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "composer".to_string(),
                os_major: "7.".to_string(),
                package_name: "guzzlehttp/guzzle".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "7.4.4".to_string(),
                fixed_release: String::new(),
            }],
        },
        Advisory {
            id: "CPU-2024-JDK17".to_string(),
            adv_type: "RUNTIME-SEC".to_string(),
            severity: "Important".to_string(),
            title: "Important: OpenJDK 17 Crypto & Hotspot Security Update (< 17.0.10)".to_string(),
            issued_date: "2024-01-16".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2024-20918".to_string(),
                cvss_score: 7.4,
                cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N".to_string(),
                kev: false,
                kev_date_added: String::new(),
                exploit_note: "JVM Hotspot 배열 범위 밖 접근 취약점".to_string(),
                epss: 0.05,
                summary: "OpenJDK Hotspot out-of-bounds access in JDK 17 prior to 17.0.10.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "runtime:java".to_string(),
                os_major: "17.0.".to_string(),
                package_name: "java".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "17.0.10".to_string(),
                fixed_release: String::new(),
            }],
        },
        Advisory {
            id: "NODE-SEC-2024-04".to_string(),
            adv_type: "RUNTIME-SEC".to_string(),
            severity: "Important".to_string(),
            title: "Important: Node.js 20 HTTP/2 & Permission Model Security Update (< 20.12.1)".to_string(),
            issued_date: "2024-04-03".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2024-27983".to_string(),
                cvss_score: 8.2,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H".to_string(),
                kev: false,
                kev_date_added: String::new(),
                exploit_note: "Node.js HTTP/2 프레임 경합 조건 크래시 (nvm/volta/fnm 관리 런타임 포함)".to_string(),
                epss: 0.14,
                summary: "Assertion fail in Node.js HTTP/2 server stream teardown.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "runtime:nodejs".to_string(),
                os_major: "20.".to_string(),
                package_name: "nodejs".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "20.12.1".to_string(),
                fixed_release: String::new(),
            }],
        },
        Advisory {
            id: "PHP-SEC-2024-4577".to_string(),
            adv_type: "RUNTIME-SEC".to_string(),
            severity: "Critical".to_string(),
            title: "Critical: PHP CGI/FPM Argument Injection & Heap Vulnerability (< 8.2.20)".to_string(),
            issued_date: "2024-06-06".to_string(),
            cves: vec![CVEInfo {
                id: "CVE-2024-4577".to_string(),
                cvss_score: 9.8,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string(),
                kev: true,
                kev_date_added: "2024-06-12".to_string(),
                exploit_note: "PHP 8.2.20 미만 버전 원격 인자 주입 및 보안 패치 누락".to_string(),
                epss: 0.94,
                summary: "PHP CGI argument injection allowing remote code execution.".to_string(),
            }],
            affected: vec![AffectedEntry {
                ecosystem: "runtime:php".to_string(),
                os_major: "8.2.".to_string(),
                package_name: "php".to_string(),
                fixed_epoch: "0".to_string(),
                fixed_version: "8.2.20".to_string(),
                fixed_release: String::new(),
            }],
        },
    ]
}
