use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{CVEInfo, Finding, HostScan, InstalledPackage, ScanSummary, SecDB};
use rhel_core::rpmver::compare_evr;
use rhel_secdb_core::archive::{is_zst_path, open_cached_db, resolve_readable_db};

use rhel_secdb_core::query::{
    blast_radius_by_pkg_ids, check_package_cve, find_pkg_ids_by_cve, find_pkg_ids_by_name_or_nevra,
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
}

impl Matcher {
    /// Loads either a `.sqlite` / `.sqlite.zst` database built by `rhel-secdb-builder`
    /// OR a `.json` Sec-DB file seamlessly.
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
        let conn =
            Connection::open_with_flags(&readable_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| format!("open sqlite secdb: {}", e))?;

        Self::from_connection(conn, temp_guard, is_zst_path(path))
    }

    pub fn load_active(path: &Path, cache: &Path, digest: &str) -> Result<Self, String> {
        if !is_zst_path(path) {
            return Self::load_from_file(path);
        }
        let conn = open_cached_db(path, cache, Some(digest))
            .map_err(|e| format!("open active Sec-DB: {e}"))?;
        Self::from_connection(conn, None, true)
    }

    fn from_connection(
        conn: Connection,
        temp_guard: Option<TempDir>,
        compressed: bool,
    ) -> Result<Self, String> {
        let cve_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM cves", [], |r| r.get(0))
            .map_err(|e| format!("read Sec-DB vulnerability table: {e}"))?;
        let sync_ver: String = conn
            .query_row(
                "SELECT COALESCE(MAX(last_sync_timestamp), 'sqlite-secdb') FROM sync_meta",
                [],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "sqlite-secdb".to_string());

        let kind = if compressed { "sqlite.zst" } else { "sqlite" };

        Ok(Self {
            version: conn
                .query_row("SELECT edition FROM secdb_build WHERE id=1", [], |row| {
                    row.get(0)
                })
                .unwrap_or_else(|_| format!("{}:{}", kind, sync_ver)),
            advisory_count: cve_count.max(0) as usize,
            backend_kind: kind.to_string(),
            backend: SecDbBackend::Sqlite {
                _temp_guard: temp_guard,
                conn: Mutex::new(conn),
            },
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
        })
    }

    pub fn analyze(&self, scan: &HostScan) -> ScanSummary {
        match &self.backend {
            SecDbBackend::Json(db) => analyze_json(db, scan),
            SecDbBackend::Sqlite { conn, .. } => {
                let guard = conn.lock().unwrap();
                analyze_sqlite(&guard, scan)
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
            return Err(
                "repository-wide SQLite blast-radius requires a .sqlite or .sqlite.zst Sec-DB"
                    .to_string(),
            );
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
            (
                "total_impacted",
                JsonValue::Number(br.total_impacted as f64),
            ),
            (
                "max_depth_reached",
                JsonValue::Number(br.max_depth_reached as f64),
            ),
            (
                "elapsed_ms",
                JsonValue::Number((br.elapsed_ms * 100.0).round() / 100.0),
            ),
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
    let mut header = [0; 16];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && &header == b"SQLite format 3\0"
}

fn matching_packages(scan: &HostScan) -> impl Iterator<Item = &InstalledPackage> + Clone {
    scan.packages.iter().filter(|pkg| pkg.name != "gpg-pubkey")
}

fn analyze_sqlite(conn: &Connection, scan: &HostScan) -> ScanSummary {
    let os_major = scan.os_version.trim().split('.').next().unwrap_or("");
    let cpe_major_marker = if os_major.is_empty() {
        String::new()
    } else {
        format!(":enterprise_linux:{}", os_major)
    };

    // Group vulnerable CVE checks by (pkg_name, advisory_key)
    let mut grouped: BTreeMap<(String, String), Vec<rhel_secdb_core::query::CveCheckResult>> =
        BTreeMap::new();
    let mut pkg_lookup: HashMap<&str, &InstalledPackage> = HashMap::new();

    for pkg in matching_packages(scan) {
        pkg_lookup.insert(pkg.name.as_str(), pkg);
        let arch = if pkg.arch.is_empty() {
            if scan.arch.is_empty() {
                "x86_64"
            } else {
                &scan.arch
            }
        } else {
            &pkg.arch
        };
        let nevra = format!("{}-{}.{}", pkg.name, pkg.evr(), arch);

        let Ok(checks) = check_package_cve(conn, &nevra, None, None, None) else {
            continue;
        };

        for chk in checks {
            if chk.verdict != Verdict::Vulnerable {
                continue;
            }
            if !cpe_major_marker.is_empty()
                && !chk.cpe.is_empty()
                && !chk.cpe.contains(&cpe_major_marker)
            {
                continue;
            }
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
    let (mut crit, mut imp, mut mod_c) = (0usize, 0usize, 0usize);

    for ((pkg_name, adv_id), items) in grouped {
        let Some(pkg) = pkg_lookup.get(pkg_name.as_str()) else {
            continue;
        };
        let mut max_cvss = 0.0f64;
        let mut chosen_sev = "Moderate".to_string();
        let mut fixed_evr = String::new();
        let mut cves = Vec::new();
        let mut seen_cves = HashSet::new();

        for it in &items {
            let sc = it.cvss_v3_score.unwrap_or(0.0);
            if sc > max_cvss {
                max_cvss = sc;
            }
            if sev_rank(&it.severity) > sev_rank(&chosen_sev) {
                chosen_sev = normalize_sev(&it.severity);
            }
            if fixed_evr.is_empty() && !it.fixed_nevra.is_empty() {
                fixed_evr = parse_nevra(&it.fixed_nevra)
                    .map(|n| format!("{}:{}-{}", n.epoch, n.version, n.release))
                    .unwrap_or_else(|| it.fixed_nevra.clone());
            }
            if seen_cves.insert(it.cve_id.clone()) {
                cves.push(CVEInfo {
                    id: it.cve_id.clone(),
                    cvss_score: sc,
                    cvss_vector: String::new(),
                    kev: false,
                    kev_date_added: String::new(),
                    exploit_note: format!("CPE: {}", it.cpe),
                    epss: 0.0,
                    summary: format!("{} ({})", it.cve_id, it.rhsa_id),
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

        let risk = compute_risk_score(max_cvss, 0.0, false, &chosen_sev);
        match chosen_sev.to_ascii_lowercase().as_str() {
            "critical" => crit += 1,
            "important" => imp += 1,
            "moderate" => mod_c += 1,
            _ => {}
        }
        vuln_pkgs.insert(pkg_name.clone());

        findings.push(Finding {
            package_name: pkg_name.clone(),
            installed_evr: pkg.evr(),
            fixed_evr,
            advisory_id: adv_id.clone(),
            advisory_type: adv_type,
            severity: chosen_sev.clone(),
            title: format!("{}: {} security update", chosen_sev, pkg_name),
            max_cvss,
            max_epss: 0.0,
            has_kev: false,
            cves,
            risk_score: risk,
        });
    }

    sort_findings(&mut findings);

    ScanSummary {
        scan_id: scan.scan_id.clone(),
        hostname: scan.hostname.clone(),
        os_name: scan.os_name.clone(),
        os_version: scan.os_version.clone(),
        arch: scan.arch.clone(),
        scanned_at: scan.scanned_at.clone(),
        meta: scan.meta.clone(),
        total_packages: matching_packages(scan).count(),
        vulnerable_packages: vuln_pkgs.len(),
        total_findings: findings.len(),
        critical_count: crit,
        important_count: imp,
        moderate_count: mod_c,
        kev_count: 0,
        findings,
    }
}

fn analyze_json(db: &SecDB, scan: &HostScan) -> ScanSummary {
    let os_major = scan.os_version.trim().split('.').next().unwrap_or("");
    let mut installed: HashMap<&str, &InstalledPackage> = HashMap::new();
    for p in matching_packages(scan) {
        installed.insert(p.name.as_str(), p);
    }

    let mut findings = Vec::new();
    let mut vuln_pkgs = HashSet::new();
    let (mut crit, mut imp, mut mod_c, mut kev_c) = (0usize, 0usize, 0usize, 0usize);

    for adv in &db.advisories {
        for aff in &adv.affected {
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
                let mut max_cvss = 0.0f64;
                let mut max_epss = 0.0f64;
                let mut has_kev = false;
                for c in &adv.cves {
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

                let risk = compute_risk_score(max_cvss, max_epss, has_kev, &adv.severity);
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
                });
                vuln_pkgs.insert(pkg.name.clone());

                match adv.severity.to_lowercase().as_str() {
                    "critical" => crit += 1,
                    "important" => imp += 1,
                    "moderate" => mod_c += 1,
                    _ => {}
                }
                if has_kev {
                    kev_c += 1;
                }
            }
        }
    }

    sort_findings(&mut findings);

    ScanSummary {
        scan_id: scan.scan_id.clone(),
        hostname: scan.hostname.clone(),
        os_name: scan.os_name.clone(),
        os_version: scan.os_version.clone(),
        arch: scan.arch.clone(),
        scanned_at: scan.scanned_at.clone(),
        meta: scan.meta.clone(),
        total_packages: matching_packages(scan).count(),
        vulnerable_packages: vuln_pkgs.len(),
        total_findings: findings.len(),
        critical_count: crit,
        important_count: imp,
        moderate_count: mod_c,
        kev_count: kev_c,
        findings,
    }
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

fn compute_risk_score(cvss: f64, epss: f64, kev: bool, severity: &str) -> f64 {
    let mut score = cvss * 7.0;
    if kev {
        score += 22.0;
    }
    score += epss * 8.0;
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

#[test]
fn both_backends_exclude_inventory_keys() -> Result<(), String> {
    let scan = HostScan::from_json(&json::parse(
        r#"{"hostname":"host","packages":[{"name":"gpg-pubkey"},{"name":"demo","epoch":"(none)"}]}"#,
    )?)?;
    let db = SecDB {
        version: String::new(),
        updated_at: String::new(),
        advisories: vec![],
    };
    let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
    assert_eq!(analyze_json(&db, &scan).total_packages, 1);
    assert_eq!(analyze_sqlite(&conn, &scan).total_packages, 1);
    assert_eq!(scan.packages.len(), 2);
    Ok(())
}
