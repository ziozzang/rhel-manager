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
use rhel_secdb_core::db::open_connection;
use rhel_secdb_core::query::{
    blast_radius_by_pkg_ids, check_package_cve, find_pkg_ids_by_cve,
    find_pkg_ids_by_name_or_nevra, Verdict,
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
            advisory_count: cve_count.max(0) as usize,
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
        // AND Detected Runtimes (`jdk`, `jre`, `python`, `nodejs`, `npm`, `php`, `go`)!
        let mut all_ext_advs: Vec<&Advisory> = self.external_advisories.iter().collect();
        if let SecDbBackend::Json(db) = &self.backend {
            for adv in &db.advisories {
                if adv.affected.iter().any(|a| !a.ecosystem.is_empty() && a.ecosystem != "rpm") {
                    all_ext_advs.push(adv);
                }
            }
        }

        evaluate_external_and_runtimes(&mut summary, scan, &all_ext_advs);
        sort_findings(&mut summary.findings);
        summary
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
            fixed_evr: fixed_evr.clone(),
            advisory_id: adv_id.clone(),
            advisory_type: adv_type,
            severity: chosen_sev.clone(),
            title: format!("{}: {} security update", chosen_sev, pkg_name),
            max_cvss,
            max_epss: 0.0,
            has_kev: false,
            cves,
            risk_score: risk,
            ecosystem: "rpm".to_string(),
            location: "/var/lib/rpm/rpmdb.sqlite".to_string(),
            purl: format!("pkg:rpm/redhat/{}@{}", pkg_name, pkg.evr()),
            remediation: format!("dnf upgrade -y {}", pkg_name),
        });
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
    for p in &scan.packages {
        installed.insert(p.name.as_str(), p);
    }

    let mut findings = Vec::new();
    let mut vuln_pkgs = HashSet::new();
    let (mut crit, mut imp, mut mod_c, mut kev_c) = (0usize, 0usize, 0usize, 0usize);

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
                    ecosystem: "rpm".to_string(),
                    location: "/var/lib/rpm/rpmdb.sqlite".to_string(),
                    purl: format!("pkg:rpm/redhat/{}@{}", pkg.name, pkg.evr()),
                    remediation: format!("dnf upgrade -y {}", pkg.name),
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
        critical_count: crit,
        important_count: imp,
        moderate_count: mod_c,
        kev_count: kev_c,
        findings,
    }
}

fn evaluate_external_and_runtimes(
    summary: &mut ScanSummary,
    scan: &HostScan,
    advisories: &[&Advisory],
) {
    let mut vuln_art_ids = HashSet::new();
    let mut vuln_rt_keys = HashSet::new();
    let mut seen_finding_keys = HashSet::new();

    for art in &scan.artifacts {
        for adv in advisories {
            for aff in &adv.affected {
                if !aff.ecosystem.eq_ignore_ascii_case(&art.ecosystem) {
                    continue;
                }
                if !artifact_name_matches(&art.name, &aff.package_name) {
                    continue;
                }
                // Respect major/branch scoping (`os_major` reused as optional branch prefix like `2.` or `1.1.`)
                if !aff.os_major.is_empty() && !art.version.trim_start_matches('v').starts_with(&aff.os_major) {
                    continue;
                }
                // Log4Shell (`CVE-2021-44228`) special verification: if `JndiLookup.class` was mitigated/removed, skip!
                if adv.cves.iter().any(|c| c.id == "CVE-2021-44228")
                    && art.metadata.get("jndi_lookup_class").map(|s| s.as_str()) == Some("removed")
                {
                    continue;
                }

                if compare_ecosystem_versions(&art.version, &aff.fixed_version) == Ordering::Less {
                    let dedup_k = format!("{}|{}|{}", adv.id, art.artifact_id, aff.fixed_version);
                    if !seen_finding_keys.insert(dedup_k) {
                        continue;
                    }
                    vuln_art_ids.insert(art.artifact_id.clone());
                    let (max_cvss, max_epss, has_kev) = summarize_cves(&adv.cves);
                    let risk = compute_risk_score(max_cvss, max_epss, has_kev, &adv.severity);
                    bump_severity_counters(summary, &adv.severity, has_kev);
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
                        remediation: build_artifact_remediation(art, &aff.fixed_version, &scan.runtimes),
                    });
                }
            }
        }
    }

    for rt in &scan.runtimes {
        let rt_eco = format!("runtime:{}", rt.runtime_type.to_ascii_lowercase());
        for adv in advisories {
            for aff in &adv.affected {
                let eco_match = aff.ecosystem.eq_ignore_ascii_case(&rt_eco)
                    || (matches!(rt.runtime_type.as_str(), "jdk" | "jre" | "java")
                        && aff.ecosystem == "runtime:java");
                if !eco_match {
                    continue;
                }
                // Branch match (`os_major` = `"17."`, `"20."`, `"3.11."`, `"8.2."`)
                if !aff.os_major.is_empty() && !rt.version.starts_with(&aff.os_major) {
                    continue;
                }
                if compare_ecosystem_versions(&rt.version, &aff.fixed_version) == Ordering::Less {
                    let rt_key = format!("{}:{}@{}", rt.runtime_type, rt.version, rt.install_path);
                    let dedup_k = format!("{}|{}", adv.id, rt_key);
                    if !seen_finding_keys.insert(dedup_k) {
                        continue;
                    }
                    vuln_rt_keys.insert(rt_key);
                    let (max_cvss, max_epss, has_kev) = summarize_cves(&adv.cves);
                    let risk = compute_risk_score(max_cvss, max_epss, has_kev, &adv.severity);
                    bump_severity_counters(summary, &adv.severity, has_kev);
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
                    });
                }
            }
        }
    }

    summary.vulnerable_artifacts = vuln_art_ids.len();
    summary.vulnerable_runtimes = vuln_rt_keys.len();
    summary.total_findings = summary.findings.len();
}

fn artifact_name_matches(art_name: &str, adv_pkg: &str) -> bool {
    if art_name.eq_ignore_ascii_case(adv_pkg) {
        return true;
    }
    // Support matching bare Maven artifactId (`log4j-core`) against `org.apache.logging.log4j:log4j-core`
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
                format!("{} install {}@{} --save-exact (at {})", npm_bin, art.name, fixed_ver, art.location)
            }
        }
        "pypi" => {
            let py_bin = runtimes
                .iter()
                .find(|r| r.runtime_type == "python" && !r.binary_path.is_empty())
                .map(|r| r.binary_path.as_str())
                .unwrap_or("python3");
            format!("{} -m pip install --upgrade '{}>={}'", py_bin, art.name, fixed_ver)
        }
        "composer" => format!("composer require '{}:>={}' (at {})", art.name, fixed_ver, art.location),
        _ => format!("Upgrade {} to >= {} and replace {}", art.name, fixed_ver, art.location),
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
        _ => format!("Upgrade {} runtime at {} to >= {}", rt.runtime_type, rt.install_path, fixed_ver),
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

fn bump_severity_counters(summary: &mut ScanSummary, severity: &str, has_kev: bool) {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => summary.critical_count += 1,
        "important" | "high" => summary.important_count += 1,
        "moderate" | "medium" => summary.moderate_count += 1,
        _ => {}
    }
    if has_kev {
        summary.kev_count += 1;
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.has_kev
            .cmp(&a.has_kev)
            .then_with(|| b.risk_score.partial_cmp(&a.risk_score).unwrap_or(Ordering::Equal))
            .then_with(|| b.max_cvss.partial_cmp(&a.max_cvss).unwrap_or(Ordering::Equal))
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
        // Runtime Advisories (JDK, Node.js, Python, PHP)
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
