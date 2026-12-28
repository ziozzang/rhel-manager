use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::sync::{Mutex, RwLock};

use flate2::read::GzDecoder;
use rhel_core::json::{self, obj, str_array, JsonValue};
use rhel_core::model::{CVEInfo, Finding, HostScan, InstalledPackage, ScanSummary, SecDB};
use rhel_core::rpmver::compare_evr;
use rhel_secdb_core::archive::{is_zst_path, open_cached_db, resolve_readable_db};
use rhel_secdb_core::query::{
    blast_radius_by_pkg_ids, check_package_cve_for_scan, cpe_matches_os_major, find_pkg_ids_by_cve,
    find_pkg_ids_by_name_or_nevra, CveCheckResult, Verdict,
};
use rhel_secdb_core::rpmver::parse_nevra;
use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;

pub type PackageVerdictCache = RwLock<HashMap<(String, String), Vec<CveCheckResult>>>;
pub type PackageFindingCache = RwLock<HashMap<(String, String), Vec<Finding>>>;
pub type SecDBMatcher = Matcher;
pub type UnmanagedCoord = (String, String, String);
pub type UnmanagedHit = (String, String, String);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KevRecord {
    pub cve_id: String,
    pub date_added: String,
    pub short_description: String,
    pub vulnerability_name: String,
    pub vendor_project: String,
    pub product: String,
    pub due_date: String,
    pub required_action: String,
    pub ransomware_use: String,
    pub cwes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CveDossierAdvisory {
    pub advisory_id: String,
    pub title: String,
    pub issued_date: String,
    pub severity: String,
}

#[derive(Debug, Clone, Default)]
pub struct CveDossier {
    pub cve_id: String,
    pub found: bool,
    pub title: String,
    pub summary: String,
    pub exploit_note: String,
    pub severity: String,
    pub cvss_score: f64,
    pub cvss_vector: String,
    pub cwe: String,
    pub published_date: String,
    pub advisory_issued_date: String,
    pub has_kev: bool,
    pub kev_date_added: String,
    pub kev_due_date: String,
    pub kev_ransomware: String,
    pub kev_vendor_product: String,
    pub kev_short_description: String,
    pub kev_required_action: String,
    pub epss_score: f64,
    pub advisories: Vec<CveDossierAdvisory>,
    pub affected_packages: Vec<String>,
    pub fixed_count: usize,
    pub affected_count: usize,
    pub under_investigation_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ThreatIntelOverlay {
    pub kev: HashMap<String, KevRecord>,
    pub epss: HashMap<String, f64>,
}

impl ThreatIntelOverlay {
    /// Loads CISA KEV JSON and FIRST EPSS gzipped CSV from optional explicit paths.
    /// Missing files are treated as empty overlays so unit tests and offline servers never fail.
    pub fn load(kev_path: Option<&Path>, epss_path: Option<&Path>) -> Self {
        let kev = kev_path
            .filter(|p| p.is_file())
            .and_then(|p| load_kev_file(p).ok())
            .unwrap_or_default();
        let epss = epss_path
            .filter(|p| p.is_file())
            .and_then(|p| load_epss_file(p).ok())
            .unwrap_or_default();
        Self { kev, epss }
    }

    pub fn from_mirror_root(mirror_root: &Path) -> Self {
        let kev_path =
            mirror_root.join("security-feeds/cisa-kev/known_exploited_vulnerabilities.json");
        let epss_gz = mirror_root.join("security-feeds/epss-scores/epss_scores-current.csv.gz");
        let epss_csv = mirror_root.join("security-feeds/epss-scores/epss_scores-current.csv");
        let epss_path = if epss_gz.is_file() {
            Some(epss_gz)
        } else if epss_csv.is_file() {
            Some(epss_csv)
        } else {
            None
        };
        Self::load(Some(&kev_path), epss_path.as_deref())
    }
}

pub fn load_threat_intel(kev_path: Option<&Path>, epss_path: Option<&Path>) -> ThreatIntelOverlay {
    ThreatIntelOverlay::load(kev_path, epss_path)
}

fn load_kev_file(path: &Path) -> Result<HashMap<String, KevRecord>, String> {
    let f = File::open(path).map_err(|e| format!("open kev {}: {e}", path.display()))?;
    let val: Value =
        serde_json::from_reader(BufReader::new(f)).map_err(|e| format!("parse kev: {e}"))?;
    let mut map = HashMap::new();
    if let Some(arr) = val.get("vulnerabilities").and_then(Value::as_array) {
        for item in arr {
            let cve = item
                .get("cveID")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .unwrap_or_default();
            if cve.is_empty() {
                continue;
            }
            let date_added = item
                .get("dateAdded")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let short_description = item
                .get("shortDescription")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let vulnerability_name = item
                .get("vulnerabilityName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let vendor_project = item
                .get("vendorProject")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let product = item
                .get("product")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let due_date = item
                .get("dueDate")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let required_action = item
                .get("requiredAction")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let ransomware_use = item
                .get("knownRansomwareCampaignUse")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let cwes = item
                .get("cwes")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            map.insert(
                cve.clone(),
                KevRecord {
                    cve_id: cve,
                    date_added,
                    short_description,
                    vulnerability_name,
                    vendor_project,
                    product,
                    due_date,
                    required_action,
                    ransomware_use,
                    cwes,
                },
            );
        }
    }
    Ok(map)
}

fn load_epss_file(path: &Path) -> Result<HashMap<String, f64>, String> {
    let mut f = File::open(path).map_err(|e| format!("open epss {}: {e}", path.display()))?;
    let mut magic = [0u8; 2];
    let n = f.read(&mut magic).unwrap_or(0);
    drop(f);

    let file = File::open(path).map_err(|e| format!("reopen epss {}: {e}", path.display()))?;
    let is_gzip = (n == 2 && magic == [0x1f, 0x8b])
        || path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gz"));

    if is_gzip {
        parse_epss_reader(BufReader::new(GzDecoder::new(BufReader::new(file))))
    } else {
        parse_epss_reader(BufReader::new(file))
    }
}

fn parse_epss_reader<R: BufRead>(mut reader: R) -> Result<HashMap<String, f64>, String> {
    let mut map = HashMap::new();
    let mut line = String::new();
    loop {
        line.clear();
        let bytes = reader
            .read_line(&mut line)
            .map_err(|e| format!("read epss line: {e}"))?;
        if bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("cve,") {
            continue;
        }
        let mut parts = trimmed.split(',');
        let Some(cve_raw) = parts.next() else {
            continue;
        };
        let Some(score_raw) = parts.next() else {
            continue;
        };
        let cve = cve_raw.trim().to_ascii_uppercase();
        if cve.is_empty() {
            continue;
        }
        if let Ok(score) = score_raw.trim().parse::<f64>() {
            if score.is_finite() {
                map.insert(cve, score.clamp(0.0, 1.0));
            }
        }
    }
    Ok(map)
}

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
    threat_intel: ThreatIntelOverlay,
    verdict_cache: PackageVerdictCache,
    finding_cache: PackageFindingCache,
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
            threat_intel: ThreatIntelOverlay::default(),
            verdict_cache: RwLock::new(HashMap::new()),
            finding_cache: RwLock::new(HashMap::new()),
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
            threat_intel: ThreatIntelOverlay::default(),
            verdict_cache: RwLock::new(HashMap::new()),
            finding_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn set_threat_intel(&mut self, intel: ThreatIntelOverlay) {
        self.threat_intel = intel;
        self.clear_cache();
    }

    pub fn with_threat_intel(mut self, intel: ThreatIntelOverlay) -> Self {
        self.set_threat_intel(intel);
        self
    }

    pub fn threat_intel(&self) -> &ThreatIntelOverlay {
        &self.threat_intel
    }

    pub fn threat_intel_counts(&self) -> (usize, usize) {
        (self.threat_intel.kev.len(), self.threat_intel.epss.len())
    }

    /// Returns an offline, self-contained CVE briefing assembled from the active Sec-DB
    /// (JSON or SQLite) plus local CISA KEV and FIRST EPSS overlays.
    pub fn lookup_cve_dossier(&self, cve_id: &str) -> CveDossier {
        let id = cve_id.trim().to_ascii_uppercase();
        let mut out = CveDossier {
            cve_id: id.clone(),
            ..Default::default()
        };
        if id.is_empty() {
            return out;
        }

        let mut pkg_set: BTreeSet<String> = BTreeSet::new();
        let mut seen_advs: BTreeSet<String> = BTreeSet::new();

        match &self.backend {
            SecDbBackend::Json(db) => {
                for adv in &db.advisories {
                    for c in &adv.cves {
                        if !c.id.eq_ignore_ascii_case(&id) {
                            continue;
                        }
                        out.found = true;
                        if out.title.is_empty() && !adv.title.is_empty() {
                            out.title = adv.title.clone();
                        }
                        if out.summary.is_empty() && !c.summary.is_empty() {
                            out.summary = c.summary.clone();
                        }
                        if out.exploit_note.is_empty() && !c.exploit_note.is_empty() {
                            out.exploit_note = c.exploit_note.clone();
                        }
                        if out.severity.is_empty() && !adv.severity.is_empty() {
                            out.severity = adv.severity.clone();
                        }
                        if c.cvss_score > out.cvss_score {
                            out.cvss_score = c.cvss_score;
                        }
                        if out.cvss_vector.is_empty() && !c.cvss_vector.is_empty() {
                            out.cvss_vector = c.cvss_vector.clone();
                        }
                        if out.advisory_issued_date.is_empty() && !adv.issued_date.is_empty() {
                            out.advisory_issued_date = adv.issued_date.clone();
                        }
                        if out.published_date.is_empty() && !adv.issued_date.is_empty() {
                            out.published_date = adv.issued_date.clone();
                        }
                        if c.kev {
                            out.has_kev = true;
                        }
                        if out.kev_date_added.is_empty() && !c.kev_date_added.is_empty() {
                            out.kev_date_added = c.kev_date_added.clone();
                        }
                        if c.epss > out.epss_score {
                            out.epss_score = c.epss;
                        }
                        if !adv.id.is_empty() && seen_advs.insert(adv.id.clone()) {
                            out.advisories.push(CveDossierAdvisory {
                                advisory_id: adv.id.clone(),
                                title: adv.title.clone(),
                                issued_date: adv.issued_date.clone(),
                                severity: adv.severity.clone(),
                            });
                        }
                        for aff in &adv.affected {
                            if !aff.package_name.is_empty() {
                                pkg_set.insert(aff.package_name.clone());
                            }
                            if !aff.fixed_version.is_empty() {
                                out.fixed_count += 1;
                            } else {
                                out.affected_count += 1;
                            }
                        }
                    }
                }
            }
            SecDbBackend::Sqlite { conn, .. } => {
                if let Ok(guard) = conn.lock() {
                    if let Ok((score, vec, cwe, sev, pub_dt)) = guard.query_row(
                        "SELECT COALESCE(cvss_v3_score, 0.0), cvss_v3_vector, cwe, severity, published_date
                         FROM cves WHERE cve_id = ?1",
                        rusqlite::params![&id],
                        |r| {
                            Ok((
                                r.get::<_, f64>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, String>(4)?,
                            ))
                        },
                    ) {
                        out.found = true;
                        out.cvss_score = score;
                        out.cvss_vector = vec;
                        out.cwe = cwe;
                        out.severity = sev;
                        out.published_date = pub_dt;
                    }
                    if let Ok(mut stmt) = guard.prepare_cached(
                        "SELECT pkg_name, status, rhsa_id FROM vuln_status WHERE cve_id = ?1",
                    ) {
                        if let Ok(rows) = stmt.query_map(rusqlite::params![&id], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                            ))
                        }) {
                            for row in rows.flatten() {
                                let (pkg, st, rhsa) = row;
                                out.found = true;
                                if !pkg.is_empty() {
                                    pkg_set.insert(pkg);
                                }
                                match st.as_str() {
                                    "fixed" => out.fixed_count += 1,
                                    "known_affected" => out.affected_count += 1,
                                    "under_investigation" => out.under_investigation_count += 1,
                                    _ => {}
                                }
                                if !rhsa.is_empty() && seen_advs.insert(rhsa.clone()) {
                                    out.advisories.push(CveDossierAdvisory {
                                        advisory_id: rhsa,
                                        title: String::new(),
                                        issued_date: String::new(),
                                        severity: out.severity.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(kev) = self.threat_intel.kev.get(&id) {
            out.found = true;
            out.has_kev = true;
            if !kev.date_added.is_empty() {
                out.kev_date_added = kev.date_added.clone();
            }
            if !kev.due_date.is_empty() {
                out.kev_due_date = kev.due_date.clone();
            }
            if !kev.ransomware_use.is_empty() {
                out.kev_ransomware = kev.ransomware_use.clone();
            }
            if !kev.short_description.is_empty() {
                out.kev_short_description = kev.short_description.clone();
                if out.summary.is_empty() {
                    out.summary = kev.short_description.clone();
                }
            }
            if !kev.required_action.is_empty() {
                out.kev_required_action = kev.required_action.clone();
            }
            if out.title.is_empty() && !kev.vulnerability_name.is_empty() {
                out.title = kev.vulnerability_name.clone();
            }
            let vp = [kev.vendor_project.as_str(), kev.product.as_str()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" / ");
            if !vp.is_empty() {
                out.kev_vendor_product = vp;
            }
            if out.cwe.is_empty() && !kev.cwes.is_empty() {
                out.cwe = kev.cwes.join(", ");
            }
        }
        if let Some(&epss) = self.threat_intel.epss.get(&id) {
            if epss > out.epss_score {
                out.epss_score = epss;
            }
        }
        out.affected_packages = pkg_set.into_iter().take(40).collect();
        out
    }

    /// Fast batch lookup for fleet CVE lists: acquires SQLite lock once and uses PRIMARY KEY
    /// indexed `cves(cve_id)` lookups + O(1) KEV map lookups (no `vuln_status` scan).
    pub fn lookup_cve_briefs_batch(&self, cve_ids: &[String]) -> HashMap<String, CveDossier> {
        let mut out: HashMap<String, CveDossier> = HashMap::with_capacity(cve_ids.len());
        match &self.backend {
            SecDbBackend::Json(db) => {
                let want: HashSet<String> = cve_ids
                    .iter()
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                for adv in &db.advisories {
                    for c in &adv.cves {
                        let id = c.id.trim().to_ascii_uppercase();
                        if !want.contains(&id) {
                            continue;
                        }
                        let e = out.entry(id.clone()).or_insert_with(|| CveDossier {
                            cve_id: id,
                            found: true,
                            ..Default::default()
                        });
                        if e.title.is_empty() {
                            e.title = adv.title.clone();
                        }
                        if e.summary.is_empty() {
                            e.summary = c.summary.clone();
                        }
                        if e.exploit_note.is_empty() {
                            e.exploit_note = c.exploit_note.clone();
                        }
                        if e.cvss_vector.is_empty() {
                            e.cvss_vector = c.cvss_vector.clone();
                        }
                        if e.advisory_issued_date.is_empty() {
                            e.advisory_issued_date = adv.issued_date.clone();
                        }
                        if e.published_date.is_empty() {
                            e.published_date = adv.issued_date.clone();
                        }
                        if c.kev {
                            e.has_kev = true;
                        }
                        if e.kev_date_added.is_empty() {
                            e.kev_date_added = c.kev_date_added.clone();
                        }
                    }
                }
            }
            SecDbBackend::Sqlite { conn, .. } => {
                if let Ok(guard) = conn.lock() {
                    if let Ok(mut stmt) = guard.prepare_cached(
                        "SELECT cvss_v3_vector, cwe, published_date FROM cves WHERE cve_id = ?1",
                    ) {
                        for raw in cve_ids {
                            let id = raw.trim().to_ascii_uppercase();
                            if id.is_empty() || out.contains_key(&id) {
                                continue;
                            }
                            if let Ok((vec, cwe, pub_dt)) =
                                stmt.query_row(rusqlite::params![&id], |r| {
                                    Ok((
                                        r.get::<_, String>(0)?,
                                        r.get::<_, String>(1)?,
                                        r.get::<_, String>(2)?,
                                    ))
                                })
                            {
                                out.insert(
                                    id.clone(),
                                    CveDossier {
                                        cve_id: id,
                                        found: true,
                                        cvss_vector: vec,
                                        cwe,
                                        published_date: pub_dt,
                                        ..Default::default()
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
        for raw in cve_ids {
            let id = raw.trim().to_ascii_uppercase();
            if let Some(kev) = self.threat_intel.kev.get(&id) {
                let e = out.entry(id.clone()).or_insert_with(|| CveDossier {
                    cve_id: id,
                    found: true,
                    ..Default::default()
                });
                e.has_kev = true;
                if !kev.date_added.is_empty() {
                    e.kev_date_added = kev.date_added.clone();
                }
                if !kev.due_date.is_empty() {
                    e.kev_due_date = kev.due_date.clone();
                }
                if !kev.ransomware_use.is_empty() {
                    e.kev_ransomware = kev.ransomware_use.clone();
                }
                if e.title.is_empty() && !kev.vulnerability_name.is_empty() {
                    e.title = kev.vulnerability_name.clone();
                }
                if e.summary.is_empty() && !kev.short_description.is_empty() {
                    e.summary = kev.short_description.clone();
                }
                if e.cwe.is_empty() && !kev.cwes.is_empty() {
                    e.cwe = kev.cwes.join(", ");
                }
            }
        }
        out
    }

    /// Evaluates a batch of unmanaged/non-RPM `(ecosystem, package, version)` coordinates
    /// against offline OSV / GHSA / GoVulnDB / RustSec advisories in the loaded SQLite Sec-DB.
    pub fn assess_unmanaged_batch(
        &self,
        coords: &[UnmanagedCoord],
    ) -> HashMap<UnmanagedCoord, Vec<UnmanagedHit>> {
        let mut out: HashMap<UnmanagedCoord, Vec<UnmanagedHit>> = HashMap::new();
        let SecDbBackend::Sqlite { conn, .. } = &self.backend else {
            return out;
        };
        let Ok(guard) = conn.lock() else {
            return out;
        };
        for (eco_raw, pkg, ver) in coords {
            if pkg.trim().is_empty() || ver.trim().is_empty() {
                continue;
            }
            let key = (eco_raw.clone(), pkg.clone(), ver.clone());
            if out.contains_key(&key) {
                continue;
            }
            let eco = match eco_raw.trim().to_ascii_lowercase().as_str() {
                "python" | "pypi" => rhel_secdb_core::unmanaged::Ecosystem::Pypi,
                "npm" | "node" | "nodejs" => rhel_secdb_core::unmanaged::Ecosystem::Npm,
                "golang" | "go" => rhel_secdb_core::unmanaged::Ecosystem::Go,
                "rust" | "cargo" | "crates.io" => rhel_secdb_core::unmanaged::Ecosystem::Cargo,
                "java" | "maven" => rhel_secdb_core::unmanaged::Ecosystem::Maven,
                _ => continue,
            };
            if let Ok(matches) = rhel_secdb_core::unmanaged::assess(&guard, eco, pkg, ver) {
                let mut hits = Vec::new();
                for (adv, m) in matches {
                    if m == rhel_secdb_core::unmanaged::Match::Affected {
                        hits.push((adv.source, adv.advisory, adv.vulnerability));
                    }
                }
                if !hits.is_empty() {
                    out.insert(key, hits);
                }
            }
        }
        out
    }

    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.verdict_cache.write() {
            guard.clear();
        }
        if let Ok(mut guard) = self.finding_cache.write() {
            guard.clear();
        }
    }

    pub fn verdict_cache_len(&self) -> usize {
        self.verdict_cache.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn analyze(&self, scan: &HostScan) -> ScanSummary {
        self.analyze_with_options(scan, &[], &[], true)
    }

    pub fn analyze_uncached(&self, scan: &HostScan) -> ScanSummary {
        self.analyze_with_options(scan, &[], &[], false)
    }

    pub fn analyze_with_runtime(
        &self,
        scan: &HostScan,
        mapped_libs: &[String],
        procs: &[String],
    ) -> ScanSummary {
        self.analyze_with_options(scan, mapped_libs, procs, true)
    }

    fn analyze_with_options(
        &self,
        scan: &HostScan,
        extra_libs: &[String],
        extra_procs: &[String],
        use_cache: bool,
    ) -> ScanSummary {
        let runtime = RuntimeContext::from_scan(scan, extra_libs, extra_procs);
        match &self.backend {
            SecDbBackend::Json(db) => analyze_json(db, scan, &self.threat_intel, &runtime),
            SecDbBackend::Sqlite { conn, .. } => {
                let cache = use_cache.then_some((&self.verdict_cache, &self.finding_cache));
                analyze_sqlite(conn, scan, &self.threat_intel, &runtime, cache)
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

fn effective_arch<'a>(pkg: &'a InstalledPackage, scan: &'a HostScan) -> &'a str {
    if !pkg.arch.is_empty() {
        pkg.arch.as_str()
    } else if !scan.arch.is_empty() {
        scan.arch.as_str()
    } else {
        "x86_64"
    }
}

fn effective_running_kernel(scan: &HostScan) -> &str {
    let k = scan.kernel.trim();
    if !k.is_empty() {
        k
    } else {
        scan.meta.kernel.trim()
    }
}

fn is_kernel_package(name: &str) -> bool {
    matches!(
        name,
        "kernel"
            | "kernel-core"
            | "kernel-modules"
            | "kernel-modules-core"
            | "kernel-modules-extra"
            | "kernel-uki-virt"
    )
}

fn kernel_matches_running(pkg: &InstalledPackage, arch: &str, running_kernel: &str) -> bool {
    let rk = running_kernel.trim();
    if rk.is_empty() {
        return false;
    }
    let vr = format!("{}-{}", pkg.version, pkg.release);
    let vra = format!("{}-{}.{}", pkg.version, pkg.release, arch);
    rk == vra
        || rk == vr
        || rk
            .strip_prefix(&vr)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.') || rest.starts_with('+'))
}

fn parse_evr_triplet(evr: &str) -> Option<(String, String, String)> {
    let trimmed = evr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (epoch, rest) = match trimmed.split_once(':') {
        Some((ep, r)) => (ep.trim().to_string(), r),
        None => ("0".to_string(), trimmed),
    };
    let (version, release) = rest.rsplit_once('-')?;
    Some((
        if epoch.is_empty() {
            "0".to_string()
        } else {
            epoch
        },
        version.to_string(),
        release.to_string(),
    ))
}

struct RuntimeContext {
    lib_basenames: HashSet<String>,
    lib_stems: HashSet<String>,
    proc_names: HashSet<String>,
    active_service_pkgs: HashSet<String>,
}

impl RuntimeContext {
    fn from_scan(scan: &HostScan, extra_libs: &[String], extra_procs: &[String]) -> Self {
        let mut lib_basenames = HashSet::new();
        let mut lib_stems = HashSet::new();
        for lib in scan.meta.mapped_libs.iter().chain(extra_libs.iter()) {
            let trimmed = lib.trim();
            if trimmed.is_empty() {
                continue;
            }
            let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
            let base_lower = base.to_ascii_lowercase();
            if let Some((so_prefix, _)) = base_lower.split_once(".so") {
                lib_stems.insert(format!("{so_prefix}.so"));
                if let Some(short) = so_prefix.strip_prefix("lib") {
                    lib_stems.insert(short.to_string());
                }
                lib_stems.insert(so_prefix.to_string());
            }
            lib_basenames.insert(base_lower);
        }

        let mut proc_names = HashSet::new();
        for p in scan.meta.running_procs.iter().chain(extra_procs.iter()) {
            let base = p.trim().rsplit('/').next().unwrap_or("").trim();
            if !base.is_empty() {
                proc_names.insert(base.to_ascii_lowercase());
            }
        }

        let mut active_service_pkgs = HashSet::new();
        for svc in &scan.services {
            if matches!(
                svc.state.to_ascii_lowercase().as_str(),
                "active" | "running" | "needs-restart"
            ) {
                for pkg_name in &svc.packages {
                    active_service_pkgs.insert(pkg_name.clone());
                }
            }
        }

        Self {
            lib_basenames,
            lib_stems,
            proc_names,
            active_service_pkgs,
        }
    }

    fn is_empty(&self) -> bool {
        self.lib_basenames.is_empty()
            && self.proc_names.is_empty()
            && self.active_service_pkgs.is_empty()
    }

    fn is_pkg_loaded(&self, pkg: &InstalledPackage) -> bool {
        if self.active_service_pkgs.contains(&pkg.name) {
            return true;
        }
        if self.lib_basenames.is_empty() && self.proc_names.is_empty() {
            return false;
        }

        let pkg_lower = pkg.name.to_ascii_lowercase();
        let pkg_stem = pkg_lower
            .strip_suffix("-libs")
            .or_else(|| pkg_lower.strip_suffix("-minimal"))
            .unwrap_or(&pkg_lower);

        if self.proc_names.contains(&pkg_lower) || self.proc_names.contains(pkg_stem) {
            return true;
        }

        for prov in &pkg.provides {
            let cap = prov.split(['(', '=', ' ']).next().unwrap_or("").trim();
            if cap.is_empty() {
                continue;
            }
            let cap_lower = cap.to_ascii_lowercase();
            if self.lib_basenames.contains(&cap_lower) {
                return true;
            }
            if let Some((so_prefix, _)) = cap_lower.split_once(".so") {
                if self.lib_stems.contains(&format!("{so_prefix}.so")) {
                    return true;
                }
            }
            if self.proc_names.contains(&cap_lower) {
                return true;
            }
        }

        // Heuristic fallback for minimal scans without populated `provides`.
        self.lib_stems.contains(pkg_stem)
            || self.lib_stems.contains(&format!("lib{pkg_stem}"))
            || (pkg_stem == "openssl"
                && (self.lib_stems.contains("libssl") || self.lib_stems.contains("libcrypto")))
            || (pkg_stem == "glibc"
                && (self.lib_stems.contains("libc") || self.lib_stems.contains("libm")))
            || (pkg_stem == "zlib" && self.lib_stems.contains("libz"))
    }
}

struct PkgEntry<'a> {
    pkg: &'a InstalledPackage,
    arch: &'a str,
    nevra: String,
}

type KernelIndex<'a> = HashMap<(&'a str, &'a str), Vec<&'a InstalledPackage>>;

fn norm_epoch(epoch: &str) -> &str {
    if epoch.is_empty() || epoch == "(none)" {
        "0"
    } else {
        epoch
    }
}

fn index_scan_packages(scan: &HostScan) -> (Vec<PkgEntry<'_>>, KernelIndex<'_>) {
    let mut entries = Vec::with_capacity(scan.packages.len());
    let mut seen: HashSet<(&str, &str, &str, &str, &str)> =
        HashSet::with_capacity(scan.packages.len());
    let mut kernels: KernelIndex<'_> = HashMap::new();
    for pkg in matching_packages(scan) {
        let arch = effective_arch(pkg, scan);
        let ep = norm_epoch(&pkg.epoch);
        let key = (
            pkg.name.as_str(),
            ep,
            pkg.version.as_str(),
            pkg.release.as_str(),
            arch,
        );
        if seen.insert(key) {
            let mut nevra = String::with_capacity(
                pkg.name.len() + ep.len() + pkg.version.len() + pkg.release.len() + arch.len() + 4,
            );
            nevra.push_str(&pkg.name);
            nevra.push('-');
            nevra.push_str(ep);
            nevra.push(':');
            nevra.push_str(&pkg.version);
            nevra.push('-');
            nevra.push_str(&pkg.release);
            nevra.push('.');
            nevra.push_str(arch);
            entries.push(PkgEntry { pkg, arch, nevra });
            if is_kernel_package(&pkg.name) {
                kernels
                    .entry((pkg.name.as_str(), arch))
                    .or_default()
                    .push(pkg);
            }
        }
    }
    (entries, kernels)
}

fn eval_kernel_pending_reboot(
    entry: &PkgEntry<'_>,
    fixed_evr: &str,
    running_kernel: &str,
    kernels: &KernelIndex<'_>,
) -> (&'static str, bool) {
    if !is_kernel_package(&entry.pkg.name)
        || running_kernel.is_empty()
        || !kernel_matches_running(entry.pkg, entry.arch, running_kernel)
    {
        return ("vulnerable", false);
    }
    let Some((f_ep, f_ver, f_rel)) = parse_evr_triplet(fixed_evr) else {
        return ("vulnerable", false);
    };
    let Some(installed_list) = kernels.get(&(entry.pkg.name.as_str(), entry.arch)) else {
        return ("vulnerable", false);
    };
    let has_newer_fixed_kernel = installed_list.iter().any(|other| {
        compare_evr(
            &other.epoch,
            &other.version,
            &other.release,
            &entry.pkg.epoch,
            &entry.pkg.version,
            &entry.pkg.release,
        ) == Ordering::Greater
            && compare_evr(
                &other.epoch,
                &other.version,
                &other.release,
                &f_ep,
                &f_ver,
                &f_rel,
            ) != Ordering::Less
    });
    if has_newer_fixed_kernel {
        ("pending_reboot", true)
    } else {
        ("vulnerable", false)
    }
}

fn enrich_cve(mut base: CVEInfo, cpe: &str, intel: &ThreatIntelOverlay) -> CVEInfo {
    let needs_norm = base
        .id
        .bytes()
        .any(|b| b.is_ascii_lowercase() || b.is_ascii_whitespace());
    let normalized;
    let lookup_key = if needs_norm {
        normalized = base.id.trim().to_ascii_uppercase();
        normalized.as_str()
    } else {
        base.id.as_str()
    };
    let kev_rec = if intel.kev.is_empty() {
        None
    } else {
        intel.kev.get(lookup_key)
    };
    base.kev = base.kev || kev_rec.is_some();
    if base.kev_date_added.is_empty() {
        base.kev_date_added = kev_rec.map(|r| r.date_added.clone()).unwrap_or_default();
    }
    if base.epss <= 0.0 && !intel.epss.is_empty() {
        base.epss = intel.epss.get(lookup_key).copied().unwrap_or(0.0);
    }
    if base.exploit_note.is_empty() {
        base.exploit_note = if let Some(k) = kev_rec {
            if k.short_description.is_empty() {
                format!("CISA KEV (CPE: {cpe})")
            } else {
                format!("CISA KEV: {} (CPE: {cpe})", k.short_description)
            }
        } else {
            format!("CPE: {cpe}")
        };
    }
    base
}

fn enrich_cve_from_check(it: &CveCheckResult, intel: &ThreatIntelOverlay) -> CVEInfo {
    enrich_cve(
        CVEInfo {
            id: it.cve_id.clone(),
            cvss_score: it.cvss_v3_score.unwrap_or(0.0),
            cvss_vector: String::new(),
            kev: false,
            kev_date_added: String::new(),
            exploit_note: String::new(),
            epss: 0.0,
            summary: format!("{} ({})", it.cve_id, it.rhsa_id),
        },
        &it.cpe,
        intel,
    )
}

fn build_finding_from_checks(
    entry: &PkgEntry<'_>,
    adv_id: &str,
    items: &[&CveCheckResult],
    intel: &ThreatIntelOverlay,
    running_kernel: &str,
    kernels: &KernelIndex<'_>,
    in_memory_loaded: bool,
) -> Finding {
    let mut max_cvss = 0.0f64;
    let mut max_epss = 0.0f64;
    let mut has_kev = false;
    let mut chosen_sev = "Moderate".to_string();
    let mut fixed_evr = String::new();
    let mut cves = Vec::with_capacity(items.len());

    if items.len() == 1 {
        let it = items[0];
        let sc = it.cvss_v3_score.unwrap_or(0.0);
        max_cvss = sc;
        if sev_rank(&it.severity) > sev_rank(&chosen_sev) {
            chosen_sev = normalize_sev(&it.severity);
        }
        if !it.fixed_nevra.is_empty() {
            fixed_evr = parse_nevra(&it.fixed_nevra)
                .map(|n| format!("{}:{}-{}", n.epoch, n.version, n.release))
                .unwrap_or_else(|| it.fixed_nevra.clone());
        }
        let cve_info = enrich_cve_from_check(it, intel);
        max_epss = cve_info.epss;
        has_kev = cve_info.kev;
        cves.push(cve_info);
    } else {
        let mut seen_cves = HashSet::with_capacity(items.len());
        for it in items {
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
            if seen_cves.insert(it.cve_id.as_str()) {
                let cve_info = enrich_cve_from_check(it, intel);
                if cve_info.epss > max_epss {
                    max_epss = cve_info.epss;
                }
                if cve_info.kev {
                    has_kev = true;
                }
                cves.push(cve_info);
            }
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

    let track = Finding::classify_track(&fixed_evr).to_string();
    let (status, pending_reboot) =
        eval_kernel_pending_reboot(entry, &fixed_evr, running_kernel, kernels);
    let risk = compute_risk_score(max_cvss, max_epss, has_kev, &chosen_sev);

    Finding {
        package_name: entry.pkg.name.clone(),
        installed_evr: entry.pkg.evr(),
        fixed_evr,
        arch: entry.arch.to_string(),
        advisory_id: adv_id.to_string(),
        advisory_type: adv_type,
        severity: chosen_sev.clone(),
        title: format!("{}: {} security update", chosen_sev, entry.pkg.name),
        max_cvss,
        max_epss,
        has_kev,
        track,
        status: status.to_string(),
        pending_reboot,
        in_memory_loaded,
        cves,
        risk_score: risk,
    }
}

fn parse_host_minor(os_version: &str) -> Option<u32> {
    let mut parts = os_version.trim().split('.');
    let _major = parts.next()?.parse::<u32>().ok()?;
    parts.next()?.parse::<u32>().ok()
}

fn parse_cpe_eus_minor(cpe: &str) -> Option<u32> {
    for tag in [":rhel_eus:", ":rhel_e4s:", ":rhel_aus:", ":rhel_tus:"] {
        if let Some(idx) = cpe.find(tag) {
            let rest = &cpe[idx + tag.len()..];
            let ver = rest.split(':').next().unwrap_or("");
            let mut parts = ver.split('.');
            let _maj = parts.next()?.parse::<u32>().ok()?;
            return parts.next()?.parse::<u32>().ok();
        }
    }
    None
}

/// 5-Tier Red Hat EUS + Mainline Backport Reconciliation for `(package, cve_id)`:
/// 1. Exact host minor EUS (`:rhel_eus:9.<H>`): evaluate strictly against this stream.
/// 2. Mainline concrete fix rows (`:enterprise_linux:9::baseos|appstream|crb`).
/// 3. Earliest higher minor EUS (`:rhel_eus:9.<M>`, `M > H`): surfaces minor-upgrade backport fix.
/// 4. Lower minor EUS (`:rhel_eus:9.<L>`, `L < H`) only when no `>= H` row exists (fixed pre-branch).
/// 5. Genuine Track B (`known_affected` with empty `fixed_nevra`) when no concrete fix exists.
fn reconcile_backport_checks<'a>(
    checks: &'a [CveCheckResult],
    cpe_major_marker: &str,
    host_minor: Option<u32>,
) -> Vec<&'a CveCheckResult> {
    let mut by_cve: HashMap<String, Vec<&'a CveCheckResult>> = HashMap::new();
    for chk in checks {
        if !cpe_matches_os_major(&chk.cpe, cpe_major_marker) {
            continue;
        }
        let key = if chk.cve_id.is_empty() {
            chk.rhsa_id.to_ascii_uppercase()
        } else {
            chk.cve_id.to_ascii_uppercase()
        };
        if key.is_empty() {
            continue;
        }
        by_cve.entry(key).or_default().push(chk);
    }

    let select_from_tier = |tier_rows: &[&'a CveCheckResult]| -> Option<Vec<&'a CveCheckResult>> {
        if tier_rows.is_empty() {
            return None;
        }
        if tier_rows
            .iter()
            .any(|r| matches!(r.verdict, Verdict::Fixed | Verdict::NotAffected))
        {
            return Some(Vec::new());
        }
        let vuln_concrete: Vec<&'a CveCheckResult> = tier_rows
            .iter()
            .copied()
            .filter(|r| r.verdict == Verdict::Vulnerable && !r.fixed_nevra.trim().is_empty())
            .collect();
        if !vuln_concrete.is_empty() {
            let mut best = vuln_concrete[0];
            for cand in &vuln_concrete[1..] {
                if cand.cpe.contains("::baseos") && !best.cpe.contains("::baseos") {
                    best = cand;
                }
            }
            return Some(vec![best]);
        }
        None
    };

    let mut out = Vec::new();
    for (_cve, rows) in by_cve {
        if let Some(hm) = host_minor {
            let exact_eus: Vec<&CveCheckResult> = rows
                .iter()
                .copied()
                .filter(|r| parse_cpe_eus_minor(&r.cpe) == Some(hm))
                .collect();
            if let Some(decided) = select_from_tier(&exact_eus) {
                out.extend(decided);
                continue;
            }
        }

        let mainline_concrete: Vec<&CveCheckResult> = rows
            .iter()
            .copied()
            .filter(|r| {
                parse_cpe_eus_minor(&r.cpe).is_none()
                    && (matches!(r.verdict, Verdict::Fixed | Verdict::NotAffected)
                        || !r.fixed_nevra.trim().is_empty())
            })
            .collect();
        if let Some(decided) = select_from_tier(&mainline_concrete) {
            out.extend(decided);
            continue;
        }

        if let Some(hm) = host_minor {
            let min_higher = rows
                .iter()
                .filter_map(|r| parse_cpe_eus_minor(&r.cpe).filter(|m| *m > hm))
                .min();
            if let Some(target_m) = min_higher {
                let higher_eus: Vec<&CveCheckResult> = rows
                    .iter()
                    .copied()
                    .filter(|r| parse_cpe_eus_minor(&r.cpe) == Some(target_m))
                    .collect();
                if let Some(decided) = select_from_tier(&higher_eus) {
                    out.extend(decided);
                    continue;
                }
            }

            let lower_eus: Vec<&CveCheckResult> = rows
                .iter()
                .copied()
                .filter(|r| parse_cpe_eus_minor(&r.cpe).is_some_and(|m| m < hm))
                .collect();
            if let Some(decided) = select_from_tier(&lower_eus) {
                out.extend(decided);
                continue;
            }
        } else {
            let any_eus: Vec<&CveCheckResult> = rows
                .iter()
                .copied()
                .filter(|r| parse_cpe_eus_minor(&r.cpe).is_some())
                .collect();
            if let Some(decided) = select_from_tier(&any_eus) {
                out.extend(decided);
                continue;
            }
        }

        let generic_vuln: Vec<&CveCheckResult> = rows
            .into_iter()
            .filter(|r| r.verdict == Verdict::Vulnerable)
            .collect();
        if let Some(first) = generic_vuln.first() {
            out.push(*first);
        }
    }
    out
}

fn build_pkg_findings_template(
    entry: &PkgEntry<'_>,
    checks: &[CveCheckResult],
    cpe_major_marker: &str,
    host_minor: Option<u32>,
    intel: &ThreatIntelOverlay,
) -> Vec<Finding> {
    let mut grouped: HashMap<&str, Vec<&CveCheckResult>> = HashMap::new();
    for chk in reconcile_backport_checks(checks, cpe_major_marker, host_minor) {
        let adv_key = if !chk.rhsa_id.is_empty() {
            chk.rhsa_id.as_str()
        } else {
            chk.cve_id.as_str()
        };
        grouped.entry(adv_key).or_default().push(chk);
    }
    let empty_kernels: KernelIndex<'_> = HashMap::new();
    grouped
        .into_iter()
        .map(|(adv_id, items)| {
            build_finding_from_checks(entry, adv_id, &items, intel, "", &empty_kernels, false)
        })
        .collect()
}

fn srpm_name_from_source_rpm(source_rpm: Option<&str>) -> Option<String> {
    let raw = source_rpm?.trim();
    if raw.is_empty() || raw == "(none)" {
        return None;
    }
    let stripped = raw
        .strip_suffix(".src.rpm")
        .or_else(|| raw.strip_suffix(".nosrc.rpm"))
        .unwrap_or(raw);
    let (name_ver, _rel) = stripped.rsplit_once('-')?;
    let (name, _ver) = name_ver.rsplit_once('-')?;
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn check_package_with_srpm_reconciliation(
    conn: &Connection,
    entry: &PkgEntry<'_>,
    marker_opt: Option<&str>,
) -> Vec<CveCheckResult> {
    let mut checks =
        check_package_cve_for_scan(conn, &entry.nevra, marker_opt, None).unwrap_or_default();
    let has_unfixed_vuln = checks
        .iter()
        .any(|c| c.verdict == Verdict::Vulnerable && c.fixed_nevra.trim().is_empty());
    if !has_unfixed_vuln {
        return checks;
    }
    let Some(srpm_name) = srpm_name_from_source_rpm(entry.pkg.source_rpm.as_deref()) else {
        return checks;
    };
    if srpm_name == entry.pkg.name {
        return checks;
    }
    let epoch = if entry.pkg.epoch.is_empty() || entry.pkg.epoch == "(none)" {
        "0"
    } else {
        entry.pkg.epoch.as_str()
    };
    let arch = if entry.pkg.arch.is_empty() {
        "x86_64"
    } else {
        entry.pkg.arch.as_str()
    };
    let srpm_nevra = format!(
        "{srpm_name}-{epoch}:{}-{}.{arch}",
        entry.pkg.version, entry.pkg.release
    );
    if let Ok(srpm_checks) = check_package_cve_for_scan(conn, &srpm_nevra, marker_opt, None) {
        for sc in srpm_checks {
            if matches!(sc.verdict, Verdict::Fixed | Verdict::NotAffected) {
                checks.push(sc);
            }
        }
    }
    checks
}

fn analyze_sqlite(
    conn_mutex: &Mutex<Connection>,
    scan: &HostScan,
    intel: &ThreatIntelOverlay,
    runtime: &RuntimeContext,
    caches: Option<(&PackageVerdictCache, &PackageFindingCache)>,
) -> ScanSummary {
    let os_ver_key = scan.os_version.trim();
    let os_major = os_ver_key.split('.').next().unwrap_or("");
    let host_minor = parse_host_minor(os_ver_key);
    let cpe_major_marker = if os_major.is_empty() {
        String::new()
    } else {
        format!(":enterprise_linux:{}", os_major)
    };
    let marker_opt = (!cpe_major_marker.is_empty()).then_some(cpe_major_marker.as_str());

    let (entries, kernels) = index_scan_packages(scan);
    let running_kernel = effective_running_kernel(scan);
    let has_runtime = !runtime.is_empty();
    let mut findings = Vec::new();
    let mut vuln_pkgs: HashSet<&str> = HashSet::new();
    let (mut crit, mut imp, mut mod_c, mut kev_c) = (0usize, 0usize, 0usize, 0usize);

    if let Some((verdict_cache, finding_cache)) = caches {
        let mut missing: Vec<usize> = Vec::new();
        {
            let fguard = finding_cache.read().unwrap();
            let mut seen_missing = HashSet::new();
            let mut probe = (String::new(), os_ver_key.to_string());
            for (idx, entry) in entries.iter().enumerate() {
                probe.0.clear();
                probe.0.push_str(&entry.nevra);
                if !fguard.contains_key(&probe) && seen_missing.insert(entry.nevra.as_str()) {
                    missing.push(idx);
                }
            }
        }
        if !missing.is_empty() {
            let mut raw_computed = Vec::with_capacity(missing.len());
            let mut tmpl_computed = Vec::with_capacity(missing.len());
            {
                let conn = conn_mutex.lock().unwrap();
                for idx in missing {
                    let entry = &entries[idx];
                    let checks = check_package_with_srpm_reconciliation(&conn, entry, marker_opt);
                    let tmpl = build_pkg_findings_template(
                        entry,
                        &checks,
                        &cpe_major_marker,
                        host_minor,
                        intel,
                    );
                    let key = (entry.nevra.clone(), os_ver_key.to_string());
                    raw_computed.push((key.clone(), checks));
                    tmpl_computed.push((key, tmpl));
                }
            }
            {
                let mut vguard = verdict_cache.write().unwrap();
                for (k, v) in raw_computed {
                    vguard.entry(k).or_insert(v);
                }
            }
            {
                let mut fguard = finding_cache.write().unwrap();
                for (k, v) in tmpl_computed {
                    fguard.entry(k).or_insert(v);
                }
            }
        }
        let fguard = finding_cache.read().unwrap();
        let mut probe = (String::new(), os_ver_key.to_string());
        for entry in &entries {
            probe.0.clear();
            probe.0.push_str(&entry.nevra);
            if let Some(pkg_findings) = fguard.get(&probe) {
                if pkg_findings.is_empty() {
                    continue;
                }
                let loaded = if has_runtime {
                    runtime.is_pkg_loaded(entry.pkg)
                } else {
                    false
                };
                let check_kernel = is_kernel_package(&entry.pkg.name) && !running_kernel.is_empty();
                for tmpl in pkg_findings {
                    let mut f = tmpl.clone();
                    if loaded {
                        f.in_memory_loaded = true;
                    }
                    if check_kernel {
                        let (st, pr) = eval_kernel_pending_reboot(
                            entry,
                            &f.fixed_evr,
                            running_kernel,
                            &kernels,
                        );
                        f.status = st.to_string();
                        f.pending_reboot = pr;
                    }
                    match f.severity.to_ascii_lowercase().as_str() {
                        "critical" => crit += 1,
                        "important" => imp += 1,
                        "moderate" => mod_c += 1,
                        _ => {}
                    }
                    if f.has_kev {
                        kev_c += 1;
                    }
                    vuln_pkgs.insert(entry.pkg.name.as_str());
                    findings.push(f);
                }
            }
        }
    } else {
        let mut per_pkg_checks: Vec<(usize, Vec<CveCheckResult>)> = Vec::new();
        {
            let conn = conn_mutex.lock().unwrap();
            for (idx, entry) in entries.iter().enumerate() {
                let checks = check_package_with_srpm_reconciliation(&conn, entry, marker_opt);
                if !checks.is_empty() {
                    per_pkg_checks.push((idx, checks));
                }
            }
        }
        let mut grouped: HashMap<(usize, &str), Vec<&CveCheckResult>> = HashMap::new();
        for (idx, checks) in &per_pkg_checks {
            for chk in reconcile_backport_checks(checks, &cpe_major_marker, host_minor) {
                let adv_key = if !chk.rhsa_id.is_empty() {
                    chk.rhsa_id.as_str()
                } else {
                    chk.cve_id.as_str()
                };
                grouped.entry((*idx, adv_key)).or_default().push(chk);
            }
        }
        findings.reserve(grouped.len());
        let mut loaded_cache: HashMap<usize, bool> = HashMap::new();
        for ((idx, adv_id), items) in grouped {
            let entry = &entries[idx];
            let in_memory_loaded = if has_runtime {
                *loaded_cache
                    .entry(idx)
                    .or_insert_with(|| runtime.is_pkg_loaded(entry.pkg))
            } else {
                false
            };
            let f = build_finding_from_checks(
                entry,
                adv_id,
                &items,
                intel,
                running_kernel,
                &kernels,
                in_memory_loaded,
            );
            match f.severity.to_ascii_lowercase().as_str() {
                "critical" => crit += 1,
                "important" => imp += 1,
                "moderate" => mod_c += 1,
                _ => {}
            }
            if f.has_kev {
                kev_c += 1;
            }
            vuln_pkgs.insert(entry.pkg.name.as_str());
            findings.push(f);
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

fn analyze_json(
    db: &SecDB,
    scan: &HostScan,
    intel: &ThreatIntelOverlay,
    runtime: &RuntimeContext,
) -> ScanSummary {
    let os_major = scan.os_version.trim().split('.').next().unwrap_or("");
    let (entries, kernels) = index_scan_packages(scan);
    let mut by_name: HashMap<&str, Vec<&PkgEntry<'_>>> = HashMap::new();
    for entry in &entries {
        by_name
            .entry(entry.pkg.name.as_str())
            .or_default()
            .push(entry);
    }

    let running_kernel = effective_running_kernel(scan);
    let mut loaded_cache: HashMap<(&str, &str, &str), bool> = HashMap::new();
    let mut findings = Vec::new();
    let mut vuln_pkgs = HashSet::new();
    let (mut crit, mut imp, mut mod_c, mut kev_c) = (0usize, 0usize, 0usize, 0usize);

    for adv in &db.advisories {
        for aff in &adv.affected {
            if !aff.os_major.is_empty() && !os_major.is_empty() && aff.os_major != os_major {
                continue;
            }
            let Some(matching) = by_name.get(aff.package_name.as_str()) else {
                continue;
            };
            let has_fix_ver = !(aff.fixed_version.is_empty() && aff.fixed_release.is_empty());
            for entry in matching {
                let pkg = entry.pkg;
                let is_vuln = if has_fix_ver {
                    compare_evr(
                        &pkg.epoch,
                        &pkg.version,
                        &pkg.release,
                        &aff.fixed_epoch,
                        &aff.fixed_version,
                        &aff.fixed_release,
                    ) == Ordering::Less
                } else {
                    true
                };
                if !is_vuln {
                    continue;
                }
                let mut max_cvss = 0.0f64;
                let mut max_epss = 0.0f64;
                let mut has_kev = false;
                let mut enriched_cves = Vec::with_capacity(adv.cves.len());
                for c in &adv.cves {
                    let ec = enrich_cve(c.clone(), "", intel);
                    if ec.cvss_score > max_cvss {
                        max_cvss = ec.cvss_score;
                    }
                    if ec.epss > max_epss {
                        max_epss = ec.epss;
                    }
                    if ec.kev {
                        has_kev = true;
                    }
                    enriched_cves.push(ec);
                }

                let fixed_evr = if has_fix_ver {
                    let fixed_ep = if aff.fixed_epoch.is_empty() {
                        "0"
                    } else {
                        &aff.fixed_epoch
                    };
                    format!("{}:{}-{}", fixed_ep, aff.fixed_version, aff.fixed_release)
                } else {
                    String::new()
                };
                let track = Finding::classify_track(&fixed_evr).to_string();
                let (status, pending_reboot) =
                    eval_kernel_pending_reboot(entry, &fixed_evr, running_kernel, &kernels);
                let in_memory_loaded = *loaded_cache
                    .entry((pkg.name.as_str(), pkg.version.as_str(), entry.arch))
                    .or_insert_with(|| runtime.is_pkg_loaded(pkg));

                let risk = compute_risk_score(max_cvss, max_epss, has_kev, &adv.severity);
                findings.push(Finding {
                    package_name: pkg.name.clone(),
                    installed_evr: pkg.evr(),
                    fixed_evr,
                    arch: entry.arch.to_string(),
                    advisory_id: adv.id.clone(),
                    advisory_type: adv.adv_type.clone(),
                    severity: adv.severity.clone(),
                    title: adv.title.clone(),
                    max_cvss,
                    max_epss,
                    has_kev,
                    track,
                    status: status.to_string(),
                    pending_reboot,
                    in_memory_loaded,
                    cves: enriched_cves,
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
            .then_with(|| a.installed_evr.cmp(&b.installed_evr))
            .then_with(|| a.arch.cmp(&b.arch))
            .then_with(|| a.advisory_id.cmp(&b.advisory_id))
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

pub fn compute_risk_score(cvss: f64, epss: f64, kev: bool, severity: &str) -> f64 {
    let cvss = if cvss.is_finite() {
        cvss.clamp(0.0, 10.0)
    } else {
        0.0
    };
    let epss = if epss.is_finite() {
        epss.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let base = if cvss == 0.0 {
        if severity.eq_ignore_ascii_case("moderate") {
            35.0
        } else {
            20.0
        }
    } else {
        cvss * 7.0
    };
    let mut score = base + epss * 8.0;
    if kev {
        score += 22.0;
    }
    if score > 100.0 {
        score = 100.0;
    }
    (score * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use rhel_secdb_core::db::init_schema;
    use rhel_secdb_core::evidence::{record, Facts, Revision, Source};
    use rhel_secdb_core::vendor::{Product, Status};
    use std::io::Write;
    use std::time::Instant;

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
        let conn = Mutex::new(Connection::open_in_memory().map_err(|e| e.to_string())?);
        let intel = ThreatIntelOverlay::default();
        let rt = RuntimeContext::from_scan(&scan, &[], &[]);
        assert_eq!(analyze_json(&db, &scan, &intel, &rt).total_packages, 1);
        assert_eq!(
            analyze_sqlite(&conn, &scan, &intel, &rt, None).total_packages,
            1
        );
        assert_eq!(scan.packages.len(), 2);
        Ok(())
    }

    #[test]
    fn kev_risk_score_is_strictly_monotonic_even_at_zero_cvss() {
        for cvss in [0.0, 3.1, 5.5, 7.8, 9.8, 10.0] {
            for epss in [0.0, 0.05, 0.5, 1.0] {
                for sev in ["Critical", "Important", "Moderate", "Low"] {
                    let non_kev = compute_risk_score(cvss, epss, false, sev);
                    let with_kev = compute_risk_score(cvss, epss, true, sev);
                    assert!(
                        with_kev > non_kev,
                        "KEV monotonicity violated for cvss={cvss}, epss={epss}, sev={sev}: non_kev={non_kev}, with_kev={with_kev}"
                    );
                }
            }
        }
    }

    #[test]
    fn threat_intel_overlay_loads_kev_and_epss_and_enriches_findings() -> Result<(), String> {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let kev_path = tmp.path().join("kev.json");
        fs::write(
            &kev_path,
            r#"{"vulnerabilities":[{"cveID":"CVE-2024-9999","dateAdded":"2026-01-15","shortDescription":"Active exploit in wild"}]}"#,
        )
        .map_err(|e| e.to_string())?;

        let epss_path = tmp.path().join("epss.csv.gz");
        {
            let f = File::create(&epss_path).map_err(|e| e.to_string())?;
            let mut enc = GzEncoder::new(f, Compression::fast());
            enc.write_all(
                b"#model_version:v2026.06.15\ncve,epss,percentile\nCVE-2024-9999,0.75120,0.991\nCVE-2024-0001,0.12500,0.500\n",
            )
            .map_err(|e| e.to_string())?;
            enc.finish().map_err(|e| e.to_string())?;
        }

        let missing = load_threat_intel(
            Some(&tmp.path().join("missing.json")),
            Some(&tmp.path().join("missing.csv.gz")),
        );
        assert!(missing.kev.is_empty());
        assert!(missing.epss.is_empty());

        let intel = load_threat_intel(Some(&kev_path), Some(&epss_path));
        assert_eq!(intel.kev.len(), 1);
        assert_eq!(intel.epss.len(), 2);

        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        init_schema(&conn).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "INSERT INTO cves (cve_id, cvss_v3_score, severity) VALUES
                ('CVE-2024-9999', 9.8, 'Critical'),
                ('CVE-2024-0001', 5.0, 'Moderate');
             INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id) VALUES
                ('CVE-2024-9999', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'openssl-libs', '', 'fixed', 'openssl-libs-1:3.0.7-28.el9_4', 'RHSA-2024:6783'),
                ('CVE-2024-0001', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'zlib', '', 'known_affected', '', '');",
        )
        .map_err(|e| e.to_string())?;

        let matcher = Matcher {
            version: "test".to_string(),
            advisory_count: 2,
            backend_kind: "sqlite".to_string(),
            backend: SecDbBackend::Sqlite {
                _temp_guard: None,
                conn: Mutex::new(conn),
            },
            threat_intel: intel,
            verdict_cache: RwLock::new(HashMap::new()),
            finding_cache: RwLock::new(HashMap::new()),
        };

        let scan = HostScan::from_json(&json::parse(
            r#"{
                "hostname": "host-intel",
                "os_version": "9.2",
                "arch": "x86_64",
                "meta": {"mapped_libs": ["/usr/lib64/libssl.so.3"]},
                "packages": [
                    {"name":"openssl-libs","epoch":"1","version":"3.0.7","release":"17.el9_2","arch":"x86_64","provides":["libssl.so.3()(64bit)"]},
                    {"name":"zlib","epoch":"0","version":"1.2.11","release":"39.el9","arch":"x86_64"}
                ]
            }"#,
        )?)?;

        let sum = matcher.analyze(&scan);
        assert_eq!(sum.kev_count, 1);
        assert_eq!(sum.total_findings, 2);

        let ossl = sum
            .findings
            .iter()
            .find(|f| f.package_name == "openssl-libs")
            .unwrap();
        assert!(ossl.has_kev);
        assert!((ossl.max_epss - 0.75120).abs() < 1e-6);
        assert_eq!(ossl.cves[0].kev_date_added, "2026-01-15");
        assert_eq!(ossl.track, "A");
        assert!(ossl.in_memory_loaded);

        let zlib = sum
            .findings
            .iter()
            .find(|f| f.package_name == "zlib")
            .unwrap();
        assert!(!zlib.has_kev);
        assert!((zlib.max_epss - 0.125).abs() < 1e-6);
        assert_eq!(zlib.track, "B");
        assert!(!zlib.in_memory_loaded);
        assert!(ossl.risk_score > zlib.risk_score);
        Ok(())
    }

    #[test]
    fn multi_kernel_and_multi_arch_no_shadowing_and_pending_reboot_transition() -> Result<(), String>
    {
        // Test BOTH SQLite and JSON backends!
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        init_schema(&conn).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "INSERT INTO cves (cve_id, cvss_v3_score, severity) VALUES
                ('CVE-2024-5555', 7.8, 'Important'),
                ('CVE-2024-6666', 6.5, 'Moderate');
             INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id) VALUES
                ('CVE-2024-5555', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'kernel-core', '', 'fixed', 'kernel-core-0:5.14.0-427.13.1.el9_4', 'RHSA-2024:3001'),
                ('CVE-2024-6666', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'openssl-libs', '', 'fixed', 'openssl-libs-1:3.0.7-28.el9_4', 'RHSA-2024:3002');",
        )
        .map_err(|e| e.to_string())?;

        let sqlite_matcher = Matcher {
            version: "test-sqlite".to_string(),
            advisory_count: 2,
            backend_kind: "sqlite".to_string(),
            backend: SecDbBackend::Sqlite {
                _temp_guard: None,
                conn: Mutex::new(conn),
            },
            threat_intel: ThreatIntelOverlay::default(),
            verdict_cache: RwLock::new(HashMap::new()),
            finding_cache: RwLock::new(HashMap::new()),
        };

        let json_db = SecDB::from_json(&json::parse(
            r#"{
                "version": "test-json",
                "advisories": [
                    {
                        "id": "RHSA-2024:3001",
                        "type": "RHSA",
                        "severity": "Important",
                        "title": "kernel-core update",
                        "cves": [{"id":"CVE-2024-5555","cvss_score":7.8}],
                        "affected": [{"os_major":"9","package_name":"kernel-core","fixed_epoch":"0","fixed_version":"5.14.0","fixed_release":"427.13.1.el9_4"}]
                    },
                    {
                        "id": "RHSA-2024:3002",
                        "type": "RHSA",
                        "severity": "Moderate",
                        "title": "openssl-libs update",
                        "cves": [{"id":"CVE-2024-6666","cvss_score":6.5}],
                        "affected": [{"os_major":"9","package_name":"openssl-libs","fixed_epoch":"1","fixed_version":"3.0.7","fixed_release":"28.el9_4"}]
                    }
                ]
            }"#,
        )?)?;
        let json_matcher = Matcher {
            version: "test-json".to_string(),
            advisory_count: 2,
            backend_kind: "json".to_string(),
            backend: SecDbBackend::Json(json_db),
            threat_intel: ThreatIntelOverlay::default(),
            verdict_cache: RwLock::new(HashMap::new()),
            finding_cache: RwLock::new(HashMap::new()),
        };

        // Phase 1: Only vulnerable running kernel + multi-arch openssl-libs (i686 vulnerable, x86_64 fixed)
        let scan1 = HostScan::from_json(&json::parse(
            r#"{
                "hostname": "khost",
                "os_version": "9.4",
                "arch": "x86_64",
                "kernel": "5.14.0-284.11.1.el9_2.x86_64",
                "packages": [
                    {"name":"kernel-core","epoch":"0","version":"5.14.0","release":"284.11.1.el9_2","arch":"x86_64"},
                    {"name":"openssl-libs","epoch":"1","version":"3.0.7","release":"17.el9_2","arch":"i686"},
                    {"name":"openssl-libs","epoch":"1","version":"3.0.7","release":"28.el9_4","arch":"x86_64"}
                ]
            }"#,
        )?)?;

        // Phase 2: Fixed kernel installed AFTER old kernel (still running old kernel -> must transition Vulnerable -> PendingReboot!)
        let scan2 = HostScan::from_json(&json::parse(
            r#"{
                "hostname": "khost",
                "os_version": "9.4",
                "arch": "x86_64",
                "kernel": "5.14.0-284.11.1.el9_2.x86_64",
                "packages": [
                    {"name":"kernel-core","epoch":"0","version":"5.14.0","release":"284.11.1.el9_2","arch":"x86_64"},
                    {"name":"kernel-core","epoch":"0","version":"5.14.0","release":"427.13.1.el9_4","arch":"x86_64"},
                    {"name":"openssl-libs","epoch":"1","version":"3.0.7","release":"17.el9_2","arch":"i686"},
                    {"name":"openssl-libs","epoch":"1","version":"3.0.7","release":"28.el9_4","arch":"x86_64"}
                ]
            }"#,
        )?)?;

        for matcher in [&sqlite_matcher, &json_matcher] {
            let s1 = matcher.analyze(&scan1);
            let k1 = s1
                .findings
                .iter()
                .find(|f| f.package_name == "kernel-core")
                .expect("running vulnerable kernel detected");
            assert_eq!(k1.status, "vulnerable");
            assert!(!k1.pending_reboot);
            // Multi-arch i686 vulnerable must NOT be shadowed by x86_64 fixed!
            let ossl_i686 = s1
                .findings
                .iter()
                .find(|f| f.package_name == "openssl-libs")
                .expect("vulnerable i686 openssl-libs not shadowed by x86_64");
            assert_eq!(ossl_i686.arch, "i686");

            // Even with warm verdict cache on sqlite_matcher, scan2 must transition running kernel to pending_reboot!
            let s2 = matcher.analyze(&scan2);
            let k2 = s2
                .findings
                .iter()
                .find(|f| f.package_name == "kernel-core")
                .expect("running vulnerable kernel never silently dropped");
            assert_eq!(k2.status, "pending_reboot");
            assert!(k2.pending_reboot);
        }

        Ok(())
    }

    #[test]
    fn csaf_source_revisions_evaluate_cleanly_in_matcher() -> Result<(), String> {
        let mut conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        init_schema(&conn).map_err(|e| e.to_string())?;
        record(
            &mut conn,
            Revision {
                source: Source::Csaf,
                advisory: "RHSA-2024:7777",
                vulnerability: "CVE-2024-7777",
                modified_us: 1000,
                collected_us: 1000,
                withdrawn: false,
                raw: b"{}",
            },
            Facts {
                products: vec![Product {
                    package: "curl-minimal".into(),
                    cpe: "cpe:/o:redhat:enterprise_linux:9::baseos".into(),
                    module_stream: "".into(),
                    arch: Some("x86_64".into()),
                    status: Status::Fixed,
                    action: Some("vendor_fix".into()),
                    fixed_nevra: Some("curl-minimal-0:7.76.1-29.el9_4.1.x86_64".into()),
                    erratum: Some("RHSA-2024:7777".into()),
                }],
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;

        let matcher = Matcher {
            version: "csaf-test".to_string(),
            advisory_count: 1,
            backend_kind: "sqlite".to_string(),
            backend: SecDbBackend::Sqlite {
                _temp_guard: None,
                conn: Mutex::new(conn),
            },
            threat_intel: ThreatIntelOverlay::default(),
            verdict_cache: RwLock::new(HashMap::new()),
            finding_cache: RwLock::new(HashMap::new()),
        };

        let vuln_scan = HostScan::from_json(&json::parse(
            r#"{
                "hostname": "csaf-vuln",
                "os_version": "9.2",
                "arch": "x86_64",
                "packages": [{"name":"curl-minimal","epoch":"0","version":"7.76.1","release":"23.el9_2.4","arch":"x86_64"}]
            }"#,
        )?)?;
        let s1 = matcher.analyze(&vuln_scan);
        assert_eq!(s1.total_findings, 1);
        assert_eq!(s1.findings[0].advisory_id, "RHSA-2024:7777");
        assert_eq!(s1.findings[0].track, "A");

        let fixed_scan = HostScan::from_json(&json::parse(
            r#"{
                "hostname": "csaf-fixed",
                "os_version": "9.4",
                "arch": "x86_64",
                "packages": [{"name":"curl-minimal","epoch":"0","version":"7.76.1","release":"29.el9_4.3","arch":"x86_64"}]
            }"#,
        )?)?;
        let s2 = matcher.analyze(&fixed_scan);
        assert_eq!(s2.total_findings, 0);
        Ok(())
    }

    #[test]
    fn memoized_fleet_eval_matches_uncached_and_scales() -> Result<(), String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        init_schema(&conn).map_err(|e| e.to_string())?;

        // Populate 200 realistic packages with 30 vulnerable packages across CVEs + KEV/EPSS.
        {
            let mut sql = String::from("BEGIN;");
            for i in 0..30 {
                let cve = format!("CVE-2024-{:04}", 1000 + i);
                let pkg = format!("pkg-{i:03}");
                let sev = match i % 3 {
                    0 => "Critical",
                    1 => "Important",
                    _ => "Moderate",
                };
                sql.push_str(&format!(
                    "INSERT INTO cves (cve_id, cvss_v3_score, severity) VALUES ('{cve}', 8.5, '{sev}');"
                ));
                sql.push_str(&format!(
                    "INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id) VALUES \
                    ('{cve}', 'cpe:/o:redhat:enterprise_linux:9::baseos', '{pkg}', '', 'fixed', '{pkg}-0:1.0.2-1.el9_4', 'RHSA-2024:{:04}');",
                    2000 + i
                ));
            }
            sql.push_str("COMMIT;");
            conn.execute_batch(&sql).map_err(|e| e.to_string())?;
        }

        let mut intel = ThreatIntelOverlay::default();
        intel.kev.insert(
            "CVE-2024-1000".to_string(),
            KevRecord {
                cve_id: "CVE-2024-1000".to_string(),
                date_added: "2026-01-01".to_string(),
                short_description: "test kev".to_string(),
                ..Default::default()
            },
        );
        intel.epss.insert("CVE-2024-1000".to_string(), 0.91);

        let matcher = Matcher {
            version: "bench".to_string(),
            advisory_count: 30,
            backend_kind: "sqlite".to_string(),
            backend: SecDbBackend::Sqlite {
                _temp_guard: None,
                conn: Mutex::new(conn),
            },
            threat_intel: intel,
            verdict_cache: RwLock::new(HashMap::new()),
            finding_cache: RwLock::new(HashMap::new()),
        };

        let mut pkgs = Vec::with_capacity(200);
        for i in 0..200 {
            pkgs.push(InstalledPackage {
                source_rpm: None,
                name: format!("pkg-{i:03}"),
                epoch: "0".to_string(),
                version: "1.0.0".to_string(),
                release: "1.el9_2".to_string(),
                arch: "x86_64".to_string(),
                install_time: String::new(),
                provides: Vec::new(),
                requires: Vec::new(),
            });
        }

        let hosts: Vec<HostScan> = (0..1000)
            .map(|h| HostScan {
                scan_id: format!("scan-{h:04}"),
                hostname: format!("host-{h:04}.example.internal"),
                os_name: "Red Hat Enterprise Linux".to_string(),
                os_version: "9.2".to_string(),
                arch: "x86_64".to_string(),
                kernel: "5.14.0-284.11.1.el9_2.x86_64".to_string(),
                scanned_at: "1700000000".to_string(),
                scanner_version: "test".to_string(),
                meta: Default::default(),
                packages: pkgs.clone(),
                services: Vec::new(),
            })
            .collect();

        // 1. Semantic equivalence: cached vs uncached MUST match 100% identically.
        let uncached = matcher.analyze_uncached(&hosts[0]);
        let cached = matcher.analyze(&hosts[0]);
        assert_eq!(cached, uncached);
        assert_eq!(cached.total_findings, 30);
        assert_eq!(cached.kev_count, 1);

        // Warm-up check: verify 1,000 hosts x 200 packages = 200,000 checks completes in < 500 ms!
        let started = Instant::now();
        let mut total_findings_sum = 0usize;
        for host in &hosts {
            let s = matcher.analyze(host);
            total_findings_sum += s.total_findings;
        }
        let elapsed = started.elapsed();
        assert_eq!(total_findings_sum, 30_000);
        assert_eq!(matcher.verdict_cache_len(), 200);
        assert!(
            elapsed.as_millis() < 500,
            "1,000 hosts x 200 pkgs took {} ms (limit < 500 ms)",
            elapsed.as_millis()
        );
        eprintln!(
            "[bench] 1,000 hosts x 200 packages (200,000 checks) completed in {:.2} ms",
            elapsed.as_secs_f64() * 1000.0
        );
        Ok(())
    }

    #[test]
    fn backport_fixed_dominates_generic_known_affected_rows() {
        let mk = |cve: &str, cpe: &str, verdict: Verdict, fixed: &str, rhsa: &str| CveCheckResult {
            cve_id: cve.to_string(),
            pkg_name: "glibc".to_string(),
            installed_nevra: "glibc-0:2.34-60.el9_2.7.x86_64".to_string(),
            module_stream: String::new(),
            severity: "Important".to_string(),
            cvss_v3_score: Some(7.8),
            cpe: cpe.to_string(),
            fixed_nevra: fixed.to_string(),
            rhsa_id: rhsa.to_string(),
            verdict,
        };
        let checks = vec![
            // Tier 1 (exact 9.2 EUS Fixed): CVE-2023-4911 already backported in 9.2 -> NOT vulnerable!
            mk(
                "CVE-2023-4911",
                "cpe:/o:redhat:enterprise_linux:9",
                Verdict::Vulnerable,
                "",
                "",
            ),
            mk(
                "CVE-2023-4911",
                "cpe:/o:redhat:rhel_eus:9.2::baseos",
                Verdict::Fixed,
                "glibc-0:2.34-60.el9_2.7",
                "RHSA-2023:5453",
            ),
            // Tier 1 (exact 9.2 EUS Vulnerable): CVE-2024-2961 has 9.0 Fixed (older branch!), 9.2 Vulnerable, 9.4 Vulnerable
            mk(
                "CVE-2024-2961",
                "cpe:/o:redhat:enterprise_linux:9",
                Verdict::Vulnerable,
                "",
                "",
            ),
            mk(
                "CVE-2024-2961",
                "cpe:/o:redhat:rhel_eus:9.0::baseos",
                Verdict::Fixed,
                "glibc-0:2.34-28.el9_0.6",
                "RHSA-2024:3423",
            ),
            mk(
                "CVE-2024-2961",
                "cpe:/o:redhat:rhel_eus:9.2::baseos",
                Verdict::Vulnerable,
                "glibc-0:2.34-60.el9_2.14",
                "RHSA-2024:3411",
            ),
            mk(
                "CVE-2024-2961",
                "cpe:/o:redhat:rhel_eus:9.4::baseos",
                Verdict::Vulnerable,
                "glibc-0:2.34-100.el9_4.2",
                "RHSA-2024:3339",
            ),
            // Tier 4 (only 9.0 EUS Fixed, never affected in 9.2+): CVE-2022-32207 -> Fixed!
            mk(
                "CVE-2022-32207",
                "cpe:/o:redhat:enterprise_linux:9",
                Verdict::Vulnerable,
                "",
                "",
            ),
            mk(
                "CVE-2022-32207",
                "cpe:/o:redhat:rhel_eus:9.0::baseos",
                Verdict::Fixed,
                "curl-minimal-0:7.76.1-14.el9_0.5",
                "RHSA-2022:6157",
            ),
            // Tier 5 (genuine Track B): no concrete fix anywhere
            mk(
                "CVE-2026-99999",
                "cpe:/o:redhat:enterprise_linux:9",
                Verdict::Vulnerable,
                "",
                "",
            ),
        ];

        let kept = reconcile_backport_checks(&checks, ":enterprise_linux:9", Some(2));
        assert!(
            !kept.iter().any(|c| c.cve_id == "CVE-2023-4911"),
            "already backport-fixed CVE-2023-4911 must not produce false positive"
        );
        assert!(
            !kept.iter().any(|c| c.cve_id == "CVE-2022-32207"),
            "pre-9.2 fixed CVE-2022-32207 must not produce false positive"
        );
        let cve2961: Vec<_> = kept
            .iter()
            .filter(|c| c.cve_id == "CVE-2024-2961")
            .collect();
        assert_eq!(cve2961.len(), 1);
        assert_eq!(cve2961[0].rhsa_id, "RHSA-2024:3411");
        assert_eq!(cve2961[0].fixed_nevra, "glibc-0:2.34-60.el9_2.14");
        assert!(kept
            .iter()
            .any(|c| c.cve_id == "CVE-2026-99999" && c.fixed_nevra.is_empty()));
    }
}
