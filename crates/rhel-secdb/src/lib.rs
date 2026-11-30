use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use rhel_core::json;
use rhel_core::model::{Finding, HostScan, InstalledPackage, ScanSummary, SecDB};
use rhel_core::rpmver::compare_evr;

pub struct Matcher {
    pub db: SecDB,
}

impl Matcher {
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("read sec-db {}: {}", path.as_ref().display(), e))?;
        let val = json::parse(&raw).map_err(|e| format!("parse sec-db json: {}", e))?;
        let db = SecDB::from_json(&val)?;
        Ok(Self { db })
    }

    pub fn analyze(&self, scan: &HostScan) -> ScanSummary {
        let os_major = scan.os_version.trim().split('.').next().unwrap_or("");
        let mut installed: HashMap<&str, &InstalledPackage> = HashMap::new();
        for p in &scan.packages {
            installed.insert(p.name.as_str(), p);
        }

        let mut findings = Vec::new();
        let mut vuln_pkgs = HashSet::new();
        let (mut crit, mut imp, mut mod_c, mut kev_c) = (0usize, 0usize, 0usize, 0usize);

        for adv in &self.db.advisories {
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

        findings.sort_by(|a, b| {
            b.has_kev
                .cmp(&a.has_kev)
                .then_with(|| b.risk_score.partial_cmp(&a.risk_score).unwrap_or(Ordering::Equal))
                .then_with(|| b.max_cvss.partial_cmp(&a.max_cvss).unwrap_or(Ordering::Equal))
                .then_with(|| a.package_name.cmp(&b.package_name))
        });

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
            total_findings: findings.len(),
            critical_count: crit,
            important_count: imp,
            moderate_count: mod_c,
            kev_count: kev_c,
            findings,
        }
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
