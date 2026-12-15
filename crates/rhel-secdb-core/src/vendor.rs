//! Red Hat CSAF assessments scoped to one installed RPM, CPE and module stream.
use crate::query::{legacy_rows, Verdict};
use crate::rpmver::{binary_rpm, label_compare, Nevra};
use anyhow::{anyhow, ensure, Result};
use rusqlite::{params, Connection};
use serde::Serialize;
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
pub enum Status {
    #[serde(alias = "fixed")]
    Fixed,
    #[serde(alias = "known_affected")]
    KnownAffected,
    #[serde(alias = "known_not_affected")]
    NotAffected,
    #[serde(alias = "under_investigation")]
    UnderInvestigation,
}

impl Status {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::KnownAffected => "known_affected",
            Self::NotAffected => "known_not_affected",
            Self::UnderInvestigation => "under_investigation",
        }
    }
    fn from_db(value: &str) -> Result<Self> {
        [
            Self::Fixed,
            Self::KnownAffected,
            Self::NotAffected,
            Self::UnderInvestigation,
        ]
        .into_iter()
        .find(|s| s.as_str() == value)
        .ok_or_else(|| anyhow!("unknown CSAF product status"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
pub struct Product {
    pub package: String,
    pub cpe: String,
    pub module_stream: String,
    /// None means that the publisher statement applies to all architectures.
    pub arch: Option<String>,
    pub status: Status,
    /// Publisher remediation, including wont_fix and none_available, verbatim.
    pub action: Option<String>,
    pub fixed_nevra: Option<String>,
    pub erratum: Option<String>,
}

impl Product {
    pub(crate) fn checked_fix(&self) -> Result<Option<Nevra>> {
        ensure!(
            !self.package.is_empty() && !self.cpe.is_empty(),
            "missing CSAF product identity"
        );
        ensure!(self.arch.as_deref() != Some(""), "empty architecture");
        let Some(raw) = self.fixed_nevra.as_deref() else {
            return Ok(None);
        };
        ensure!(
            self.status == Status::Fixed,
            "unexpected fixed RPM on a non-fixed product"
        );
        let fix = binary_rpm(raw).ok_or_else(|| anyhow!("invalid fixed binary NEVRA"))?;
        ensure!(
            fix.name == self.package && Some(&fix.arch) == self.arch.as_ref(),
            "fixed RPM does not match the product name and architecture"
        );
        Ok(Some(fix))
    }
}

#[derive(Debug)]
pub struct VendorEvidence {
    pub advisory: String,
    pub product: Product,
}

#[derive(Debug)]
pub struct Assessment {
    pub verdict: Verdict,
    /// Only an applicable, newer vendor binary can become a Track A candidate.
    pub available_fix: Option<String>,
    /// Vendor version used to determine Fixed or Vulnerable.
    pub compared_fix: Option<String>,
    pub evidence: Vec<VendorEvidence>,
}

fn evr(a: &Nevra, b: &Nevra) -> Ordering {
    label_compare(
        (&a.epoch, &a.version, &a.release),
        (&b.epoch, &b.version, &b.release),
    )
}

// Multiple Red Hat errata may describe parallel minor-release streams.
fn minor_branch(release: &str) -> Option<&str> {
    release.split('.').find(|part| {
        part.strip_prefix("el")
            .and_then(|tag| tag.split_once('_'))
            .is_some_and(|(major, minor)| {
                [major, minor]
                    .iter()
                    .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            })
    })
}

pub(crate) fn fix_priority(installed: &Nevra, a: &Nevra, b: &Nevra) -> Ordering {
    let branch = minor_branch(&installed.release);
    let applies = |fix: &Nevra| branch.is_some() && minor_branch(&fix.release) == branch;
    applies(a).cmp(&applies(b)).then_with(|| evr(a, b))
}

pub(crate) fn has_csaf_revision(conn: &Connection, vulnerability: &str) -> Result<bool> {
    Ok(crate::db::has_source_schema(conn)?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM observed_revision WHERE source='CSAF' AND vulnerability=?1)",
            [vulnerability],
            |row| row.get::<_, bool>(0),
        )?)
}

/// cpe and module_stream are exact installed-product coordinates. An empty stream
/// selects non-modular packages. Superseded and withdrawn assertions never vote.
pub fn assess(
    conn: &Connection,
    installed: &str,
    vulnerability: &str,
    cpe: &str,
    module_stream: &str,
) -> Result<Assessment> {
    let key = crate::evidence::vulnerability_key(vulnerability);
    let vulnerability = key.as_ref();
    let rpm = binary_rpm(installed).ok_or_else(|| anyhow!("invalid installed binary NEVRA"))?;
    ensure!(
        !vulnerability.is_empty() && !cpe.is_empty(),
        "missing vendor scope"
    );
    // Legacy archives can be opened read-only. A revision for this CVE (even a
    // withdrawal or omission of this product) supersedes the legacy VEX rows.
    if !has_csaf_revision(conn, vulnerability)? {
        let mut answer = Assessment {
            verdict: Verdict::Unknown,
            available_fix: None,
            compared_fix: None,
            evidence: Vec::new(),
        };
        for row in legacy_rows(
            conn,
            &rpm,
            Some(vulnerability),
            Some(cpe),
            Some(module_stream),
        )? {
            if row.module_stream != module_stream {
                continue;
            }
            let status = match (&row.verdict, row.fixed_nevra.is_empty()) {
                (Verdict::Fixed, _) | (Verdict::Vulnerable, false) => Status::Fixed,
                (Verdict::Vulnerable, true) => Status::KnownAffected,
                (Verdict::UnderInvestigation, _) => Status::UnderInvestigation,
                (Verdict::NotAffected, _) => Status::NotAffected,
                (Verdict::Unknown, _) => continue,
            };
            let fixed = (!row.fixed_nevra.is_empty()).then_some(row.fixed_nevra);
            if row.verdict == Verdict::Vulnerable {
                answer.available_fix = fixed.clone();
            }
            answer.compared_fix = fixed.clone();
            answer.verdict = row.verdict;
            answer.evidence.push(VendorEvidence {
                advisory: row.cve_id,
                product: Product {
                    package: row.pkg_name,
                    cpe: row.cpe,
                    module_stream: row.module_stream,
                    arch: fixed.as_ref().map(|_| rpm.arch.clone()),
                    status,
                    action: None,
                    fixed_nevra: fixed,
                    erratum: (!row.rhsa_id.is_empty()).then_some(row.rhsa_id),
                },
            });
        }
        return Ok(answer);
    }
    assess_current(conn, &rpm, vulnerability, cpe, module_stream)
}

pub(crate) fn assess_current(
    conn: &Connection,
    rpm: &Nevra,
    vulnerability: &str,
    cpe: &str,
    module_stream: &str,
) -> Result<Assessment> {
    let scope = load_scope(conn, rpm, vulnerability, cpe, module_stream)?;
    let (verdict, available_fix, compared_fix) = scope.evaluate(rpm)?;
    Ok(Assessment {
        verdict,
        available_fix,
        compared_fix,
        evidence: scope.evidence,
    })
}

pub(crate) struct Scope {
    conflicting: bool,
    evidence: Vec<VendorEvidence>,
}

pub(crate) fn load_scope(
    conn: &Connection,
    rpm: &Nevra,
    vulnerability: &str,
    cpe: &str,
    module_stream: &str,
) -> Result<Scope> {
    let mut stmt = conn.prepare_cached(
        "SELECT r.advisory,p.arch,p.status,p.action,p.fixed_nevra,p.erratum,c.id IS NULL
        FROM latest_revision r JOIN csaf_product p ON p.revision=r.id
        LEFT JOIN current_revision c ON c.id=r.id
        WHERE r.source='CSAF' AND r.withdrawn=0 AND r.vulnerability=?1 AND p.package=?2 AND p.cpe=?3
        AND p.module_stream=?4 AND (p.arch IS NULL OR p.arch=?5)
        ORDER BY r.advisory,p.arch,p.status,p.action,p.fixed_nevra,p.erratum",
    )?;
    let mut rows = stmt.query(params![
        vulnerability,
        rpm.name,
        cpe,
        module_stream,
        rpm.arch
    ])?;
    let mut evidence = Vec::new();
    let mut conflicting_revision = false;
    while let Some(row) = rows.next()? {
        if row.get::<_, bool>(6)? {
            conflicting_revision = true;
            continue;
        }
        let product = Product {
            package: rpm.name.clone(),
            cpe: cpe.to_string(),
            module_stream: module_stream.to_string(),
            arch: row.get(1)?,
            status: Status::from_db(&row.get::<_, String>(2)?)?,
            action: row.get(3)?,
            fixed_nevra: row.get(4)?,
            erratum: row.get(5)?,
        };
        evidence.push(VendorEvidence {
            advisory: row.get(0)?,
            product,
        });
    }
    Ok(Scope {
        conflicting: conflicting_revision,
        evidence,
    })
}

impl Scope {
    pub(crate) fn evaluate(
        &self,
        rpm: &Nevra,
    ) -> Result<(Verdict, Option<String>, Option<String>)> {
        let evidence = &self.evidence;
        let mut threshold: Option<(Nevra, usize)> = None;
        let mut incomplete_fix = false;
        let (mut unaffected, mut investigating, mut affected, mut no_patch) =
            (false, false, false, false);
        for (idx, item) in evidence.iter().enumerate() {
            let product = &item.product;
            let checked_fix = product.checked_fix()?;
            no_patch |= matches!(
                product.action.as_deref(),
                Some("wont_fix" | "none_available" | "no_fix_planned" | "out_of_support_scope")
            );
            match product.status {
                Status::Fixed => {
                    if let Some(fix) = checked_fix {
                        if threshold.as_ref().is_none_or(|(prior, _)| {
                            fix_priority(rpm, &fix, prior) == Ordering::Greater
                        }) {
                            threshold = Some((fix, idx));
                        }
                    } else {
                        incomplete_fix = true;
                    }
                }
                Status::KnownAffected => affected = true,
                Status::NotAffected => unaffected = true,
                Status::UnderInvestigation => investigating = true,
            }
        }
        let mut available_fix = None;
        let mut compared_fix = None;
        let verdict = match (
            unaffected,
            investigating,
            affected || threshold.is_some() || incomplete_fix,
        ) {
            _ if self.conflicting => Verdict::Unknown,
            (true, false, false) => Verdict::NotAffected,
            (false, true, false) => Verdict::UnderInvestigation,
            (false, false, true) => match threshold {
                Some((fix, idx)) if evr(rpm, &fix) != Ordering::Less => {
                    compared_fix = evidence[idx].product.fixed_nevra.clone();
                    Verdict::Fixed
                }
                Some((fix, idx)) => {
                    available_fix = (!no_patch).then(|| fix.canonical());
                    compared_fix = evidence[idx].product.fixed_nevra.clone();
                    Verdict::Vulnerable
                }
                None if affected => Verdict::Vulnerable,
                None => Verdict::Unknown,
            },
            _ => Verdict::Unknown,
        };
        Ok((verdict, available_fix, compared_fix))
    }
}
