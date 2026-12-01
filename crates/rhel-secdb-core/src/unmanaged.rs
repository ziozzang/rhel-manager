//! Track B works on one unmanaged package coordinate. Its result cannot carry an RPM fix.
use anyhow::{ensure, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{cmp::Ordering, collections::BTreeMap, str::FromStr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
pub enum Ecosystem {
    #[serde(alias = "npm")]
    Npm,
    #[serde(alias = "crates.io")]
    Cargo,
    Go,
    #[serde(alias = "PyPI")]
    Pypi,
    Maven,
}

impl Ecosystem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Cargo => "crates.io",
            Self::Go => "Go",
            Self::Pypi => "PyPI",
            Self::Maven => "Maven",
        }
    }

    pub(crate) fn package_key(self, name: &str) -> Result<String> {
        ensure!(
            !name.is_empty() && name.len() <= 512 && !name.chars().any(char::is_whitespace),
            "invalid package name"
        );
        if self == Self::Pypi {
            let bytes = name.as_bytes();
            ensure!(
                bytes[0].is_ascii_alphanumeric()
                    && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b)),
                "invalid PyPI package name"
            );
        }
        Ok(match self {
            Self::Pypi => name
                .split(['-', '_', '.'])
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .collect::<Vec<_>>()
                .join("-"),
            Self::Cargo => name.to_ascii_lowercase().replace('_', "-"),
            _ => name.to_owned(),
        })
    }

    fn compare(self, a: &str, b: &str) -> Result<Ordering> {
        validate_version(a)?;
        validate_version(b)?;
        Ok(match self {
            Self::Pypi => pep440_rs::Version::from_str(a)?.cmp(&pep440_rs::Version::from_str(b)?),
            Self::Maven => crate::maven::Version::parse(a)?.cmp(&crate::maven::Version::parse(b)?),
            Self::Cargo | Self::Go | Self::Npm => self.semver(a)?.cmp_precedence(&self.semver(b)?),
        })
    }

    /// Explicit release lists can contain opaque tags. Keep those literal.
    /// For SemVer identities, ignore a Go/npm v prefix but retain build metadata.
    fn same_release(self, a: &str, b: &str) -> bool {
        if a == b {
            return true;
        }
        match self {
            Self::Npm | Self::Go | Self::Cargo => {
                matches!((self.semver(a),self.semver(b)),(Ok(x),Ok(y)) if x==y)
            }
            Self::Pypi | Self::Maven => matches!(self.compare(a, b), Ok(Ordering::Equal)),
        }
    }

    fn semver(self, raw: &str) -> Result<semver::Version> {
        let v = if matches!(self, Self::Go | Self::Npm) {
            raw.strip_prefix('v').unwrap_or(raw)
        } else {
            raw
        };
        if self == Self::Go {
            return go_version(v);
        }
        Ok(semver::Version::parse(v)?)
    }
}

/// Go module shorthand and the Go toolchain's beta/rc version spellings.
pub fn go_version(raw: &str) -> Result<semver::Version> {
    validate_version(raw)?;
    let v = raw
        .strip_prefix('v')
        .or_else(|| raw.strip_prefix("go"))
        .unwrap_or(raw);
    let (core, suffix) = v
        .strip_suffix("+incompatible")
        .map_or((v, ""), |s| (s, "+incompatible"));
    for tag in ["beta", "rc"] {
        if let Some((base, n)) = core.split_once(tag) {
            if base.matches('.').count() == 1
                && !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
            {
                return Ok(semver::Version::parse(&format!(
                    "{base}.0-{tag}.{n}{suffix}"
                ))?);
            }
        }
    }
    let mut full = core.to_owned();
    if core.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        for _ in core.matches('.').count()..2 {
            full.push_str(".0");
        }
    }
    Ok(semver::Version::parse(&format!("{full}{suffix}"))?)
}

fn validate_version(v: &str) -> Result<()> {
    ensure!(
        !v.is_empty() && v.len() <= 512 && v.bytes().all(|b| b.is_ascii_graphic()),
        "invalid or oversized package version"
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Endpoint {
    pub version: String,
    pub inclusive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Constraint {
    Exact(String),
    /// Absent endpoints are open toward infinity. Supply an explicit interval
    /// for a publisher all-version range; an empty list makes no assertion.
    Interval {
        lower: Option<Endpoint>,
        upper: Option<Endpoint>,
    },
    /// Original repository and event data. Version strings cannot establish git ancestry.
    Git {
        repo: String,
        events: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
pub struct ArtifactRange {
    pub ecosystem: Ecosystem,
    pub package: String,
    pub constraint: Constraint,
}

impl ArtifactRange {
    pub(crate) fn validate(&self) -> Result<()> {
        self.ecosystem.package_key(&self.package)?;
        match &self.constraint {
            Constraint::Exact(s) => validate_version(s)?,
            Constraint::Interval { lower, upper } => {
                for bound in [lower, upper].into_iter().flatten() {
                    self.ecosystem.compare(&bound.version, &bound.version)?;
                }
                if let (Some(l), Some(u)) = (lower, upper) {
                    let ord = self.ecosystem.compare(&l.version, &u.version)?;
                    ensure!(
                        ord == Ordering::Less
                            || (ord == Ordering::Equal && l.inclusive && u.inclusive),
                        "empty or reversed version interval"
                    );
                }
            }
            Constraint::Git { repo, events } => ensure!(
                !repo.is_empty() && !events.is_empty(),
                "missing git range evidence"
            ),
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    /// An opaque release cannot be ordered against a version endpoint.
    NeedsVersionOrder,
    NeedsCommitGraph,
    Affected,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Advisory {
    pub source: String,
    pub advisory: String,
    pub vulnerability: String,
}

/// Each matching advisory appears once even if several intervals apply. A GIT
/// range can be resolved only by a caller with a verified commit graph.
pub fn assess(
    conn: &Connection,
    ecosystem: Ecosystem,
    package: &str,
    version: &str,
) -> Result<BTreeMap<Advisory, Match>> {
    validate_version(version)?;
    if !crate::db::has_source_schema(conn)? {
        return Ok(BTreeMap::new());
    }
    let package_column = if ecosystem == Ecosystem::Cargo {
        "replace(a.package,'_','-')"
    } else {
        "a.package"
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT r.source,r.advisory,r.vulnerability,a.constraint_json FROM current_revision r
        JOIN artifact_range a ON a.revision=r.id WHERE r.source IN ('OSV','GHSA','GoVulnDB','RustSec') AND r.withdrawn=0
        AND a.ecosystem=?1 AND {package_column}=?2"
    ))?;
    let mut rows = stmt.query(params![ecosystem.as_str(), ecosystem.package_key(package)?])?;
    let mut result = BTreeMap::new();
    let ordered = ecosystem.compare(version, version).is_ok();
    while let Some(r) = rows.next()? {
        let constraint: Constraint = serde_json::from_str(&r.get::<_, String>(3)?)?;
        let matched = match constraint {
            Constraint::Git { .. } => Match::NeedsCommitGraph,
            Constraint::Exact(s) if !ecosystem.same_release(&s, version) => continue,
            Constraint::Interval {
                lower: None,
                upper: None,
            } => Match::Affected,
            Constraint::Interval { .. } if !ordered => Match::NeedsVersionOrder,
            Constraint::Interval { lower, upper } => {
                let mut inside = true;
                for (bound, outside) in [(lower, Ordering::Less), (upper, Ordering::Greater)] {
                    if let Some(b) = bound {
                        let cmp = ecosystem.compare(version, &b.version)?;
                        inside &= cmp != outside && (b.inclusive || cmp != Ordering::Equal);
                    }
                }
                if !inside {
                    continue;
                }
                Match::Affected
            }
            Constraint::Exact(_) => Match::Affected,
        };
        let key = Advisory {
            source: r.get(0)?,
            advisory: r.get(1)?,
            vulnerability: r.get(2)?,
        };
        result
            .entry(key)
            .and_modify(|m: &mut Match| *m = (*m).max(matched))
            .or_insert(matched);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn matches_recorded_native_version_results() {
        let rows = include_str!("../tests/data/ecosystem.tsv");
        assert_eq!(rows.lines().count(), 18);
        for row in rows.lines() {
            let parts: Vec<_> = row.split('\t').collect();
            let ecosystem = match parts[0] {
                "npm" => Ecosystem::Npm,
                "Go" => Ecosystem::Go,
                "Cargo" => Ecosystem::Cargo,
                "PyPI" => Ecosystem::Pypi,
                "Maven" => Ecosystem::Maven,
                _ => panic!("unknown ecosystem"),
            };
            assert_eq!(
                ecosystem.compare(parts[1], parts[2]).unwrap(),
                parts[3].parse::<i32>().unwrap().cmp(&0),
                "{row}"
            );
        }
    }

    proptest! {
        #[test]
        fn maven_comparison_is_symmetric(a in "[!-~]{1,512}", b in "[!-~]{1,512}") {
            prop_assert_eq!(Ecosystem::Maven.compare(&a,&b).ok(), Ecosystem::Maven.compare(&b,&a).ok().map(Ordering::reverse));
        }
    }
    proptest! {
        #[test]
        fn pypi_comparison_handles_printable_input(a in "[!-~]{1,512}", b in "[!-~]{1,512}") {
            let order = Ecosystem::Pypi.compare(&a, &b).ok();
            prop_assert_eq!(order, Ecosystem::Pypi.compare(&b, &a).ok().map(Ordering::reverse));
        }
    }
    #[test]
    fn maven_numeric_and_separator_limits() {
        let digits = "9".repeat(512);
        assert_eq!(
            Ecosystem::Maven.compare(&digits, &digits).unwrap(),
            Ordering::Equal
        );
        assert!(Ecosystem::Maven.compare(&(digits + "1"), "1").is_err());
        for invalid in ["-".repeat(512), "9-".repeat(256)] {
            assert!(Ecosystem::Maven.compare(&invalid, &invalid).is_err());
        }
    }
}
