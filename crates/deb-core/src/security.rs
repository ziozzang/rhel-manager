//! Draft data shapes for the Debian Security Tracker and DSA advisory joins.
//! Keys follow the feed: source package → CVE → Debian release codename.
use serde::Deserialize;
use std::collections::BTreeMap;

pub type Tracker = BTreeMap<String, BTreeMap<String, TrackerIssue>>;

#[derive(Debug, Deserialize)]
pub struct TrackerIssue {
    pub description: Option<String>,
    pub scope: Option<String>,
    #[serde(rename = "debianbug")]
    pub debian_bug: Option<u64>,
    pub releases: BTreeMap<String, TrackerRelease>,
}

#[derive(Debug, Deserialize)]
pub struct TrackerRelease {
    pub status: String,
    pub urgency: Option<String>,
    /// Preserve absent, literal "0" and actual source versions separately.
    pub fixed_version: Option<String>,
    pub repositories: BTreeMap<String, String>,
    #[serde(rename = "nodsa")]
    pub no_dsa: Option<String>,
    #[serde(rename = "nodsa_reason")]
    pub no_dsa_reason: Option<String>,
}

/// One row per advisory/source/release, so a DSA can cover multiple suites,
/// packages and CVEs. The same CVE can occur in several DSA revisions.
#[derive(Debug)]
pub struct AdvisoryMapping {
    pub dsa: String,
    pub source_package: String,
    pub codename: String,
    pub cves: Vec<String>,
    pub fixed_source_version: Option<String>,
}
