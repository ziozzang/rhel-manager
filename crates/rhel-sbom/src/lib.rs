//! Encode one inventory per host or container image. All input, including time
//! and the unique document generation ID, is supplied by the caller.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod document;
mod identity;
mod relations;

use chrono::{DateTime, Utc};
use clap::{Args, ValueEnum};
use rhel_core::model::InstalledPackage;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Format {
    #[default]
    SpdxJson,
    CyclonedxJson,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum PurlStyle {
    #[default]
    Syft,
    Redhat,
    Both,
}

#[derive(Clone, Copy, Debug, Default, Args)]
pub struct Options {
    /// Select RPM package URL conventions. Without a known repository, retain the Syft URL.
    #[arg(long, value_enum, default_value_t = PurlStyle::Syft)]
    pub purl_style: PurlStyle,
    /// Omit package runtime observations from exported documents.
    #[arg(long)]
    pub no_runtime: bool,
}

#[derive(Clone, Debug, Ord, PartialOrd, Eq, PartialEq)]
pub enum Target {
    Host(String),
    ImageDigest(String),
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Runtime {
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub pids: BTreeSet<u32>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub listeners: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub deleted_libraries: BTreeSet<String>,
    /// None means the collector could not determine whether the package is running.
    pub running: Option<bool>,
}

/// Additional RPM header tags and observations absent from the v1 core model.
#[derive(Clone, Debug)]
pub struct Rpm {
    pub package: InstalledPackage,
    pub has_explicit_epoch: bool,
    pub source_rpm: Option<String>,
    pub repo_id: Option<String>,
    /// Distribution qualifier published for this repository by the vendor, if known.
    pub repo_distro: Option<String>,
    pub vendor: Option<String>,
    pub license: Option<String>,
    pub cpes: BTreeSet<String>,
    pub runtime: Option<Runtime>,
}

impl Rpm {
    pub fn new(package: InstalledPackage, has_explicit_epoch: bool) -> Self {
        Self {
            package,
            has_explicit_epoch,
            source_rpm: None,
            repo_id: None,
            repo_distro: None,
            vendor: None,
            license: None,
            cpes: BTreeSet::new(),
            runtime: None,
        }
    }
}

/// Components discovered inside a file (for example, a JAR inside a WAR).
#[derive(Clone, Debug)]
pub struct Artifact {
    pub purl: String,
    pub children: Vec<Artifact>,
}

#[derive(Clone, Debug)]
pub struct Inventory {
    pub target: Target,
    /// ID and VERSION_ID from the target's os-release.
    pub distro: String,
    pub distro_version: String,
    pub rpmdb_path: String,
    pub packages: Vec<Rpm>,
    pub artifacts: Vec<Artifact>,
    /// Missing or partial areas mapped to the collection failure reason.
    pub coverage_gaps: BTreeMap<String, String>,
    pub captured_at: DateTime<Utc>,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid {field} for {item}: {reason}")]
    Invalid {
        field: &'static str,
        item: String,
        reason: &'static str,
    },
    #[error("invalid package URL for {item}: {source}")]
    Purl {
        item: String,
        source: packageurl::Error,
    },
    #[error("conflicting inventories for target {0:?}")]
    ConflictingTarget(Target),
    #[error("could not serialize SBOM: {0}")]
    Json(#[from] serde_json::Error),
}

/// Supply a fresh UUID for each generation. Annotations use the observation
/// timestamp, so refreshing the document timestamp does not change package data.
pub fn encode(
    inventory: &Inventory,
    format: Format,
    options: Options,
    generated_at: DateTime<Utc>,
    generation_id: Uuid,
) -> Result<Vec<u8>, Error> {
    document::encode(inventory, format, options, generated_at, generation_id)
}

/// SBOM-11. Multiple sightings of an identical image produce one document.
/// Conflicting observations must be reconciled by the collector.
pub fn encode_split(
    inventories: &[Inventory],
    format: Format,
    options: Options,
    generated_at: DateTime<Utc>,
    generation_id: Uuid,
) -> Result<BTreeMap<Target, Vec<u8>>, Error> {
    let mut documents = BTreeMap::new();
    for inventory in inventories {
        let bytes = encode(inventory, format, options, generated_at, generation_id)?;
        if documents
            .get(&inventory.target)
            .is_some_and(|previous| previous != &bytes)
        {
            return Err(Error::ConflictingTarget(inventory.target.clone()));
        }
        documents.insert(inventory.target.clone(), bytes);
    }
    Ok(documents)
}
