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
pub mod syft;

pub use syft::{
    encode_syft_spdx, sha1_hex, Ecosystem, EvidenceFile, ExtraPackage, SyftOptions, BONGSU_TOOL,
};

pub fn rpm_syft_purl(inv: &Inventory, rpm: &Rpm) -> Result<String, Error> {
    identity::coordinates(inv, rpm, PurlStyle::Syft).map(|c| c.syft)
}

use clap::{Args, ValueEnum};
use jiff::Timestamp;
use rhel_core::model::InstalledPackage;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Format {
    #[default]
    SpdxJson,
    SyftSpdxJson,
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
    pub captured_at: Timestamp,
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
    generated_at: Timestamp,
    generation_id: Uuid,
) -> Result<Vec<u8>, Error> {
    match format {
        Format::SyftSpdxJson => syft::encode_syft_spdx(
            inventory,
            &[],
            &[],
            options,
            &syft::SyftOptions::default(),
            generated_at,
            generation_id,
        ),
        _ => document::encode(inventory, format, options, generated_at, generation_id),
    }
}

/// SBOM-11. Group observations of a host or image before export. Runtime
/// observations and coverage gaps may vary across containers using one image.
/// Reject contradictory package inventories instead of arbitrarily choosing a
/// container's writable filesystem as the image.
pub fn encode_split(
    inventories: &[Inventory],
    format: Format,
    options: Options,
    generated_at: Timestamp,
    generation_id: Uuid,
) -> Result<BTreeMap<Target, Vec<u8>>, Error> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for inventory in inventories {
        groups
            .entry(inventory.target.clone())
            .or_default()
            .push(inventory);
    }
    let mut documents = BTreeMap::new();
    for (target, group) in groups {
        let Some((&first, rest)) = group.split_first() else {
            continue;
        };
        let combined;
        let inventory = if rest.is_empty() {
            first
        } else {
            combined = combine_observations(first, rest, generated_at, generation_id)?;
            &combined
        };
        documents.insert(
            target,
            encode(inventory, format, options, generated_at, generation_id)?,
        );
    }
    Ok(documents)
}

fn combine_observations(
    first: &Inventory,
    rest: &[&Inventory],
    generated_at: Timestamp,
    id: Uuid,
) -> Result<Inventory, Error> {
    let mut combined = first.clone();
    let mut gaps: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    let mut observed = BTreeMap::<String, Runtime>::new();
    let mut reference = None;
    for inv in std::iter::once(first).chain(rest.iter().copied()) {
        combined.captured_at = combined.captured_at.max(inv.captured_at);
        for (area, reason) in &inv.coverage_gaps {
            gaps.entry(area.clone())
                .or_default()
                .insert(reason.as_str());
        }
        let mut snapshot = inv.clone();
        snapshot.coverage_gaps.clear();
        // Compare the canonical static manifest, independent of discovery order,
        // requested format, capture time and runtime privacy settings.
        let bytes = encode(
            &snapshot,
            Format::SpdxJson,
            Options {
                purl_style: PurlStyle::Both,
                no_runtime: true,
            },
            generated_at,
            id,
        )?;
        if let Some(previous) = &reference {
            if previous != &bytes {
                return Err(Error::ConflictingTarget(inv.target.clone()));
            }
        } else {
            reference = Some(bytes);
        }
        for rpm in &inv.packages {
            if let Some(runtime) = &rpm.runtime {
                let key = identity::coordinates(inv, rpm, PurlStyle::Syft)?.syft;
                observed
                    .entry(key)
                    .and_modify(|total| {
                        total.pids.extend(&runtime.pids);
                        total.listeners.extend(runtime.listeners.iter().cloned());
                        total
                            .deleted_libraries
                            .extend(runtime.deleted_libraries.iter().cloned());
                        total.running = match (total.running, runtime.running) {
                            (Some(true), _) | (_, Some(true)) => Some(true),
                            (Some(false), Some(false)) => Some(false),
                            _ => None,
                        };
                    })
                    .or_insert_with(|| runtime.clone());
            }
        }
    }
    for rpm in &mut combined.packages {
        let key = identity::coordinates(first, rpm, PurlStyle::Syft)?.syft;
        rpm.runtime = observed.remove(&key);
    }
    combined.coverage_gaps = gaps
        .into_iter()
        .map(|(k, reasons)| (k, reasons.into_iter().collect::<Vec<_>>().join("; ")))
        .collect();
    Ok(combined)
}
