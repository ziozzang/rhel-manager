//! Ingest Red Hat `repository-to-cpe.json` bridge mapping into `repo_cpe`.
//! Defaults to mainstream major streams (e.g. `enterprise_linux:9`, `enterprise_linux:10`),
//! with an optional `include_eus` flag for minor-pinned EUS/AUS/E4S/TUS branches.

use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_REPO_CPE_URL: &str =
    "https://security.access.redhat.com/data/meta/v1/repository-to-cpe.json";

/// Check whether a CPE string matches any of the requested RHEL major versions.
/// When `include_eus` is false, only mainstream `enterprise_linux:{major}` CPEs match
/// (excluding minor-pinned `rhel_eus`, `rhel_aus`, `rhel_e4s`, `rhel_tus` and `.minor` suffixes).
pub fn is_rhel_cpe_for_versions(cpe: &str, versions: &[u8], include_eus: bool) -> bool {
    versions
        .iter()
        .any(|&v| is_rhel_major_cpe(cpe, v, include_eus))
}

/// Check whether a CPE string belongs to a specific RHEL major version (e.g. 8, 9, 10).
pub fn is_rhel_major_cpe(cpe: &str, major: u8, include_eus: bool) -> bool {
    let mainstream_prefixes = [
        format!("cpe:/o:redhat:enterprise_linux:{major}"),
        format!("cpe:/a:redhat:enterprise_linux:{major}"),
    ];
    for prefix in &mainstream_prefixes {
        if let Some(rest) = cpe.strip_prefix(prefix.as_str()) {
            // Mainstream CPEs have no `.minor` suffix (e.g. `...:9`, `...:9::baseos`, `...:9::appstream`)
            if rest.is_empty() || rest.starts_with(':') {
                return true;
            }
            // Minor-pinned enterprise_linux:9.2 style CPEs only included when include_eus is true
            if include_eus && rest.starts_with('.') {
                return true;
            }
        }
    }

    if include_eus {
        let eus_prefixes = [
            format!("cpe:/o:redhat:rhel_eus:{major}"),
            format!("cpe:/a:redhat:rhel_eus:{major}"),
            format!("cpe:/o:redhat:rhel_aus:{major}"),
            format!("cpe:/a:redhat:rhel_aus:{major}"),
            format!("cpe:/o:redhat:rhel_e4s:{major}"),
            format!("cpe:/a:redhat:rhel_e4s:{major}"),
            format!("cpe:/o:redhat:rhel_tus:{major}"),
            format!("cpe:/a:redhat:rhel_tus:{major}"),
        ];
        for prefix in &eus_prefixes {
            if let Some(rest) = cpe.strip_prefix(prefix.as_str()) {
                if rest.is_empty() || rest.starts_with(':') || rest.starts_with('.') {
                    return true;
                }
            }
        }
    }

    false
}

/// Convenience helper for mainstream RHEL 9 checks.
pub fn is_rhel9_cpe(cpe: &str) -> bool {
    is_rhel_major_cpe(cpe, 9, false)
}

#[derive(Debug, Deserialize)]
struct RepoCpePayload {
    data: HashMap<String, RepoEntry>,
}

#[derive(Debug, Deserialize)]
struct RepoEntry {
    #[serde(default)]
    cpes: Vec<String>,
}

/// Download or read local `repository-to-cpe.json` and insert into `repo_cpe`.
pub fn ingest_repo_cpe(
    conn: &mut Connection,
    source: &str,
    rhel_versions: &[u8],
    include_eus: bool,
) -> Result<usize> {
    let raw_bytes: Vec<u8> = if source.starts_with("http://") || source.starts_with("https://") {
        let client = reqwest::blocking::Client::builder()
            .user_agent("rhel-secdb/0.1")
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        client
            .get(source)
            .send()
            .with_context(|| format!("failed to fetch {source}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error fetching {source}"))?
            .bytes()?
            .to_vec()
    } else {
        fs::read(Path::new(source)).with_context(|| format!("failed to read {source}"))?
    };

    ingest_repo_cpe_bytes(conn, &raw_bytes, rhel_versions, include_eus)
}

pub fn ingest_repo_cpe_bytes(
    conn: &mut Connection,
    raw_bytes: &[u8],
    rhel_versions: &[u8],
    include_eus: bool,
) -> Result<usize> {
    let payload: RepoCpePayload =
        serde_json::from_slice(raw_bytes).context("failed to parse repository-to-cpe.json")?;

    let tx = conn.transaction()?;
    let mut inserted = 0usize;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO repo_cpe (repo_id, cpe) VALUES (?1, ?2)",
        )?;
        for (repo_id, entry) in &payload.data {
            for cpe in &entry.cpes {
                if !rhel_versions.is_empty()
                    && !is_rhel_cpe_for_versions(cpe, rhel_versions, include_eus)
                {
                    continue;
                }
                inserted += stmt.execute(params![repo_id, cpe])?;
            }
        }

        // Ensure canonical UBI public repo IDs bridge cleanly for every target RHEL version
        for &v in rhel_versions {
            let ubi_bridges = [
                (
                    format!("ubi-{v}-baseos-rpms"),
                    format!("cpe:/o:redhat:enterprise_linux:{v}::baseos"),
                ),
                (
                    format!("ubi-{v}-appstream-rpms"),
                    format!("cpe:/a:redhat:enterprise_linux:{v}::appstream"),
                ),
                (
                    format!("ubi-{v}-codeready-builder-rpms"),
                    format!("cpe:/a:redhat:enterprise_linux:{v}::crb"),
                ),
            ];
            for (repo_id, cpe) in ubi_bridges {
                inserted += stmt.execute(params![repo_id, cpe])?;
            }
        }
    }
    tx.commit()?;
    Ok(inserted)
}
