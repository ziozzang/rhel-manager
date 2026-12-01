//! Import the exact file authenticated by an independently provisioned bundle key.
use anyhow::{ensure, Context, Result};
use rhel_crypto::{decode_bundle, BundleHistory};
use rhel_secdb_core::{
    evidence::{self, Facts, Revision, Source},
    unmanaged::ArtifactRange,
    vendor::Product,
};
use rhel_trust_store::LocalPolicy;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, Write},
    path::Path,
};

#[derive(Deserialize)]
struct Header {
    schema_version: u8,
    schema: String,
    publisher: String,
    collected_us: i64,
    count: u64,
}
#[derive(Deserialize)]
struct Row {
    source: String,
    publisher: String,
    advisory: String,
    modified_us: i64,
    withdrawn: bool,
    raw: String,
    facts: Vec<Group>,
}
#[derive(Deserialize)]
struct Group {
    vulnerabilities: Vec<String>,
    products: Vec<Product>,
    ranges: Vec<ArtifactRange>,
    metrics: Vec<evidence::Metric>,
}
fn line(input: &mut impl BufRead, limit: u64) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    input.take(limit + 1).read_until(b'\n', &mut v)?;
    ensure!(v.len() as u64 <= limit, "oversized source line");
    Ok(v)
}
fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

pub fn revisions(
    conn: &mut Connection,
    input: &Path,
    wire: &[u8],
    trust: &LocalPolicy,
) -> Result<u64> {
    use Source::*;
    let bundle = decode_bundle(wire)?;
    let clock = now()?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let policy = trust.current(clock)?;
    // Authenticate before trusting the source namespace or opening a potentially large stream.
    let first = bundle.verify_bundle(&policy, clock, &BundleHistory::default())?;
    let source = [Csaf, Kev, Epss, Osv, Ghsa, GoVulnDb, RustSec, Nvd]
        .into_iter()
        .find(|s| first.manifest().snapshot_id == format!("source-revisions-{}", s.as_str()))
        .context("wrong manifest purpose or publisher")?;
    let stored: Option<String> = tx
        .query_row(
            "SELECT checkpoint FROM source_import_history WHERE source=?",
            [source.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    let previous: BundleHistory = stored
        .map(|s| serde_json::from_str(&s))
        .transpose()?
        .unwrap_or_default();
    let mut verified = bundle.verify_bundle(&policy, clock, &previous)?;
    ensure!(
        verified.manifest().blobs.len() == 1,
        "expected one revisions file"
    );
    let (&digest, &size) = verified
        .manifest()
        .blobs
        .first_key_value()
        .context("missing revisions")?;
    // Parse the same private copy that was hashed, even if the input changes or is replaced.
    let mut copy = tempfile::tempfile()?;
    let mut file = File::open(input)?;
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular revisions file"
    );
    ensure!(
        std::io::copy(&mut Read::by_ref(&mut file).take(size + 1), &mut copy)? == size,
        "incorrect revisions length"
    );
    copy.flush()?;
    copy.rewind()?;
    verified.verify_blob(digest, &mut copy)?;
    copy.rewind()?;
    let mut reader = BufReader::new(copy);
    let h: Header = serde_json::from_slice(&line(&mut reader, 4 << 20)?)?;
    ensure!(
        h.schema_version == 1
            && h.schema == "rhel-manager/source-revisions/v1"
            && h.publisher == source.as_str()
            && h.count <= 1_000_000,
        "invalid source header"
    );
    ensure!(
        h.collected_us >= 0 && h.collected_us / 1_000_000 <= i64::try_from(clock)?,
        "future receipt"
    );
    for _ in 0..h.count {
        let r: Row = serde_json::from_slice(&line(&mut reader, 64 << 20)?)?;
        ensure!(
            r.source == h.publisher
                && r.publisher == h.publisher
                && r.modified_us <= h.collected_us
                && !r.advisory.trim().is_empty(),
            "inconsistent source revision"
        );
        let mut ids = BTreeSet::new();
        for group in r.facts {
            let facts = Facts {
                metrics: group.metrics,
                products: group.products,
                ranges: group.ranges,
            };
            for id in group.vulnerabilities {
                ensure!(
                    ids.insert(id.to_ascii_lowercase())
                        && ids.len() <= 65536
                        && ids.len().saturating_mul(r.raw.len()) <= 512 << 20,
                    "duplicate or oversized alias expansion"
                );
                evidence::record_in(
                    &tx,
                    Revision {
                        source,
                        advisory: &r.advisory,
                        vulnerability: &id,
                        modified_us: r.modified_us,
                        collected_us: h.collected_us,
                        withdrawn: r.withdrawn,
                        raw: r.raw.as_bytes(),
                    },
                    facts.clone(),
                )?;
            }
        }
        if ids.is_empty() {
            ensure!(r.withdrawn, "empty active revision");
            evidence::record_in(
                &tx,
                Revision {
                    source,
                    advisory: &r.advisory,
                    vulnerability: &r.advisory,
                    modified_us: r.modified_us,
                    collected_us: h.collected_us,
                    withdrawn: true,
                    raw: r.raw.as_bytes(),
                },
                Facts::default(),
            )?;
        }
        tx.execute("INSERT INTO source_document VALUES (?1,?2,?3) ON CONFLICT(source,advisory) DO UPDATE SET modified_us=max(modified_us,excluded.modified_us)",
            params![source.as_str(), r.advisory.trim(), r.modified_us])?;
    }
    ensure!(reader.fill_buf()?.is_empty(), "extra source rows");
    let clock = now()?;
    let next = verified.finish(&trust.current(clock)?, clock, &previous)?;
    tx.execute(
        "INSERT OR REPLACE INTO source_import_history VALUES (?,?)",
        params![source.as_str(), serde_json::to_string(&next)?],
    )?;
    tx.commit()?;
    Ok(h.count)
}
