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
    collections::BTreeMap,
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

pub fn authenticate_manifest(wire: &[u8], trust: &LocalPolicy) -> Result<()> {
    let clock = now()?;
    let signed = decode_bundle(wire)?;
    let verified =
        signed.verify_bundle(&trust.current(clock)?, clock, &BundleHistory::default())?;
    let m = verified.manifest();
    ensure!(
        m.blobs.len() == 1
            && [
                Source::Csaf,
                Source::Kev,
                Source::Epss,
                Source::Osv,
                Source::Ghsa,
                Source::GoVulnDb,
                Source::RustSec,
                Source::Nvd
            ]
            .into_iter()
            .any(|s| m.snapshot_id == format!("source-revisions-{}", s.as_str())),
        "wrong manifest purpose or publisher"
    );
    Ok(())
}

/// An older document can introduce an alias after its replacement (or
/// withdrawal) has already arrived. Attach the latest authenticated notice to
/// that alias, retaining the notice's own receipt and publisher timestamp.
fn link_late_aliases(
    tx: &rusqlite::Transaction<'_>,
    source: Source,
    advisory: &str,
    older: i64,
) -> Result<()> {
    let mut notices = tx.prepare(
        "SELECT d.modified_us,d.raw_hash,d.raw,max(s.collected_us)
      FROM source_document_raw d JOIN source_document head USING(source,advisory,modified_us)
      JOIN source_document_receipt s USING(source,advisory,modified_us,raw_hash)
      WHERE d.source=? AND d.advisory=? AND d.modified_us>? GROUP BY d.modified_us,d.raw_hash",
    )?;
    let mut aliases = tx.prepare(
        "SELECT DISTINCT p.vulnerability FROM observed_revision p
      WHERE p.source=?1 AND p.advisory=?2 AND p.modified_us=?3 AND NOT EXISTS
      (SELECT 1 FROM observed_revision n WHERE n.source=p.source AND n.advisory=p.advisory
       AND n.vulnerability=p.vulnerability AND n.modified_us=?4 AND n.raw_hash=?5) LIMIT 65537",
    )?;
    let mut rows = notices.query(params![source.as_str(), advisory, older])?;
    let mut expanded = 0usize;
    while let Some(notice) = rows.next()? {
        let latest: i64 = notice.get(0)?;
        let digest: String = notice.get(1)?;
        let raw = notice.get_ref(2)?.as_blob()?;
        let collected_us = notice.get(3)?;
        let ids = aliases
            .query_map(
                params![source.as_str(), advisory, older, latest, digest],
                |r| r.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        expanded = expanded.saturating_add(ids.len().saturating_mul(raw.len()));
        ensure!(
            ids.len() <= 65536 && expanded <= 512 << 20,
            "oversized late alias projection"
        );
        for id in ids {
            evidence::record_in(
                tx,
                Revision {
                    source,
                    advisory,
                    vulnerability: &id,
                    modified_us: latest,
                    collected_us,
                    withdrawn: true,
                    raw,
                },
                Facts::default(),
            )?;
        }
    }
    Ok(())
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
        let raw_hash = rhel_core::sha256::sha256_hex(r.raw.as_bytes());
        ensure!(
            r.raw.len() <= 32 << 20 && r.advisory.len() <= 512,
            "oversized source record"
        );
        // Persist the document's own withdrawal even when it names no CVEs.
        // An omitted alias below retires only its projection, never this document.
        tx.execute("INSERT OR IGNORE INTO source_document_raw(source,advisory,modified_us,raw_hash,raw,withdrawn) VALUES (?,?,?,?,?,?)",
            params![source.as_str(),r.advisory.trim(),r.modified_us,raw_hash,r.raw.as_bytes(),r.withdrawn])?;
        tx.execute(
            "INSERT OR IGNORE INTO source_document_receipt VALUES (?,?,?,?,?)",
            params![
                source.as_str(),
                r.advisory.trim(),
                r.modified_us,
                raw_hash,
                h.collected_us
            ],
        )?;
        // Index groups by alias without duplicating every product across all aliases in RAM.
        let mut groups: BTreeMap<String, Vec<&Group>> = BTreeMap::new();
        let mut links = 0usize;
        for group in &r.facts {
            let mut seen = std::collections::BTreeSet::new();
            for id in &group.vulnerabilities {
                links += 1;
                ensure!(
                    links <= 65536 && id.len() <= 512,
                    "oversized alias projection"
                );
                let id = evidence::vulnerability_key(id);
                if !seen.insert(id.clone()) {
                    continue;
                }
                groups.entry(id.into_owned()).or_default().push(group);
            }
        }
        {
            let mut stmt = tx.prepare("SELECT DISTINCT vulnerability FROM observed_revision WHERE source=? AND advisory=? AND modified_us<? LIMIT 65537")?;
            for alias in stmt.query_map(
                params![source.as_str(), r.advisory.trim(), r.modified_us],
                |row| row.get::<_, String>(0),
            )? {
                groups.entry(alias?).or_default();
            }
            ensure!(groups.len() <= 65536, "oversized withdrawal");
        }
        ensure!(
            groups.len().saturating_mul(r.raw.len()) <= 512 << 20,
            "oversized raw evidence expansion"
        );
        for (id, group_list) in groups {
            let withdrawn = r.withdrawn || group_list.is_empty();
            let mut facts = Facts::default();
            for group in group_list {
                facts.products.extend_from_slice(&group.products);
                facts.ranges.extend_from_slice(&group.ranges);
                facts.metrics.extend_from_slice(&group.metrics);
            }
            evidence::record_in(
                &tx,
                Revision {
                    source,
                    advisory: r.advisory.trim(),
                    vulnerability: &id,
                    modified_us: r.modified_us,
                    collected_us: h.collected_us,
                    withdrawn,
                    raw: r.raw.as_bytes(),
                },
                facts,
            )?;
        }
        tx.execute("INSERT INTO source_document VALUES (?1,?2,?3) ON CONFLICT(source,advisory) DO UPDATE SET modified_us=max(modified_us,excluded.modified_us)",
            params![source.as_str(), r.advisory.trim(), r.modified_us])?;
        link_late_aliases(&tx, source, r.advisory.trim(), r.modified_us)?;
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
