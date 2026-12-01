//! Lossless source revisions for an offline database under construction.
use crate::{unmanaged::ArtifactRange, vendor::Product};
use anyhow::{ensure, Result};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Csaf,
    Kev,
    Epss,
    Osv,
    Ghsa,
    GoVulnDb,
    RustSec,
    Nvd,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Csaf => "CSAF",
            Self::Kev => "KEV",
            Self::Epss => "EPSS",
            Self::Osv => "OSV",
            Self::Ghsa => "GHSA",
            Self::GoVulnDb => "GoVulnDB",
            Self::RustSec => "RustSec",
            Self::Nvd => "NVD",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Metric {
    pub kind: String,
    pub value: Option<String>,
    pub vector: Option<String>,
    pub version: Option<String>,
    pub issuer: Option<String>,
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct Facts {
    pub metrics: Vec<Metric>,
    pub products: Vec<Product>,
    pub ranges: Vec<ArtifactRange>,
}

pub struct Revision<'a> {
    pub source: Source,
    pub advisory: &'a str,
    pub vulnerability: &'a str,
    /// Microseconds since the Unix epoch, from the publisher.
    pub modified_us: i64,
    /// Microseconds since the Unix epoch, from the collector.
    pub collected_us: i64,
    pub withdrawn: bool,
    /// Original bytes of the record. A deletion feed can supply a tombstone.
    pub raw: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    Recorded,
    Repeated,
    ConflictingRevision,
}

/// Insert all projections or none. The same publisher revision may be observed
/// repeatedly. Conflicting variants are retained for audit and both excluded from decisions.
pub fn record(conn: &mut Connection, r: Revision<'_>, mut facts: Facts) -> Result<RecordOutcome> {
    ensure!(
        !r.advisory.trim().is_empty() && !r.vulnerability.trim().is_empty(),
        "missing advisory identity"
    );
    ensure!(
        r.source == Source::Csaf || facts.products.is_empty(),
        "only CSAF can assert RPM product status"
    );
    ensure!(
        matches!(
            r.source,
            Source::Osv | Source::Ghsa | Source::GoVulnDb | Source::RustSec
        ) || facts.ranges.is_empty(),
        "source cannot assert unmanaged ranges"
    );
    for p in &facts.products {
        p.checked_fix()?;
    }
    for range in &facts.ranges {
        range.validate()?;
    }
    facts.products.sort();
    facts.metrics.sort();
    facts.ranges.sort();
    let projection_hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&facts)?));
    let raw_hash = format!("{:x}", Sha256::digest(r.raw));
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let inserted = tx.execute(
        "INSERT INTO source_revision(source,advisory,vulnerability,modified_us,withdrawn,raw,projection_hash,raw_hash)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT DO NOTHING",
        params![r.source.as_str(), r.advisory, r.vulnerability, r.modified_us,r.withdrawn,r.raw,projection_hash,raw_hash])?;
    let id: i64 = tx.query_row("SELECT id FROM source_revision WHERE source=?1 AND advisory=?2
        AND vulnerability=?3 AND modified_us=?4 AND withdrawn=?5 AND raw_hash=?6 AND projection_hash=?7",
        params![r.source.as_str(),r.advisory,r.vulnerability,r.modified_us,r.withdrawn,raw_hash,projection_hash], |row| row.get(0))?;
    tx.execute(
        "INSERT INTO source_receipt VALUES (?1,?2) ON CONFLICT DO NOTHING",
        params![id, r.collected_us],
    )?;
    if inserted != 0 {
        for m in facts.metrics {
            tx.execute("INSERT INTO source_metric(revision,kind,value,vector,version,issuer) VALUES (?1,?2,?3,?4,?5,?6)",
                params![id,m.kind,m.value,m.vector,m.version,m.issuer])?;
        }
        for p in facts.products {
            tx.execute("INSERT INTO csaf_product(revision,package,cpe,module_stream,arch,status,action,fixed_nevra,erratum)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![id,p.package,p.cpe,p.module_stream,p.arch,p.status.as_str(),p.action,p.fixed_nevra,p.erratum])?;
        }
        for a in facts.ranges {
            tx.execute("INSERT INTO artifact_range(revision,ecosystem,package,constraint_json) VALUES (?1,?2,?3,?4)",
                params![id,a.ecosystem.as_str(),a.ecosystem.package_key(&a.package)?,serde_json::to_string(&a.constraint)?])?;
        }
    }
    let conflict: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM source_revision WHERE
        source=?1 AND advisory=?2 AND vulnerability=?3 AND modified_us=?4 AND id<>?5)",
        params![
            r.source.as_str(),
            r.advisory,
            r.vulnerability,
            r.modified_us,
            id
        ],
        |row| row.get(0),
    )?;
    tx.commit()?;
    Ok(if conflict {
        RecordOutcome::ConflictingRevision
    } else if inserted == 0 {
        RecordOutcome::Repeated
    } else {
        RecordOutcome::Recorded
    })
}

/// Current publisher statements including tombstones. IDs are local database
/// keys for looking up raw bytes, metrics and every receipt in the schema.
#[derive(Debug, PartialEq, Eq)]
pub struct Citation {
    pub id: i64,
    pub source: String,
    pub advisory: String,
    pub modified_us: i64,
    pub withdrawn: bool,
    pub conflicting: bool,
}

pub fn current(conn: &Connection, vulnerability: &str) -> Result<Vec<Citation>> {
    if !crate::db::has_source_schema(conn)? {
        return Ok(Vec::new());
    }
    let mut stmt=conn.prepare("SELECT l.id,l.source,l.advisory,l.modified_us,l.withdrawn,c.id IS NULL
        FROM latest_revision l LEFT JOIN current_revision c ON c.id=l.id
        WHERE l.vulnerability=?1 ORDER BY l.source,l.advisory,l.withdrawn,l.raw_hash,l.projection_hash")?;
    let rows = stmt.query_map([vulnerability], |r| {
        Ok(Citation {
            id: r.get(0)?,
            source: r.get(1)?,
            advisory: r.get(2)?,
            modified_us: r.get(3)?,
            withdrawn: r.get(4)?,
            conflicting: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Read the original bytes, publisher metrics, and every recorded collection time.
/// Also works on historical revisions using their source_revision primary key.
#[derive(Debug, PartialEq, Eq)]
pub struct Detail {
    pub raw: Vec<u8>,
    pub metrics: Vec<Metric>,
    pub collected_us: Vec<i64>,
}

pub fn detail(conn: &Connection, id: i64) -> Result<Detail> {
    let raw = conn.query_row("SELECT raw FROM source_revision WHERE id=?1", [id], |r| {
        r.get(0)
    })?;
    let mut metrics = conn.prepare(
        "SELECT kind,value,vector,version,issuer FROM source_metric
        WHERE revision=?1 ORDER BY kind,value,vector,version,issuer",
    )?;
    let metrics = metrics
        .query_map([id], |r| {
            Ok(Metric {
                kind: r.get(0)?,
                value: r.get(1)?,
                vector: r.get(2)?,
                version: r.get(3)?,
                issuer: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut receipts = conn.prepare(
        "SELECT collected_us FROM source_receipt WHERE revision=?1 ORDER BY collected_us",
    )?;
    let collected_us = receipts
        .query_map([id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Detail {
        raw,
        metrics,
        collected_us,
    })
}
