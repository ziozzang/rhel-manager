//! Source revisions for an offline database under construction. The collector must
//! authenticate the publisher, bind the parsed facts to these exact raw bytes,
//! and supply its own trusted receipt time before calling `record`.
use crate::{unmanaged::ArtifactRange, vendor::Product};
use anyhow::{ensure, Result};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

const MAX_RAW: usize = 32 * 1024 * 1024;
pub(crate) const MAX_ROWS: usize = 65_536;
const MAX_FIELD: usize = 16 * 1024;
// A row-count bound alone still permits gigabytes of projected strings.
const MAX_TEXT: usize = 32 * 1024 * 1024;

fn fields<const N: usize>(budget: &mut usize, values: [Option<&str>; N]) -> Result<()> {
    for field in values.into_iter().flatten() {
        ensure!(
            field.len() <= MAX_FIELD && field.len() <= *budget,
            "source text exceeds limit"
        );
        *budget -= field.len();
    }
    Ok(())
}

impl Metric {
    fn validate(&self) -> Result<()> {
        if (self.kind.to_ascii_lowercase().contains("cvss")
            || self
                .vector
                .as_deref()
                .is_some_and(|v| v.starts_with("CVSS:")))
            && (matches!(self.version.as_deref(), Some("3.0" | "3.1"))
                || self
                    .vector
                    .as_deref()
                    .is_some_and(|v| v.starts_with("CVSS:3.")))
        {
            let score = self.value.as_deref().map(str::parse::<f64>).transpose()?;
            ensure!(
                score.is_none_or(|v| (0.0..=10.0).contains(&v)),
                "invalid CVSS v3 score"
            );
            if let Some(v) = &self.vector {
                let base = crate::cvss::base_score(v)?;
                ensure!(
                    self.version.as_deref().is_none_or(|ver| v
                        .split('/')
                        .next()
                        .and_then(|p| p.strip_prefix("CVSS:"))
                        == Some(ver)),
                    "CVSS version mismatch"
                );
                ensure!(score.is_none_or(|s| s == base), "CVSS base score mismatch");
            } else {
                ensure!(score.is_some(), "missing CVSS v3 score and vector");
            }
        }
        Ok(())
    }
}

/// Canonicalize the case-insensitive CVE prefix without folding other IDs.
pub(crate) fn vulnerability_key(id: &str) -> std::borrow::Cow<'_, str> {
    let id = id.trim();
    if id
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("CVE-") && p != "CVE-")
    {
        format!("CVE-{}", &id[4..]).into()
    } else {
        id.into()
    }
}

/// Insert a revision atomically. The same publisher revision may be observed
/// repeatedly. Conflicting variants are retained for audit and both excluded from decisions.
pub fn record(conn: &mut Connection, r: Revision<'_>, facts: Facts) -> Result<RecordOutcome> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result = record_in(&tx, r, facts)?;
    tx.commit()?;
    Ok(result)
}

/// Store one member of an authenticated batch in its caller's atomic transaction.
pub fn record_in(
    tx: &rusqlite::Transaction<'_>,
    mut r: Revision<'_>,
    mut facts: Facts,
) -> Result<RecordOutcome> {
    ensure!(
        r.raw.len() <= MAX_RAW
            && facts
                .products
                .len()
                .saturating_add(facts.metrics.len())
                .saturating_add(facts.ranges.len())
                <= MAX_ROWS,
        "source revision exceeds limit"
    );
    ensure!(
        r.modified_us <= r.collected_us,
        "revision postdates collection"
    );
    let mut budget = MAX_TEXT;
    fields(&mut budget, [Some(r.advisory), Some(r.vulnerability)])?;
    r.advisory = r.advisory.trim();
    let vulnerability = vulnerability_key(r.vulnerability);
    ensure!(
        !r.advisory.is_empty() && !vulnerability.is_empty(),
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
    for m in &facts.metrics {
        fields(
            &mut budget,
            [
                Some(m.kind.as_str()),
                m.value.as_deref(),
                m.vector.as_deref(),
                m.version.as_deref(),
                m.issuer.as_deref(),
            ],
        )?;
    }
    for p in &facts.products {
        fields(
            &mut budget,
            [
                Some(p.package.as_str()),
                Some(&p.cpe),
                Some(&p.module_stream),
                p.arch.as_deref(),
                p.action.as_deref(),
                p.fixed_nevra.as_deref(),
                p.erratum.as_deref(),
            ],
        )?;
        p.checked_fix()?;
    }
    for range in &mut facts.ranges {
        use crate::unmanaged::Constraint;
        fields(&mut budget, [Some(range.package.as_str())])?;
        match &range.constraint {
            Constraint::Git { repo, events } => {
                fields(&mut budget, [Some(repo.as_str()), Some(events)])?
            }
            Constraint::Exact(v) => fields(&mut budget, [Some(v.as_str())])?,
            Constraint::Interval { lower, upper } => fields(
                &mut budget,
                [
                    lower.as_ref().map(|b| b.version.as_str()),
                    upper.as_ref().map(|b| b.version.as_str()),
                ],
            )?,
        }
        range.package = range.ecosystem.package_key(&range.package)?;
        range.validate()?;
    }
    facts.products.sort();
    facts.metrics.sort();
    facts.ranges.sort();
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, &facts)?;
    let projection_hash = format!("{:x}", hash.finalize());
    let raw_hash = format!("{:x}", Sha256::digest(r.raw));
    // An older archive may have stored the same CVE with a lowercase prefix.
    let inserted = tx.execute(
        "INSERT INTO source_revision(source,advisory,vulnerability,modified_us,withdrawn,raw,projection_hash,raw_hash)
         SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE NOT EXISTS
         (SELECT 1 FROM publisher_revision WHERE source=?1 AND advisory=?2 AND vulnerability=?3
          AND modified_us=?4 AND withdrawn=?5 AND projection_hash=?7 AND raw_hash=?8)",
        params![r.source.as_str(), r.advisory, vulnerability.as_ref(), r.modified_us,r.withdrawn,r.raw,projection_hash,raw_hash])?;
    let id: i64 = tx.query_row("SELECT id FROM publisher_revision WHERE source=?1 AND advisory=?2
        AND vulnerability=?3 AND modified_us=?4 AND withdrawn=?5 AND raw_hash=?6 AND projection_hash=?7",
        params![r.source.as_str(),r.advisory,vulnerability.as_ref(),r.modified_us,r.withdrawn,raw_hash,projection_hash], |row| row.get(0))?;
    let new_receipt = tx.execute(
        "INSERT INTO source_receipt VALUES (?1,?2) ON CONFLICT DO NOTHING",
        params![id, r.collected_us],
    )?;
    if new_receipt != 0 && inserted == 0 {
        let too_many: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM source_receipt WHERE revision=?1 LIMIT 1 OFFSET ?2)",
            params![id, i64::try_from(MAX_ROWS)?],
            |row| row.get(0),
        )?;
        if too_many {
            tx.execute(
                "DELETE FROM source_receipt WHERE revision=?1 AND collected_us IN
                (SELECT collected_us FROM source_receipt WHERE revision=?1
                 ORDER BY collected_us DESC LIMIT -1 OFFSET ?2)",
                params![id, i64::try_from(MAX_ROWS)?],
            )?;
        }
    }
    if inserted != 0 {
        for m in facts.metrics {
            if let Err(error) = m.validate() {
                if r.source != Source::Csaf {
                    return Err(error);
                }
                tx.execute(
                    "INSERT INTO rejected_metric(revision,kind,reason) VALUES (?1,?2,?3)",
                    params![id, m.kind, error.to_string()],
                )?;
                continue;
            }
            tx.execute("INSERT INTO source_metric(revision,kind,value,vector,version,issuer) VALUES (?1,?2,?3,?4,?5,?6)",
                params![id,m.kind,m.value,m.vector,m.version,m.issuer])?;
        }
        for p in facts.products {
            tx.execute("INSERT INTO csaf_product(revision,package,cpe,module_stream,arch,status,action,fixed_nevra,erratum)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![id,p.package,p.cpe,p.module_stream,p.arch,p.status.as_str(),p.action,p.fixed_nevra,p.erratum])?;
        }
        for a in facts.ranges {
            tx.execute("INSERT INTO artifact_range(revision,ecosystem,package,constraint_json) VALUES (?1,?2,?3,?4)",
                params![id,a.ecosystem.as_str(),a.package,serde_json::to_string(&a.constraint)?])?;
        }
    }
    let conflict: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM observed_revision WHERE
        source=?1 AND advisory=?2 AND vulnerability=?3 AND modified_us=?4 AND id<>?5)",
        params![
            r.source.as_str(),
            r.advisory,
            vulnerability.as_ref(),
            r.modified_us,
            id
        ],
        |row| row.get(0),
    )?;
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
    let vulnerability = vulnerability_key(vulnerability);
    if !crate::db::has_source_schema(conn)? {
        return Ok(Vec::new());
    }
    let mut stmt=conn.prepare("SELECT l.id,l.source,l.advisory,l.modified_us,l.withdrawn,c.id IS NULL
        FROM latest_revision l LEFT JOIN current_revision c ON c.id=l.id
        WHERE l.vulnerability=?1 ORDER BY l.source,l.advisory,l.withdrawn,l.raw_hash,l.projection_hash")?;
    let rows = stmt.query_map([vulnerability.as_ref()], |r| {
        Ok(Citation {
            id: r.get(0)?,
            source: r.get(1)?,
            advisory: r.get(2)?,
            modified_us: r.get(3)?,
            withdrawn: r.get(4)?,
            conflicting: r.get(5)?,
        })
    })?;
    let citations = rows
        .take(MAX_ROWS + 1)
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(citations.len() <= MAX_ROWS, "too many current revisions");
    Ok(citations)
}

/// Read the original bytes, publisher metrics, and the most recent 65,536 distinct collection times.
/// Also works on historical revisions using their source_revision primary key.
#[derive(Debug, PartialEq, Eq)]
pub struct Detail {
    pub raw: Vec<u8>,
    pub metrics: Vec<Metric>,
    pub collected_us: Vec<i64>,
}

pub fn detail(conn: &Connection, id: i64) -> Result<Detail> {
    let raw = conn.query_row(
        "SELECT raw FROM source_revision WHERE id=?1 AND typeof(raw)='blob' AND length(raw)<=?2",
        params![id, i64::try_from(MAX_RAW)?],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT
            CASE WHEN octet_length(kind)>?3 THEN x'' ELSE kind END,
            CASE WHEN octet_length(value)>?3 THEN x'' ELSE value END,
            CASE WHEN octet_length(vector)>?3 THEN x'' ELSE vector END,
            CASE WHEN octet_length(version)>?3 THEN x'' ELSE version END,
            CASE WHEN octet_length(issuer)>?3 THEN x'' ELSE issuer END
         FROM source_metric WHERE revision=?1 LIMIT ?2",
    )?;
    let mut rows = stmt.query(params![
        id,
        i64::try_from(MAX_ROWS + 1)?,
        i64::try_from(MAX_FIELD)?
    ])?;
    let mut metrics = Vec::new();
    let mut budget = MAX_TEXT;
    while let Some(row) = rows.next()? {
        ensure!(metrics.len() < MAX_ROWS, "too many metrics");
        for i in 0..5 {
            if let rusqlite::types::ValueRef::Text(bytes) = row.get_ref(i)? {
                ensure!(
                    bytes.len() <= MAX_FIELD && bytes.len() <= budget,
                    "stored source text exceeds limit"
                );
                budget -= bytes.len();
            }
        }
        metrics.push(Metric {
            kind: row.get(0)?,
            value: row.get(1)?,
            vector: row.get(2)?,
            version: row.get(3)?,
            issuer: row.get(4)?,
        });
    }
    metrics.sort();
    let mut receipts = conn.prepare(
        "SELECT collected_us FROM source_receipt WHERE revision=?1 ORDER BY collected_us LIMIT ?2",
    )?;
    let collected_us: Vec<i64> = receipts
        .query_map(params![id, i64::try_from(MAX_ROWS + 1)?], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    ensure!(collected_us.len() <= MAX_ROWS, "too many receipts");
    Ok(Detail {
        raw,
        metrics,
        collected_us,
    })
}
