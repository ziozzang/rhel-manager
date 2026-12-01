use crate::sources::{ensure, Result, Value, MIB};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Producer identity is independent of the OSV interchange format.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Source {
    Csaf,
    Kev,
    Epss,
    Osv,
    Ghsa,
    RustSec,
    GoVulnDb,
    Nvd,
}

impl Source {
    pub(crate) fn family(self) -> &'static str {
        match self {
            Self::Csaf => "CSAF",
            Self::Kev => "KEV",
            Self::Epss => "EPSS",
            Self::Osv => "OSV",
            Self::GoVulnDb => "GoVulnDB",
            Self::RustSec => "RustSec",
            Self::Ghsa => "GHSA",
            Self::Nvd => "NVD",
        }
    }
}

/// All facts in a revision replace the previous facts of that publisher and advisory.
#[derive(Debug, Serialize)]
pub struct Document {
    pub source: &'static str,
    pub publisher: Source,
    pub advisory: String,
    pub modified_us: i64,
    pub withdrawn: bool,
    pub raw: String,
    pub facts: Value,
    pub source_facts: Value,
}

impl Document {
    pub(crate) fn new(
        source: Source,
        id: &str,
        modified: DateTime<Utc>,
        withdrawn: bool,
        raw: &[u8],
        facts: Value,
    ) -> Result<Self> {
        ensure!(
            !id.trim().is_empty() && id.len() <= 512,
            "invalid advisory id"
        );
        let (facts, source_facts) =
            crate::sources::projection::project(source, id, facts, withdrawn)?;
        Ok(Self {
            source: source.family(),
            publisher: source,
            advisory: id.to_owned(),
            modified_us: modified.timestamp_micros(),
            withdrawn,
            raw: std::str::from_utf8(raw)?.to_owned(),
            facts,
            source_facts,
        })
    }
}

/// Disk-backed sorting keeps a full multi-page NVD collection out of RAM.
pub(super) struct Stage {
    source: Source,
    collected_us: i64,
    spool: File,
    offsets: BTreeMap<(String, i64), (u64, u64)>,
    bytes: u64,
    pub(crate) rejected: Vec<(String, String)>,
}

impl Stage {
    pub fn new(source: Source, collected: DateTime<Utc>) -> Result<Self> {
        Ok(Self {
            source,
            collected_us: collected.timestamp_micros(),
            spool: tempfile::tempfile()?,
            offsets: BTreeMap::new(),
            bytes: 0,
            rejected: Vec::new(),
        })
    }

    pub fn push(&mut self, doc: Document) -> Result<()> {
        ensure!(doc.publisher == self.source, "mixed publishers");
        let key = (doc.advisory.clone(), doc.modified_us);
        let mut bytes = serde_json::to_vec(&doc)?;
        bytes.push(b'\n');
        ensure!(bytes.len() <= 64 * MIB, "revision exceeds output budget");
        if let Some(&(offset, size)) = self.offsets.get(&key) {
            ensure!(size == bytes.len() as u64, "conflicting revision");
            self.spool.seek(SeekFrom::Start(offset))?;
            let mut old = vec![0; bytes.len()];
            self.spool.read_exact(&mut old)?;
            ensure!(old == bytes, "conflicting revision");
            return Ok(());
        }
        ensure!(
            self.offsets.len() < 1_000_000 && self.bytes + bytes.len() as u64 <= 16 << 30,
            "collection budget exceeded"
        );
        self.spool.seek(SeekFrom::Start(self.bytes))?;
        self.spool.write_all(&bytes)?;
        self.offsets.insert(key, (self.bytes, bytes.len() as u64));
        self.bytes += bytes.len() as u64;
        Ok(())
    }

    /// Stage privately, flush, and publish once. Existing files are never replaced.
    pub(crate) fn finish(mut self, destination: &Path, scope: &str, mode: &str) -> Result<usize> {
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        {
            let mut out = BufWriter::new(tmp.as_file_mut());
            serde_json::to_writer(
                &mut out,
                &serde_json::json!({
                    "schema_version":1,"schema":"rhel-manager/source-revisions/v1","publisher":self.source,
                    "collected_us":self.collected_us,"scope":scope,"mode":mode,"count":self.offsets.len(),"rejected":self.rejected
                }),
            )?;
            out.write_all(b"\n")?;
            for &(offset, size) in self.offsets.values() {
                self.spool.seek(SeekFrom::Start(offset))?;
                ensure!(
                    std::io::copy(&mut Read::by_ref(&mut self.spool).take(size), &mut out)? == size,
                    "short staging file"
                );
            }
            out.flush()?;
        }
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(destination)?;
        File::open(parent)?.sync_all()?;
        Ok(self.offsets.len())
    }
}
