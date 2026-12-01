//! Public HTTPS source export for signing and offline import.
use anyhow::{ensure, Result};
use chrono::{DateTime, NaiveDate, Utc};
use clap::{Args, Subcommand};
use rhel_secdb_builder::sources::{collect_with_budget, Feed};
use std::{path::PathBuf, time::Duration};

#[derive(Args)]
pub struct Collect {
    /// New JSON Lines output file.
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value_t=600, value_parser=clap::value_parser!(u64).range(1..=3600))]
    timeout_seconds: u64,
    #[command(subcommand)]
    feed: PublicFeed,
}

#[derive(Subcommand)]
enum PublicFeed {
    Nvd(Window),
    Ghsa(Window),
    CsafVex {
        cve: String,
    },
    CsafChanges {
        #[arg(long)]
        advisories: bool,
        #[arg(long)]
        since: DateTime<Utc>,
    },
    Kev {
        #[arg(long)]
        previous: Option<PathBuf>,
    },
    Epss {
        date: NaiveDate,
    },
    Osv {
        ecosystem: String,
    },
    RustSec,
    GoVulnDb,
}

#[derive(Args)]
struct Window {
    #[arg(long, requires = "until")]
    since: Option<DateTime<Utc>>,
    #[arg(long, requires = "since")]
    until: Option<DateTime<Utc>>,
}

impl Collect {
    pub fn run(self) -> Result<()> {
        let baseline;
        let feed = match &self.feed {
            PublicFeed::Nvd(w) | PublicFeed::Ghsa(w) => match (&self.feed, w.since.zip(w.until)) {
                (PublicFeed::Nvd(_), Some((since, until))) => Feed::NvdChanges { since, until },
                (_, Some((since, until))) => Feed::GhsaChanges { since, until },
                (PublicFeed::Nvd(_), None) => Feed::Nvd,
                _ => Feed::Ghsa,
            },
            PublicFeed::CsafVex { cve } => Feed::CsafVex { cve },
            PublicFeed::CsafChanges { advisories, since } => Feed::CsafChanges {
                advisories: *advisories,
                since: *since,
            },
            PublicFeed::Kev { previous } => {
                use std::io::Read;
                let limit = 64 * 1024 * 1024;
                baseline = previous
                    .as_ref()
                    .map(|p| -> Result<_> {
                        let mut bytes = Vec::new();
                        std::fs::File::open(p)?
                            .take(limit + 1)
                            .read_to_end(&mut bytes)?;
                        ensure!(bytes.len() as u64 <= limit, "KEV baseline exceeds budget");
                        Ok(bytes)
                    })
                    .transpose()?;
                Feed::Kev {
                    previous: baseline.as_deref(),
                }
            }
            PublicFeed::Epss { date } => Feed::Epss { date: *date },
            PublicFeed::Osv { ecosystem } => Feed::Osv { ecosystem },
            PublicFeed::RustSec => Feed::RustSec,
            PublicFeed::GoVulnDb => Feed::GoVulnDb,
        };
        let n = collect_with_budget(
            feed,
            Utc::now(),
            &self.output,
            Duration::from_secs(self.timeout_seconds),
        )?;
        println!("{n} revisions");
        Ok(())
    }
}
