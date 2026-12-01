//! Rebuild the sorted stage from durable HTTP pages. Only completed HTTP reads
//! are committed. Exclusive ownership prevents two writers publishing one job.
use super::fetch::{run, Feed, Get, Page};
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::{cell::Cell, fs::OpenOptions, path::Path};
use url::Url;

struct Cached<G> {
    upstream: G,
    db: Connection,
    hit: Cell<bool>,
}
impl<G: Get> Get for Cached<G> {
    fn check(&self) -> Result<()> {
        self.upstream.check()
    }
    fn pause(&self) -> Result<()> {
        if !self.hit.get() {
            self.upstream.pause()?;
        }
        Ok(())
    }
    fn get(&self, url: &Url, limit: usize) -> Result<Page> {
        self.check()?;
        let page = self
            .db
            .query_row(
                "SELECT body,link FROM pages WHERE url=? AND length(body)<=?",
                params![url.as_str(), i64::try_from(limit)?],
                |r| {
                    Ok(Page {
                        body: r.get(0)?,
                        link: r.get(1)?,
                    })
                },
            )
            .optional()?;
        self.hit.set(page.is_some());
        if let Some(page) = page {
            return Ok(page);
        }
        let page = self.upstream.get(url, limit)?;
        self.db.execute(
            "INSERT INTO pages VALUES(?,?,?)",
            params![url.as_str(), page.body, page.link],
        )?;
        Ok(page)
    }
}

pub(super) fn checkpoint_path(dest: &Path) -> std::path::PathBuf {
    let mut name = dest.as_os_str().to_owned();
    name.push(".resume.sqlite");
    name.into()
}

pub(super) fn collect(
    get: impl Get,
    feed: Feed<'_>,
    collected: DateTime<Utc>,
    dest: &Path,
) -> Result<usize> {
    ensure!(!dest.exists(), "destination already exists");
    let path = checkpoint_path(dest);
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(&path)?;
    lock.try_lock()
        .context("another collector owns this checkpoint")?;
    ensure!(!dest.exists(), "destination already exists");
    let fresh = lock.metadata()?.len() == 0;
    let db = Connection::open(&path)?;
    const APPLICATION_ID: i64 = 0x52484631; // RHF1
    if fresh {
        db.pragma_update(None, "application_id", APPLICATION_ID)?;
    } else {
        ensure!(
            db.pragma_query_value(None, "application_id", |r| r.get::<_, i64>(0))?
                == APPLICATION_ID,
            "unexpected checkpoint file"
        );
    }
    db.execute_batch(
        "PRAGMA page_size=4096; PRAGMA max_page_count=4194304;
        CREATE TABLE IF NOT EXISTS pages(url TEXT PRIMARY KEY,body BLOB NOT NULL, link TEXT);
        CREATE TABLE IF NOT EXISTS job(scope TEXT PRIMARY KEY);",
    )?;
    let scope = match feed {
        Feed::CsafChanges { advisories, since } => format!("csaf:{advisories}:{since}"),
        Feed::NvdChanges { since, until } => format!("nvd:{since}:{until}"),
        Feed::GhsaChanges { since, until } => format!("ghsa:{since}:{until}"),
        Feed::Nvd => "nvd".into(),
        Feed::Ghsa => "ghsa".into(),
        _ => anyhow::bail!("unsupported checkpoint feed"),
    };
    db.execute(
        "INSERT INTO job SELECT ? WHERE NOT EXISTS(SELECT 1 FROM job)",
        [&scope],
    )?;
    ensure!(
        db.query_row("SELECT scope FROM job", [], |r| r.get::<_, String>(0))? == scope,
        "checkpoint belongs to another feed or window"
    );
    let cached = Cached {
        upstream: get,
        db,
        hit: Cell::new(false),
    };
    let count = match run(&cached, feed, collected, dest) {
        Ok(n) => n,
        Err(e) => {
            // A transport interruption can resume. Invalid upstream data must
            // be fetched again after the publisher corrects it.
            if cached.upstream.check().is_ok()
                && !matches!(
                    e.downcast_ref::<super::SourceError>(),
                    Some(super::SourceError::Transport(_) | super::SourceError::Output(_))
                )
            {
                cached.db.execute("DELETE FROM pages", [])?;
            }
            return Err(e);
        }
    };
    drop(cached);
    std::fs::remove_file(path)?;
    Ok(count)
}
