use crate::sources::archive::ARCHIVE;
use crate::sources::{
    bounded, field, parse_csaf, parse_ghsa, parse_nvd, read_osv_zip, Document, Source, Stage,
    DOCUMENT, RESPONSE,
};
use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_ENCODING, LINK, RETRY_AFTER};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};
use url::Url;

/// KEV accepts a previously verified complete catalog to emit explicit removals.
pub enum Feed<'a> {
    CsafVex {
        cve: &'a str,
    },
    CsafChanges {
        advisories: bool,
        since: DateTime<Utc>,
    },
    Kev {
        previous: Option<&'a [u8]>,
    },
    Epss {
        date: NaiveDate,
    },
    Osv {
        ecosystem: &'a str,
    },
    RustSec,
    GoVulnDb,
    Ghsa,
    Nvd,
    NvdChanges {
        since: DateTime<Utc>,
        until: DateTime<Utc>,
    },
    GhsaChanges {
        since: DateTime<Utc>,
        until: DateTime<Utc>,
    },
}

pub(super) struct Page {
    pub(super) body: Vec<u8>,
    pub(super) link: Option<String>,
}
pub(super) trait Get {
    fn get(&self, url: &Url, limit: usize) -> Result<Page>;
    fn check(&self) -> Result<()> {
        Ok(())
    }
    fn pause(&self) -> Result<()> {
        Ok(())
    }
}
fn download(get: &impl Get, url: &Url, limit: usize) -> Result<Page> {
    get.get(url, limit)
        .map_err(|e| super::SourceError::Transport(e).into())
}

struct Https(Client, Instant);
impl Https {
    fn remaining(&self) -> Result<Duration> {
        self.1
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .context("collection deadline exceeded")
    }
    fn wait(&self, delay: Duration) -> Result<()> {
        ensure!(
            delay < self.remaining()? && delay <= Duration::from_secs(60),
            "backoff of {} seconds exceeds run budget; resume later",
            delay.as_secs()
        );
        sleep(delay);
        Ok(())
    }
}
fn retry_delay(
    url: &Url,
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    base: Duration,
    now: DateTime<Utc>,
) -> Result<Duration> {
    let quota = url.host_str() == Some("api.github.com")
        && matches!(status.as_u16(), 403 | 429)
        && headers
            .get("x-ratelimit-remaining")
            .is_some_and(|v| v == "0");
    ensure!(
        quota
            || status.as_u16() == 429
            || status.is_server_error()
            || (status.as_u16() == 403
                && url.host_str() == Some("api.github.com")
                && headers.contains_key(RETRY_AFTER)),
        "feed returned HTTP {status}"
    );
    let mut delay = base;
    if quota {
        if let Some(reset) = headers.get("x-ratelimit-reset") {
            let seconds = reset
                .to_str()?
                .parse::<i64>()?
                .saturating_sub(now.timestamp())
                .saturating_add(1)
                .max(1);
            delay = delay.max(Duration::from_secs(seconds as u64));
        }
    }
    if let Some(value) = headers.get(RETRY_AFTER) {
        let v = value.to_str()?;
        let secs = match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => DateTime::parse_from_rfc2822(v)?
                .timestamp()
                .saturating_sub(now.timestamp())
                .max(0) as u64,
        };
        delay = delay.max(Duration::from_secs(secs));
    }
    Ok(delay)
}

impl Get for Https {
    fn get(&self, url: &Url, limit: usize) -> Result<Page> {
        for attempt in 0..4 {
            let mut delay = Duration::from_secs(1 << attempt);
            match self
                .0
                .get(url.clone())
                .timeout(self.remaining()?.min(Duration::from_secs(60)))
                .send()
            {
                Ok(response) => {
                    let status = response.status();
                    if status == reqwest::StatusCode::OK {
                        ensure!(
                            response.content_length().is_none_or(|s| s <= limit as u64),
                            "HTTP size limit"
                        );
                        ensure!(
                            response
                                .headers()
                                .get(CONTENT_ENCODING)
                                .is_none_or(|x| x == "identity"),
                            "unexpected HTTP content encoding"
                        );
                        let links = response
                            .headers()
                            .get_all(LINK)
                            .iter()
                            .map(|v| v.to_str())
                            .collect::<Result<Vec<_>, _>>()?;
                        let link = (!links.is_empty()).then(|| links.join(","));
                        match bounded(response, limit) {
                            Ok(body) => return Ok(Page { body, link }),
                            Err(e) if e.is::<std::io::Error>() && attempt < 3 => (),
                            Err(e) => return Err(e),
                        }
                    } else {
                        delay = retry_delay(url, status, response.headers(), delay, Utc::now())?;
                    }
                }
                Err(e) if e.is_connect() || e.is_timeout() => (),
                Err(e) => return Err(e.without_url().into()),
            }
            if attempt < 3 {
                self.wait(delay)?
            }
        }
        bail!("upstream unavailable after four attempts")
    }
    fn check(&self) -> Result<()> {
        self.remaining().map(|_| ())
    }
    fn pause(&self) -> Result<()> {
        self.wait(Duration::from_millis(6100))
    }
}

fn redirect_allowed(origin: &Url, target: &Url, hops: usize) -> bool {
    target.scheme() == "https"
        && target.username().is_empty()
        && target.password().is_none()
        && hops < 6
        && (origin.origin() == target.origin()
            || (target.port().is_none()
                && matches!(
                    target.host_str(),
                    Some(
                        "storage.googleapis.com"
                            | "raw.githubusercontent.com"
                            | "epss.empiricalsecurity.com"
                    )
                )))
}

pub fn collect(
    feed: Feed<'_>,
    collected: DateTime<Utc>,
    destination: &Path,
) -> std::result::Result<usize, super::SourceError> {
    collect_with_budget(feed, collected, destination, Duration::from_secs(600))
}

pub fn collect_with_budget(
    feed: Feed<'_>,
    collected: DateTime<Utc>,
    destination: &Path,
    budget: Duration,
) -> std::result::Result<usize, super::SourceError> {
    let deadline = Instant::now()
        .checked_add(budget)
        .context("invalid time budget")
        .map_err(super::SourceError::Input)?;
    let client = Client::builder()
        .https_only(true)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous()
                .first()
                .is_some_and(|origin| redirect_allowed(origin, a.url(), a.previous().len()))
            {
                a.follow()
            } else {
                a.error("unsafe redirect or redirect limit")
            }
        }))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(180))
        .user_agent("rhel-manager-secdb-builder/1")
        .build()
        .map_err(|e| super::SourceError::Transport(e.into()))?;
    let http = Https(client, deadline);
    if matches!(
        feed,
        Feed::Nvd
            | Feed::Ghsa
            | Feed::NvdChanges { .. }
            | Feed::GhsaChanges { .. }
            | Feed::CsafChanges { .. }
    ) {
        super::resume::collect(http, feed, collected, destination)
            .map_err(super::SourceError::classify)
    } else {
        run(&http, feed, collected, destination).map_err(super::SourceError::classify)
    }
}

pub(super) fn valid_cve(s: &str) -> bool {
    s.strip_prefix("CVE-")
        .and_then(|s| s.split_once('-'))
        .is_some_and(|(y, n)| {
            y.len() == 4
                && (4..=19).contains(&n.len())
                && y.bytes().chain(n.bytes()).all(|b| b.is_ascii_digit())
        })
}

pub(super) fn run(
    get: &impl Get,
    feed: Feed<'_>,
    collected: DateTime<Utc>,
    dest: &Path,
) -> Result<usize> {
    let mode = match feed {
        Feed::NvdChanges { .. }
        | Feed::GhsaChanges { .. }
        | Feed::CsafChanges { .. }
        | Feed::CsafVex { .. } => "revisions",
        _ => "snapshot",
    };
    let (source, scope) = match feed {
        Feed::CsafVex { cve } => {
            ensure!(valid_cve(cve), "invalid CVE identifier");
            (Source::Csaf, cve.to_string())
        }
        Feed::CsafChanges { advisories, since } => (
            Source::Csaf,
            format!(
                "{} since {since}",
                if advisories { "advisories" } else { "vex" }
            ),
        ),
        Feed::Kev { .. } => (Source::Kev, "catalog".into()),
        Feed::Epss { date } => (Source::Epss, date.to_string()),
        Feed::NvdChanges { since, until } | Feed::GhsaChanges { since, until } => {
            ensure!(
                since < until && until - since <= chrono::Duration::days(120),
                "invalid modification window"
            );
            (
                if matches!(feed, Feed::NvdChanges { .. }) {
                    Source::Nvd
                } else {
                    Source::Ghsa
                },
                format!("{since} through {until}"),
            )
        }
        Feed::Ghsa => (Source::Ghsa, "reviewed".into()),
        Feed::Nvd => (Source::Nvd, "catalog".into()),
        Feed::Osv { ecosystem } => {
            ensure!(
                !ecosystem.is_empty()
                    && ecosystem.len() <= 100
                    && ecosystem
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b" .:_-".contains(&b))
                    && ecosystem != "."
                    && ecosystem != "..",
                "invalid OSV ecosystem"
            );
            (Source::Osv, ecosystem.into())
        }
        Feed::RustSec => (Source::RustSec, "crates.io".into()),
        Feed::GoVulnDb => (Source::GoVulnDb, "Go".into()),
    };
    let mut stage = Stage::new(
        source,
        collected,
        dest.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    match feed {
        Feed::CsafVex { cve } => {
            let year = cve.split('-').nth(1).context("missing CVE year")?;
            let url = Url::parse(&format!(
                "https://security.access.redhat.com/data/csaf/v2/vex/{year}/{}.json",
                cve.to_ascii_lowercase()
            ))?;
            let d = parse_csaf(&download(get, &url, DOCUMENT)?.body)?;
            ensure!(
                d.advisory.eq_ignore_ascii_case(cve),
                "unexpected VEX identity"
            );
            stage.push(d)?;
        }
        Feed::CsafChanges { advisories, since } => {
            csaf_changes(get, &mut stage, advisories, since)?
        }
        Feed::Kev { previous } => {
            let url=Url::parse("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")?;
            kev(&download(get, &url, RESPONSE)?.body, previous, &mut stage)?;
        }
        Feed::Nvd => nvd_pages(get, &mut stage, None)?,
        Feed::NvdChanges { since, until } => nvd_pages(get, &mut stage, Some((since, until)))?,
        Feed::Epss { date } => {
            let url = Url::parse(&format!(
                "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz"
            ))?;
            epss_day(&download(get, &url, RESPONSE)?.body, date, |d| {
                get.check()?;
                stage.push(d)
            })?;
        }
        Feed::Ghsa => github(get, &mut stage, None)?,
        Feed::GhsaChanges { since, until } => github(get, &mut stage, Some((since, until)))?,
        Feed::Osv { .. } | Feed::RustSec | Feed::GoVulnDb => {
            let url = if source == Source::GoVulnDb {
                Url::parse("https://vuln.go.dev/vulndb.zip")?
            } else {
                let mut url = Url::parse("https://storage.googleapis.com/osv-vulnerabilities")?;
                url.path_segments_mut()
                    .map_err(|_| anyhow::anyhow!("invalid OSV base"))?
                    .push(&scope)
                    .push("all.zip");
                url
            };
            read_osv_zip(source, &download(get, &url, ARCHIVE)?.body, |d| {
                get.check()?;
                stage.push(d)
            })?;
        }
    }
    get.check()?;
    stage
        .finish(dest, &scope, mode, || get.check())
        .map_err(|e| super::SourceError::Output(e).into())
}

#[derive(Deserialize)]
struct Catalog<'a> {
    #[serde(rename = "dateReleased")]
    released: DateTime<Utc>,
    count: usize,
    #[serde(borrow)]
    vulnerabilities: Vec<&'a RawValue>,
}

fn catalog(bytes: &[u8]) -> Result<Catalog<'_>> {
    ensure!(bytes.len() <= RESPONSE, "catalog too large");
    let c: Catalog = serde_json::from_slice(bytes)?;
    ensure!(
        c.count == c.vulnerabilities.len() && c.count > 0,
        "incomplete KEV catalog"
    );
    Ok(c)
}

/// Read the previous collector output so one day's file can seed the next run.
fn kev_baseline(bytes: &[u8]) -> Result<(DateTime<Utc>, BTreeSet<String>)> {
    ensure!(bytes.len() <= RESPONSE, "KEV baseline exceeds budget");
    let mut lines = std::str::from_utf8(bytes)?.lines();
    let header = lines
        .next()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    let mut ids = BTreeSet::new();
    if let Some(h) = header.filter(|h| h.get("schema").is_some()) {
        ensure!(
            field(&h, "schema")? == "rhel-manager/source-revisions/v1"
                && h.get("schema_version").and_then(Value::as_u64) == Some(1)
                && matches!(field(&h, "publisher")?, "Kev" | "KEV")
                && field(&h, "mode")? == "snapshot"
                && field(&h, "scope")? == "catalog",
            "unexpected baseline format"
        );
        let mut total = 0u64;
        let mut released = None;
        for line in lines {
            let d: Value = serde_json::from_str(line)?;
            let id = field(&d, "advisory")?;
            let modified = d
                .get("modified_us")
                .and_then(Value::as_i64)
                .and_then(DateTime::from_timestamp_micros)
                .context("invalid baseline date")?;
            ensure!(
                field(&d, "source")? == "KEV"
                    && valid_cve(id)
                    && *released.get_or_insert(modified) == modified,
                "invalid baseline identity or date"
            );
            if !d
                .get("withdrawn")
                .and_then(Value::as_bool)
                .context("invalid baseline withdrawal")?
            {
                ensure!(ids.insert(id.to_owned()), "duplicate baseline entry")
            }
            total += 1;
        }
        ensure!(
            h.get("count").and_then(Value::as_u64) == Some(total) && !ids.is_empty(),
            "incomplete baseline"
        );
        return Ok((released.context("missing catalog date")?, ids));
    }
    let c = catalog(bytes)?;
    for row in c.vulnerabilities {
        let d: Value = serde_json::from_str(row.get())?;
        let id = field(&d, "cveID")?;
        ensure!(
            valid_cve(id) && ids.insert(id.to_owned()),
            "invalid KEV baseline"
        );
    }
    Ok((c.released, ids))
}

fn kev(bytes: &[u8], previous: Option<&[u8]>, stage: &mut Stage) -> Result<()> {
    let c = catalog(bytes)?;
    let mut current = BTreeSet::new();
    for raw in c.vulnerabilities {
        let v: Value = serde_json::from_str(raw.get())?;
        let id = field(&v, "cveID")?;
        ensure!(
            valid_cve(id) && current.insert(id.to_owned()),
            "invalid or duplicate KEV entry"
        );
        stage.push(Document::new(
            Source::Kev,
            id,
            c.released,
            false,
            raw.get().as_bytes(),
            json!({"listed":true,"dateAdded":field(&v,"dateAdded")?}),
        )?)?;
    }
    if let Some(previous) = previous {
        let (previous_date, prior) = kev_baseline(previous)?;
        ensure!(
            previous_date <= c.released,
            "KEV baseline newer than response"
        );
        for id in prior.difference(&current) {
            ensure!(previous_date < c.released, "KEV conflict at same time");
            let tombstone = json!({"cveID":id,"dateReleased":c.released,"listed":false});
            stage.push(Document::new(
                Source::Kev,
                id,
                c.released,
                true,
                &serde_json::to_vec(&tombstone)?,
                tombstone,
            )?)?;
        }
        ensure!(
            previous_date != c.released || current == prior,
            "KEV conflict at same time"
        );
    }
    Ok(())
}

#[derive(Deserialize)]
struct Numbered<'a> {
    #[serde(alias = "startIndex")]
    offset: usize,
    #[serde(alias = "totalResults")]
    total: usize,
    #[serde(rename = "resultsPerPage")]
    page_size: Option<usize>,
    #[serde(alias = "vulnerabilities", borrow)]
    data: Vec<&'a RawValue>,
}

type Window = Option<(DateTime<Utc>, DateTime<Utc>)>;
fn nvd_pages(get: &impl Get, stage: &mut Stage, window: Window) -> Result<()> {
    let mut start = 0;
    let mut ids = BTreeSet::new();
    loop {
        let mut url = Url::parse("https://services.nvd.nist.gov/rest/json/cves/2.0")?;
        url.query_pairs_mut()
            .append_pair("startIndex", &start.to_string())
            .append_pair("resultsPerPage", "2000");
        if let Some((since, until)) = window {
            url.query_pairs_mut()
                .append_pair(
                    "lastModStartDate",
                    &since.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                )
                .append_pair(
                    "lastModEndDate",
                    &until.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                );
        }
        let response = download(get, &url, RESPONSE)?;
        let p: Numbered = serde_json::from_slice(&response.body)?;
        ensure!(
            p.offset == start && p.total <= 1_000_000,
            "inconsistent pagination"
        );
        ensure!(p.page_size == Some(p.data.len()), "NVD page size mismatch");
        if p.total == 0 && start == 0 && p.data.is_empty() && window.is_some() {
            break;
        }
        start = start.checked_add(p.data.len()).context("page overflow")?;
        ensure!(
            start <= p.total && !p.data.is_empty(),
            "invalid page length"
        );
        for row in p.data {
            get.check()?;
            let raw = row.get().as_bytes();
            let d = parse_nvd(raw)?;
            ensure!(
                ids.insert(d.advisory.clone()),
                "duplicate NVD identity across pages"
            );
            stage.push(d)?;
        }
        if start == p.total {
            break;
        }
        get.pause()?
    }
    Ok(())
}

fn epss_day(
    bytes: &[u8],
    date: NaiveDate,
    mut emit: impl FnMut(Document) -> Result<()>,
) -> Result<()> {
    let data = bounded(flate2::read::MultiGzDecoder::new(bytes), RESPONSE)?;
    let mut lines = std::str::from_utf8(&data)?.lines();
    let first = lines.next().context("empty EPSS CSV")?;
    let (header, model, published) = if let Some(meta) = first.strip_prefix("#model_version:") {
        let (model, time) = meta
            .split_once(",score_date:")
            .context("invalid EPSS metadata")?;
        ensure!(!model.is_empty() && model.len() < 64, "invalid EPSS model");
        let time = super::instant(time).or_else(|_| {
            DateTime::parse_from_str(time, "%Y-%m-%dT%H:%M:%S%z").map(|d| d.to_utc())
        })?;
        ensure!(time.date_naive() == date, "EPSS release date mismatch");
        (
            lines.next().context("missing EPSS header")?,
            Some(model),
            time,
        )
    } else {
        ensure!(
            date < NaiveDate::from_ymd_opt(2022, 2, 4).context("invalid model epoch")?,
            "missing EPSS release metadata"
        );
        (
            first,
            None,
            date.and_hms_opt(0, 0, 0).context("invalid date")?.and_utc(),
        )
    };
    ensure!(
        header == "cve,epss,percentile" || (model.is_none() && header == "cve,epss"),
        "invalid EPSS columns"
    );
    let percentile_available = header.ends_with(",percentile");
    let mut ids = BTreeSet::new();
    for line in lines {
        ensure!(line.len() <= 256, "EPSS row length");
        let mut fields = line.split(',');
        let id = fields.next().context("missing CVE")?;
        let score = fields.next().context("missing EPSS")?;
        let percentile = fields.next();
        ensure!(
            fields.next().is_none() && percentile.is_some() == percentile_available,
            "invalid EPSS columns"
        );
        ensure!(
            ids.len() < 1_000_000 && valid_cve(id) && ids.insert(id),
            "invalid or duplicate EPSS identity"
        );
        for v in std::iter::once(score).chain(percentile) {
            ensure!(
                (0.0..=1.0).contains(&v.parse::<f64>()?),
                "invalid EPSS probability"
            )
        }
        emit(Document::new(
            Source::Epss,
            id,
            published,
            false,
            line.as_bytes(),
            json!({"epss":score,"percentile":percentile,"date":date,"model_version":model}),
        )?)?;
    }
    ensure!(!ids.is_empty(), "empty EPSS release");
    Ok(())
}

fn next_link(header: &str, base: &Url) -> Result<Option<Url>> {
    let mut next = None;
    // Delimiters inside URI references and quoted parameter values are data.
    fn split(s: &str, delimiter: char) -> Result<Vec<&str>> {
        let (mut quoted, mut angle, mut escaped) = (false, false, false);
        let mut parts = Vec::new();
        let mut start = 0;
        for (i, c) in s.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match c {
                '\\' if quoted => escaped = true,
                '"' if !angle => quoted = !quoted,
                '<' if !quoted && !angle => angle = true,
                '>' if !quoted && angle => angle = false,
                c if c == delimiter && !quoted && !angle => {
                    parts.push(s.get(start..i).context("invalid link")?.trim());
                    start = i + 1;
                }
                _ => (),
            }
        }
        ensure!(!quoted && !angle && !escaped, "unterminated Link header");
        parts.push(s.get(start..).context("invalid link")?.trim());
        Ok(parts)
    }
    for part in split(header, ',')? {
        let mut fields = split(part, ';')?.into_iter();
        let target = fields
            .next()
            .and_then(|v| v.strip_prefix('<')?.strip_suffix('>'))
            .context("invalid Link target")?;
        let mut is_next = false;
        for field in fields {
            let (key, value) = field.split_once('=').unwrap_or((field, ""));
            ensure!(!key.trim().is_empty(), "empty Link parameter");
            if key.trim().eq_ignore_ascii_case("rel") {
                ensure!(
                    !value.trim().trim_matches('"').is_empty(),
                    "empty Link relation"
                );
                is_next |= value
                    .trim()
                    .trim_matches('"')
                    .split_ascii_whitespace()
                    .any(|v| v.eq_ignore_ascii_case("next"));
            }
        }
        if !is_next {
            continue;
        }
        let url = base.join(target)?;
        ensure!(
            url.origin() == base.origin()
                && url.path() == base.path()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "unexpected pagination origin or path"
        );
        ensure!(next.replace(url).is_none(), "duplicate next link");
    }
    Ok(next)
}

fn github(get: &impl Get, stage: &mut Stage, window: Window) -> Result<()> {
    let mut url = Url::parse(
        "https://api.github.com/advisories?type=reviewed&sort=published&direction=asc&per_page=100",
    )?;
    if let Some((since, until)) = window {
        url.query_pairs_mut().append_pair(
            "updated",
            &format!(
                "{}..{}",
                since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            ),
        );
    }
    let mut visited = BTreeSet::new();
    loop {
        ensure!(
            visited.len() < 10_000 && visited.insert(url.to_string()),
            "pagination loop or limit"
        );
        let p = download(get, &url, RESPONSE)?;
        let rows: Vec<&RawValue> = serde_json::from_slice(&p.body)?;
        ensure!(
            window.is_some() || visited.len() > 1 || !rows.is_empty(),
            "empty GHSA catalog"
        );
        for row in rows {
            get.check()?;
            stage.push(parse_ghsa(row.get().as_bytes())?)?
        }
        match p.link.map(|l| next_link(&l, &url)).transpose()?.flatten() {
            Some(n) => url = n,
            None => break,
        }
    }
    Ok(())
}

fn csaf_identity(path: &str, advisories: bool) -> Result<String> {
    let (year, file) = path.split_once('/').context("missing CSAF year")?;
    ensure!(
        year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()),
        "invalid CSAF year"
    );
    let stem = file
        .strip_suffix(".json")
        .context("invalid CSAF filename")?;
    ensure!(
        stem.len() <= 64
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
        "invalid CSAF document path"
    );
    let id = stem.to_ascii_uppercase().replace('_', ":");
    if advisories {
        ensure!(
            id.starts_with("RHSA-") || id.starts_with("RHBA-") || id.starts_with("RHEA-"),
            "unknown Red Hat advisory"
        )
    } else {
        ensure!(valid_cve(&id), "invalid VEX id")
    }
    Ok(id)
}

fn csaf_changes(
    get: &impl Get,
    stage: &mut Stage,
    advisories: bool,
    since: DateTime<Utc>,
) -> Result<()> {
    let base = Url::parse(if advisories {
        "https://security.access.redhat.com/data/csaf/v2/advisories/"
    } else {
        "https://security.access.redhat.com/data/csaf/v2/vex/"
    })?;
    let mut changes = BTreeMap::new();
    for (index, deleted) in [("changes.csv", false), ("deletions.csv", true)] {
        let body = download(get, &base.join(index)?, RESPONSE)?.body;
        let mut csv = csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(body.as_slice());
        for row in csv.deserialize::<(String, String)>() {
            let (path, time) = row?;
            let modified = crate::sources::instant(&time)?;
            if modified <= since {
                continue;
            }
            let id = match csaf_identity(&path, advisories) {
                Ok(id) => id,
                Err(e) => {
                    ensure!(
                        stage.rejected.len() < 250,
                        "CSAF index exceeds invalid document budget"
                    );
                    stage
                        .rejected
                        .push((path.chars().take(200).collect(), e.to_string()));
                    continue;
                }
            };
            if advisories && !id.starts_with("RHSA-") {
                continue;
            }
            let last = changes.entry(path).or_insert((modified, deleted, id));
            if modified > last.0 {
                last.0 = modified;
                last.1 = deleted
            } else if modified == last.0 {
                ensure!(last.1 == deleted, "conflicting CSAF index entries")
            }
            ensure!(
                changes.len() <= 250_000,
                "CSAF index exceeds document budget"
            );
        }
    }
    let total = changes.len() + stage.rejected.len();
    for (path, (modified, deleted, id)) in changes {
        get.check()?;
        if deleted {
            let tomb = json!({"id":id,"path":path,"deleted_at":modified});
            stage.push(Document::new(
                Source::Csaf,
                &id,
                modified,
                true,
                &serde_json::to_vec(&tomb)?,
                json!({}),
            )?)?;
        } else {
            let body = download(get, &base.join(&path)?, DOCUMENT)?.body;
            match parse_csaf(&body) {
                Ok(mut d) if d.advisory.eq_ignore_ascii_case(&id) => {
                    d.modified_us = modified.timestamp_micros();
                    stage.push(d)?
                }
                Ok(_) => stage.rejected.push((path, "CSAF identity mismatch".into())),
                Err(e) => stage
                    .rejected
                    .push((path, e.to_string().chars().take(200).collect())),
            }
        }
    }
    ensure!(
        stage.rejected.is_empty()
            || (stage.rejected.len() < total && stage.rejected.len() <= (total / 1000).max(1)),
        "more than 0.1% invalid CSAF documents: {:?}",
        stage.rejected.first()
    );
    Ok(())
}

#[cfg(feature = "fuzzing")]
pub(super) fn exercise(tag: u8, bytes: &[u8]) {
    let day = NaiveDate::from_ymd_opt(2026, 11, 30);
    match tag {
        5 => {
            let _ = kev_baseline(bytes);
        }
        6 => {
            if let Some(date) = day {
                let _ = epss_day(bytes, date, |_| Ok(()));
            }
        }
        _ => {
            if let (Ok(url), Ok(s)) = (
                Url::parse("https://api.github.com/advisories"),
                std::str::from_utf8(bytes),
            ) {
                let _ = next_link(s, &url);
            }
        }
    }
}

#[cfg(test)]
#[path = "fetch_tests.rs"]
mod tests;
