use crate::sources::{decode, field, instant, list, ranges, Document, Source};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

fn revision_time(
    d: &Value,
    modified: &str,
    withdrawal: &str,
) -> Result<(chrono::DateTime<chrono::Utc>, bool)> {
    let updated = instant(field(d, modified)?)?;
    match d.get(withdrawal) {
        None | Some(Value::Null) => Ok((updated, false)),
        Some(v) => Ok((
            updated.max(instant(v.as_str().context("invalid withdrawal")?)?),
            true,
        )),
    }
}

pub fn parse_osv(publisher: Source, bytes: &[u8]) -> Result<Document> {
    ensure!(
        matches!(publisher, Source::Osv | Source::RustSec | Source::GoVulnDb),
        "invalid OSV source"
    );
    let d = decode(bytes)?;
    let id = field(&d, "id")?;
    let mut rows = Vec::new();
    let mut git_ranges = Vec::new();
    let mut unprojected = 0;
    let mut budget = 32 * super::MIB;
    let (modified, retired) = revision_time(&d, "modified", "withdrawn")?;
    if !retired {
        for a in list(&d, "affected")? {
            let pkg = a.get("package");
            let supported = pkg
                .and_then(|p| p.get("ecosystem")?.as_str())
                .and_then(ranges::ecosystem);
            let Some(eco) = supported else {
                let ranges = list(a, "ranges")?;
                unprojected += list(a, "versions")?.len() + ranges.len();
                for r in ranges
                    .iter()
                    .filter(|r| r.get("type").and_then(Value::as_str) == Some("GIT"))
                {
                    super::push_fact(
                        &mut git_ranges,
                        &mut budget,
                        json!({"package":pkg,"range":r}),
                    )?;
                }
                continue;
            };
            let name = field(pkg.context("missing package")?, "name")?;
            let mut add = |constraint: Value| {
                super::push_fact(
                    &mut rows,
                    &mut budget,
                    json!({"ecosystem":eco,"package":name,"constraint":constraint}),
                )
            };
            for v in list(a, "versions")? {
                let version = v.as_str().context("invalid exact version")?;
                if version.is_empty()
                    || version.len() > 512
                    || !version.bytes().all(|b| b.is_ascii_graphic())
                {
                    unprojected += 1;
                    continue;
                }
                add(json!({"Exact":version}))?
            }
            for r in list(a, "ranges")? {
                match ranges::osv(eco, r) {
                    Ok(cs) => cs.into_iter().try_for_each(&mut add)?,
                    Err(_) => unprojected += 1,
                }
            }
        }
    }
    Document::new(
        publisher,
        id,
        modified,
        retired,
        bytes,
        json!({"aliases":list(&d,"aliases")?,"ranges":rows,"unprojected":unprojected,"git_ranges":git_ranges,"severity":list(&d,"severity")?}),
    )
}

pub fn parse_ghsa(bytes: &[u8]) -> Result<Document> {
    let d = decode(bytes)?;
    let mut rows = Vec::new();
    let mut unprojected = 0;
    let mut budget = 32 * super::MIB;
    let (modified, retired) = revision_time(&d, "updated_at", "withdrawn_at")?;
    if !retired {
        for a in list(&d, "vulnerabilities")? {
            let p = a.get("package").context("missing GHSA package")?;
            let name = field(p, "name")?;
            let Some(eco) = ranges::ecosystem(field(p, "ecosystem")?) else {
                unprojected += 1;
                continue;
            };
            let constraints =
                field(a, "vulnerable_version_range").and_then(|s| ranges::ghsa(eco, s));
            match constraints {
                Ok(cs) => {
                    for c in cs {
                        super::push_fact(
                            &mut rows,
                            &mut budget,
                            json!({"ecosystem":eco,"package":name,"constraint":c}),
                        )?
                    }
                }
                Err(_) => unprojected += 1,
            }
        }
    }
    Document::new(
        Source::Ghsa,
        field(&d, "ghsa_id")?,
        modified,
        retired,
        bytes,
        json!({"aliases":list(&d,"identifiers")?,"ranges":rows,"unprojected":unprojected,"cvss":d.get("cvss"),"cvss_severities":d.get("cvss_severities")}),
    )
}

pub fn parse_nvd(bytes: &[u8]) -> Result<Document> {
    let d = decode(bytes)?;
    let cve = d.get("cve").context("missing NVD CVE")?;
    let s = field(cve, "lastModified")?;
    let t = instant(s).or_else(|_| instant(&format!("{s}Z")))?;
    let withdrawn = cve.get("vulnStatus").and_then(Value::as_str) == Some("Rejected");
    // configurations is a boolean expression. Never flatten its leaves into affected packages.
    Document::new(
        Source::Nvd,
        field(cve, "id")?,
        t,
        withdrawn,
        bytes,
        json!({
            "configurations":list(cve,"configurations")?,"metrics":cve.get("metrics")
        }),
    )
}
