//! Normalize only version schemes understood by the consuming core. Unknown syntax stays in raw evidence.
use crate::sources::{field, list};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::str::FromStr;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Beginning,
    Sem(semver::Version),
    Pep(pep440_rs::Version),
    Maven(mvn_version::ComparableVersion),
}

fn key(eco: &str, s: &str) -> Result<Key> {
    ensure!(
        !s.is_empty() && s.len() <= 512 && s.bytes().all(|b| b.is_ascii_graphic()),
        "invalid version"
    );
    Ok(match eco {
        "PyPI" => Key::Pep(pep440_rs::Version::from_str(s)?),
        "Maven" => Key::Maven(mvn_version::ComparableVersion::new(s)),
        "Go" | "npm" | "crates.io" => {
            let s = if eco != "crates.io" {
                s.strip_prefix('v').unwrap_or(s)
            } else {
                s
            };
            let mut s = s.to_owned();
            if eco == "Go" && s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                for _ in s.matches('.').count()..2 {
                    s.push_str(".0")
                }
            }
            let mut parsed = semver::Version::parse(&s)?;
            parsed.build = semver::BuildMetadata::EMPTY;
            Key::Sem(parsed)
        }
        _ => bail!("unsupported version scheme"),
    })
}
pub(crate) fn ecosystem(s: &str) -> Option<&'static str> {
    match s {
        "Go" | "go" | "golang" => Some("Go"),
        "npm" => Some("npm"),
        "crates.io" | "rust" => Some("crates.io"),
        "PyPI" | "pip" | "pypi" => Some("PyPI"),
        "Maven" | "maven" => Some("Maven"),
        _ => None,
    }
}

struct Bound<'a> {
    key: Key,
    version: &'a str,
    inclusive: bool,
}
impl<'a> Bound<'a> {
    fn new(eco: &str, version: &'a str, inclusive: bool) -> Result<Self> {
        Ok(Self {
            key: key(eco, version)?,
            version,
            inclusive,
        })
    }
    fn wire(&self) -> Value {
        json!({"version":self.version,"inclusive":self.inclusive})
    }
}
fn interval(lo: Option<&Bound>, hi: Option<&Bound>) -> Option<Value> {
    if lo
        .zip(hi)
        .is_some_and(|(l, h)| l.key > h.key || (l.key == h.key && !(l.inclusive && h.inclusive)))
    {
        return None;
    }
    Some(json!({"Interval":{"lower":lo.map(Bound::wire),"upper":hi.map(Bound::wire)}}))
}

pub(crate) fn osv(eco: &str, r: &Value) -> Result<Vec<Value>> {
    let events = list(r, "events")?;
    ensure!(!events.is_empty(), "empty OSV event list");
    if field(r, "type")? == "GIT" {
        return Ok(vec![
            json!({"Git":{"repo":field(r,"repo")?,"events":serde_json::to_string(events)?}}),
        ]);
    }
    ensure!(
        matches!(field(r, "type")?, "ECOSYSTEM" | "SEMVER"),
        "unknown range type"
    );
    let mut ordered = Vec::new();
    let mut cap: Option<Bound> = None;
    let mut unlimited = false;
    for e in events {
        let obj = e
            .as_object()
            .filter(|o| o.len() == 1)
            .context("invalid OSV event")?;
        let (kind, v) = obj.iter().next().context("empty event")?;
        let v = v.as_str().context("invalid event version")?;
        if kind == "limit" {
            if v == "*" {
                unlimited = true;
                continue;
            }
            let b = Bound::new(eco, v, false)?;
            if cap.as_ref().is_none_or(|old| old.key < b.key) {
                cap = Some(b)
            }
        } else {
            ensure!(
                matches!(kind.as_str(), "introduced" | "fixed" | "last_affected"),
                "unknown OSV event"
            );
            let k = if kind == "introduced" && v == "0" {
                Key::Beginning
            } else {
                key(eco, v)?
            };
            ordered.push((k, kind, v));
        }
    }
    if unlimited {
        cap = None
    }
    ordered.sort_by(|a, b| a.0.cmp(&b.0));
    let mut active = false;
    let mut lower = None;
    let mut result = Vec::new();
    for (k, kind, v) in ordered {
        if kind == "introduced" {
            if !active {
                lower = if k == Key::Beginning {
                    None
                } else {
                    Some(Bound {
                        key: k,
                        version: v,
                        inclusive: true,
                    })
                }
            }
            active = true;
        } else if active {
            let end = Bound {
                key: k,
                version: v,
                inclusive: kind == "last_affected",
            };
            let high = cap.as_ref().filter(|c| c.key <= end.key).unwrap_or(&end);
            result.extend(interval(lower.as_ref(), Some(high)));
            active = false;
        }
    }
    if active {
        result.extend(interval(lower.as_ref(), cap.as_ref()))
    }
    Ok(result)
}

pub(crate) fn ghsa(eco: &str, s: &str) -> Result<Vec<Value>> {
    let mut result = Vec::new();
    for alternatives in s.split("||") {
        let (mut lo, mut hi): (Option<Bound>, Option<Bound>) = (None, None);
        for term in alternatives.split(',').map(str::trim) {
            let (op, v) = ["<=", ">=", "==", "<", ">", "="]
                .iter()
                .find_map(|op| term.strip_prefix(op).map(|v| (*op, v.trim())))
                .unwrap_or(("=", term));
            ensure!(
                !v.contains(['*', '[', ']', '(', ')', '^', '~', '!', '<', '>', '=']),
                "unsupported GHSA expression"
            );
            if matches!(op, ">" | ">=" | "=" | "==") {
                let b = Bound::new(eco, v, op != ">")?;
                if lo
                    .as_ref()
                    .is_none_or(|l| b.key > l.key || b.key == l.key && !b.inclusive)
                {
                    lo = Some(b)
                }
            }
            if op.starts_with('<') || op.starts_with('=') {
                let b = Bound::new(eco, v, op != "<")?;
                if hi
                    .as_ref()
                    .is_none_or(|h| b.key < h.key || b.key == h.key && !b.inclusive)
                {
                    hi = Some(b)
                }
            }
        }
        result.extend(interval(lo.as_ref(), hi.as_ref()))
    }
    Ok(result)
}
