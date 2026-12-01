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
    Maven(super::maven::Version),
}

fn key(eco: &str, s: &str) -> Result<Key> {
    ensure!(
        !s.is_empty() && s.len() <= 512 && s.bytes().all(|b| b.is_ascii_graphic()),
        "invalid version"
    );
    Ok(match eco {
        "PyPI" => Key::Pep(pep440_rs::Version::from_str(s)?),
        "Maven" => Key::Maven(super::maven::Version::parse(s)?),
        "Go" | "npm" | "crates.io" => {
            let s = if eco != "crates.io" {
                s.strip_prefix('v').unwrap_or(s)
            } else {
                s
            };
            let mut s = s.to_owned();
            if eco == "Go" {
                let toolchain = s.strip_prefix("go").unwrap_or(&s);
                if let Some((base, tag, number)) = ["beta", "rc"].iter().find_map(|tag| {
                    let (base, n) = toolchain.split_once(tag)?;
                    (base.matches('.').count() == 1
                        && base.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                        && !n.is_empty()
                        && n.bytes().all(|b| b.is_ascii_digit()))
                    .then_some((base, tag, n))
                }) {
                    s = format!("{base}.0-{tag}.{number}");
                } else if toolchain.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                    s = toolchain.to_string();
                    for _ in s.matches('.').count()..2 {
                        s.push_str(".0");
                    }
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
        let version = match &self.key {
            Key::Sem(v) => v.to_string(),
            Key::Pep(v) => v.to_string(),
            _ => self.version.to_owned(),
        };
        json!({"version":version,"inclusive":self.inclusive})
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
    ordered.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| (a.1 != "introduced").cmp(&(b.1 != "introduced")))
            .then_with(|| b.1.cmp(a.1))
            .then_with(|| a.2.cmp(b.2))
    });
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn native_comparison_oracles() {
        for line in include_str!("../../tests/fixtures/ecosystem.tsv").lines() {
            let cols: Vec<_> = line.split('\t').collect();
            let eco = if cols[0] == "Cargo" {
                "crates.io"
            } else {
                cols[0]
            };
            let actual = key(eco, cols[1]).unwrap().cmp(&key(eco, cols[2]).unwrap());
            assert_eq!(actual as i32, cols[3].parse::<i32>().unwrap(), "{line}");
        }
    }

    #[test]
    fn equivalent_events_close_in_either_order() {
        for (eco, a, b) in [
            ("Go", "v1.0.0+a", "1.0.0+b"),
            ("PyPI", "1.0", "1.0.0"),
            ("Maven", "1.0-20240101120000", "1-20240101120000"),
        ] {
            for events in [
                json!([{"fixed":a},{"introduced":b}]),
                json!([{"introduced":b},{"fixed":a}]),
            ] {
                assert!(osv(eco, &json!({"type":"ECOSYSTEM","events":events}))
                    .unwrap()
                    .is_empty());
            }
            assert!(ghsa(eco, &format!("> {a}, <= {b}")).unwrap().is_empty());
        }
        assert_eq!(
            ghsa("Go", ">= go1.20beta1, < 1.21rc1").unwrap(),
            [
                json!({"Interval":{"lower":{"version":"1.20.0-beta.1","inclusive":true},"upper":{"version":"1.21.0-rc.1","inclusive":false}}})
            ]
        );
        assert!(key("Maven", "${project.version}").is_err());
        assert!(key("Maven", "1.rc-1").is_err());
    }

    proptest! {
        #[test]
        fn maven_total_order(a in "[0-9]{1,30}([.-](alpha|rc|sp|[0-9]{1,30}))?",b in "[0-9]{1,30}([.-](beta|rc|sp|[0-9]{1,30}))?",c in "[0-9]{1,30}([.-](alpha|beta|sp|[0-9]{1,30}))?") {
            let (a,b,c)=(key("Maven",&a).unwrap(),key("Maven",&b).unwrap(),key("Maven",&c).unwrap());
            prop_assert!(a.cmp(&b)==b.cmp(&a).reverse());
            prop_assert!((a==b)==a.cmp(&b).is_eq());
            prop_assert!(!(a<=b && b<=c) || a<=c);
        }
    }
}
