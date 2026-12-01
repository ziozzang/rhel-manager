//! Wire projection of evidence::Revision and evidence::Facts. The source bytes remain authoritative.
use crate::sources::{field, list, Source};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn metric(
    kind: &str,
    value: Option<&Value>,
    vector: Option<&Value>,
    version: Option<&str>,
    issuer: &str,
) -> Value {
    let number = value.filter(|n| !n.is_null()).map(|v| {
        v.as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| v.to_string())
    });
    let vector = vector.and_then(Value::as_str);
    let version = version.or_else(|| {
        vector?
            .strip_prefix("CVSS:")?
            .split_once('/')
            .map(|(v, _)| v)
    });
    json!({"kind":kind,"value":number,"vector":vector,"version":version,"issuer":issuer})
}

pub(crate) fn project(
    source: Source,
    id: &str,
    mut f: Value,
    withdrawn: bool,
) -> Result<(Value, Value)> {
    let mut groups = Vec::new();
    let empty = |ids: Vec<String>, metrics: Vec<Value>, products: Value, ranges: Value| json!({"vulnerabilities":ids,"metrics":metrics,"products":products,"ranges":ranges});
    if source == Source::Csaf {
        if withdrawn {
            if super::fetch::valid_cve(id) {
                groups.push(empty(vec![id.to_owned()], vec![], json!([]), json!([])));
            }
            return Ok((json!(groups), Value::Null));
        }
        for (cve, v) in f.as_object_mut().context("missing CSAF groups")?.iter_mut() {
            let mut metrics = Vec::new();
            if let Some(level) = v["severity"].as_str() {
                metrics.push(json!({"kind":"severity", "value":level, "version":null, "vector":null, "issuer":"Red Hat"}));
            }
            for s in list(v, "scores")? {
                for k in ["cvss_v2", "cvss_v3", "cvss_v4"] {
                    if let Some(c) = s.get(k) {
                        metrics.push(metric(
                            "CVSS",
                            c.get("baseScore"),
                            c.get("vectorString"),
                            c.get("version").and_then(Value::as_str),
                            "Red Hat",
                        ))
                    }
                }
            }
            groups.push(empty(
                vec![cve.clone()],
                metrics,
                v.get_mut("products").map(Value::take).unwrap_or(json!([])),
                json!([]),
            ));
        }
        return Ok((json!(groups), Value::Null));
    }
    let aliases = list(&f, "aliases")?
        .iter()
        .filter_map(|a| a.as_str().or_else(|| a.get("value")?.as_str()))
        .filter(|s| s.starts_with("CVE-"))
        .collect::<BTreeSet<_>>();
    let ids = if aliases.is_empty() {
        vec![id.to_owned()]
    } else {
        aliases.into_iter().map(str::to_owned).collect()
    };
    if withdrawn {
        if let Some(obj) = f.as_object_mut() {
            for key in [
                "cvss",
                "cvss_severities",
                "severity",
                "metrics",
                "configurations",
                "ranges",
            ] {
                obj.remove(key);
            }
        }
        return Ok((json!([empty(ids, vec![], json!([]), json!([]))]), f));
    }
    let mut metrics = Vec::new();
    match source {
        Source::Kev => metrics.push(metric("KEV", f.get("listed"), None, None, "CISA")),
        Source::Epss => {
            for k in ["epss", "percentile"] {
                if f.get(k).is_some_and(|v| !v.is_null()) {
                    metrics.push(metric(
                        k,
                        f.get(k),
                        None,
                        f.get("model_version").and_then(Value::as_str),
                        "FIRST",
                    ))
                }
            }
        }
        Source::Osv | Source::GoVulnDb | Source::RustSec => {
            for s in list(&f, "severity")? {
                metrics.push(metric(
                    field(s, "type")?,
                    None,
                    s.get("score"),
                    None,
                    source.family(),
                ))
            }
        }
        Source::Ghsa => {
            if let Some(severities) = f.get("cvss_severities").and_then(Value::as_object) {
                for (kind, v) in severities {
                    if v.get("vector_string")
                        .and_then(Value::as_str)
                        .is_none_or(str::is_empty)
                    {
                        continue;
                    }
                    metrics.push(metric(
                        kind,
                        v.get("score"),
                        v.get("vector_string"),
                        None,
                        "GitHub",
                    ))
                }
            } else if let Some(v) = f.get("cvss").filter(|v| {
                v.get("vector_string")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            }) {
                metrics.push(metric(
                    "CVSS",
                    v.get("score"),
                    v.get("vector_string"),
                    None,
                    "GitHub",
                ))
            }
        }
        Source::Nvd => {
            if let Some(m) = f.get("metrics").and_then(Value::as_object) {
                for (kind, rows) in m {
                    for r in rows.as_array().into_iter().flatten() {
                        if let Some(c) = r.get("cvssData") {
                            metrics.push(metric(
                                kind,
                                c.get("baseScore"),
                                c.get("vectorString"),
                                c.get("version").and_then(Value::as_str),
                                r.get("source").and_then(Value::as_str).unwrap_or("NVD"),
                            ))
                        }
                    }
                }
            }
        }
        Source::Csaf => (),
    }
    let ranges = f
        .as_object_mut()
        .and_then(|o| o.remove("ranges"))
        .unwrap_or(json!([]));
    groups.push(empty(ids, metrics, json!([]), ranges));
    Ok((json!(groups), f))
}
