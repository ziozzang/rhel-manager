use crate::sources::{decode, field, instant, list, Document, Source};
use anyhow::{ensure, Context, Result};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use std::collections::BTreeMap;

type Nodes<'a> = BTreeMap<&'a str, &'a Value>;

fn branches<'a>(
    node: &'a Value,
    products: &mut Nodes<'a>,
    platforms: &mut BTreeMap<&'a str, &'a str>,
    inherited: Option<&'a str>,
) -> Result<()> {
    for branch in list(node, "branches")? {
        let cpe = branch
            .pointer("/product/product_identification_helper/cpe")
            .and_then(Value::as_str)
            .or(inherited);
        if let Some(p) = branch.get("product") {
            let id = field(p, "product_id")?;
            if let Some(cpe) = cpe {
                if let Some(old) = platforms.insert(id, cpe) {
                    ensure!(old == cpe, "ambiguous CSAF platform");
                }
            }
            if let Some(old) = products.insert(id, p) {
                ensure!(old == p, "conflicting CSAF product {id}");
            }
        }
        branches(branch, products, platforms, cpe)?;
    }
    Ok(())
}

struct Rpm {
    package: String,
    arch: Option<String>,
    stream: String,
    nevra: Option<String>,
}

fn rpm(purl: &str, component: &str) -> Result<Option<Rpm>> {
    ensure!(purl.len() <= 4096, "oversized RPM identifier");
    let Some(path) = purl.strip_prefix("pkg:rpm/") else {
        return Ok(None);
    };
    let path = path.split('#').next().unwrap_or(path);
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let nv = path.rsplit('/').next().context("empty RPM purl")?;
    let (name, version) = nv.split_once('@').map_or((nv, None), |(n, v)| (n, Some(v)));
    let package = percent_decode_str(name).decode_utf8()?.into_owned();
    ensure!(!package.is_empty(), "empty RPM name");
    let q: BTreeMap<_, _> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| -> Result<_> {
            let (k, v) = pair.split_once('=').context("invalid purl qualifier")?;
            Ok((
                percent_decode_str(k).decode_utf8()?,
                percent_decode_str(v).decode_utf8()?,
            ))
        })
        .collect::<Result<_>>()?;
    let arch = q.get("arch").map(|v| v.to_string());
    let module = q
        .get("rpmmod")
        .map(|v| v.as_ref())
        .or_else(|| component.split_once('/').map(|(m, _)| m));
    let stream = module
        .and_then(|m| m.split_once(':'))
        .map(|(name, tail)| format!("{name}:{}", tail.split(':').next().unwrap_or(tail)))
        .unwrap_or_default();
    let mut nevra = None;
    if let (Some(v), Some(a)) = (version, arch.as_deref()) {
        let evr = percent_decode_str(v).decode_utf8()?;
        let (epoch, vr) = evr
            .split_once(':')
            .unwrap_or((q.get("epoch").map_or("0", |v| v.as_ref()), &evr));
        ensure!(
            epoch.parse::<u32>().is_ok()
                && vr
                    .rsplit_once('-')
                    .is_some_and(|(v, r)| !v.is_empty() && !r.is_empty()),
            "invalid versioned RPM"
        );
        nevra = Some(format!("{package}-{epoch}:{vr}.{a}"));
    }
    Ok(Some(Rpm {
        package,
        arch,
        stream,
        nevra,
    }))
}

fn relationship_leaf<'a>(
    mut id: &'a str,
    field_name: &str,
    relationships: &Nodes<'a>,
) -> Result<Option<&'a str>> {
    for _ in 0..64 {
        let Some(rel) = relationships.get(id) else {
            return Ok(Some(id));
        };
        if !matches!(
            field(rel, "category")?,
            "default_component_of" | "optional_component_of"
        ) {
            return Ok(None);
        }
        id = field(rel, field_name)?;
    }
    anyhow::bail!("cyclic or overly deep CSAF relationship")
}

pub fn parse_csaf(bytes: &[u8]) -> Result<Document> {
    let d = decode(bytes)?;
    let tracking = d
        .pointer("/document/tracking")
        .context("missing CSAF tracking")?;
    let id = field(tracking, "id")?;
    let tree = d.get("product_tree").unwrap_or(&Value::Null);
    let mut products = Nodes::new();
    let mut platforms = BTreeMap::new();
    branches(tree, &mut products, &mut platforms, None)?;
    for p in list(tree, "full_product_names")? {
        let id = field(p, "product_id")?;
        if let Some(old) = products.insert(id, p) {
            ensure!(old == p, "conflicting CSAF product");
        }
        if let Some(cpe) = p
            .pointer("/product_identification_helper/cpe")
            .and_then(Value::as_str)
        {
            platforms.insert(id, cpe);
        }
    }
    let mut relationships = Nodes::new();
    for rel in list(tree, "relationships")? {
        let id = field(
            rel.get("full_product_name")
                .context("missing relationship name")?,
            "product_id",
        )?;
        ensure!(
            relationships.insert(id, rel).is_none(),
            "duplicate relationship"
        );
    }
    let mut facts = BTreeMap::new();
    let mut budget = 32 * super::MIB;
    for vuln in list(&d, "vulnerabilities")? {
        let Some(cve) = vuln.get("cve").and_then(Value::as_str) else {
            continue;
        };
        let mut actions: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
        for r in list(vuln, "remediations")? {
            for p in list(r, "product_ids")? {
                actions
                    .entry(p.as_str().context("invalid remediation product")?)
                    .or_default()
                    .push(r);
            }
        }
        let mut rows = Vec::new();
        if let Some(statuses) = vuln.get("product_status") {
            for status in [
                "fixed",
                "known_affected",
                "known_not_affected",
                "under_investigation",
            ] {
                for pid in list(statuses, status)? {
                    let pid = pid.as_str().context("invalid status product")?;
                    let Some(component) =
                        relationship_leaf(pid, "product_reference", &relationships)?
                    else {
                        continue;
                    };
                    let Some(parent) =
                        relationship_leaf(pid, "relates_to_product_reference", &relationships)?
                    else {
                        continue;
                    };
                    let prod = products.get(component).context("missing CSAF component")?;
                    ensure!(products.contains_key(parent), "missing CSAF parent");
                    let (Some(purl), Some(cpe)) = (
                        prod.pointer("/product_identification_helper/purl")
                            .and_then(Value::as_str),
                        platforms.get(parent).copied(),
                    ) else {
                        continue;
                    };
                    ensure!(cpe.len() <= 2048, "oversized CPE");
                    let Some(rpm) = rpm(purl, component)? else {
                        continue;
                    };
                    let mut append = |r: Option<&&Value>| -> Result<()> {
                        ensure!(rows.len() < 100_000, "too many product projections");
                        let category = r.map(|r| field(r, "category")).transpose()?;
                        let action =
                            category.map(|s| if s == "no_fix_planned" { "wont_fix" } else { s });
                        let erratum = r
                            .and_then(|v| v.get("url"))
                            .and_then(Value::as_str)
                            .and_then(|url| url.rsplit('/').next())
                            .filter(|id| id.starts_with("RHSA-"))
                            .or_else(|| id.starts_with("RHSA-").then_some(id));
                        super::push_fact(
                            &mut rows,
                            &mut budget,
                            json!({"package":rpm.package,"cpe":cpe,"module_stream":rpm.stream,"arch":rpm.arch,"status":status,"action":action,
                            "fixed_nevra":if status=="fixed" && !matches!(rpm.arch.as_deref(),Some("src"|"nosrc")){rpm.nevra.as_ref()}else{None},"erratum":erratum}),
                        )?;
                        Ok(())
                    };
                    if let Some(rs) = actions.get(pid) {
                        for r in rs {
                            append(Some(r))?
                        }
                    } else {
                        append(None)?
                    }
                }
            }
        }
        let severity = list(vuln, "threats")?
            .iter()
            .find(|t| t["category"] == "impact" && t.get("product_ids").is_none())
            .and_then(|t| t["details"].as_str())
            .or_else(|| {
                d.pointer("/document/aggregate_severity/text")
                    .and_then(Value::as_str)
            });
        ensure!(
            facts
                .insert(
                    cve,
                    json!({"severity":severity,"products":rows,"scores":list(vuln,"scores")?})
                )
                .is_none(),
            "duplicate vulnerability"
        );
    }
    Document::new(
        Source::Csaf,
        id,
        instant(field(tracking, "current_release_date")?)?,
        false,
        bytes,
        json!(facts),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_relationships_resolve_components_and_report_cycles() -> Result<()> {
        let outer = json!({"category":"default_component_of","product_reference":"inner"});
        let inner = json!({"category":"optional_component_of","product_reference":"package"});
        let mut relations = Nodes::from([("outer", &outer), ("inner", &inner)]);
        assert_eq!(
            relationship_leaf("outer", "product_reference", &relations)?,
            Some("package")
        );
        relations.insert("package", &outer);
        assert!(relationship_leaf("outer", "product_reference", &relations).is_err());
        Ok(())
    }
    #[test]
    fn aggregate_severity_survives_public_document_projection() -> Result<()> {
        let mut sample: Value =
            serde_json::from_slice(include_bytes!("../../tests/fixtures/cve-2024-3094.json"))?;
        sample
            .get_mut("document")
            .and_then(Value::as_object_mut)
            .context("document fixture")?
            .insert("aggregate_severity".into(), json!({"text":"Important"}));
        for vulnerability in sample
            .get_mut("vulnerabilities")
            .and_then(Value::as_array_mut)
            .context("vulnerability fixture")?
        {
            vulnerability
                .as_object_mut()
                .context("vulnerability object")?
                .remove("threats");
        }
        let doc = parse_csaf(&serde_json::to_vec(&sample)?)?;
        assert!(doc
            .facts
            .as_array()
            .context("projected groups")?
            .iter()
            .any(|g| g["metrics"].as_array().is_some_and(|metrics| metrics
                .iter()
                .any(|m| m["kind"] == "severity" && m["value"] == "Important"))));
        Ok(())
    }
}
