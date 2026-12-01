use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::Rpm;
use rhel_core::rpmver::compare_evr;

struct Capability<'a> {
    name: &'a str,
    constraint: Option<(&'a str, &'a str)>,
}

impl<'a> Capability<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let mut parts = raw.split_ascii_whitespace();
        let name = parts.next()?;
        let constraint = match (parts.next(), parts.next(), parts.next()) {
            (None, None, None) => None,
            (Some(op @ ("=" | "<" | ">" | "<=" | ">=")), Some(evr), None) => Some((op, evr)),
            _ => return None, // A rich dependency needs the solver.
        };
        Some(Self { name, constraint })
    }
}

fn evr_parts(evr: &str) -> (&str, &str, &str) {
    let (epoch, vr) = evr.split_once(':').unwrap_or(("0", evr));
    let (version, release) = vr.rsplit_once('-').unwrap_or((vr, ""));
    (epoch, version, release)
}

fn overlaps(provided: Option<(&str, &str)>, required: Option<(&str, &str)>) -> bool {
    let Some((req_op, req)) = required else {
        return true;
    };
    let Some((prov_op, prov)) = provided else {
        return false;
    };
    let (pe, pv, pr) = evr_parts(prov);
    let (re, rv, rr) = evr_parts(req);
    // rpmverOverlap gives an inclusive bound without a release all releases
    // of the matching epoch/version.
    let sense = if pr.is_empty() || rr.is_empty() {
        let sense = compare_evr(pe, pv, "", re, rv, "");
        if sense.is_eq()
            && ((pr.is_empty() && !rr.is_empty() && prov_op.contains('='))
                || (rr.is_empty() && !pr.is_empty() && req_op.contains('=')))
        {
            return true;
        }
        sense
    } else {
        compare_evr(pe, pv, pr, re, rv, rr)
    };
    match sense {
        Ordering::Less => prov_op.contains('>') || req_op.contains('<'),
        Ordering::Greater => prov_op.contains('<') || req_op.contains('>'),
        Ordering::Equal => {
            (prov_op.contains('=') && req_op.contains('='))
                || (prov_op.contains('<') && req_op.contains('<'))
                || (prov_op.contains('>') && req_op.contains('>'))
        }
    }
}

/// SBOM-09. Record installed, satisfying providers only. An ambiguous virtual
/// capability does not identify which package a consumer actually depends on.
pub(crate) fn dependencies<'a>(
    packages: &[(&'a str, &'a Rpm)],
) -> BTreeMap<&'a str, BTreeSet<&'a str>> {
    let own_versions: Vec<_> = packages.iter().map(|(_, r)| r.package.evr()).collect();
    let mut providers: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for ((id, rpm), version) in packages.iter().zip(&own_versions) {
        providers
            .entry(rpm.package.name.as_str())
            .or_default()
            .push((*id, Some(("=", version.as_str()))));
        for cap in rpm
            .package
            .provides
            .iter()
            .filter_map(|p| Capability::parse(p))
        {
            providers
                .entry(cap.name)
                .or_default()
                .push((*id, cap.constraint));
        }
    }
    let mut edges = BTreeMap::new();
    for (id, rpm) in packages {
        let mut children = BTreeSet::new();
        for req in rpm
            .package
            .requires
            .iter()
            .filter_map(|r| Capability::parse(r))
        {
            if let Some(candidates) = providers.get(req.name) {
                let matches: BTreeSet<_> = candidates
                    .iter()
                    .filter(|(_, constraint)| overlaps(*constraint, req.constraint))
                    .map(|(id, _)| *id)
                    .collect();
                if matches.len() == 1 && !matches.contains(id) {
                    children.extend(matches);
                }
            }
        }
        edges.insert(*id, children);
    }
    edges
}
