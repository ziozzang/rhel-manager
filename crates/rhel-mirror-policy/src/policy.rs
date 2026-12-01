//! Selection of root packages before transaction solving.
use glob::Pattern;
use rhel_core::rpmver::compare_segments;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use crate::{Error, Package};

#[derive(Debug, Clone)]
pub struct Policy {
    pub(crate) architecture: String,
    pub(crate) weak: bool,
    include: Vec<Rule>,
    exclude: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    architecture: String,
    #[serde(default)]
    weak_dependencies: bool,
    include: Vec<RuleSpec>,
    #[serde(default)]
    exclude: Vec<RuleSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    id: String,
    repo: String,
    name: String,
    select: Selector,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Selector {
    All {},
    Exact { evr: Evr },
    Prefix { series: String },
    Range { min: Option<Evr>, max: Option<Evr> },
    LatestN { count: NonZeroUsize },
    LatestInSeries { series: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Evr {
    epoch: u32,
    version: String,
    release: Option<String>,
}

impl TryFrom<String> for Evr {
    type Error = String;
    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let (epoch, vr) = match raw.split_once(':') {
            Some((e, vr)) => (e.parse::<u32>().map_err(|_| "invalid RPM epoch")?, vr),
            None => (0, raw.as_str()),
        };
        let (version, release) = vr.split_once('-').map_or((vr, None), |(v, r)| (v, Some(r)));
        let valid = |s: &str| {
            !s.is_empty()
                && !s.bytes().any(|b| {
                    b.is_ascii_whitespace() || b == b':' || b == b'-' || b.is_ascii_control()
                })
        };
        if !valid(version) || release.is_some_and(|r| !valid(r)) {
            return Err(format!("invalid RPM EVR {raw:?}"));
        }
        Ok(Self {
            epoch,
            version: version.into(),
            release: release.map(str::to_owned),
        })
    }
}

impl From<Evr> for String {
    fn from(e: Evr) -> String {
        let mut s = format!("{}:{}", e.epoch, e.version);
        if let Some(r) = e.release {
            s.push('-');
            s.push_str(&r);
        }
        s
    }
}

impl Evr {
    pub fn compare(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| compare_segments(&self.version, &other.version))
            .then_with(|| match (&self.release, &other.release) {
                (Some(a), Some(b)) => compare_segments(a, b),
                // rpmverCmp compares release presence before its segments.
                (a, b) => a.is_some().cmp(&b.is_some()),
            })
    }
}

#[derive(Clone, Debug)]
struct Rule {
    id: String,
    repo: Pattern,
    name: Pattern,
    select: Selector,
}

impl Rule {
    fn applies_to(&self, package: &Package) -> bool {
        self.repo.matches(&package.repository) && self.name.matches(&package.name)
    }
}

impl Selector {
    fn matches(&self, e: &Evr) -> bool {
        match self {
            Self::Exact { evr } if evr.release.is_none() => {
                e.epoch == evr.epoch && compare_segments(&e.version, &evr.version).is_eq()
            }
            Self::Exact { evr } => e.compare(evr).is_eq(),
            Self::Prefix { series } | Self::LatestInSeries { series } => e
                .version
                .strip_prefix(series)
                .is_some_and(|s| s.is_empty() || s.starts_with(['.', '~', '^'])),
            Self::Range { min, max } => {
                min.as_ref().is_none_or(|m| !e.compare(m).is_lt())
                    && max.as_ref().is_none_or(|m| e.compare(m).is_lt())
            }
            Self::All {} | Self::LatestN { .. } => true,
        }
    }

    fn limit(&self) -> Option<usize> {
        match self {
            Self::LatestN { count } => Some(count.get()),
            Self::LatestInSeries { .. } => Some(1),
            _ => None,
        }
    }
}

impl Policy {
    pub fn from_toml(input: &str) -> Result<Self, Error> {
        Self::compile(toml::from_str(input)?)
    }

    pub fn from_yaml(input: &str) -> Result<Self, Error> {
        Self::compile(serde_saphyr::from_str(input)?)
    }

    fn compile(d: Document) -> Result<Self, Error> {
        if d.architecture.is_empty()
            || !d
                .architecture
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || matches!(d.architecture.as_str(), "noarch" | "src" | "nosrc")
        {
            return Err(Error::Policy("expected a target RPM architecture".into()));
        }
        if d.include.is_empty() {
            return Err(Error::Policy(
                "at least one include rule is required".into(),
            ));
        }
        let mut ids = BTreeSet::new();
        let mut compile = |s: RuleSpec| {
            if s.id.trim().is_empty()
                || !ids.insert(s.id.clone())
                || s.repo.is_empty()
                || s.name.is_empty()
            {
                return Err(Error::Policy(format!(
                    "empty pattern or empty/duplicate rule id {:?}",
                    s.id
                )));
            }
            match &s.select {
                Selector::Prefix { series } | Selector::LatestInSeries { series }
                    if series.split('.').any(|part| {
                        part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit())
                    }) =>
                {
                    return Err(Error::Policy(format!(
                        "{}: expected a dotted numeric series",
                        s.id
                    )))
                }
                Selector::Range { min, max }
                    if (min.is_none() && max.is_none())
                        || min
                            .as_ref()
                            .zip(max.as_ref())
                            .is_some_and(|(a, b)| !a.compare(b).is_lt()) =>
                {
                    return Err(Error::Policy(format!("{}: empty or inverted range", s.id)))
                }
                _ => {}
            }
            Ok(Rule {
                id: s.id,
                name: Pattern::new(&s.name)?,
                repo: Pattern::new(&s.repo)?,
                select: s.select,
            })
        };
        Ok(Self {
            architecture: d.architecture,
            weak: d.weak_dependencies,
            include: d
                .include
                .into_iter()
                .map(&mut compile)
                .collect::<Result<_, _>>()?,
            exclude: d
                .exclude
                .into_iter()
                .map(compile)
                .collect::<Result<_, _>>()?,
        })
    }

    pub(crate) fn select(&self, packages: &BTreeMap<u32, Package>) -> Selection {
        let arch: BTreeSet<_> = packages
            .iter()
            .filter(|(_, p)| p.arch == "noarch" || p.arch == self.architecture)
            .map(|(&k, _)| k)
            .collect();
        let excluded = apply(&self.exclude, &arch, packages);
        let allowed = arch
            .into_iter()
            .filter(|id| !excluded.contains_key(id))
            .collect();
        let roots = apply(&self.include, &allowed, packages);
        // A dependency must not silently reintroduce a discarded build of a managed family.
        // Unmanaged names remain available across all repositories.
        let allowed = packages
            .iter()
            .filter(|(id, p)| {
                allowed.contains(id)
                    && (roots.contains_key(id) || !self.include.iter().any(|r| r.applies_to(p)))
            })
            .map(|(&id, _)| id)
            .collect();
        let matched: BTreeSet<_> = roots.values().flatten().collect();
        let unmatched = self
            .include
            .iter()
            .filter(|r| !matched.contains(&r.id))
            .map(|r| r.id.clone())
            .collect();
        Selection {
            allowed,
            roots,
            unmatched,
        }
    }
}

pub(crate) struct Selection {
    pub unmatched: Vec<String>,
    pub allowed: BTreeSet<u32>,
    pub roots: BTreeMap<u32, Vec<String>>,
}

fn apply(
    rules: &[Rule],
    allowed: &BTreeSet<u32>,
    packages: &BTreeMap<u32, Package>,
) -> BTreeMap<u32, Vec<String>> {
    let mut result = BTreeMap::<_, Vec<_>>::new();
    for rule in rules {
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for (id, p) in packages.iter().filter(|(id, _)| allowed.contains(id)) {
            if rule.applies_to(p) && rule.select.matches(&p.evr) {
                groups
                    .entry((&p.repository, &p.name, &p.arch))
                    .or_default()
                    .push((id, p));
            }
        }
        for mut group in groups.into_values() {
            group.sort_by(|(_, a), (_, b)| b.evr.compare(&a.evr));
            let mut previous: Option<&Evr> = None;
            let mut rank = 0;
            for (&id, p) in group {
                if previous.is_none_or(|e| !e.compare(&p.evr).is_eq()) {
                    rank += 1;
                }
                if rule.select.limit().is_some_and(|n| rank > n) {
                    break;
                }
                previous = Some(&p.evr);
                result.entry(id).or_default().push(rule.id.clone());
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_is_per_repository_name_and_arch_and_keeps_evr_ties() -> Result<(), Error> {
        let policy = Policy::from_toml("architecture='x86_64'\n[[include]]\nid='tip'\nrepo='*'\nname='lib*'\nselect={kind='latest-n',count=1}")?;
        let mut catalog = BTreeMap::new();
        for (i, (repo, name, arch, evr)) in [
            ("a", "lib", "x86_64", "1"),
            ("a", "lib", "x86_64", "2"),
            ("a", "lib", "x86_64", "02"),
            ("b", "lib", "x86_64", "1"),
            ("a", "lib", "noarch", "1"),
            ("a", "libx", "x86_64", "1"),
            ("a", "lib", "aarch64", "3"),
            ("a", "dep", "noarch", "1"),
        ]
        .into_iter()
        .enumerate()
        {
            catalog.insert(
                i as u32,
                Package {
                    repository: repo.into(),
                    name: name.into(),
                    arch: arch.into(),
                    evr: Evr::try_from(evr.to_owned()).map_err(Error::Policy)?,
                    location: String::new(),
                    checksum: String::new(),
                },
            );
        }
        let selection = policy.select(&catalog);
        assert_eq!(
            selection.roots.into_keys().collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5]
        );
        assert_eq!(selection.allowed, BTreeSet::from([1, 2, 3, 4, 5, 7]));
        Ok(())
    }
}
