//! Which packages of a repository to mirror.
//!
//! `all` keeps every package, `latest` keeps the newest build of each name and
//! architecture, and `cuda-latest` keeps the newest release of one CUDA major
//! version (toolkit, CUDA-flavoured libraries, current drivers) plus every
//! package of the same repository those need to install.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use anyhow::{bail, Result};
use rhel_repocache::richdep::{parse_rich_dep, usrmove_alias, RichExpr};
use rhel_secdb_core::rpmver::{check_evr_match, evr_compare};
use serde::{Deserialize, Serialize};

use crate::metadata::{ModuleDoc, Pkg};

/// Provider lookup: capability name, comparison flag, EVR -> package indices.
type Lookup<'a> = dyn Fn(&str, Option<&str>, &str) -> Vec<usize> + 'a;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Selection {
    /// Every package in the repository (after the architecture filter).
    All,
    /// Retention: the newest `count` builds of every package name and
    /// architecture (modular packages: the newest `count` versions of every
    /// module stream), plus exact older versions those builds require. Older
    /// builds are dropped, e.g. a curl security update replaces the old curl.
    Latest {
        #[serde(default = "one")]
        count: usize,
        /// Per-name exceptions, e.g. `{"names": "kernel*", "count": 5}`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        overrides: Vec<KeepOverride>,
    },
    /// Newest CUDA `major.minor` toolkit with matching libraries and drivers.
    CudaLatest {
        major: u32,
        /// Extra NVIDIA driver versions to keep (several branches, RHEL minors).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drivers: Option<DriverPolicy>,
    },
}

fn one() -> usize {
    1
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeepOverride {
    /// Package name pattern; `*` matches any run of characters.
    pub names: String,
    pub count: usize,
}

/// Shell-style match supporting only `*`.
pub fn glob_match(pat: &str, s: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == s;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !s.starts_with(first) || !s.ends_with(last) || s.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &s[first.len()..s.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

/// Which NVIDIA driver builds to keep besides those the newest CUDA needs.
///
/// For every driver branch (the leading number, e.g. 535, 580) at or above
/// `min_branch`, keep the newest version of the branch, plus, for every listed
/// RHEL 9 minor release, the newest version of the branch that has
/// precompiled kernel modules for that release together with those modules.
/// Each kept version brings its user-space packages and DKMS (build on the
/// host) module packages.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DriverPolicy {
    /// RHEL 9 minor releases, e.g. `[2, 3, 4, 5, 6, 7, 8]` for 9.2 to 9.8.
    pub el_minors: Vec<u32>,
    /// Oldest driver branch to keep; 0 keeps every branch.
    #[serde(default)]
    pub min_branch: u32,
}

#[derive(Debug, Default)]
pub struct SelectionResult {
    /// Indices into the parsed package list.
    pub selected: Vec<usize>,
    pub roots: usize,
    /// Requirements no package of this repository provides (normally the base
    /// OS: glibc, BaseOS/AppStream libraries, EPEL `dkms`, ...).
    pub external: BTreeMap<String, usize>,
    pub notes: Vec<String>,
    /// Indices of `modules.yaml` documents to publish. `None` = publish the
    /// upstream file unchanged.
    pub modules_kept: Option<Vec<usize>>,
}

fn arch_ok(p: &Pkg, arches: &[String]) -> bool {
    if p.arch == "src" || p.arch == "nosrc" {
        return arches.iter().any(|a| a == "src");
    }
    arches.is_empty() || arches.iter().any(|a| a == &p.arch)
}

fn newest(pkgs: &[Pkg], idx: impl IntoIterator<Item = usize>) -> Option<usize> {
    idx.into_iter().max_by(|&a, &b| cmp_pkg(&pkgs[a], &pkgs[b]))
}

fn cmp_pkg(a: &Pkg, b: &Pkg) -> Ordering {
    evr_compare(&a.evr(), &b.evr())
        .then_with(|| (a.arch != "noarch").cmp(&(b.arch != "noarch")))
        .then_with(|| a.location.cmp(&b.location))
}

pub fn select(
    pkgs: &[Pkg],
    arches: &[String],
    selection: &Selection,
    modules: &[ModuleDoc],
) -> Result<SelectionResult> {
    let base: Vec<usize> = (0..pkgs.len())
        .filter(|&i| arch_ok(&pkgs[i], arches))
        .collect();
    match selection {
        Selection::All => Ok(SelectionResult {
            roots: base.len(),
            selected: base,
            modules_kept: None,
            ..Default::default()
        }),
        Selection::Latest { count, overrides } => {
            Ok(latest_n(pkgs, &base, *count, overrides, modules))
        }
        Selection::CudaLatest { major, drivers } => {
            let mut r = cuda_latest(pkgs, base, *major, drivers.as_ref())?;
            r.modules_kept = Some(modules_fully_kept(pkgs, &r.selected, modules));
            Ok(r)
        }
    }
}

/// Module documents whose every artifact present in this repository is kept,
/// plus all non-modulemd documents.
fn modules_fully_kept(pkgs: &[Pkg], selected: &[usize], modules: &[ModuleDoc]) -> Vec<usize> {
    let all: HashMap<String, usize> = pkgs
        .iter()
        .enumerate()
        .map(|(i, p)| (p.module_nevra(), i))
        .collect();
    let sel: HashSet<usize> = selected.iter().copied().collect();
    modules
        .iter()
        .enumerate()
        .filter(|(_, d)| match &d.modulemd {
            None => true,
            Some(m) => {
                let present: Vec<usize> = m
                    .artifacts
                    .iter()
                    .filter_map(|a| all.get(a).copied())
                    .collect();
                !present.is_empty() && present.iter().all(|i| sel.contains(i))
            }
        })
        .map(|(i, _)| i)
        .collect()
}

fn latest_n(
    pkgs: &[Pkg],
    base: &[usize],
    count: usize,
    overrides: &[KeepOverride],
    modules: &[ModuleDoc],
) -> SelectionResult {
    let keep_for = |name: &str| {
        overrides
            .iter()
            .find(|o| glob_match(&o.names, name))
            .map(|o| o.count)
            .unwrap_or(count)
            .max(1)
    };
    let in_base: HashSet<usize> = base.iter().copied().collect();
    let by_nevra: HashMap<String, usize> =
        base.iter().map(|&i| (pkgs[i].module_nevra(), i)).collect();

    // Modular packages follow their module versions: per (name, stream,
    // context, arch) keep the newest `count` module versions and all their RPMs.
    let mut modular: HashSet<usize> = HashSet::new();
    let mut groups: BTreeMap<(String, String, String, String), Vec<usize>> = BTreeMap::new();
    for (di, d) in modules.iter().enumerate() {
        if let Some(m) = &d.modulemd {
            for a in &m.artifacts {
                if let Some(&i) = by_nevra.get(a) {
                    modular.insert(i);
                }
            }
            groups
                .entry((
                    m.name.clone(),
                    m.stream.clone(),
                    m.context.clone(),
                    m.arch.clone(),
                ))
                .or_default()
                .push(di);
        }
    }
    let mut roots: HashSet<usize> = HashSet::new();
    let mut docs_kept: HashSet<usize> = HashSet::new();
    for ((name, ..), mut docs) in groups {
        docs.sort_by_key(|&di| std::cmp::Reverse(modules[di].modulemd.as_ref().map(|m| m.version)));
        for &di in docs.iter().take(keep_for(&name)) {
            docs_kept.insert(di);
            if let Some(m) = &modules[di].modulemd {
                roots.extend(m.artifacts.iter().filter_map(|a| by_nevra.get(a).copied()));
            }
        }
    }
    // Everything else: newest `count` builds per name and architecture.
    let mut by_key: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    for &i in base {
        if !modular.contains(&i) {
            by_key
                .entry((pkgs[i].name.as_str(), pkgs[i].arch.as_str()))
                .or_default()
                .push(i);
        }
    }
    for ((name, _), mut v) in by_key {
        v.sort_by(|&a, &b| cmp_pkg(&pkgs[b], &pkgs[a]));
        v.dedup_by(|a, b| pkgs[*a].evr() == pkgs[*b].evr() && pkgs[*a].arch == pkgs[*b].arch);
        roots.extend(v.into_iter().take(keep_for(name)));
    }
    // Non-modular candidates only for the closure, so dropped module versions
    // are not pulled back in through ordinary dependencies.
    let pool: Vec<usize> = base
        .iter()
        .copied()
        .filter(|i| !modular.contains(i) || roots.contains(i))
        .collect();
    let mut roots: Vec<usize> = roots.into_iter().filter(|i| in_base.contains(i)).collect();
    roots.sort_unstable();
    let mut res = closure(pkgs, &[&pool], &roots);
    let dropped = base.len() - res.selected.len();
    res.notes.push(format!(
        "kept the newest {count} build(s) per package ({} module stream versions); {dropped} older builds left out",
        docs_kept.len()
    ));
    let mut kept: Vec<usize> = docs_kept.into_iter().collect();
    kept.extend(
        modules
            .iter()
            .enumerate()
            .filter(|(_, d)| d.modulemd.is_none())
            .map(|(i, _)| i),
    );
    kept.sort_unstable();
    res.modules_kept = Some(kept);
    // Requirements outside this repository are expected (other repos, base OS).
    res.external.clear();
    res
}

/// Numeric value of a `cuda<N>` / `cuda-<N>` marker that names another CUDA
/// major than `major` (e.g. `libcudnn9-cuda-12`, release `1+cuda12.9`).
fn names_other_cuda_major(s: &str, major: u32) -> bool {
    let mut rest = s;
    while let Some(pos) = rest.find("cuda") {
        let after = &rest[pos + 4..];
        let digits_from = after.strip_prefix('-').unwrap_or(after);
        let digits: String = digits_from
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(v) = digits.parse::<u32>() {
            if (9..=29).contains(&v) && v != major {
                return true;
            }
        }
        rest = after;
    }
    false
}

/// `-<X>-<Y>` version-pair tokens in a package name (`cuda-nvcc-12-9`).
fn version_pairs(name: &str) -> Vec<(u32, u32)> {
    let toks: Vec<&str> = name.split('-').collect();
    toks.windows(2)
        .filter_map(|w| match w {
            [a, b]
                if a.chars().all(|c| c.is_ascii_digit())
                    && b.chars().all(|c| c.is_ascii_digit())
                    && !a.is_empty()
                    && !b.is_empty() =>
            {
                Some((a.parse().ok()?, b.parse().ok()?))
            }
            _ => None,
        })
        .collect()
}

fn other_major(p: &Pkg, major: u32) -> bool {
    names_other_cuda_major(&p.name, major)
        || names_other_cuda_major(&p.rel, major)
        || version_pairs(&p.name)
            .iter()
            .any(|&(x, _)| (9..=29).contains(&x) && x != major)
}

fn cuda_latest(
    pkgs: &[Pkg],
    base: Vec<usize>,
    major: u32,
    drivers: Option<&DriverPolicy>,
) -> Result<SelectionResult> {
    let mut notes = Vec::new();
    let pool0: Vec<usize> = base
        .into_iter()
        .filter(|&i| {
            let p = &pkgs[i];
            !p.name.contains("debuginfo")
                && !p.name.contains("debugsource")
                && !other_major(p, major)
        })
        .collect();
    let minor = pool0
        .iter()
        .flat_map(|&i| version_pairs(&pkgs[i].name))
        .filter(|&(x, _)| x == major)
        .map(|(_, y)| y)
        .max();
    let Some(minor) = minor else {
        bail!("no CUDA {major}.x packages found in this repository");
    };
    notes.push(format!(
        "CUDA {major}.{minor} is the newest {major}.x release"
    ));
    let pool: Vec<usize> = pool0
        .iter()
        .copied()
        .filter(|&i| {
            version_pairs(&pkgs[i].name)
                .iter()
                .all(|&(x, y)| x != major || y == minor)
        })
        .collect();

    // Group the pool by name.
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for &i in &pool {
        by_name.entry(pkgs[i].name.as_str()).or_default().push(i);
    }
    let cuda_tag = format!("cuda{major}");
    let cuda_dash = format!("cuda-{major}");
    let minor_tag = format!("-{major}-{minor}");
    let ver_prefix = format!("{major}.");
    let mut roots = Vec::new();
    for (name, idx) in &by_name {
        let pick =
            |f: &dyn Fn(&Pkg) -> bool| newest(pkgs, idx.iter().copied().filter(|&i| f(&pkgs[i])));
        let chosen = match *name {
            "cuda" | "cuda-toolkit" => pick(&|p| p.ver.starts_with(&ver_prefix)),
            "cuda-drivers" | "nvidia-open" => pick(&|_| true),
            "libnccl" | "libnccl-devel" | "libnccl-static" | "tensorrt" => {
                pick(&|p| p.rel.contains(&cuda_tag))
            }
            n if n.ends_with(&minor_tag) || n.contains(&format!("{minor_tag}-")) => pick(&|_| true),
            n if n.contains(&cuda_tag) || n.contains(&cuda_dash) => pick(&|_| true),
            n if n.starts_with("nvidia-container-toolkit")
                || n.starts_with("libnvidia-container")
                || n.starts_with("nvidia-fabricmanager-direct") =>
            {
                pick(&|_| true)
            }
            _ => None,
        };
        if let Some(i) = chosen {
            roots.push(i);
        }
    }
    if let Some(policy) = drivers {
        let (extra, versions) = driver_roots(pkgs, &pool, policy);
        notes.push(format!(
            "driver versions kept: {}",
            versions.into_iter().collect::<Vec<_>>().join(", ")
        ));
        roots.extend(extra);
    }
    // Packages built for an older 13.x minor are used only when the newest
    // minor cannot satisfy a requirement (e.g. `(libcublas-13-0 or libcublas-13-1)`).
    let mut res = closure(pkgs, &[&pool, &pool0], &roots);
    res.notes.splice(0..0, notes);
    Ok(res)
}

fn driver_branch(ver: &str) -> Option<u32> {
    let mut it = ver.split('.');
    let b = it.next()?.parse().ok()?;
    (it.count() == 2).then_some(b)
}

/// RHEL 9 minor release of a package built for one (`3.el9_8` -> 8).
fn el9_minor(rel: &str) -> Option<u32> {
    let rest = &rel[rel.find("el9_")? + 4..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// Precompiled kernel-module package (`kmod-nvidia-580.95.05-5.14.0-570.12.1`,
/// `kmod-nvidia-open-...`), as opposed to the DKMS ones.
fn is_precompiled_kmod(name: &str) -> bool {
    let rest = name.strip_prefix("kmod-nvidia-").unwrap_or("");
    let rest = rest.strip_prefix("open-").unwrap_or(rest);
    rest.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn cmp_ver(a: &str, b: &str) -> Ordering {
    evr_compare(&format!("0:{a}"), &format!("0:{b}"))
}

fn driver_roots(
    pkgs: &[Pkg],
    pool: &[usize],
    policy: &DriverPolicy,
) -> (Vec<usize>, std::collections::BTreeSet<String>) {
    let mut newest_in_branch: BTreeMap<u32, String> = BTreeMap::new();
    for &i in pool {
        let p = &pkgs[i];
        if p.name != "nvidia-driver" {
            continue;
        }
        let Some(b) = driver_branch(&p.ver) else {
            continue;
        };
        if b < policy.min_branch {
            continue;
        }
        let e = newest_in_branch.entry(b).or_insert_with(|| p.ver.clone());
        if cmp_ver(&p.ver, e) == Ordering::Greater {
            *e = p.ver.clone();
        }
    }
    let mut versions: std::collections::BTreeSet<String> =
        newest_in_branch.values().cloned().collect();
    // (branch, minor) -> newest version with precompiled modules there.
    let mut kmod_best: BTreeMap<(u32, u32), String> = BTreeMap::new();
    for &i in pool {
        let p = &pkgs[i];
        if !is_precompiled_kmod(&p.name) {
            continue;
        }
        let (Some(b), Some(m)) = (driver_branch(&p.ver), el9_minor(&p.rel)) else {
            continue;
        };
        if b < policy.min_branch || !policy.el_minors.contains(&m) {
            continue;
        }
        let e = kmod_best.entry((b, m)).or_insert_with(|| p.ver.clone());
        if cmp_ver(&p.ver, e) == Ordering::Greater {
            *e = p.ver.clone();
        }
    }
    let kmod_keep: HashSet<(String, u32)> = kmod_best
        .iter()
        .map(|((_, m), v)| (v.clone(), *m))
        .collect();
    versions.extend(kmod_best.into_values());
    let roots = pool
        .iter()
        .copied()
        .filter(|&i| {
            let p = &pkgs[i];
            if !versions.contains(&p.ver) {
                return false;
            }
            if is_precompiled_kmod(&p.name) {
                return el9_minor(&p.rel).is_some_and(|m| kmod_keep.contains(&(p.ver.clone(), m)));
            }
            true
        })
        .collect();
    (roots, versions)
}

struct Index<'a> {
    provides: HashMap<&'a str, Vec<(usize, String)>>,
    files: HashMap<&'a str, Vec<usize>>,
}

impl<'a> Index<'a> {
    fn new(pkgs: &'a [Pkg], pool: &[usize]) -> Self {
        let mut provides: HashMap<&str, Vec<(usize, String)>> = HashMap::new();
        let mut files: HashMap<&str, Vec<usize>> = HashMap::new();
        for &i in pool {
            let p = &pkgs[i];
            provides
                .entry(p.name.as_str())
                .or_default()
                .push((i, p.evr()));
            for c in &p.provides {
                provides
                    .entry(c.name.as_str())
                    .or_default()
                    .push((i, c.evr.clone()));
            }
            for f in &p.files {
                files.entry(f.as_str()).or_default().push(i);
            }
        }
        Self { provides, files }
    }

    fn lookup(&self, name: &str, flag: Option<&str>, evr: &str) -> Vec<usize> {
        if name.starts_with('/') {
            let mut v = self.files.get(name).cloned().unwrap_or_default();
            if let Some(alias) = usrmove_alias(name) {
                v.extend(self.files.get(alias.as_str()).cloned().unwrap_or_default());
            }
            return v;
        }
        self.provides
            .get(name)
            .map(|v| {
                v.iter()
                    .filter(|(_, pevr)| pevr.is_empty() || check_evr_match(pevr, flag, evr))
                    .map(|(i, _)| *i)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Adds, for every requirement of every selected package, the newest package
/// that satisfies it, unless something already selected does. Providers are
/// searched tier by tier: a later tier is used only when no earlier tier can
/// satisfy the requirement.
pub fn closure(pkgs: &[Pkg], tiers: &[&[usize]], roots: &[usize]) -> SelectionResult {
    let indexes: Vec<Index<'_>> = tiers.iter().map(|t| Index::new(pkgs, t)).collect();
    let lookup = |name: &str, flag: Option<&str>, evr: &str| -> Vec<usize> {
        for idx in &indexes {
            let v = idx.lookup(name, flag, evr);
            if !v.is_empty() {
                return v;
            }
        }
        Vec::new()
    };

    let mut selected: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    for &r in roots {
        if selected.insert(r) {
            queue.push_back(r);
        }
    }
    let mut external: BTreeMap<String, usize> = BTreeMap::new();

    // Returns whether the atom is satisfiable inside the pool, selecting the
    // newest provider when nothing selected satisfies it yet.
    fn want(
        cands: Vec<usize>,
        pkgs: &[Pkg],
        selected: &mut HashSet<usize>,
        queue: &mut VecDeque<usize>,
    ) -> bool {
        if cands.is_empty() {
            return false;
        }
        if cands.iter().any(|c| selected.contains(c)) {
            return true;
        }
        if let Some(best) = newest(pkgs, cands) {
            if selected.insert(best) {
                queue.push_back(best);
            }
        }
        true
    }

    fn walk(
        e: &RichExpr,
        lookup: &Lookup<'_>,
        pkgs: &[Pkg],
        selected: &mut HashSet<usize>,
        queue: &mut VecDeque<usize>,
    ) -> bool {
        match e {
            RichExpr::Atom(c) => want(
                lookup(&c.name, c.flag.as_deref(), &c.evr),
                pkgs,
                selected,
                queue,
            ),
            RichExpr::And(items) | RichExpr::With(items) => {
                let mut ok = true;
                for it in items {
                    ok &= walk(it, lookup, pkgs, selected, queue);
                }
                ok
            }
            // Mirror every alternative that the repository can supply, so a
            // client can take either branch.
            RichExpr::Or(items) => {
                let mut ok = false;
                for it in items {
                    ok |= walk(it, lookup, pkgs, selected, queue);
                }
                ok
            }
            RichExpr::Without(a, _) => walk(a, lookup, pkgs, selected, queue),
            // Conditional requirements (`A if kernel`) follow the client's
            // installed set; they do not decide the mirror contents.
            RichExpr::If { .. } | RichExpr::Unless { .. } => true,
        }
    }

    while let Some(i) = queue.pop_front() {
        for req in &pkgs[i].requires {
            let n = req.name.as_str();
            if n.starts_with("rpmlib(") || n.starts_with("config(") {
                continue;
            }
            let ok = if n.starts_with('(') {
                match parse_rich_dep(n) {
                    Some(expr) => walk(&expr, &lookup, pkgs, &mut selected, &mut queue),
                    None => false,
                }
            } else {
                want(
                    lookup(n, req.flag.as_deref(), &req.evr),
                    pkgs,
                    &mut selected,
                    &mut queue,
                )
            };
            if !ok {
                *external.entry(n.to_string()).or_default() += 1;
            }
        }
    }
    let mut selected: Vec<usize> = selected.into_iter().collect();
    selected.sort_by(|&a, &b| pkgs[a].name.cmp(&pkgs[b].name).then(a.cmp(&b)));
    SelectionResult {
        selected,
        roots: roots.len(),
        external,
        notes: Vec::new(),
        modules_kept: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::Cap;

    fn pkg(name: &str, ver: &str, rel: &str, reqs: &[(&str, Option<&str>, &str)]) -> Pkg {
        Pkg {
            name: name.into(),
            arch: "x86_64".into(),
            epoch: "0".into(),
            ver: ver.into(),
            rel: rel.into(),
            checksum_type: "sha256".into(),
            pkgid: format!("{name}-{ver}-{rel}"),
            location: format!("{name}-{ver}-{rel}.rpm"),
            size: 1,
            requires: reqs
                .iter()
                .map(|(n, f, e)| Cap {
                    name: (*n).into(),
                    flag: f.map(str::to_string),
                    evr: (*e).into(),
                    pre: false,
                })
                .collect(),
            ..Default::default()
        }
    }

    fn names(pkgs: &[Pkg], r: &SelectionResult) -> Vec<String> {
        r.selected.iter().map(|&i| pkgs[i].nevra()).collect()
    }

    #[test]
    fn other_major_markers() {
        assert!(names_other_cuda_major("libcudnn9-cuda-12", 13));
        assert!(names_other_cuda_major("1+cuda12.9", 13));
        assert!(!names_other_cuda_major("1+cuda13.5", 13));
        assert!(!names_other_cuda_major("libcublas13-devel-cuda-13", 13));
        assert_eq!(version_pairs("cuda-nvcc-12-9"), vec![(12, 9)]);
        assert!(version_pairs("kmod-nvidia-590.48.01-5.14.0-611.27.1").is_empty());
    }

    #[test]
    fn cuda_latest_keeps_newest_minor_and_its_closure() {
        let pkgs = vec![
            pkg(
                "cuda",
                "13.5.1",
                "1",
                &[("cuda-13-5", Some("GE"), "0:13.5.1")],
            ),
            pkg(
                "cuda",
                "13.4.3",
                "1",
                &[("cuda-13-4", Some("GE"), "0:13.4.3")],
            ),
            pkg("cuda", "12.9.1", "1", &[]),
            pkg(
                "cuda-13-5",
                "13.5.1",
                "1",
                &[("cuda-runtime-13-5", None, "")],
            ),
            pkg("cuda-13-4", "13.4.3", "1", &[]),
            pkg(
                "cuda-runtime-13-5",
                "13.5.1",
                "1",
                &[
                    ("(nvidia-driver or foo)", None, ""),
                    ("(libx-13-0 or libx-13-1)", None, ""),
                    ("glibc", None, ""),
                ],
            ),
            pkg("cuda-nvcc-12-9", "12.9.1", "1", &[]),
            pkg("nvidia-driver", "620.70.10", "1.el9", &[]),
            pkg("nvidia-driver", "610.57.04", "1.el9", &[]),
            pkg("libnccl", "2.32.7", "1+cuda13.5", &[]),
            pkg("libnccl", "2.32.8", "1+cuda12.9", &[]),
            pkg("unrelated", "1", "1", &[]),
            pkg("libx-13-1", "13.1.0", "1", &[]),
        ];
        let r = select(
            &pkgs,
            &["x86_64".into()],
            &Selection::CudaLatest {
                major: 13,
                drivers: None,
            },
            &[],
        )
        .expect("select");
        let got = names(&pkgs, &r);
        assert_eq!(
            got,
            vec![
                "cuda-13.5.1-1.x86_64",
                "cuda-13-5-13.5.1-1.x86_64",
                "cuda-runtime-13-5-13.5.1-1.x86_64",
                "libnccl-2.32.7-1+cuda13.5.x86_64",
                "libx-13-1-13.1.0-1.x86_64",
                "nvidia-driver-620.70.10-1.el9.x86_64",
            ]
        );
        assert_eq!(r.external.get("glibc"), Some(&1));
    }

    #[test]
    fn driver_policy_keeps_branches_and_precompiled_modules_per_minor() {
        let mut pkgs = vec![
            pkg("cuda", "13.5.1", "1", &[]),
            pkg("cuda-13-5", "13.5.1", "1", &[]),
            pkg(
                "nvidia-driver",
                "580.196.11",
                "1.el9",
                &[("nvidia-kmod-common", Some("EQ"), "0:580.196.11")],
            ),
            pkg("nvidia-kmod-common", "580.196.11", "1.el9", &[]),
            pkg("nvidia-driver", "580.159.04", "1.el9", &[]),
            pkg("nvidia-driver", "570.211.01", "1.el9", &[]),
            pkg("nvidia-driver", "570.195.03", "1.el9", &[]),
            pkg("nvidia-driver", "535.309.01", "1.el9", &[]),
            pkg(
                "kmod-nvidia-580.159.04-5.14.0-611.5.1",
                "580.159.04",
                "3.el9_7",
                &[],
            ),
            pkg(
                "kmod-nvidia-580.95.05-5.14.0-570.1.1",
                "580.95.05",
                "3.el9_6",
                &[],
            ),
            pkg(
                "kmod-nvidia-570.195.03-5.14.0-570.1.1",
                "570.195.03",
                "3.el9_6",
                &[],
            ),
            pkg(
                "kmod-nvidia-570.211.01-5.14.0-427.1.1",
                "570.211.01",
                "3.el9_4",
                &[],
            ),
        ];
        pkgs.push(pkg("nvidia-driver", "580.95.05", "1.el9", &[]));
        let sel = Selection::CudaLatest {
            major: 13,
            drivers: Some(DriverPolicy {
                el_minors: vec![6, 7],
                min_branch: 550,
            }),
        };
        let r = select(&pkgs, &[], &sel, &[]).expect("select");
        let got = names(&pkgs, &r);
        for want in [
            "nvidia-driver-580.196.11-1.el9.x86_64",
            "nvidia-kmod-common-580.196.11-1.el9.x86_64",
            "nvidia-driver-580.159.04-1.el9.x86_64",
            "kmod-nvidia-580.159.04-5.14.0-611.5.1-580.159.04-3.el9_7.x86_64",
            "nvidia-driver-580.95.05-1.el9.x86_64",
            "kmod-nvidia-580.95.05-5.14.0-570.1.1-580.95.05-3.el9_6.x86_64",
            "nvidia-driver-570.211.01-1.el9.x86_64",
            "nvidia-driver-570.195.03-1.el9.x86_64",
            "kmod-nvidia-570.195.03-5.14.0-570.1.1-570.195.03-3.el9_6.x86_64",
        ] {
            assert!(got.iter().any(|g| g == want), "missing {want} in {got:?}");
        }
        // 535 is below min_branch; the el9_4 module is outside el_minors.
        assert!(!got.iter().any(|g| g.contains("535.")));
        assert!(!got.iter().any(|g| g.contains("427.1.1")));
    }

    #[test]
    fn latest_keeps_one_build_per_name() {
        let pkgs = vec![
            pkg("a", "1", "1", &[]),
            pkg("a", "2", "1", &[]),
            pkg("b", "1", "1", &[]),
        ];
        let r = select(
            &pkgs,
            &[],
            &Selection::Latest {
                count: 1,
                overrides: vec![],
            },
            &[],
        )
        .expect("select");
        assert_eq!(names(&pkgs, &r), vec!["a-2-1.x86_64", "b-1-1.x86_64"]);
    }

    #[test]
    fn retention_keeps_streams_overrides_and_pins() {
        use crate::metadata::parse_modules;
        let mut pkgs = vec![
            pkg(
                "curl",
                "7.76.1",
                "29.el9_4",
                &[("libcurl", Some("EQ"), "0:7.76.1-29.el9_4")],
            ),
            pkg("curl", "7.76.1", "26.el9_4", &[]),
            pkg("libcurl", "7.76.1", "29.el9_4", &[]),
            pkg("libcurl", "7.76.1", "26.el9_4", &[]),
            pkg("app", "2", "1", &[("libold", Some("EQ"), "0:1-1")]),
            pkg("libold", "2", "1", &[]),
            pkg("libold", "1", "1", &[]),
            pkg("kernel", "5.14.0", "427.3", &[]),
            pkg("kernel", "5.14.0", "427.2", &[]),
            pkg("kernel", "5.14.0", "427.1", &[]),
            pkg("nodejs", "18.20.2", "1.module+el9.4.0+2", &[]),
            pkg("nodejs", "18.20.1", "1.module+el9.4.0+1", &[]),
            pkg("nodejs", "20.12.0", "1.module+el9.4.0+3", &[]),
        ];
        pkgs[10].epoch = "1".into();
        pkgs[11].epoch = "1".into();
        pkgs[12].epoch = "1".into();
        let yaml = "---\ndocument: modulemd\nversion: 2\ndata:\n  name: nodejs\n  stream: \"18\"\n  version: 2\n  context: c\n  arch: x86_64\n  artifacts:\n    rpms:\n    - nodejs-1:18.20.2-1.module+el9.4.0+2.x86_64\n...\n---\ndocument: modulemd\nversion: 2\ndata:\n  name: nodejs\n  stream: \"18\"\n  version: 1\n  context: c\n  arch: x86_64\n  artifacts:\n    rpms:\n    - nodejs-1:18.20.1-1.module+el9.4.0+1.x86_64\n...\n---\ndocument: modulemd\nversion: 2\ndata:\n  name: nodejs\n  stream: \"20\"\n  version: 1\n  context: c\n  arch: x86_64\n  artifacts:\n    rpms:\n    - nodejs-1:20.12.0-1.module+el9.4.0+3.x86_64\n...\n---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  module: nodejs\n...\n";
        let modules = parse_modules(yaml).expect("modules");
        let sel = Selection::Latest {
            count: 1,
            overrides: vec![KeepOverride {
                names: "kernel*".into(),
                count: 2,
            }],
        };
        let r = select(&pkgs, &[], &sel, &modules).expect("select");
        let got = names(&pkgs, &r);
        assert_eq!(
            got,
            vec![
                "app-2-1.x86_64",
                "curl-7.76.1-29.el9_4.x86_64",
                "kernel-5.14.0-427.3.x86_64",
                "kernel-5.14.0-427.2.x86_64",
                "libcurl-7.76.1-29.el9_4.x86_64",
                "libold-2-1.x86_64",
                "libold-1-1.x86_64",
                "nodejs-1:18.20.2-1.module+el9.4.0+2.x86_64",
                "nodejs-1:20.12.0-1.module+el9.4.0+3.x86_64",
            ]
        );
        // Newest stream-18 module version, the stream-20 one, and the defaults document.
        assert_eq!(r.modules_kept, Some(vec![0, 2, 3]));
        assert!(glob_match("kernel*", "kernel-core"));
        assert!(glob_match("*-devel", "glibc-devel"));
        assert!(!glob_match("kernel*", "akernel"));
    }
}
