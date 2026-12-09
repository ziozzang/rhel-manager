//! Scan-independent ("what-if") package build scope, reverse blast radius,
//! OS-version CVE matching (Track A fixable vs Track B unfixed notices),
//! dist-tag mismatch detection, and interactive dependency graph builder.
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use rhel_core::json::{obj, str_array, JsonValue};
use rhel_core::model::{HostScan, InstalledPackage, TargetMeta};

use super::AppState;

const MAX_GRAPH_REVERSE_NODES: usize = 160;

fn parse_nevra_evr(evr: &str) -> (String, String, String) {
    let s = evr.trim();
    let (epoch, vr) = match s.split_once(':') {
        Some((ep, rest)) if !ep.is_empty() && ep.bytes().all(|b| b.is_ascii_digit()) => {
            (ep.to_string(), rest)
        }
        _ => ("0".to_string(), s),
    };
    let (version, release) = match vr.rsplit_once('-') {
        Some((v, r)) if !v.is_empty() && !r.is_empty() => (v.to_string(), r.to_string()),
        _ => (vr.to_string(), "0".to_string()),
    };
    (epoch, version, release)
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "KEV" => 5,
        "Critical" => 4,
        "Important" => 3,
        "Moderate" => 2,
        "Low" => 1,
        _ => 0,
    }
}

/// Identifies low-level BaseOS/runtime foundation packages that commonly create
/// dependency-graph "hairballs" when expanded transitively. Requested target
/// packages are never collapsed even if their name is in this list.
fn is_core_baseos_pkg(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "alternatives",
        "audit-libs",
        "basesystem",
        "bash",
        "bzip2-libs",
        "ca-certificates",
        "chkconfig",
        "coreutils",
        "coreutils-common",
        "coreutils-single",
        "crypto-policies",
        "diffutils",
        "elfutils-default-yama-scope",
        "elfutils-libelf",
        "elfutils-libs",
        "expat",
        "filesystem",
        "findutils",
        "gawk",
        "gdbm-libs",
        "glibc",
        "glibc-all-langpacks",
        "glibc-common",
        "glibc-gconv-extra",
        "glibc-langpack-en",
        "glibc-minimal-langpack",
        "gmp",
        "grep",
        "groff-base",
        "gzip",
        "info",
        "libacl",
        "libattr",
        "libblkid",
        "libcap",
        "libcap-ng",
        "libcom_err",
        "libdb",
        "libeconf",
        "libfdisk",
        "libffi",
        "libgcc",
        "libidn2",
        "libmount",
        "libpkgconf",
        "libselinux",
        "libsemanage",
        "libsepol",
        "libsmartcols",
        "libstdc++",
        "libtasn1",
        "libunistring",
        "libutempter",
        "libuuid",
        "libxcrypt",
        "libxml2",
        "libzstd",
        "mpfr",
        "ncurses",
        "ncurses-base",
        "ncurses-libs",
        "p11-kit",
        "p11-kit-trust",
        "pam",
        "pcre",
        "pcre2",
        "pcre2-syntax",
        "pkgconf",
        "pkgconf-m4",
        "pkgconf-pkg-config",
        "publicsuffix-list-dafsa",
        "readline",
        "redhat-release",
        "sed",
        "setup",
        "shadow-utils",
        "sqlite-libs",
        "systemd-libs",
        "tar",
        "tzdata",
        "ubi-release",
        "util-linux-core",
        "which",
        "xz-libs",
        "zlib",
    ];
    EXACT.contains(&name)
        || name.starts_with("glibc-langpack-")
        || name.starts_with("redhat-release-")
}

/// Extracts an `el<major>_<minor>` or `el<major>` dist tag from an RPM release string.
fn extract_el_dist_tag(release: &str) -> Option<String> {
    for part in release.split('.') {
        let Some(rest) = part.strip_prefix("el") else {
            continue;
        };
        if let Some((maj, min)) = rest.split_once('_') {
            if !maj.is_empty()
                && !min.is_empty()
                && maj.bytes().all(|b| b.is_ascii_digit())
                && min.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(format!("el{maj}_{min}"));
            }
        } else if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some(format!("el{rest}"));
        }
    }
    None
}

fn parse_os_major_minor(os_ver: &str) -> Option<(u32, Option<u32>)> {
    let mut parts = os_ver.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().and_then(|m| m.parse::<u32>().ok());
    Some((major, minor))
}

fn parse_dist_major_minor(tag: &str) -> Option<(u32, Option<u32>)> {
    let rest = tag.strip_prefix("el")?;
    if let Some((maj, min)) = rest.split_once('_') {
        Some((maj.parse().ok()?, Some(min.parse().ok()?)))
    } else {
        Some((rest.parse().ok()?, None))
    }
}

struct MissingCapHint {
    provider_pkg: String,
    repo_key: &'static str, // "epel" | "appstream_full" | "baseos_full" | "crb_full" | "unknown"
}

fn classify_missing_capability(cap: &str) -> MissingCapHint {
    let clean = cap.trim();
    let lower = clean.to_ascii_lowercase();

    if lower == "dkms" || lower.starts_with("dkms ") || lower.starts_with("dkms(") {
        return MissingCapHint {
            provider_pkg: "dkms".to_string(),
            repo_key: "epel",
        };
    }
    if lower.contains("ocl-icd") || lower.contains("opencl-icd-loader") {
        return MissingCapHint {
            provider_pkg: "ocl-icd".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("opencl-filesystem") {
        return MissingCapHint {
            provider_pkg: "opencl-filesystem".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("libvdpau") {
        return MissingCapHint {
            provider_pkg: "libvdpau".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("libglvnd-gles") {
        return MissingCapHint {
            provider_pkg: "libglvnd-gles".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("libglvnd-opengl") || lower.starts_with("libopengl.so.") {
        return MissingCapHint {
            provider_pkg: "libglvnd-opengl".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("libxcb-icccm.so.") {
        return MissingCapHint {
            provider_pkg: "xcb-util-wm".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("libxcb-image.so.") {
        return MissingCapHint {
            provider_pkg: "xcb-util-image".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("libxcb-keysyms.so.") {
        return MissingCapHint {
            provider_pkg: "xcb-util-keysyms".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("libxcb-render-util.so.") {
        return MissingCapHint {
            provider_pkg: "xcb-util-renderutil".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("libxkbcommon-x11.so.") {
        return MissingCapHint {
            provider_pkg: "libxkbcommon-x11".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("xorg-x11-server-xorg") {
        return MissingCapHint {
            provider_pkg: "xorg-x11-server-Xorg".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.contains("openmpi") {
        return MissingCapHint {
            provider_pkg: "openmpi".to_string(),
            repo_key: "appstream_full",
        };
    }
    if lower.starts_with("kernel-devel") || lower == "kernel" || lower.starts_with("kernel ") {
        return MissingCapHint {
            provider_pkg: if lower.starts_with("kernel-devel") {
                "kernel-devel".to_string()
            } else {
                "kernel".to_string()
            },
            repo_key: "baseos_full",
        };
    }
    if lower.starts_with("elfutils-libelf-devel")
        || lower.starts_with("libglvnd-devel")
        || lower.starts_with("mesa-")
    {
        let base = clean.split(['(', ' ']).next().unwrap_or(clean);
        return MissingCapHint {
            provider_pkg: base.to_string(),
            repo_key: "appstream_full",
        };
    }

    let guessed = clean
        .trim_start_matches('(')
        .split([' ', '(', ')'])
        .find(|s| !s.is_empty())
        .unwrap_or(clean)
        .to_string();
    MissingCapHint {
        provider_pkg: guessed,
        repo_key: "unknown",
    }
}

fn build_missing_resolution(
    state: &AppState,
    missing: &[JsonValue],
    targets: &[String],
    os_ver: &str,
    arch: &str,
) -> JsonValue {
    let major = parse_os_major_minor(os_ver).map(|(m, _)| m).unwrap_or(9);
    let enabled_ids: BTreeSet<String> = state
        .repo_config
        .read()
        .unwrap()
        .repositories
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.repo_id.clone())
        .collect();

    let mut needed_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut by_repo: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    let mut items_json: Vec<JsonValue> = Vec::new();

    for m in missing {
        let cap = m.get_str("missing_capability");
        if cap.is_empty() || cap.starts_with("(package not found") {
            continue;
        }
        let hint = classify_missing_capability(&cap);
        needed_pkgs.insert(hint.provider_pkg.clone());
        if hint.repo_key != "unknown" {
            by_repo
                .entry(hint.repo_key)
                .or_default()
                .insert(hint.provider_pkg.clone());
        }
        items_json.push(obj(vec![
            ("package", JsonValue::String(m.get_str("package"))),
            ("capability", JsonValue::String(cap)),
            ("provider_package", JsonValue::String(hint.provider_pkg)),
            ("repo_key", JsonValue::String(hint.repo_key.to_string())),
        ]));
    }

    let mut recommended_repos: Vec<JsonValue> = Vec::new();
    for (repo_key, pkgs) in by_repo {
        let (repo_id, name, source_url, reason) = match repo_key {
            "epel" => (
                format!("epel-{major}"),
                format!("EPEL {major} (dkms 등 커뮤니티 확장 패키지)"),
                format!("https://dl.fedoraproject.org/pub/epel/{major}/Everything/{arch}"),
                "dkms 등 Red Hat 기본 저장소에 없는 확장 패키지를 제공합니다.",
            ),
            "appstream_full" => (
                format!("el{major}-appstream"),
                format!("EL{major} 전체 AppStream (UBI 미포함 OpenGL/OpenCL/X11/MPI)"),
                format!("https://repo.almalinux.org/almalinux/{major}/AppStream/{arch}/os"),
                "UBI 컨테이너 축소 저장소에는 GUI·OpenGL·OpenCL·X11·MPI 패키지가 빠져 있습니다. 사내 RHEL 전체 AppStream 또는 EL 호환 AppStream을 추가하면 해결됩니다.",
            ),
            "baseos_full" => (
                format!("el{major}-baseos"),
                format!("EL{major} 전체 BaseOS (커널·시스템 기반 패키지)"),
                format!("https://repo.almalinux.org/almalinux/{major}/BaseOS/{arch}/os"),
                "UBI 저장소에는 커널 등 호스트 전용 BaseOS 패키지가 포함되어 있지 않습니다.",
            ),
            _ => continue,
        };
        let already_enabled = enabled_ids.contains(&repo_id);
        recommended_repos.push(obj(vec![
            ("repo_id", JsonValue::String(repo_id)),
            ("name", JsonValue::String(name)),
            ("source_url", JsonValue::String(source_url)),
            ("priority", JsonValue::Number(60.0)),
            ("already_enabled", JsonValue::Bool(already_enabled)),
            (
                "provides_packages",
                str_array(&pkgs.into_iter().collect::<Vec<_>>()),
            ),
            ("reason", JsonValue::String(reason.to_string())),
        ]));
    }

    let needed_list: Vec<String> = needed_pkgs.into_iter().collect();
    let mut install_pkgs: Vec<String> = targets.to_vec();
    for p in &needed_list {
        if !install_pkgs.contains(p) {
            install_pkgs.push(p.clone());
        }
    }
    let install_command = if install_pkgs.is_empty() {
        String::new()
    } else {
        format!("dnf install -y {}", install_pkgs.join(" "))
    };

    obj(vec![
        ("required_packages", str_array(&needed_list)),
        ("recommended_repos", JsonValue::Array(recommended_repos)),
        ("items", JsonValue::Array(items_json)),
        ("install_command", JsonValue::String(install_command)),
    ])
}

pub(super) fn analyze(
    state: &AppState,
    targets: &[String],
    os_version: &str,
    arch: &str,
    max_depth: usize,
) -> Result<JsonValue, String> {
    let clean_targets: Vec<String> = targets
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if clean_targets.is_empty() {
        return Err("분석할 패키지 이름을 하나 이상 입력하세요.".to_string());
    }
    let os_ver = if os_version.trim().is_empty() {
        "9.4".to_string()
    } else {
        os_version.trim().to_string()
    };
    let target_arch = if arch.trim().is_empty() {
        "x86_64".to_string()
    } else {
        arch.trim().to_string()
    };

    let plan = state
        .repocache
        .plan_for_os(&clean_targets, &target_arch, Some(&os_ver))?;
    let get_arr = |key: &str| -> Vec<JsonValue> {
        plan.get(key)
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default()
    };
    let manifest = get_arr("download_manifest");
    let resolved = get_arr("resolved_packages");
    let raw_edges = get_arr("cross_repo_edges");
    let reverse_blast = get_arr("reverse_blast_radius");
    let missing = get_arr("missing_dependencies");
    let not_found = plan.get_string_vec("not_found_targets");
    let total_download_bytes = plan.get_f64("total_download_bytes") as u64;

    // Map resolved EVR & arch by package name.
    let mut evr_by_name: HashMap<String, (String, String)> = HashMap::new();
    for item in &resolved {
        let name = item.get_str("name");
        if !name.is_empty() {
            evr_by_name.insert(name, (item.get_str("evr"), item.get_str("arch")));
        }
    }

    // Group forward closure by unique Source RPM (SRPM) to show exact build scope,
    // and collect dist-tag counts to detect OS/repository snapshot mismatches.
    let mut srpm_groups: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    let mut synthetic_packages: Vec<InstalledPackage> = Vec::new();
    let mut forward_meta: HashMap<String, (String, String, String)> = HashMap::new();
    let mut dist_tag_counts: BTreeMap<String, usize> = BTreeMap::new();

    for item in &manifest {
        let name = item.get_str("name");
        let repo_id = item.get_str("repo_id");
        let srpm = item.get_str("srpm_name");
        let reason = item.get_str("reason");
        let (evr, pkg_arch) = evr_by_name
            .get(&name)
            .cloned()
            .unwrap_or_else(|| (String::new(), target_arch.clone()));
        let (epoch, version, release) = parse_nevra_evr(&evr);
        if let Some(tag) = extract_el_dist_tag(&release) {
            *dist_tag_counts.entry(tag).or_insert(0) += 1;
        }
        let srpm_key = if srpm.is_empty() {
            format!("{name} (SRPM 미기재)")
        } else {
            srpm.clone()
        };
        let entry = srpm_groups.entry(srpm_key).or_default();
        if !repo_id.is_empty() {
            entry.0.insert(repo_id.clone());
        }
        entry.1.insert(name.clone());
        forward_meta.insert(name.clone(), (repo_id, srpm.clone(), reason));
        synthetic_packages.push(InstalledPackage {
            source_rpm: (!srpm.is_empty()).then_some(srpm),
            name,
            epoch,
            version,
            release,
            arch: if pkg_arch.is_empty() {
                target_arch.clone()
            } else {
                pkg_arch
            },
            install_time: String::new(),
            provides: Vec::new(),
            requires: Vec::new(),
        });
    }

    let repo_dist_tags: Vec<String> = dist_tag_counts.keys().cloned().collect();
    let os_version_mismatch = if let Some((req_maj, req_min_opt)) = parse_os_major_minor(&os_ver) {
        let mismatched: Vec<String> = dist_tag_counts
            .iter()
            .filter_map(|(tag, cnt)| {
                let (d_maj, d_min_opt) = parse_dist_major_minor(tag)?;
                let diff = d_maj != req_maj
                    || matches!((req_min_opt, d_min_opt), (Some(rm), Some(dm)) if dm > rm);
                diff.then(|| format!("{tag}({cnt}개)"))
            })
            .collect();
        if mismatched.is_empty() {
            String::new()
        } else {
            format!(
                "요청 기준 RHEL {os_ver}보다 높거나 다른 저장소 패키지({})가 섞여 있습니다. 저장소 스냅샷 기준을 확인하세요.",
                mismatched.join(", ")
            )
        }
    } else {
        String::new()
    };

    // Evaluate synthetic scan against loaded Sec-DB using the requested RHEL os_version.
    let virtual_scan = HostScan {
        scan_id: format!("standalone:{}", clean_targets.join(",")),
        hostname: format!("what-if-rhel-{os_ver}"),
        os_name: "Red Hat Enterprise Linux".to_string(),
        os_version: os_ver.clone(),
        arch: target_arch.clone(),
        kernel: String::new(),
        scanned_at: String::new(),
        scanner_version: "standalone-analyzer".to_string(),
        meta: TargetMeta::default(),
        packages: synthetic_packages,
        services: Vec::new(),
    };
    let (summary, secdb_blast) = {
        let matcher = state.matcher.read().unwrap();
        let summary = matcher.analyze(&virtual_scan);
        let secdb_blast = clean_targets
            .first()
            .and_then(|pkg| {
                matcher
                    .repo_blast_radius(Some(pkg.as_str()), None, Some(max_depth.clamp(1, 8)))
                    .ok()
            })
            .unwrap_or(JsonValue::Null);
        (summary, secdb_blast)
    };

    // Split Track A (actionable RHSA/fixed_evr available) vs Track B (unfixed / will-not-fix
    // `known_affected` notices without a published fix RPM).
    let mut patchable_findings = Vec::new();
    let mut unfixed_findings = Vec::new();
    let mut patchable_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut unfixed_pkgs: BTreeSet<String> = BTreeSet::new();
    let (mut crit_count, mut imp_count, mut kev_count) = (0usize, 0usize, 0usize);
    let mut severity_by_name: HashMap<String, String> = HashMap::new();

    for f in &summary.findings {
        if f.fixed_evr.trim().is_empty() {
            unfixed_pkgs.insert(f.package_name.clone());
            unfixed_findings.push(f.to_json());
        } else {
            patchable_pkgs.insert(f.package_name.clone());
            if f.has_kev {
                kev_count += 1;
            }
            match f.severity.to_ascii_lowercase().as_str() {
                "critical" => crit_count += 1,
                "important" => imp_count += 1,
                _ => {}
            }
            let label = if f.has_kev {
                "KEV".to_string()
            } else {
                f.severity.clone()
            };
            let replace = severity_by_name
                .get(&f.package_name)
                .is_none_or(|cur| severity_rank(&label) > severity_rank(cur));
            if replace {
                severity_by_name.insert(f.package_name.clone(), label);
            }
            patchable_findings.push(f.to_json());
        }
    }

    // Build forward depth map from target packages so dependencies appear cleanly to the left
    // of targets, and reverse blast-radius packages appear to the right of targets.
    let target_set: BTreeSet<String> = forward_meta
        .iter()
        .filter(|(_, (_, _, reason))| reason == "target")
        .map(|(n, _)| n.clone())
        .collect();
    let mut fwd_adj: HashMap<String, Vec<String>> = HashMap::new();
    let mut graph_edges_dedup: BTreeSet<(String, String)> = BTreeSet::new();
    for e in &raw_edges {
        let from = e.get_str("from");
        let to = e.get_str("to");
        if from.is_empty() || to.is_empty() || from == to {
            continue;
        }
        fwd_adj.entry(from.clone()).or_default().push(to.clone());
        graph_edges_dedup.insert((from, to));
    }

    let mut fwd_depth: HashMap<String, usize> = HashMap::new();
    let mut q: VecDeque<String> = VecDeque::new();
    for t in &target_set {
        fwd_depth.insert(t.clone(), 0);
        q.push_back(t.clone());
    }
    while let Some(cur) = q.pop_front() {
        let d = fwd_depth[&cur];
        if let Some(deps) = fwd_adj.get(&cur) {
            for dep in deps {
                if !fwd_depth.contains_key(dep) {
                    fwd_depth.insert(dep.clone(), d + 1);
                    q.push_back(dep.clone());
                }
            }
        }
    }
    let max_fwd_depth = fwd_depth.values().copied().max().unwrap_or(0);
    let target_layer = max_fwd_depth;

    let mut graph_nodes: Vec<JsonValue> = Vec::new();
    let mut included_node_ids: BTreeSet<String> = BTreeSet::new();

    for (name, (repo_id, srpm, reason)) in &forward_meta {
        let depth = fwd_depth.get(name).copied().unwrap_or(max_fwd_depth);
        let layer = target_layer.saturating_sub(depth);
        let evr = evr_by_name
            .get(name)
            .map(|(e, _)| e.clone())
            .unwrap_or_default();
        let sev = severity_by_name
            .get(name)
            .cloned()
            .unwrap_or_else(|| "Safe".to_string());
        let direction = if reason == "target" {
            "target"
        } else {
            "forward"
        };
        let is_core = reason != "target" && is_core_baseos_pkg(name);
        included_node_ids.insert(name.clone());
        graph_nodes.push(obj(vec![
            ("id", JsonValue::String(name.clone())),
            ("name", JsonValue::String(name.clone())),
            ("evr", JsonValue::String(evr)),
            ("severity", JsonValue::String(sev)),
            ("layer", JsonValue::Number(layer as f64)),
            ("distance", JsonValue::Number(depth as f64)),
            ("direction", JsonValue::String(direction.to_string())),
            ("is_core", JsonValue::Bool(is_core)),
            ("role", JsonValue::String(reason.clone())),
            ("repo_id", JsonValue::String(repo_id.clone())),
            ("srpm_name", JsonValue::String(srpm.clone())),
        ]));
    }

    // Add reverse blast-radius nodes to the right of targets (capped for smooth 60fps canvas).
    let mut reverse_names: Vec<String> = Vec::new();
    let mut rev_added = 0usize;
    let first_target = target_set.iter().next().cloned().unwrap_or_default();
    for item in &reverse_blast {
        let name = item.get_str("name");
        if name.is_empty() || included_node_ids.contains(&name) {
            continue;
        }
        reverse_names.push(name.clone());
        if rev_added >= MAX_GRAPH_REVERSE_NODES {
            continue;
        }
        rev_added += 1;
        let depth = (item.get_f64("depth") as usize).clamp(1, 6);
        let layer = target_layer + depth;
        included_node_ids.insert(name.clone());
        graph_nodes.push(obj(vec![
            ("id", JsonValue::String(name.clone())),
            ("name", JsonValue::String(name.clone())),
            ("evr", JsonValue::String(item.get_str("evr"))),
            ("severity", JsonValue::String("Safe".to_string())),
            ("layer", JsonValue::Number(layer as f64)),
            ("distance", JsonValue::Number(depth as f64)),
            ("direction", JsonValue::String("reverse".to_string())),
            ("is_core", JsonValue::Bool(is_core_baseos_pkg(&name))),
            ("role", JsonValue::String("reverse".to_string())),
            ("repo_id", JsonValue::String(item.get_str("repo_id"))),
            ("srpm_name", JsonValue::String(String::new())),
        ]));
        if depth == 1 && !first_target.is_empty() {
            graph_edges_dedup.insert((name, first_target.clone()));
        }
    }

    let graph_edges: Vec<JsonValue> = graph_edges_dedup
        .into_iter()
        .filter(|(a, b)| included_node_ids.contains(a) && included_node_ids.contains(b))
        .map(|(from, to)| {
            obj(vec![
                ("from", JsonValue::String(from)),
                ("to", JsonValue::String(to)),
            ])
        })
        .collect();

    let build_srpms: Vec<JsonValue> = srpm_groups
        .into_iter()
        .map(|(srpm, (repos, pkgs))| {
            obj(vec![
                ("srpm_name", JsonValue::String(srpm)),
                (
                    "repo_ids",
                    str_array(&repos.into_iter().collect::<Vec<_>>()),
                ),
                ("packages", str_array(&pkgs.into_iter().collect::<Vec<_>>())),
            ])
        })
        .collect();

    // Compute reboot & systemd service restart impact from direct targets + reverse blast radius
    // (combining repocache reverse deps, Sec-DB repo blast radius, and dynamic repo unit files).
    let direct_target_names: Vec<String> = target_set.iter().cloned().collect();
    let mut blast_pkg_set: BTreeSet<String> = target_set.clone();
    for rn in &reverse_names {
        blast_pkg_set.insert(rn.clone());
    }
    if let Some(impacted) = secdb_blast.get("impacted").and_then(|v| v.as_array()) {
        for item in impacted {
            let n = item.get_str("name");
            if !n.is_empty() {
                blast_pkg_set.insert(n);
            }
        }
    }
    let blast_pkgs: Vec<String> = blast_pkg_set.into_iter().collect();
    let transitive_pkgs: Vec<String> = forward_meta.keys().cloned().collect();
    let repo_units = state.repocache.systemd_units_for_packages(&blast_pkgs);
    let restart = rhel_graph::restart::assess_restart_impact(
        &direct_target_names,
        &blast_pkgs,
        &transitive_pkgs,
        &[],
        &repo_units,
    );
    let restart_services_json: Vec<JsonValue> = restart
        .inferred_services
        .iter()
        .map(|s| {
            obj(vec![
                ("unit", JsonValue::String(s.unit.clone())),
                ("source_packages", str_array(&s.source_packages)),
                ("reason", JsonValue::String(s.reason.clone())),
            ])
        })
        .collect();
    let restart_impact_json = obj(vec![
        ("reboot_required", JsonValue::Bool(restart.reboot_required)),
        (
            "reboot_recommended",
            JsonValue::Bool(restart.reboot_recommended),
        ),
        (
            "restart_scope",
            JsonValue::String(restart.restart_scope.clone()),
        ),
        ("reboot_reasons", str_array(&restart.reboot_reasons)),
        (
            "transitive_reboot_packages",
            str_array(&restart.transitive_reboot_packages),
        ),
        ("impacted_services", JsonValue::Array(restart_services_json)),
        (
            "recommended_action",
            JsonValue::String(restart.recommended_action.clone()),
        ),
    ]);

    // Provide fuzzy candidate suggestions for any requested target that was not an exact RPM name.
    let mut suggestions: Vec<(&str, JsonValue)> = Vec::new();
    let mut suggestion_pairs: Vec<(String, JsonValue)> = Vec::new();
    for nf in &not_found {
        if let Ok(matches) =
            state
                .repocache
                .search_packages_for_os(nf, None, Some(&target_arch), Some(&os_ver), 20)
        {
            suggestion_pairs.push((nf.clone(), matches));
        }
    }
    for (k, v) in &suggestion_pairs {
        suggestions.push((k.as_str(), v.clone()));
    }

    let missing_resolution =
        build_missing_resolution(state, &missing, &clean_targets, &os_ver, &target_arch);

    Ok(obj(vec![
        ("requested_packages", str_array(&clean_targets)),
        ("os_version", JsonValue::String(os_ver)),
        ("arch", JsonValue::String(target_arch)),
        ("repo_dist_tags", str_array(&repo_dist_tags)),
        (
            "os_version_mismatch",
            JsonValue::String(os_version_mismatch),
        ),
        ("not_found_targets", str_array(&not_found)),
        ("suggestions", obj(suggestions)),
        (
            "total_download_bytes",
            JsonValue::Number(total_download_bytes as f64),
        ),
        (
            "build_srpm_count",
            JsonValue::Number(build_srpms.len() as f64),
        ),
        ("build_srpms", JsonValue::Array(build_srpms)),
        ("download_manifest", JsonValue::Array(manifest)),
        ("cross_repo_edges", JsonValue::Array(raw_edges)),
        ("reverse_blast_radius", JsonValue::Array(reverse_blast)),
        ("missing_dependencies", JsonValue::Array(missing)),
        ("missing_resolution", missing_resolution),
        ("secdb_blast_radius", secdb_blast),
        ("restart_impact", restart_impact_json),
        (
            "vulnerable_packages",
            JsonValue::Number(patchable_pkgs.len() as f64),
        ),
        ("critical_count", JsonValue::Number(crit_count as f64)),
        ("important_count", JsonValue::Number(imp_count as f64)),
        ("kev_count", JsonValue::Number(kev_count as f64)),
        ("findings", JsonValue::Array(patchable_findings)),
        (
            "unfixed_packages",
            JsonValue::Number(unfixed_pkgs.len() as f64),
        ),
        (
            "unfixed_count",
            JsonValue::Number(unfixed_findings.len() as f64),
        ),
        ("unfixed_findings", JsonValue::Array(unfixed_findings)),
        (
            "graph",
            obj(vec![
                (
                    "scan_id",
                    JsonValue::String(format!("standalone:{}", clean_targets.join(","))),
                ),
                ("standalone", JsonValue::Bool(true)),
                ("nodes", JsonValue::Array(graph_nodes)),
                ("edges", JsonValue::Array(graph_edges)),
            ]),
        ),
        ("reverse_package_names", str_array(&reverse_names)),
    ]))
}
