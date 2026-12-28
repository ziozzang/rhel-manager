//! Fleet-wide vulnerability review, incremental snapshot summary cache, exception management,
//! and closed-loop CVE -> signed Ed25519 streaming remediation endpoints.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::TcpStream;

use rhel_control::vuln_review::{
    select_active_exception, CreateVulnExceptionRequest, VulnExceptionRecord,
};
use rhel_core::json as core_json;
use rhel_core::model::{AgentRecord, Finding, HostScan, InstalledPackage, ScanSummary};
use rhel_core::rpmver::{compare_evr, parse_nevra};
use rhel_core::storage_path::StorageName;
use rhel_secdb::compute_risk_score;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::agent_snapshots;
use crate::node_ops_api;
use crate::stream_delivery::resolve_package_action;
use crate::{send_error, send_response, unix_now, AppState};

#[derive(Clone)]
pub(super) struct CachedFleetSummary {
    pub snapshot_id: String,
    pub secdb_sha256: String,
    pub intel_sig: String,
    pub summary: ScanSummary,
}

fn current_cache_keys(state: &AppState) -> (String, String) {
    let secdb_sha = state.secdb_sha256.read().unwrap().clone();
    let (kev_cnt, epss_cnt) = state.matcher.read().unwrap().threat_intel_counts();
    let intel_sig = format!("bp4:{kev_cnt}:{epss_cnt}");
    (secdb_sha, intel_sig)
}

pub(super) fn cache_agent_summary(
    state: &AppState,
    agent_id: &str,
    snapshot_id: &str,
    summary: &ScanSummary,
) {
    let (secdb_sha, intel_sig) = current_cache_keys(state);
    if let Ok(mut guard) = state.fleet_summary_cache.write() {
        guard.insert(
            agent_id.to_string(),
            CachedFleetSummary {
                snapshot_id: snapshot_id.to_string(),
                secdb_sha256: secdb_sha.clone(),
                intel_sig: intel_sig.clone(),
                summary: summary.clone(),
            },
        );
    }
    let summary_json = summary.to_json(true).to_json_string();
    let _ = state.snapshots.put_cached_vuln_summary(
        agent_id,
        snapshot_id,
        &secdb_sha,
        &intel_sig,
        &summary_json,
    );
}

pub(super) fn get_or_analyze_agent_summary(
    state: &AppState,
    agent_id: &str,
) -> Option<ScanSummary> {
    let snap_id = state.snapshots.latest_snapshot_id(agent_id)?;
    let (secdb_sha, intel_sig) = current_cache_keys(state);

    if let Ok(guard) = state.fleet_summary_cache.read() {
        if let Some(entry) = guard.get(agent_id) {
            if entry.snapshot_id == snap_id
                && entry.secdb_sha256 == secdb_sha
                && entry.intel_sig == intel_sig
            {
                return Some(entry.summary.clone());
            }
        }
    }

    if let Some(raw_json) = state
        .snapshots
        .get_cached_vuln_summary(agent_id, &snap_id, &secdb_sha, &intel_sig)
    {
        if let Ok(parsed) = core_json::parse(&raw_json) {
            if let Ok(summary) = ScanSummary::from_json(&parsed) {
                if let Ok(mut guard) = state.fleet_summary_cache.write() {
                    guard.insert(
                        agent_id.to_string(),
                        CachedFleetSummary {
                            snapshot_id: snap_id,
                            secdb_sha256: secdb_sha,
                            intel_sig,
                            summary: summary.clone(),
                        },
                    );
                }
                return Some(summary);
            }
        }
    }

    let snap = state.snapshots.latest_for_agent(agent_id)?;
    let scan = agent_snapshots::host_scan_from_snapshot(&snap);
    let summary = state.matcher.read().unwrap().analyze(&scan);
    cache_agent_summary(state, agent_id, &snap.snapshot_id, &summary);
    Some(summary)
}

fn get_or_analyze_standalone_scan(state: &AppState, scan: &HostScan) -> ScanSummary {
    let key = format!("scan:{}", scan.scan_id);
    let (secdb_sha, intel_sig) = current_cache_keys(state);
    if let Ok(guard) = state.fleet_summary_cache.read() {
        if let Some(entry) = guard.get(&key) {
            if entry.snapshot_id == scan.scan_id
                && entry.secdb_sha256 == secdb_sha
                && entry.intel_sig == intel_sig
            {
                return entry.summary.clone();
            }
        }
    }
    let summary = state.matcher.read().unwrap().analyze(scan);
    if let Ok(mut guard) = state.fleet_summary_cache.write() {
        guard.insert(
            key,
            CachedFleetSummary {
                snapshot_id: scan.scan_id.clone(),
                secdb_sha256: secdb_sha,
                intel_sig,
                summary: summary.clone(),
            },
        );
    }
    summary
}

/// Immediately refreshes ThreatIntel (KEV/EPSS from mirror if present), invalidates cached
/// vulnerability summaries, and re-analyzes EVERY registered host's latest `rpmdb` snapshot
/// plus all standalone scans against the newly active Sec-DB.
pub(super) fn reanalyze_all_inventories(state: &AppState, actor: &str, trigger: &str) -> Value {
    let started = std::time::Instant::now();

    // Refresh KEV/EPSS overlay from mirror_root if available so freshly mirrored feeds take effect too.
    let fresh_intel =
        rhel_secdb::ThreatIntelOverlay::from_mirror_root(state.stream_gateway.mirror_root());
    if !fresh_intel.kev.is_empty() || !fresh_intel.epss.is_empty() {
        if let Ok(mut matcher) = state.matcher.write() {
            matcher.set_threat_intel(fresh_intel);
        }
    }

    if let Ok(mut guard) = state.fleet_summary_cache.write() {
        guard.clear();
    }

    let agents: Vec<AgentRecord> = state
        .auth
        .list_agents()
        .into_iter()
        .filter(|a| !a.revoked)
        .collect();

    let mut reanalyzed_hosts = 0usize;
    let mut total_findings = 0usize;
    let mut kev_findings = 0usize;
    let mut critical_findings = 0usize;

    for agent in &agents {
        let Some(snap) = state.snapshots.latest_for_agent(&agent.agent_id) else {
            continue;
        };
        let scan = agent_snapshots::host_scan_from_snapshot(&snap);
        let summary = state.matcher.read().unwrap().analyze(&scan);
        reanalyzed_hosts += 1;
        total_findings += summary.findings.len();
        kev_findings += summary.findings.iter().filter(|f| f.has_kev).count();
        critical_findings += summary
            .findings
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case("critical"))
            .count();
        cache_agent_summary(state, &agent.agent_id, &snap.snapshot_id, &summary);
    }

    let standalone_scans: Vec<HostScan> = state
        .scans
        .read()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    let mut reanalyzed_scans = 0usize;
    for scan in &standalone_scans {
        let summary = get_or_analyze_standalone_scan(state, scan);
        reanalyzed_scans += 1;
        total_findings += summary.findings.len();
        kev_findings += summary.findings.iter().filter(|f| f.has_kev).count();
        critical_findings += summary
            .findings
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case("critical"))
            .count();
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let secdb_ver = state.matcher.read().map(|m| m.version.clone()).unwrap_or_default();
    let secdb_sha = state.secdb_sha256.read().map(|s| s.clone()).unwrap_or_default();

    state.audit.record(
        actor,
        "secdb.rescan_all",
        trigger,
        "ok",
        &format!(
            "hosts={reanalyzed_hosts} scans={reanalyzed_scans} findings={total_findings} kev={kev_findings} critical={critical_findings} elapsed_ms={elapsed_ms}"
        ),
    );

    json!({
        "reanalyzed_hosts": reanalyzed_hosts,
        "reanalyzed_scans": reanalyzed_scans,
        "total_findings": total_findings,
        "kev_findings": kev_findings,
        "critical_findings": critical_findings,
        "elapsed_ms": elapsed_ms,
        "secdb_version": secdb_ver,
        "secdb_sha256": secdb_sha,
    })
}

fn handle_rescan_all_inventories(stream: &mut TcpStream, admin_actor: &str, state: &AppState) {
    let report = reanalyze_all_inventories(state, admin_actor, "manual_api");
    send_serde_json(stream, 200, &report);
}

fn send_serde_json<T: serde::Serialize>(stream: &mut TcpStream, status: u16, value: &T) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &bytes,
        None,
    );
}

#[derive(Deserialize)]
struct CreateExceptionPayload {
    cve_id: String,
    #[serde(default)]
    advisory_id: String,
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    package_name: String,
    decision: String,
    reason: String,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Deserialize)]
struct RemediatePayload {
    agent_id: String,
    #[serde(default)]
    cve_id: String,
    #[serde(default)]
    advisory_id: String,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    repos: Vec<String>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    expires_in_secs: Option<u64>,
}

pub(super) fn handle_vulns_route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path.trim_start_matches("/api/v1/vulns/").trim_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    match (method, parts.as_slice()) {
        ("GET", ["fleet"]) => handle_get_fleet_cves(stream, query, state),
        ("GET", ["non-rpm"]) => handle_get_fleet_non_rpm(stream, query, state),
        ("POST", ["rescan-all"]) => handle_rescan_all_inventories(stream, admin_actor, state),
        ("GET", ["cves", cve_id]) => handle_get_cve_dossier(stream, cve_id, state),
        ("GET", ["exceptions"]) => handle_list_exceptions(stream, state),
        ("POST", ["exceptions"]) => handle_create_exception(stream, body, admin_actor, state),
        ("DELETE", ["exceptions", exception_id]) => {
            handle_delete_exception(stream, exception_id, admin_actor, state)
        }
        ("POST", ["remediate"]) => handle_remediate(stream, body, admin_actor, state),
        _ => send_error(stream, 404, "unknown vulnerability review endpoint"),
    }
}

struct FleetHostExposure {
    agent_id: String,
    hostname: String,
    os_name: String,
    os_version: String,
    os_distro: String,
    arch: String,
    host_group: String,
    criticality: String,
    owners: Vec<String>,
    package_name: String,
    installed_evr: String,
    fixed_evr: String,
    advisory_id: String,
    track: String,
    status: String,
    pending_reboot: bool,
    in_memory_loaded: bool,
    reboot_required: bool,
    core_package: bool,
    affected_services: Vec<String>,
    risk_tier: String,
    impact_summary: String,
    fix_strategy: String,
    fix_strategy_label: String,
    upgrade_minor: String,
    patchable_now: bool,
    patch_status: String,
    mirror_available_evr: String,
    mirror_repo_id: String,
    excepted: bool,
    exception: Option<VulnExceptionRecord>,
}

fn split_evr_ver_rel(evr: &str) -> (&str, &str) {
    let no_epoch = evr.split_once(':').map(|(_, rest)| rest).unwrap_or(evr);
    no_epoch.split_once('-').unwrap_or((no_epoch, ""))
}

fn parse_el9_minor_from_release(rel: &str) -> Option<u32> {
    let idx = rel.find("el9_")?;
    let digits: String = rel[idx + 4..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u32>().ok()
}

fn parse_host_el9_minor(os_version: &str) -> Option<u32> {
    let mut parts = os_version.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    if major != 9 {
        return None;
    }
    parts.next()?.parse::<u32>().ok()
}

fn snap_to_even_rhel9_minor(minor: u32) -> String {
    let target = match minor {
        0..=2 => 2,
        3..=4 => 4,
        5..=6 => 6,
        7..=8 => 8,
        m => m,
    };
    format!("9.{target}")
}

fn classify_fix_strategy(
    host_os_version: &str,
    installed_evr: &str,
    fixed_evr: &str,
) -> (&'static str, String, String) {
    if fixed_evr.trim().is_empty() {
        return ("unfixed", "미발행 (Track B)".to_string(), String::new());
    }
    let (inst_ver, _inst_rel) = split_evr_ver_rel(installed_evr);
    let (fix_ver, fix_rel) = split_evr_ver_rel(fixed_evr);
    let is_backport = !inst_ver.is_empty() && inst_ver == fix_ver;
    let host_minor = parse_host_el9_minor(host_os_version);
    let fix_minor = parse_el9_minor_from_release(fix_rel);

    match (host_minor, fix_minor) {
        (Some(hm), Some(fm)) if fm > hm => {
            let target = snap_to_even_rhel9_minor(fm);
            if is_backport {
                (
                    "backport_minor_upgrade",
                    format!("백포트 · 판올림 (→ {target})"),
                    target,
                )
            } else {
                (
                    "rebase_minor_upgrade",
                    format!("리베이스 · 판올림 (→ {target})"),
                    target,
                )
            }
        }
        _ => {
            if is_backport {
                (
                    "backport_same_minor",
                    "백포트 (현 판 유지)".to_string(),
                    String::new(),
                )
            } else {
                (
                    "rebase_same_minor",
                    "리베이스 패치".to_string(),
                    String::new(),
                )
            }
        }
    }
}

fn format_os_distro(os_name: &str, os_version: &str) -> String {
    let name = os_name.trim();
    let ver = os_version.trim();
    let short = if name.eq_ignore_ascii_case("Red Hat Enterprise Linux")
        || name
            .to_ascii_lowercase()
            .contains("red hat enterprise linux")
    {
        "RHEL"
    } else if name.is_empty() {
        "Linux"
    } else {
        name
    };
    if ver.is_empty() {
        short.to_string()
    } else {
        format!("{short} {ver}")
    }
}

fn evaluate_package_deploy_impact(
    pkg_name: &str,
    in_memory_loaded: bool,
    pending_reboot: bool,
) -> (bool, bool, Vec<String>, &'static str, String) {
    let reboot_reason = rhel_graph::restart::reboot_trigger_reason(pkg_name);
    let core_reason = rhel_graph::restart::core_library_reload_reason(pkg_name);
    let reboot_required = reboot_reason.is_some() || pending_reboot;
    let core_package = core_reason.is_some()
        || matches!(
            pkg_name,
            "glibc"
                | "glibc-common"
                | "systemd"
                | "systemd-libs"
                | "openssl"
                | "openssl-libs"
                | "dbus"
                | "rpm"
                | "dnf"
                | "libdnf"
        )
        || pkg_name.starts_with("kernel");
    let mut services: Vec<String> = rhel_graph::restart::known_systemd_units(pkg_name)
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    services.sort();
    services.dedup();

    let high_risk = reboot_required || core_package || !services.is_empty() || in_memory_loaded;
    let risk_tier = if high_risk {
        "high_approval_required"
    } else {
        "low_auto"
    };

    let mut labels = Vec::new();
    if reboot_required {
        labels.push("재부팅 필요".to_string());
    }
    if core_package {
        labels.push("핵심 패키지".to_string());
    }
    if !services.is_empty() {
        labels.push(format!("서비스 재시작 {}건", services.len()));
    }
    if in_memory_loaded {
        labels.push("메모리 로드 중".to_string());
    }
    let summary = if labels.is_empty() {
        "저위험 (자동 패치 가능)".to_string()
    } else {
        labels.join(" · ")
    };
    (reboot_required, core_package, services, risk_tier, summary)
}

struct FleetCveAccum {
    cve_id: String,
    advisory_id: String,
    severity: String,
    max_cvss: f64,
    max_epss: f64,
    has_kev: bool,
    kev_date_added: String,
    track: String,
    pending_reboot: bool,
    in_memory_loaded: bool,
    hosts: Vec<FleetHostExposure>,
    seen_host_pkg: HashSet<(String, String, String, String)>,
    packages: BTreeSet<String>,
}

fn sev_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "important" | "high" => 3,
        "moderate" | "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn collect_fleet_summaries(state: &AppState) -> Vec<(String, ScanSummary)> {
    let mut out = Vec::new();
    let mut covered_hosts = HashSet::new();

    for agt in state.auth.list_agents() {
        if agt.revoked {
            continue;
        }
        if let Some(summary) = get_or_analyze_agent_summary(state, &agt.agent_id) {
            covered_hosts.insert(summary.hostname.clone());
            out.push((agt.agent_id, summary));
        }
    }

    let latest_standalone: Vec<HostScan> = {
        let mut by_host: BTreeMap<String, HostScan> = BTreeMap::new();
        if let Ok(scans) = state.scans.read() {
            for s in scans.values() {
                if covered_hosts.contains(&s.hostname) {
                    continue;
                }
                let replace = by_host
                    .get(&s.hostname)
                    .is_none_or(|prev| s.scanned_at >= prev.scanned_at);
                if replace {
                    by_host.insert(s.hostname.clone(), s.clone());
                }
            }
        }
        by_host.into_values().collect()
    };

    for scan in latest_standalone {
        let summary = get_or_analyze_standalone_scan(state, &scan);
        out.push((String::new(), summary));
    }

    out
}

fn handle_get_fleet_cves(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    state: &AppState,
) {
    let now = unix_now();
    let exceptions = match state.vuln_review.list_exceptions() {
        Ok(e) => e,
        Err(e) => {
            send_error(stream, 500, &e);
            return;
        }
    };

    let summaries = collect_fleet_summaries(state);
    let op_meta_map = state.host_meta.list_operator_meta();
    let mirror_upgrades = crate::node_ops_api::build_agent_mirror_upgrade_map(state);
    let mut by_cve: HashMap<String, FleetCveAccum> = HashMap::new();

    for (agent_id, summary) in &summaries {
        let host_key = if agent_id.is_empty() {
            summary.hostname.clone()
        } else {
            agent_id.clone()
        };
        let agent_mirror_info = if !agent_id.is_empty() {
            mirror_upgrades.get(agent_id)
        } else {
            None
        };
        for f in &summary.findings {
            let track = if f.fixed_evr.trim().is_empty() {
                "B".to_string()
            } else if f.track.is_empty() {
                Finding::classify_track(&f.fixed_evr).to_string()
            } else {
                f.track.clone()
            };
            let cve_entries: Vec<(String, f64, f64, bool, String)> = if f.cves.is_empty() {
                vec![(
                    f.advisory_id.clone(),
                    f.max_cvss,
                    f.max_epss,
                    f.has_kev,
                    String::new(),
                )]
            } else {
                f.cves
                    .iter()
                    .map(|c| {
                        (
                            c.id.trim().to_ascii_uppercase(),
                            if c.cvss_score > 0.0 {
                                c.cvss_score
                            } else {
                                f.max_cvss
                            },
                            c.epss.max(f.max_epss),
                            c.kev || f.has_kev,
                            c.kev_date_added.clone(),
                        )
                    })
                    .collect()
            };

            for (cve_id, cvss, epss, kev, kev_date) in cve_entries {
                if cve_id.is_empty() {
                    continue;
                }
                let matched_exc = select_active_exception(
                    &exceptions,
                    &cve_id,
                    &f.advisory_id,
                    agent_id,
                    &f.package_name,
                    now,
                )
                .cloned();
                let excepted = matched_exc.is_some();

                let acc = by_cve
                    .entry(cve_id.clone())
                    .or_insert_with(|| FleetCveAccum {
                        cve_id: cve_id.clone(),
                        advisory_id: f.advisory_id.clone(),
                        severity: f.severity.clone(),
                        max_cvss: cvss,
                        max_epss: epss,
                        has_kev: kev,
                        kev_date_added: kev_date.clone(),
                        track: track.clone(),
                        pending_reboot: f.pending_reboot,
                        in_memory_loaded: f.in_memory_loaded,
                        hosts: Vec::new(),
                        seen_host_pkg: HashSet::new(),
                        packages: BTreeSet::new(),
                    });

                if sev_rank(&f.severity) > sev_rank(&acc.severity) {
                    acc.severity = f.severity.clone();
                }
                if cvss > acc.max_cvss {
                    acc.max_cvss = cvss;
                }
                if epss > acc.max_epss {
                    acc.max_epss = epss;
                }
                if kev {
                    acc.has_kev = true;
                }
                if acc.kev_date_added.is_empty() && !kev_date.is_empty() {
                    acc.kev_date_added = kev_date;
                }
                if track == "A" {
                    acc.track = "A".to_string();
                }
                if (acc.advisory_id.is_empty() || !acc.advisory_id.starts_with("RHSA"))
                    && f.advisory_id.starts_with("RHSA")
                {
                    acc.advisory_id = f.advisory_id.clone();
                }
                if f.pending_reboot {
                    acc.pending_reboot = true;
                }
                if f.in_memory_loaded {
                    acc.in_memory_loaded = true;
                }
                acc.packages.insert(f.package_name.clone());

                let dedup_key = (
                    host_key.clone(),
                    f.package_name.clone(),
                    f.installed_evr.clone(),
                    f.arch.clone(),
                );
                if acc.seen_host_pkg.insert(dedup_key) {
                    let op_meta = if !agent_id.is_empty() {
                        op_meta_map.get(agent_id)
                    } else {
                        None
                    };
                    let (
                        reboot_required,
                        core_package,
                        affected_services,
                        risk_tier,
                        impact_summary,
                    ) = evaluate_package_deploy_impact(
                        &f.package_name,
                        f.in_memory_loaded,
                        f.pending_reboot,
                    );
                    let (fix_strategy, fix_strategy_label, upgrade_minor) =
                        classify_fix_strategy(&summary.os_version, &f.installed_evr, &f.fixed_evr);
                    let (patchable_now, patch_status, mirror_available_evr, mirror_repo_id) =
                        if track != "A" || f.fixed_evr.trim().is_empty() {
                            (false, "unfixed".to_string(), String::new(), String::new())
                        } else if !upgrade_minor.is_empty() {
                            (
                                false,
                                "minor_upgrade_required".to_string(),
                                String::new(),
                                String::new(),
                            )
                        } else if let Some((checked_any, pkg_map)) = agent_mirror_info {
                            if *checked_any {
                                if let Some((m_evr, m_repo)) = pkg_map.get(&f.package_name) {
                                    (true, "patchable_now".to_string(), m_evr.clone(), m_repo.clone())
                                } else {
                                    (
                                        false,
                                        "mirror_missing".to_string(),
                                        String::new(),
                                        String::new(),
                                    )
                                }
                            } else {
                                (true, "patchable_now".to_string(), String::new(), String::new())
                            }
                        } else {
                            (true, "patchable_now".to_string(), String::new(), String::new())
                        };
                    acc.hosts.push(FleetHostExposure {
                        agent_id: agent_id.clone(),
                        hostname: summary.hostname.clone(),
                        os_name: summary.os_name.clone(),
                        os_version: summary.os_version.clone(),
                        os_distro: format_os_distro(&summary.os_name, &summary.os_version),
                        arch: if f.arch.is_empty() {
                            summary.arch.clone()
                        } else {
                            f.arch.clone()
                        },
                        host_group: op_meta.map(|m| m.host_group.clone()).unwrap_or_default(),
                        criticality: op_meta.map(|m| m.criticality.clone()).unwrap_or_default(),
                        owners: op_meta.map(|m| m.owners.clone()).unwrap_or_default(),
                        package_name: f.package_name.clone(),
                        installed_evr: f.installed_evr.clone(),
                        fixed_evr: f.fixed_evr.clone(),
                        advisory_id: f.advisory_id.clone(),
                        track: track.clone(),
                        status: if f.status.is_empty() {
                            if f.pending_reboot {
                                "pending_reboot".to_string()
                            } else {
                                "vulnerable".to_string()
                            }
                        } else {
                            f.status.clone()
                        },
                        pending_reboot: f.pending_reboot,
                        in_memory_loaded: f.in_memory_loaded,
                        reboot_required,
                        core_package,
                        affected_services,
                        risk_tier: risk_tier.to_string(),
                        impact_summary,
                        fix_strategy: fix_strategy.to_string(),
                        fix_strategy_label,
                        upgrade_minor,
                        patchable_now,
                        patch_status,
                        mirror_available_evr,
                        mirror_repo_id,
                        excepted,
                        exception: matched_exc,
                    });
                }
            }
        }
    }

    let include_excepted = query
        .get("include_excepted")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let kev_only = query
        .get("kev_only")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let patchable_only = query
        .get("patchable_only")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let sev_filter = query
        .get("severity")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let track_filter = query
        .get("track")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s == "A" || s == "B");
    let q_filter = query
        .get("q")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let offset = query
        .get("offset")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let limit = query
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 2000);

    let total_cves = by_cve.len();
    let mut active_cves = 0usize;
    let mut excepted_cves = 0usize;
    let mut kev_cves = 0usize;
    let mut track_a_cves = 0usize;
    let mut track_b_cves = 0usize;
    let mut patchable_now_cves = 0usize;
    let mut minor_upgrade_only_cves = 0usize;
    let mut mirror_missing_cves = 0usize;
    let mut active_hosts_set: HashSet<String> = HashSet::new();

    struct BuiltItem {
        has_kev: bool,
        patchable_now: bool,
        risk_score: f64,
        max_epss: f64,
        max_cvss: f64,
        affected_hosts_count: usize,
        cve_id: String,
        severity: String,
        track: String,
        all_excepted: bool,
        search_haystack: String,
        json: Value,
    }

    let all_cve_ids: Vec<String> = by_cve.keys().cloned().collect();
    let briefs_map = state
        .matcher
        .read()
        .ok()
        .map(|m| m.lookup_cve_briefs_batch(&all_cve_ids))
        .unwrap_or_default();
    let default_dossier = rhel_secdb::CveDossier::default();

    let mut built_items: Vec<BuiltItem> = Vec::with_capacity(by_cve.len());

    for (_, acc) in by_cve {
        let all_excepted = acc.hosts.iter().all(|h| h.excepted);
        if all_excepted {
            excepted_cves += 1;
        } else {
            active_cves += 1;
            if acc.has_kev {
                kev_cves += 1;
            }
            if acc.track == "A" {
                track_a_cves += 1;
                let any_now = acc.hosts.iter().any(|h| !h.excepted && h.patchable_now);
                let any_minor = acc
                    .hosts
                    .iter()
                    .any(|h| !h.excepted && h.patch_status == "minor_upgrade_required");
                if any_now {
                    patchable_now_cves += 1;
                } else if any_minor {
                    minor_upgrade_only_cves += 1;
                } else {
                    mirror_missing_cves += 1;
                }
            } else {
                track_b_cves += 1;
            }
            for h in &acc.hosts {
                if !h.excepted {
                    let hk = if h.agent_id.is_empty() {
                        h.hostname.clone()
                    } else {
                        h.agent_id.clone()
                    };
                    active_hosts_set.insert(hk);
                }
            }
        }

        let visible_hosts: Vec<&FleetHostExposure> = if include_excepted {
            acc.hosts.iter().collect()
        } else {
            acc.hosts.iter().filter(|h| !h.excepted).collect()
        };
        let top_exc = acc.hosts.iter().find_map(|h| h.exception.as_ref()).cloned();
        let risk_score = compute_risk_score(acc.max_cvss, acc.max_epss, acc.has_kev, &acc.severity);

        let distinct_host_count: usize = visible_hosts
            .iter()
            .map(|h| {
                if h.agent_id.is_empty() {
                    h.hostname.as_str()
                } else {
                    h.agent_id.as_str()
                }
            })
            .collect::<HashSet<_>>()
            .len();

        let pkgs_vec: Vec<String> = acc.packages.iter().cloned().collect();
        let mut distros_set: BTreeSet<String> = BTreeSet::new();
        let mut all_services: BTreeSet<String> = BTreeSet::new();
        let mut reboot_hosts: HashSet<&str> = HashSet::new();
        let mut svc_hosts: HashSet<&str> = HashSet::new();
        let mut mem_hosts: HashSet<&str> = HashSet::new();
        let mut any_core = false;
        let mut any_high_risk = false;

        for h in &visible_hosts {
            let hk = if h.agent_id.is_empty() {
                h.hostname.as_str()
            } else {
                h.agent_id.as_str()
            };
            distros_set.insert(h.os_distro.clone());
            if h.reboot_required {
                reboot_hosts.insert(hk);
            }
            if !h.affected_services.is_empty() {
                svc_hosts.insert(hk);
                for s in &h.affected_services {
                    all_services.insert(s.clone());
                }
            }
            if h.in_memory_loaded {
                mem_hosts.insert(hk);
            }
            if h.core_package {
                any_core = true;
            }
            if h.risk_tier == "high_approval_required" {
                any_high_risk = true;
            }
        }
        let distros_vec: Vec<String> = distros_set.into_iter().collect();
        let services_vec: Vec<String> = all_services.into_iter().collect();
        let mut impact_parts = Vec::new();
        if !reboot_hosts.is_empty() {
            impact_parts.push(format!("재부팅 {}대", reboot_hosts.len()));
        }
        if !svc_hosts.is_empty() {
            impact_parts.push(format!("서비스 재시작 {}대", svc_hosts.len()));
        }
        if !mem_hosts.is_empty() {
            impact_parts.push(format!("메모리 로드 {}대", mem_hosts.len()));
        }
        if any_core {
            impact_parts.push("핵심 패키지".to_string());
        }
        let impact_summary = if impact_parts.is_empty() {
            "저위험 · 자동 패치 가능".to_string()
        } else {
            impact_parts.join(" · ")
        };
        let impact_risk_tier = if any_high_risk {
            "high_approval_required"
        } else {
            "low_auto"
        };

        let hosts_json: Vec<Value> = visible_hosts
            .iter()
            .map(|h| {
                json!({
                    "agent_id": h.agent_id,
                    "hostname": h.hostname,
                    "os_name": h.os_name,
                    "os_version": h.os_version,
                    "os_distro": h.os_distro,
                    "arch": h.arch,
                    "host_group": h.host_group,
                    "criticality": h.criticality,
                    "owners": h.owners,
                    "package_name": h.package_name,
                    "installed_evr": h.installed_evr,
                    "fixed_evr": h.fixed_evr,
                    "advisory_id": h.advisory_id,
                    "track": h.track,
                    "status": h.status,
                    "pending_reboot": h.pending_reboot,
                    "in_memory_loaded": h.in_memory_loaded,
                    "reboot_required": h.reboot_required,
                    "core_package": h.core_package,
                    "affected_services": h.affected_services,
                    "risk_tier": h.risk_tier,
                    "impact_summary": h.impact_summary,
                    "fix_strategy": h.fix_strategy,
                    "fix_strategy_label": h.fix_strategy_label,
                    "upgrade_minor": h.upgrade_minor,
                    "patchable_now": h.patchable_now,
                    "patch_status": h.patch_status,
                    "mirror_available_evr": h.mirror_available_evr,
                    "mirror_repo_id": h.mirror_repo_id,
                    "excepted": h.excepted,
                    "exception_id": h.exception.as_ref().map(|e| e.exception_id.as_str()),
                })
            })
            .collect();

        let mut hay_parts = vec![
            acc.cve_id.to_ascii_lowercase(),
            acc.advisory_id.to_ascii_lowercase(),
        ];
        for p in &pkgs_vec {
            hay_parts.push(p.to_ascii_lowercase());
        }
        for d in &distros_vec {
            hay_parts.push(d.to_ascii_lowercase());
        }
        for h in &visible_hosts {
            hay_parts.push(h.hostname.to_ascii_lowercase());
            if !h.agent_id.is_empty() {
                hay_parts.push(h.agent_id.to_ascii_lowercase());
            }
            if !h.host_group.is_empty() {
                hay_parts.push(h.host_group.to_ascii_lowercase());
            }
        }

        let patchable_hosts_count: usize = visible_hosts
            .iter()
            .filter(|h| !h.excepted && h.patchable_now)
            .map(|h| {
                if h.agent_id.is_empty() {
                    h.hostname.as_str()
                } else {
                    h.agent_id.as_str()
                }
            })
            .collect::<HashSet<_>>()
            .len();
        let minor_upgrade_hosts_count: usize = visible_hosts
            .iter()
            .filter(|h| !h.excepted && h.patch_status == "minor_upgrade_required")
            .map(|h| {
                if h.agent_id.is_empty() {
                    h.hostname.as_str()
                } else {
                    h.agent_id.as_str()
                }
            })
            .collect::<HashSet<_>>()
            .len();
        let mirror_missing_hosts_count: usize = visible_hosts
            .iter()
            .filter(|h| !h.excepted && h.patch_status == "mirror_missing")
            .map(|h| {
                if h.agent_id.is_empty() {
                    h.hostname.as_str()
                } else {
                    h.agent_id.as_str()
                }
            })
            .collect::<HashSet<_>>()
            .len();
        let item_patchable_now = patchable_hosts_count > 0;

        let primary_fix_strategy = visible_hosts
            .iter()
            .find(|h| !h.excepted && h.patchable_now)
            .or_else(|| visible_hosts.iter().find(|h| !h.fix_strategy_label.is_empty()))
            .map(|h| {
                (
                    h.fix_strategy.as_str(),
                    h.fix_strategy_label.as_str(),
                    h.upgrade_minor.as_str(),
                )
            })
            .unwrap_or(("unfixed", "미발행 (Track B)", ""));

        let dossier = briefs_map.get(&acc.cve_id).unwrap_or(&default_dossier);

        let item_json = json!({
            "cve_id": acc.cve_id,
            "advisory_id": acc.advisory_id,
            "severity": acc.severity,
            "max_cvss": acc.max_cvss,
            "max_epss": acc.max_epss,
            "has_kev": acc.has_kev,
            "kev_date_added": if !acc.kev_date_added.is_empty() { acc.kev_date_added.clone() } else { dossier.kev_date_added.clone() },
            "kev_due_date": dossier.kev_due_date,
            "kev_ransomware": dossier.kev_ransomware,
            "published_date": dossier.published_date,
            "advisory_issued_date": dossier.advisory_issued_date,
            "title": dossier.title,
            "summary": dossier.summary,
            "exploit_note": dossier.exploit_note,
            "cvss_vector": dossier.cvss_vector,
            "cwe": dossier.cwe,
            "risk_score": risk_score,
            "track": acc.track,
            "patchable_now": item_patchable_now,
            "patchable_hosts_count": patchable_hosts_count,
            "minor_upgrade_hosts_count": minor_upgrade_hosts_count,
            "mirror_missing_hosts_count": mirror_missing_hosts_count,
            "fix_strategy": primary_fix_strategy.0,
            "fix_strategy_label": primary_fix_strategy.1,
            "upgrade_minor": primary_fix_strategy.2,
            "pending_reboot": acc.pending_reboot,
            "in_memory_loaded": acc.in_memory_loaded,
            "excepted": all_excepted,
            "affected_hosts_count": distinct_host_count,
            "distros": distros_vec,
            "impact": {
                "risk_tier": impact_risk_tier,
                "reboot_hosts_count": reboot_hosts.len(),
                "service_restart_hosts_count": svc_hosts.len(),
                "in_memory_hosts_count": mem_hosts.len(),
                "core_package": any_core,
                "affected_services": services_vec,
                "summary": impact_summary,
            },
            "affected_hosts": hosts_json,
            "packages": pkgs_vec,
            "exception": top_exc,
        });

        built_items.push(BuiltItem {
            has_kev: acc.has_kev,
            patchable_now: item_patchable_now,
            risk_score,
            max_epss: acc.max_epss,
            max_cvss: acc.max_cvss,
            affected_hosts_count: distinct_host_count,
            cve_id: acc.cve_id,
            severity: acc.severity,
            track: acc.track,
            all_excepted,
            search_haystack: hay_parts.join(" "),
            json: item_json,
        });
    }

    built_items.retain(|it| {
        if !include_excepted && it.all_excepted {
            return false;
        }
        if kev_only && !it.has_kev {
            return false;
        }
        if patchable_only && !it.patchable_now {
            return false;
        }
        if let Some(ref sev) = sev_filter {
            if !it.severity.eq_ignore_ascii_case(sev) {
                return false;
            }
        }
        if let Some(ref tr) = track_filter {
            if it.track != *tr {
                return false;
            }
        }
        if let Some(ref q) = q_filter {
            if !it.search_haystack.contains(q) {
                return false;
            }
        }
        true
    });

    built_items.sort_by(|a, b| {
        b.has_kev
            .cmp(&a.has_kev)
            .then_with(|| b.patchable_now.cmp(&a.patchable_now))
            .then_with(|| {
                b.risk_score
                    .partial_cmp(&a.risk_score)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| {
                b.max_epss
                    .partial_cmp(&a.max_epss)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| {
                b.max_cvss
                    .partial_cmp(&a.max_cvss)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| b.affected_hosts_count.cmp(&a.affected_hosts_count))
            .then_with(|| a.cve_id.cmp(&b.cve_id))
    });

    let filtered_total = built_items.len();
    let paged_items: Vec<Value> = built_items
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|it| it.json)
        .collect();

    let (intel_kev_count, intel_epss_count) = state.matcher.read().unwrap().threat_intel_counts();

    send_serde_json(
        stream,
        200,
        &json!({
            "total_cves": total_cves,
            "active_cves": active_cves,
            "excepted_cves": excepted_cves,
            "kev_cves": kev_cves,
            "track_a_cves": track_a_cves,
            "track_b_cves": track_b_cves,
            "patchable_now_cves": patchable_now_cves,
            "minor_upgrade_only_cves": minor_upgrade_only_cves,
            "mirror_missing_cves": mirror_missing_cves,
            "affected_hosts_total": active_hosts_set.len(),
            "intel_kev_count": intel_kev_count,
            "intel_epss_count": intel_epss_count,
            "filtered_total": filtered_total,
            "limit": limit,
            "offset": offset,
            "items": paged_items,
        }),
    );
}

fn handle_list_exceptions(stream: &mut TcpStream, state: &AppState) {
    let now = unix_now();
    match state.vuln_review.list_exceptions() {
        Ok(items) => {
            let active_count = items.iter().filter(|e| e.is_active(now)).count();
            let enriched: Vec<Value> = items
                .into_iter()
                .map(|e| {
                    let active = e.is_active(now);
                    let expired = !e.revoked && now >= e.expires_at;
                    json!({
                        "exception_id": e.exception_id,
                        "cve_id": e.cve_id,
                        "advisory_id": e.advisory_id,
                        "agent_id": e.agent_id,
                        "package_name": e.package_name,
                        "decision": e.decision,
                        "reason": e.reason,
                        "approver": e.approver,
                        "created_at": e.created_at,
                        "expires_at": e.expires_at,
                        "revoked": e.revoked,
                        "active": active,
                        "expired": expired,
                    })
                })
                .collect();
            send_serde_json(
                stream,
                200,
                &json!({
                    "count": enriched.len(),
                    "active_count": active_count,
                    "items": enriched,
                }),
            );
        }
        Err(e) => send_error(stream, 500, &e),
    }
}

fn handle_create_exception(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let payload: CreateExceptionPayload = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => {
            send_error(stream, 400, &format!("invalid exception json: {e}"));
            return;
        }
    };
    match state.vuln_review.create_exception(
        &state.audit,
        CreateVulnExceptionRequest {
            cve_id: payload.cve_id,
            advisory_id: payload.advisory_id,
            agent_id: payload.agent_id,
            package_name: payload.package_name,
            decision: payload.decision,
            reason: payload.reason,
            approver: admin_actor.to_string(),
            expires_at: payload.expires_at,
            ttl_secs: payload.ttl_secs,
        },
    ) {
        Ok(rec) => send_serde_json(stream, 201, &rec),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn handle_delete_exception(
    stream: &mut TcpStream,
    exception_id: &str,
    admin_actor: &str,
    state: &AppState,
) {
    if StorageName::new(exception_id).is_err() {
        send_error(stream, 400, "invalid exception_id");
        return;
    }
    match state
        .vuln_review
        .revoke_exception(&state.audit, exception_id, admin_actor)
    {
        Ok(rec) => send_serde_json(stream, 200, &json!({ "ok": true, "exception": rec })),
        Err(e) if e.contains("not found") => send_error(stream, 404, &e),
        Err(e) => send_error(stream, 400, &e),
    }
}

fn parse_minor_tuple(ver: &str) -> Option<(u64, u64)> {
    let mut parts = ver.trim().split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    Some((maj, min))
}

pub(super) fn parse_evr_triplet(evr: &str) -> Option<(String, String, String)> {
    let t = evr.trim();
    if t.is_empty() {
        return None;
    }
    let (epoch, rest) = match t.split_once(':') {
        Some((ep, r)) => (if ep.is_empty() { "0" } else { ep }.to_string(), r),
        None => ("0".to_string(), t),
    };
    let (ver, rel) = rest.rsplit_once('-')?;
    Some((epoch, ver.to_string(), rel.to_string()))
}

pub(super) fn auto_select_repos_for_remediation(
    state: &AppState,
    agent: &AgentRecord,
    packages: &[String],
    required_fixed_evrs: &HashMap<String, String>,
    installed_slice: &[InstalledPackage],
) -> Result<Vec<String>, String> {
    let repos_dir = state.stream_gateway.mirror_root().join("repos");
    if !repos_dir.is_dir() {
        return Err(format!(
            "repos array is empty and mirror repos dir missing: {}",
            repos_dir.display()
        ));
    }
    let arch = if agent.arch.is_empty() {
        "x86_64"
    } else {
        agent.arch.as_str()
    };
    let os_ver = agent.os_version.trim();
    let os_major = os_ver.split('.').next().unwrap_or("9");
    let arch_suffix = format!("-{arch}");
    let prefix_major = format!("rhel-{os_major}");

    let mut available_repos: BTreeSet<String> = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(&repos_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() || !p.join("repodata/repomd.xml").is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if name.ends_with(&arch_suffix) && name.starts_with(&prefix_major) {
                    available_repos.insert(name.to_string());
                }
            }
        }
    }

    let mut tiers: Vec<Vec<String>> = Vec::new();
    let push_tier = |tiers: &mut Vec<Vec<String>>, candidates: Vec<String>| {
        let filtered: Vec<String> = candidates
            .into_iter()
            .filter(|r| available_repos.contains(r))
            .collect();
        if !filtered.is_empty() {
            tiers.push(filtered);
        }
    };

    // Tier 0: exact minor stream if present (e.g. 9.2 -> 9.2-eus)
    if let Some((maj, min)) = parse_minor_tuple(os_ver) {
        let mv = format!("{maj}.{min}");
        push_tier(
            &mut tiers,
            vec![
                format!("rhel-{mv}-eus-baseos-{arch}"),
                format!("rhel-{mv}-eus-appstream-{arch}"),
                format!("rhel-{mv}-baseos-{arch}"),
                format!("rhel-{mv}-appstream-{arch}"),
                format!("rhel-{mv}-codeready-builder-{arch}"),
            ],
        );
    }

    // Tier 1..N: newer minor EUS/baseos streams in ascending minor order
    let mut minor_versions: BTreeSet<(u64, u64)> = BTreeSet::new();
    for repo in &available_repos {
        if let Some(rest) = repo.strip_prefix("rhel-") {
            if let Some(ver_part) = rest.split('-').next() {
                if let Some((maj, min)) = parse_minor_tuple(ver_part) {
                    if maj.to_string() == os_major {
                        minor_versions.insert((maj, min));
                    }
                }
            }
        }
    }
    let current_minor = parse_minor_tuple(os_ver);
    for (maj, min) in minor_versions {
        if current_minor.is_some_and(|c| (maj, min) <= c) {
            continue;
        }
        let mv = format!("{maj}.{min}");
        push_tier(
            &mut tiers,
            vec![
                format!("rhel-{mv}-eus-baseos-{arch}"),
                format!("rhel-{mv}-eus-appstream-{arch}"),
                format!("rhel-{mv}-baseos-{arch}"),
                format!("rhel-{mv}-appstream-{arch}"),
                format!("rhel-{mv}-codeready-builder-{arch}"),
            ],
        );
    }

    // Rolling major fallback tier
    push_tier(
        &mut tiers,
        vec![
            format!("rhel-{os_major}-baseos-{arch}"),
            format!("rhel-{os_major}-appstream-{arch}"),
            format!("rhel-{os_major}-codeready-builder-{arch}"),
        ],
    );

    // Configured local repo fallback
    if let Ok(cfg) = state.repo_config.read() {
        let mut cfg_repos: Vec<String> = cfg
            .repositories
            .iter()
            .filter(|r| r.enabled && available_repos.contains(&r.repo_id))
            .map(|r| r.repo_id.clone())
            .collect();
        if !cfg_repos.is_empty() {
            cfg_repos.sort();
            cfg_repos.dedup();
            tiers.push(cfg_repos);
        }
    }

    let mut first_resolvable: Option<Vec<String>> = None;
    for tier in tiers {
        let Ok(plan) = resolve_package_action(
            &state.stream_gateway,
            &tier,
            packages,
            "pkg_upgrade",
            arch,
            installed_slice,
        ) else {
            continue;
        };
        if first_resolvable.is_none() {
            first_resolvable = Some(tier.clone());
        }
        let satisfies_fix = required_fixed_evrs.iter().all(|(pkg_name, req_evr)| {
            let Some((r_ep, r_ver, r_rel)) = parse_evr_triplet(req_evr) else {
                return true;
            };
            plan.selected_nevras.iter().any(|nevra| {
                let Some(parsed) = parse_nevra(nevra) else {
                    return false;
                };
                parsed.name == *pkg_name
                    && compare_evr(
                        &parsed.epoch,
                        &parsed.version,
                        &parsed.release,
                        &r_ep,
                        &r_ver,
                        &r_rel,
                    ) != Ordering::Less
            })
        });
        if satisfies_fix {
            return Ok(tier);
        }
    }

    first_resolvable.ok_or_else(|| {
        format!(
            "could not auto-select mirror repo containing {:?} for os={} arch={}",
            packages, agent.os_version, arch
        )
    })
}

fn handle_remediate(stream: &mut TcpStream, body: &[u8], admin_actor: &str, state: &AppState) {
    let payload: RemediatePayload = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(e) => {
            send_error(stream, 400, &format!("invalid remediate json: {e}"));
            return;
        }
    };
    let agent_id = payload.agent_id.trim();
    if StorageName::new(agent_id).is_err() {
        send_error(stream, 400, "invalid agent_id");
        return;
    }
    let Some(agent) = state.auth.get_agent(agent_id) else {
        send_error(stream, 404, "agent not found");
        return;
    };
    if agent.revoked {
        send_error(stream, 400, "agent is revoked");
        return;
    }

    let cve_q = payload.cve_id.trim().to_ascii_uppercase();
    let adv_q = payload.advisory_id.trim().to_ascii_uppercase();
    let explicit_pkgs: Vec<String> = payload
        .packages
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if cve_q.is_empty() && adv_q.is_empty() && explicit_pkgs.is_empty() {
        send_error(
            stream,
            400,
            "at least one of cve_id, advisory_id, or packages is required",
        );
        return;
    }

    let summary = get_or_analyze_agent_summary(state, agent_id);
    let mut matching_findings: Vec<Finding> = Vec::new();
    if let Some(ref sum) = summary {
        for f in &sum.findings {
            let cve_match = cve_q.is_empty()
                || f.cves.iter().any(|c| c.id.eq_ignore_ascii_case(&cve_q))
                || f.advisory_id.eq_ignore_ascii_case(&cve_q);
            let adv_match = adv_q.is_empty() || f.advisory_id.eq_ignore_ascii_case(&adv_q);
            if cve_match && adv_match {
                matching_findings.push(f.clone());
            }
        }
    }

    let mut fixed_evrs: HashMap<String, String> = HashMap::new();
    let target_packages: Vec<String> = if !explicit_pkgs.is_empty() {
        for f in &matching_findings {
            if !f.fixed_evr.is_empty() {
                fixed_evrs
                    .entry(f.package_name.clone())
                    .or_insert_with(|| f.fixed_evr.clone());
            }
        }
        explicit_pkgs
    } else {
        if matching_findings.is_empty() {
            send_error(
                stream,
                404,
                "no matching vulnerability finding on target agent",
            );
            return;
        }
        let mut pkg_set = BTreeSet::new();
        for f in &matching_findings {
            if !f.fixed_evr.is_empty() {
                pkg_set.insert(f.package_name.clone());
                fixed_evrs
                    .entry(f.package_name.clone())
                    .and_modify(|prev| {
                        if let (Some((pa, pv, pr)), Some((na, nv, nr))) =
                            (parse_evr_triplet(prev), parse_evr_triplet(&f.fixed_evr))
                        {
                            if compare_evr(&na, &nv, &nr, &pa, &pv, &pr) == Ordering::Greater {
                                *prev = f.fixed_evr.clone();
                            }
                        }
                    })
                    .or_insert_with(|| f.fixed_evr.clone());
            }
        }
        if pkg_set.is_empty() {
            send_error(
                stream,
                400,
                "matching finding has no vendor fix (Track B); provide explicit packages if available",
            );
            return;
        }
        pkg_set.into_iter().collect()
    };

    let installed_snapshot =
        node_ops_api::extract_installed_packages_from_snapshot(state, agent_id);
    let installed_slice = installed_snapshot.as_deref().unwrap_or(&[]);

    let chosen_repos = if !payload.repos.is_empty() {
        payload.repos.clone()
    } else {
        match auto_select_repos_for_remediation(
            state,
            &agent,
            &target_packages,
            &fixed_evrs,
            installed_slice,
        ) {
            Ok(r) => r,
            Err(e) => {
                send_error(stream, 400, &e);
                return;
            }
        }
    };

    let reason = if !payload.reason.trim().is_empty() {
        payload.reason.trim().to_string()
    } else {
        let target_label = if !cve_q.is_empty() {
            cve_q.clone()
        } else if !adv_q.is_empty() {
            adv_q.clone()
        } else {
            target_packages.join(",")
        };
        format!("CVE remediation: {target_label}")
    };

    match node_ops_api::create_signed_package_job(
        state,
        node_ops_api::PackageJobSpec {
            agent_id,
            admin_actor,
            action_kind: "pkg_upgrade",
            repos: chosen_repos.clone(),
            packages: target_packages.clone(),
            reason,
            expires_in_secs: payload.expires_in_secs,
        },
    ) {
        Ok(job) => {
            state.audit.record(
                admin_actor,
                "vuln.remediate",
                agent_id,
                "ok",
                &format!(
                    "job_id={}, cve_id={}, advisory_id={}, packages={:?}, repos={:?}",
                    job.job_id, cve_q, adv_q, target_packages, chosen_repos
                ),
            );
            send_serde_json(
                stream,
                201,
                &json!({
                    "ok": true,
                    "job_id": job.job_id,
                    "agent_id": job.agent_id,
                    "cve_id": cve_q,
                    "advisory_id": adv_q,
                    "packages": target_packages,
                    "repos": chosen_repos,
                    "job": job,
                }),
            );
        }
        Err((code, msg)) => send_error(stream, code, &msg),
    }
}

fn handle_get_cve_dossier(stream: &mut TcpStream, cve_id: &str, state: &AppState) {
    let id = cve_id.trim().to_ascii_uppercase();
    if id.is_empty() || id.len() > 64 {
        send_error(stream, 400, "invalid CVE identifier");
        return;
    }

    let mut dossier = state
        .matcher
        .read()
        .ok()
        .map(|m| m.lookup_cve_dossier(&id))
        .unwrap_or_default();

    // Enrich with offline updateinfo.xml advisories from repocache (titles, issued/updated dates).
    let mut repo_advisories: Vec<Value> = Vec::new();
    if let Ok(val) = state.repocache.list_advisories(None, Some(&id), 20) {
        if let Some(arr) = val.get("advisories").and_then(|v| v.as_array()) {
            let mut seen = HashSet::new();
            for item in arr {
                let adv_id = item.get_str("advisory_id");
                let title = item.get_str("title");
                let issued_at = item.get_str("issued_at");
                let updated_at = item.get_str("updated_at");
                let severity = item.get_str("severity");
                let repo_id = item.get_str("repo_id");
                if dossier.title.is_empty() && !title.is_empty() {
                    dossier.title = title.clone();
                }
                if dossier.advisory_issued_date.is_empty() && !issued_at.is_empty() {
                    dossier.advisory_issued_date = issued_at.clone();
                }
                if dossier.severity.is_empty() && !severity.is_empty() {
                    dossier.severity = severity.clone();
                }
                if !adv_id.is_empty() && seen.insert(adv_id.clone()) {
                    repo_advisories.push(json!({
                        "advisory_id": adv_id,
                        "title": title,
                        "issued_at": issued_at,
                        "updated_at": updated_at,
                        "severity": severity,
                        "repo_id": repo_id,
                    }));
                }
            }
        }
    }

    let secdb_advs: Vec<Value> = dossier
        .advisories
        .iter()
        .map(|a| {
            json!({
                "advisory_id": a.advisory_id,
                "title": a.title,
                "issued_date": a.issued_date,
                "severity": a.severity,
            })
        })
        .collect();

    send_serde_json(
        stream,
        200,
        &json!({
            "cve_id": dossier.cve_id,
            "found": dossier.found || !repo_advisories.is_empty(),
            "title": dossier.title,
            "summary": dossier.summary,
            "exploit_note": dossier.exploit_note,
            "severity": dossier.severity,
            "cvss_score": dossier.cvss_score,
            "cvss_vector": dossier.cvss_vector,
            "cwe": dossier.cwe,
            "published_date": dossier.published_date,
            "advisory_issued_date": dossier.advisory_issued_date,
            "has_kev": dossier.has_kev,
            "kev_date_added": dossier.kev_date_added,
            "kev_due_date": dossier.kev_due_date,
            "kev_ransomware": dossier.kev_ransomware,
            "kev_vendor_product": dossier.kev_vendor_product,
            "kev_short_description": dossier.kev_short_description,
            "kev_required_action": dossier.kev_required_action,
            "epss_score": dossier.epss_score,
            "advisories": secdb_advs,
            "repo_advisories": repo_advisories,
            "affected_packages": dossier.affected_packages,
            "status_counts": {
                "fixed": dossier.fixed_count,
                "known_affected": dossier.affected_count,
                "under_investigation": dossier.under_investigation_count,
            }
        }),
    );
}

fn handle_get_fleet_non_rpm(
    stream: &mut TcpStream,
    query: &BTreeMap<String, String>,
    state: &AppState,
) {
    let eco_filter = query
        .get("ecosystem")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let agent_filter = query
        .get("agent_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let search_q = query
        .get("q")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let vulnerable_only = query
        .get("vulnerable_only")
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));

    let agents: Vec<AgentRecord> = state
        .auth
        .list_agents()
        .into_iter()
        .filter(|a| !a.revoked)
        .filter(|a| {
            agent_filter
                .as_deref()
                .is_none_or(|af| a.agent_id == af)
        })
        .collect();

    let mut hosts_scanned = 0usize;
    let mut packages_total = 0usize;
    let mut eco_totals: BTreeMap<String, usize> = BTreeMap::new();

    struct HostHit {
        agent_id: String,
        hostname: String,
        origin_file: String,
        scanned_at: u64,
    }
    struct CoordGroup {
        ecosystem: String,
        name: String,
        version: String,
        purl: String,
        hosts: Vec<HostHit>,
    }

    let mut groups: BTreeMap<(String, String, String), CoordGroup> = BTreeMap::new();
    let mut all_coords: Vec<(String, String, String)> = Vec::new();
    let mut seen_coords: HashSet<(String, String, String)> = HashSet::new();
    let mut host_status_rows: Vec<Value> = Vec::new();

    for agent in &agents {
        let non_rpm_opt = state
            .host_meta
            .get_hardware_facts(&agent.agent_id)
            .and_then(|r| r.hardware_facts.get("non_rpm_inventory").cloned())
            .filter(|v| v.is_object())
            .or_else(|| {
                state
                    .snapshots
                    .latest_for_agent(&agent.agent_id)
                    .and_then(|s| s.payload.get("non_rpm_inventory").cloned())
                    .filter(|v| v.is_object())
            });

        let Some(inv) = non_rpm_opt else {
            host_status_rows.push(json!({
                "agent_id": agent.agent_id,
                "hostname": agent.hostname,
                "scanned": false,
                "scanned_at": 0,
                "package_count": 0,
                "vulnerable_count": 0,
            }));
            continue;
        };

        let scanned_at = inv.get("scanned_at").and_then(Value::as_u64).unwrap_or(0);
        if scanned_at > 0 {
            hosts_scanned += 1;
        }
        let pkgs = inv
            .get("packages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let host_pkg_count = inv
            .get("total_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(pkgs.len());
        packages_total += host_pkg_count;

        for p in &pkgs {
            let eco = p
                .get("ecosystem")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .trim()
                .to_ascii_lowercase();
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let version = p
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if name.is_empty() {
                continue;
            }
            *eco_totals.entry(eco.clone()).or_insert(0) += 1;

            let purl = p
                .get("purl")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let origin_file = p
                .get("origin_file")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();

            let key = (eco.clone(), name.clone(), version.clone());
            if seen_coords.insert(key.clone()) {
                all_coords.push(key.clone());
            }
            let entry = groups.entry(key).or_insert_with(|| CoordGroup {
                ecosystem: eco,
                name,
                version,
                purl,
                hosts: Vec::new(),
            });
            if !entry
                .hosts
                .iter()
                .any(|h| h.agent_id == agent.agent_id && h.origin_file == origin_file)
            {
                entry.hosts.push(HostHit {
                    agent_id: agent.agent_id.clone(),
                    hostname: agent.hostname.clone(),
                    origin_file,
                    scanned_at,
                });
            }
        }

        host_status_rows.push(json!({
            "agent_id": agent.agent_id,
            "hostname": agent.hostname,
            "scanned": scanned_at > 0,
            "scanned_at": scanned_at,
            "package_count": host_pkg_count,
        }));
    }

    let vuln_map = state
        .matcher
        .read()
        .map(|m| m.assess_unmanaged_batch(&all_coords))
        .unwrap_or_default();

    let mut vulnerable_packages = 0usize;
    let mut vulnerable_host_ids: HashSet<String> = HashSet::new();
    let mut items: Vec<(usize, usize, Value)> = Vec::new();

    for (key, group) in groups {
        let hits = vuln_map.get(&key).cloned().unwrap_or_default();
        let is_vuln = !hits.is_empty();
        if is_vuln {
            vulnerable_packages += 1;
            for h in &group.hosts {
                vulnerable_host_ids.insert(h.agent_id.clone());
            }
        }
        if vulnerable_only && !is_vuln {
            continue;
        }
        if let Some(ref ef) = eco_filter {
            if group.ecosystem != *ef {
                continue;
            }
        }
        if let Some(ref q) = search_q {
            let name_hit = group.name.to_ascii_lowercase().contains(q);
            let ver_hit = group.version.to_ascii_lowercase().contains(q);
            let eco_hit = group.ecosystem.to_ascii_lowercase().contains(q);
            let adv_hit = hits.iter().any(|(_, adv, vuln)| {
                adv.to_ascii_lowercase().contains(q) || vuln.to_ascii_lowercase().contains(q)
            });
            let host_hit = group.hosts.iter().any(|h| {
                h.hostname.to_ascii_lowercase().contains(q)
                    || h.origin_file.to_ascii_lowercase().contains(q)
            });
            if !(name_hit || ver_hit || eco_hit || adv_hit || host_hit) {
                continue;
            }
        }

        let unique_host_count = group
            .hosts
            .iter()
            .map(|h| h.agent_id.as_str())
            .collect::<HashSet<_>>()
            .len();
        let advisories_json: Vec<Value> = hits
            .iter()
            .map(|(src, adv, vuln)| {
                json!({
                    "source": src,
                    "advisory_id": adv,
                    "vulnerability_id": vuln,
                })
            })
            .collect();
        let hosts_json: Vec<Value> = group
            .hosts
            .iter()
            .map(|h| {
                json!({
                    "agent_id": h.agent_id,
                    "hostname": h.hostname,
                    "origin_file": h.origin_file,
                    "scanned_at": h.scanned_at,
                })
            })
            .collect();

        items.push((
            hits.len(),
            unique_host_count,
            json!({
                "ecosystem": group.ecosystem,
                "name": group.name,
                "version": group.version,
                "purl": group.purl,
                "vulnerable": is_vuln,
                "advisory_count": hits.len(),
                "advisories": advisories_json,
                "host_count": unique_host_count,
                "hosts": hosts_json,
            }),
        ));
    }

    items.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| {
                let na = a.2.get("name").and_then(Value::as_str).unwrap_or("");
                let nb = b.2.get("name").and_then(Value::as_str).unwrap_or("");
                na.cmp(nb)
            })
    });
    let total_matched = items.len();
    let limit = query
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(500)
        .clamp(1, 2000);
    let rows: Vec<Value> = items.into_iter().take(limit).map(|(_, _, v)| v).collect();

    send_serde_json(
        stream,
        200,
        &json!({
            "summary": {
                "hosts_total": agents.len(),
                "hosts_scanned": hosts_scanned,
                "packages_total": packages_total,
                "unique_packages": all_coords.len(),
                "vulnerable_packages": vulnerable_packages,
                "vulnerable_hosts": vulnerable_host_ids.len(),
                "ecosystems": eco_totals,
            },
            "hosts": host_status_rows,
            "total": total_matched,
            "items": rows,
        }),
    );
}
