//! HTTP handlers and signed action plan builder for `/api/v1/node-ops/*` endpoints.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::net::TcpStream;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rhel_control::node_ops::{
    is_valid_action_kind, CreateNodeBatchRequest, NewNodeJobLog, NodeJobRecord, NodeJobStatusUpdate,
};
use rhel_core::model::{AgentRecord, Finding, HostScan, InstalledPackage, TargetMeta};
use rhel_core::rpmver::{compare_evr, parse_nevra};
use rhel_core::sha256::sha256_hex;
use rhel_core::storage_path::StorageName;
use rhel_repocache::config::RepoEntryConfig;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::stream_delivery::{
    resolve_os_minor_upgrade_with_sources, resolve_package_action_with_sources, ActionPlan,
    AgentBinaryUpdatePlan, ConfigFilePlan, ExternalRepoSource,
};
use crate::{send_error, send_response, unix_now, AppState};

pub const VALID_CONFIG_VALIDATORS: &[&str] = &[
    "none",
    "json",
    "ini",
    "sysctl",
    "sshd",
    "nginx",
    "httpd",
    "systemd-verify",
    "dnf-vars",
];

pub const PROTECTED_PACKAGES: &[&str] = &[
    "glibc",
    "glibc-common",
    "glibc-minimal-langpack",
    "rpm",
    "rpm-libs",
    "dnf",
    "libdnf",
    "systemd",
    "systemd-libs",
    "kernel",
    "kernel-core",
    "bash",
    "coreutils",
    "coreutils-single",
    "openssl-libs",
];

pub fn extract_package_name(spec: &str) -> String {
    let trimmed = spec.trim();
    if let Some(nevra) = parse_nevra(trimmed) {
        if nevra
            .version
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit())
        {
            return nevra.name;
        }
    }
    if let Some((head, tail)) = trimmed.rsplit_once('.') {
        if matches!(
            tail,
            "x86_64" | "aarch64" | "noarch" | "i686" | "ppc64le" | "s390x"
        ) {
            return head.to_string();
        }
    }
    trimmed.to_string()
}

pub fn is_protected_package(spec: &str) -> bool {
    let name = extract_package_name(spec);
    PROTECTED_PACKAGES.contains(&name.as_str())
        || name.starts_with("kernel-")
        || name.starts_with("rhel-agent")
        || name.starts_with("rhel-manager")
}

pub fn find_uninstalled_packages(
    specs: &[String],
    installed: &[InstalledPackage],
) -> Vec<String> {
    let installed_names: HashSet<&str> = installed
        .iter()
        .filter(|p| p.name != "gpg-pubkey")
        .map(|p| p.name.as_str())
        .collect();
    let mut missing = Vec::new();
    let mut seen = HashSet::new();
    for raw in specs {
        let name = extract_package_name(raw);
        if name.is_empty() {
            continue;
        }
        if !installed_names.contains(name.as_str()) && seen.insert(name.clone()) {
            missing.push(name);
        }
    }
    missing
}

fn format_not_installed_error(action_kind: &str, missing: &[String]) -> String {
    let list = missing.join(", ");
    if action_kind == "pkg_remove" {
        format!(
            "미설치 패키지 차단(not_installed_package): [{list}] 패키지는 이 호스트에 설치되어 있지 않아 삭제할 수 없습니다."
        )
    } else {
        format!(
            "미설치 패키지 차단(not_installed_package): [{list}] 패키지는 이 호스트에 설치되어 있지 않아 {action_kind} 작업을 실행할 수 없습니다. 신규 설치가 필요하면 pkg_install을 사용하세요."
        )
    }
}

pub fn validate_config_path(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw.len() > 512
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.contains("//")
        || raw.ends_with('/')
        || !raw.starts_with("/etc/")
    {
        return Err(format!("config path not allowed: {raw}"));
    }
    let parts: Vec<&str> = raw[1..].split('/').collect();
    if parts.len() < 3 || parts[0] != "etc" {
        return Err(format!(
            "config path must target a file under an allowed /etc subdirectory: {raw}"
        ));
    }
    for part in &parts {
        if part.is_empty()
            || matches!(*part, "." | "..")
            || part.starts_with('.')
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("unsafe component in config path: {raw}"));
        }
    }
    let allowed = match parts.as_slice() {
        ["etc", "rhel-manager", "managed.d", rest @ ..] => !rest.is_empty(),
        ["etc", "sysctl.d", rest @ ..] => !rest.is_empty(),
        ["etc", "modules-load.d", rest @ ..] => !rest.is_empty(),
        ["etc", "dnf", "vars", rest @ ..] => !rest.is_empty(),
        ["etc", "dnf", "plugins", rest @ ..] => !rest.is_empty(),
        ["etc", "systemd", "system", rest @ ..] => !rest.is_empty(),
        ["etc", dir, rest @ ..] => !rest.is_empty() && dir.ends_with(".d") && dir.len() > 2,
        _ => false,
    };
    if !allowed {
        return Err(format!("config path outside allowlist: {raw}"));
    }
    Ok(raw.to_string())
}

fn parse_mode_value(v: Option<&Value>) -> Result<u32, String> {
    let mode = match v {
        None | Some(Value::Null) => 0o644,
        Some(Value::Number(n)) => {
            let val = n
                .as_u64()
                .ok_or_else(|| "mode must be a non-negative integer".to_string())?;
            u32::try_from(val).map_err(|_| "mode out of range".to_string())?
        }
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                0o644
            } else {
                u32::from_str_radix(t.trim_start_matches("0o"), 8)
                    .map_err(|_| format!("invalid octal mode: {s}"))?
            }
        }
        _ => return Err("mode must be an octal string or integer".to_string()),
    };
    if mode > 0o777 || (mode & 0o002) != 0 {
        return Err(format!("disallowed file mode: {:o}", mode));
    }
    Ok(mode)
}

fn validate_unit_name(unit: &str) -> Result<String, String> {
    let u = unit.trim();
    if u.is_empty()
        || u.len() > 200
        || !u
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'_' | b'.' | b'-'))
        || !(u.ends_with(".service")
            || u.ends_with(".socket")
            || u.ends_with(".timer")
            || u.ends_with(".target"))
    {
        return Err(format!("invalid systemd unit name: {unit}"));
    }
    Ok(u.to_string())
}

fn is_protected_service(unit: &str) -> bool {
    matches!(
        unit,
        "dbus.service"
            | "dbus-broker.service"
            | "systemd-journald.service"
            | "systemd-udevd.service"
            | "systemd-logind.service"
            | "rhel-agent.service"
            | "rhel-sec-scanner.service"
    )
}

#[derive(Deserialize)]
struct ConfigFileInput {
    path: String,
    content_b64: String,
    #[serde(default)]
    mode: Option<Value>,
    #[serde(default = "default_validator")]
    validator: String,
}

fn default_validator() -> String {
    "none".to_string()
}

#[derive(Deserialize)]
struct CreateNodeJobPayload {
    action_kind: String,
    #[serde(default)]
    batch_id: Option<String>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    repos: Vec<String>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    allow_erasing: bool,
    #[serde(default)]
    target_releasever: String,
    #[serde(default)]
    config_files: Vec<ConfigFileInput>,
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    service_op: String,
    #[serde(default)]
    expires_in_secs: Option<u64>,
}

#[derive(Deserialize)]
struct AgentStatusPayload {
    status: String,
    #[serde(default)]
    before: Option<Value>,
    #[serde(default)]
    after: Option<Value>,
    #[serde(default)]
    tx_id: Option<String>,
    #[serde(default)]
    bytes_streamed: Option<u64>,
    #[serde(default)]
    cache_hits: Option<u64>,
    #[serde(default)]
    cache_misses: Option<u64>,
    #[serde(default)]
    error_reason: Option<String>,
    #[serde(default)]
    logs: Vec<NewNodeJobLog>,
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

pub(super) fn extract_installed_packages_from_snapshot(
    state: &AppState,
    agent_id: &str,
) -> Option<Vec<InstalledPackage>> {
    let snap = state.snapshots.latest_for_agent(agent_id)?;
    let arr = snap.payload.get("packages")?.as_array()?;
    let mut pkgs = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let str_list = |k: &str| -> Vec<String> {
            item.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        pkgs.push(InstalledPackage {
            name: name.to_string(),
            epoch: item
                .get("epoch")
                .and_then(Value::as_str)
                .unwrap_or("0")
                .to_string(),
            version: item
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            release: item
                .get("release")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            arch: item
                .get("arch")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            install_time: item
                .get("install_time")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            source_rpm: item
                .get("source_rpm")
                .and_then(Value::as_str)
                .map(str::to_owned),
            provides: str_list("provides"),
            requires: str_list("requires"),
        });
    }
    Some(pkgs)
}

#[derive(Serialize)]
struct MirrorRepoEntry {
    id: String,
    name: String,
    source_kind: String,
    url: String,
    group: String,
    group_order: u8,
    minor: String,
    is_eus: bool,
    enabled: bool,
    package_count: Option<u64>,
    bytes: Option<u64>,
    published: bool,
    updated_at: Option<String>,
}

#[derive(Deserialize)]
struct CustomRepoPayload {
    repo_id: String,
    #[serde(default)]
    name: String,
    source_url: String,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

fn classify_mirror_repo(id: &str) -> (&'static str, u8, &'static str, bool) {
    let is_eus = id.contains("-eus-");
    if id.starts_with("rhel-9.2-") {
        ("RHEL 9.2 (EUS)", 1, "9.2", is_eus)
    } else if id.starts_with("rhel-9.4-") {
        ("RHEL 9.4 (EUS)", 2, "9.4", is_eus)
    } else if id.starts_with("rhel-9.6-") {
        ("RHEL 9.6 (EUS)", 3, "9.6", is_eus)
    } else if id.starts_with("rhel-9.8-") {
        ("RHEL 9.8 (EUS)", 4, "9.8", is_eus)
    } else if id.starts_with("rhel-9-") {
        ("RHEL 9 최신", 5, "9", false)
    } else if id.starts_with("cuda-") || id.starts_with("doca-") || id.starts_with("nvidia-") {
        ("NVIDIA · GPU · InfiniBand", 6, "", false)
    } else {
        ("EPEL · 공개 리포", 7, "", false)
    }
}

fn classify_custom_repo_source(url: &str) -> (&'static str, &'static str, u8) {
    let trimmed = url.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        ("remote_http", "원격 HTTP · 커스텀 리포", 9)
    } else {
        ("local_file", "로컬 파일 · 커스텀 리포", 8)
    }
}

fn validate_custom_repo_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err("invalid repository URL or path".to_string());
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Ok(trimmed.to_string());
    }
    if trimmed.starts_with("file://") || trimmed.starts_with('/') {
        let local = trimmed.strip_prefix("file://").unwrap_or(trimmed);
        if !local.starts_with('/') || local.contains('\\') {
            return Err("local repository path must be an absolute path".to_string());
        }
        for comp in Path::new(local).components() {
            if matches!(comp, std::path::Component::ParentDir) {
                return Err("path traversal is not allowed in repository path".to_string());
            }
        }
        return Ok(trimmed.to_string());
    }
    Err("source_url must start with https://, http://, file://, or /".to_string())
}

fn configured_external_sources(state: &AppState) -> Vec<ExternalRepoSource> {
    let cfg = state.repo_config.read().unwrap();
    let timeout_secs = cfg.settings.timeout_secs.max(15);
    let verify_tls = cfg.settings.verify_tls;
    let proxy_url =
        (!cfg.settings.proxy_url.trim().is_empty()).then(|| cfg.settings.proxy_url.clone());
    cfg.repositories
        .iter()
        .map(|r| ExternalRepoSource {
            repo_id: r.repo_id.clone(),
            resolved_url: cfg.resolve_url(&r.source_url),
            timeout_secs,
            verify_tls,
            proxy_url: proxy_url.clone(),
        })
        .collect()
}

fn read_mirror_repo_report(
    state_dir: &Path,
    repo_id: &str,
) -> (Option<u64>, Option<u64>, Option<bool>, Option<String>) {
    let report_path = state_dir.join(format!("{repo_id}.report.json"));
    let Ok(meta) = fs::symlink_metadata(&report_path) else {
        return (None, None, None, None);
    };
    if !meta.file_type().is_file() || meta.len() > 2 * 1024 * 1024 {
        return (None, None, None, None);
    }
    let Ok(raw) = fs::read(&report_path) else {
        return (None, None, None, None);
    };
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        return (None, None, None, None);
    };
    (
        v.get("selected_packages").and_then(Value::as_u64),
        v.get("selected_bytes").and_then(Value::as_u64),
        v.get("published").and_then(Value::as_bool),
        v.get("finished_at")
            .and_then(Value::as_str)
            .map(str::to_owned),
    )
}

fn list_all_deploy_repos(state: &AppState) -> Vec<MirrorRepoEntry> {
    let mirror_root = state.stream_gateway.mirror_root();
    let repos_dir = mirror_root.join("repos");
    let state_dir = mirror_root.join("state");
    let mut items = Vec::new();
    let mut seen_ids = HashSet::new();

    if let Ok(rd) = fs::read_dir(&repos_dir) {
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let Ok(id) = entry.file_name().into_string() else {
                continue;
            };
            if StorageName::new(&id).is_err() {
                continue;
            }
            let repomd = entry.path().join("repodata").join("repomd.xml");
            let Ok(repomd_meta) = fs::symlink_metadata(&repomd) else {
                continue;
            };
            if !repomd_meta.file_type().is_file() {
                continue;
            }
            let (group, group_order, minor, is_eus) = classify_mirror_repo(&id);
            let (package_count, bytes, published_opt, updated_at) =
                read_mirror_repo_report(&state_dir, &id);
            let url = entry.path().display().to_string();
            seen_ids.insert(id.clone());
            items.push(MirrorRepoEntry {
                name: id.clone(),
                id,
                source_kind: "nas_mirror".to_string(),
                url,
                group: group.to_string(),
                group_order,
                minor: minor.to_string(),
                is_eus,
                enabled: true,
                package_count,
                bytes,
                published: published_opt.unwrap_or(true),
                updated_at,
            });
        }
    }

    // Also include registered local file / remote HTTP / custom repos from repo_config.
    {
        let cfg = state.repo_config.read().unwrap();
        for repo in &cfg.repositories {
            if StorageName::new(&repo.repo_id).is_err() || seen_ids.contains(&repo.repo_id) {
                continue;
            }
            let resolved = cfg.resolve_url(&repo.source_url);
            let (source_kind, group, group_order) = classify_custom_repo_source(&resolved);
            let is_local_ready = if source_kind == "local_file" {
                let local_p = resolved.strip_prefix("file://").unwrap_or(&resolved);
                Path::new(local_p).join("repodata/repomd.xml").is_file()
            } else {
                true
            };
            seen_ids.insert(repo.repo_id.clone());
            items.push(MirrorRepoEntry {
                id: repo.repo_id.clone(),
                name: if repo.name.is_empty() {
                    repo.repo_id.clone()
                } else {
                    repo.name.clone()
                },
                source_kind: source_kind.to_string(),
                url: resolved,
                group: group.to_string(),
                group_order,
                minor: String::new(),
                is_eus: false,
                enabled: repo.enabled,
                package_count: None,
                bytes: None,
                published: is_local_ready,
                updated_at: None,
            });
        }
    }

    items.sort_by(|a, b| {
        a.group_order
            .cmp(&b.group_order)
            .then_with(|| b.is_eus.cmp(&a.is_eus))
            .then_with(|| a.id.cmp(&b.id))
    });
    items
}

fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "important" | "high" => 3,
        "moderate" | "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

#[derive(Default, Clone)]
struct PkgCveSummary {
    cve_ids: Vec<String>,
    cve_set: HashSet<String>,
    cves: Vec<Value>,
    max_severity: String,
    has_kev: bool,
    fixed_evr: String,
    fixable_cve_count: usize,
    unfixed_cve_count: usize,
    update_available: bool,
    available_evr: String,
    available_repo: String,
}

impl PkgCveSummary {
    fn absorb(&mut self, f: &Finding) {
        if severity_rank(&f.severity) > severity_rank(&self.max_severity) {
            self.max_severity = f.severity.clone();
        }
        if f.has_kev {
            self.has_kev = true;
        }
        if self.fixed_evr.is_empty() && !f.fixed_evr.is_empty() {
            self.fixed_evr = f.fixed_evr.clone();
        }
        let is_fixable = !f.fixed_evr.is_empty() || f.track == "A";
        if f.cves.is_empty() {
            let cid = f.advisory_id.clone();
            if !cid.is_empty() && self.cve_set.insert(cid.clone()) {
                self.cve_ids.push(cid.clone());
                if is_fixable {
                    self.fixable_cve_count += 1;
                } else {
                    self.unfixed_cve_count += 1;
                }
                self.cves.push(json!({
                    "cve_id": cid,
                    "advisory_id": f.advisory_id,
                    "severity": f.severity,
                    "has_kev": f.has_kev,
                    "fixed_evr": f.fixed_evr,
                    "track": f.track,
                }));
            }
        } else {
            for c in &f.cves {
                if self.cve_set.insert(c.id.clone()) {
                    self.cve_ids.push(c.id.clone());
                    if is_fixable {
                        self.fixable_cve_count += 1;
                    } else {
                        self.unfixed_cve_count += 1;
                    }
                    self.cves.push(json!({
                        "cve_id": c.id,
                        "advisory_id": f.advisory_id,
                        "severity": f.severity,
                        "has_kev": c.kev || f.has_kev,
                        "cvss": c.cvss_score,
                        "fixed_evr": f.fixed_evr,
                        "track": f.track,
                    }));
                }
            }
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "cve_count": self.cve_ids.len(),
            "fixable_cve_count": self.fixable_cve_count,
            "unfixed_cve_count": self.unfixed_cve_count,
            "max_severity": self.max_severity,
            "has_kev": self.has_kev,
            "fixed_evr": self.fixed_evr,
            "update_available": self.update_available,
            "available_evr": self.available_evr,
            "available_repo": self.available_repo,
            "cves": self.cves,
        })
    }
}

fn summarize_agent_installed_vulns(
    state: &AppState,
    agent_id: &str,
) -> Option<(String, String, usize, BTreeMap<String, PkgCveSummary>)> {
    let snap = state.snapshots.latest_for_agent(agent_id)?;
    let scan = crate::agent_snapshots::host_scan_from_snapshot(&snap);
    let os_ver = scan.os_version.clone();
    let arch = scan.arch.clone();
    let summary = state.matcher.read().unwrap().analyze(&scan);
    let mut by_pkg: BTreeMap<String, PkgCveSummary> = BTreeMap::new();
    for f in &summary.findings {
        by_pkg.entry(f.package_name.clone()).or_default().absorb(f);
    }
    Some((os_ver, arch, summary.findings.len(), by_pkg))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_node_ops_route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
    req_headers: &BTreeMap<String, String>,
    body: &[u8],
    scan_agent: Option<&AgentRecord>,
    admin_actor: &str,
    state: &AppState,
) {
    let trimmed = path
        .trim_start_matches("/api/v1/node-ops/")
        .trim_matches('/');
    let parts: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    match (method, parts.as_slice()) {
        ("GET", ["pubkey"]) => {
            send_serde_json(
                stream,
                200,
                &json!({
                    "algorithm": "ed25519",
                    "root_pubkey_hex": state.trust_pki.root_pubkey_hex(),
                    "signing_key_id": state.trust_pki.active_signing_key_id(),
                    "signing_pubkey_hex": state.trust_pki.active_signing_pubkey_hex(),
                }),
            );
        }
        ("GET", ["cache", "stats"]) => {
            send_serde_json(stream, 200, &state.stream_gateway.cache_stats());
        }
        ("GET", ["agent-binary", "status"]) => {
            handle_agent_binary_status(stream, state);
        }
        ("PUT", ["agent-binary", "policy"]) => {
            handle_update_agent_binary_policy(stream, body, admin_actor, state);
        }
        ("POST", ["agent-binary", "deploy"]) => {
            handle_deploy_agent_binary(stream, body, admin_actor, state);
        }
        ("POST", ["refresh"]) => {
            handle_force_refresh_hosts(stream, body, admin_actor, state);
        }
        ("GET", ["batches"]) => {
            handle_list_batches(stream, query, state);
        }
        ("GET", ["batches", batch_id, "evidence"]) => {
            handle_batch_evidence(stream, batch_id, query, state);
        }
        ("POST", ["batches", batch_id, "retry-failed"]) => {
            handle_retry_failed_batch(stream, batch_id, admin_actor, state);
        }
        ("GET", ["jobs", job_id, "evidence"]) => {
            handle_job_evidence(stream, job_id, query, state);
        }
        ("GET", ["fleet-updates"]) => {
            handle_fleet_updates(stream, state);
        }
        ("GET", ["mirror-repos"]) => {
            let mirror_root = state.stream_gateway.mirror_root();
            let repos = list_all_deploy_repos(state);
            send_serde_json(
                stream,
                200,
                &json!({
                    "mirror_root": mirror_root.display().to_string(),
                    "count": repos.len(),
                    "repos": repos,
                }),
            );
        }
        ("GET", ["repo-packages"]) => {
            let q = query
                .get("q")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let repos_raw = query.get("repos").map(String::as_str).unwrap_or("");
            let agent_id_opt = query
                .get("agent_id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && StorageName::new(s).is_ok());
            let mut os_version = query
                .get("os_version")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "9.4".to_string());
            let mut target_arch = "x86_64".to_string();
            let installed_vulns_by_pkg: BTreeMap<String, PkgCveSummary> =
                if let Some(ref aid) = agent_id_opt {
                    if let Some((ov, ar, _, map)) = summarize_agent_installed_vulns(state, aid) {
                        if !ov.is_empty() {
                            os_version = ov;
                        }
                        if !ar.is_empty() {
                            target_arch = ar;
                        }
                        map
                    } else {
                        if let Some(agt) = state.auth.get_agent(aid) {
                            if !agt.os_version.is_empty() {
                                os_version = agt.os_version;
                            }
                            if !agt.arch.is_empty() {
                                target_arch = agt.arch;
                            }
                        }
                        BTreeMap::new()
                    }
                } else {
                    BTreeMap::new()
                };

            let limit: usize = query
                .get("limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(60)
                .clamp(1, 200);
            let repos: Vec<String> = repos_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if repos.is_empty() {
                send_error(stream, 400, "select at least one repository to search");
                return;
            }
            let external_sources = configured_external_sources(state);
            struct CandRow {
                rank: u8,
                name: String,
                epoch: String,
                version: String,
                release: String,
                arch: String,
                evr: String,
                repo_id: String,
                size: u64,
            }
            let mut matches: Vec<CandRow> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            let mut seen = HashSet::new();
            for repo_id in &repos {
                match state
                    .stream_gateway
                    .load_repo_index_with_sources(repo_id, &external_sources)
                {
                    Ok(idx) => {
                        for pkg in &idx.packages {
                            let name_low = pkg.name.to_ascii_lowercase();
                            let rank = if q.is_empty() {
                                2u8
                            } else if name_low == q {
                                0u8
                            } else if name_low.starts_with(&q) {
                                1u8
                            } else if name_low.contains(&q)
                                || pkg.filename.to_ascii_lowercase().contains(&q)
                            {
                                2u8
                            } else {
                                continue;
                            };
                            let evr = pkg.evr();
                            let dedup_key =
                                format!("{}|{}|{}|{}", repo_id, pkg.name, evr, pkg.arch);
                            if !seen.insert(dedup_key) {
                                continue;
                            }
                            matches.push(CandRow {
                                rank,
                                name: pkg.name.clone(),
                                epoch: pkg.epoch.clone(),
                                version: pkg.version.clone(),
                                release: pkg.release.clone(),
                                arch: pkg.arch.clone(),
                                evr,
                                repo_id: repo_id.clone(),
                                size: pkg.size,
                            });
                        }
                    }
                    Err(e) => errors.push(format!("{repo_id}: {e}")),
                }
            }
            matches.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.name.cmp(&b.name)));
            let total = matches.len();
            let top: Vec<CandRow> = matches.into_iter().take(limit).collect();

            // Match the candidate packages against Sec-DB + KEV + EPSS for target OS version!
            let candidate_scan = HostScan {
                scan_id: "repo-pkg-preview".to_string(),
                hostname: "repo-pkg-preview".to_string(),
                os_name: "Red Hat Enterprise Linux".to_string(),
                os_version: os_version.clone(),
                arch: target_arch.clone(),
                kernel: String::new(),
                scanned_at: String::new(),
                scanner_version: String::new(),
                meta: TargetMeta::default(),
                packages: top
                    .iter()
                    .map(|c| InstalledPackage {
                        source_rpm: None,
                        name: c.name.clone(),
                        epoch: c.epoch.clone(),
                        version: c.version.clone(),
                        release: c.release.clone(),
                        arch: c.arch.clone(),
                        install_time: String::new(),
                        provides: Vec::new(),
                        requires: Vec::new(),
                    })
                    .collect(),
                services: Vec::new(),
            };
            let cand_summary = state.matcher.read().unwrap().analyze(&candidate_scan);
            let mut cand_vulns: BTreeMap<(String, String, String), PkgCveSummary> = BTreeMap::new();
            for f in &cand_summary.findings {
                cand_vulns
                    .entry((
                        f.package_name.clone(),
                        f.installed_evr.clone(),
                        f.arch.clone(),
                    ))
                    .or_default()
                    .absorb(f);
            }

            let packages: Vec<Value> = top
                .into_iter()
                .map(|c| {
                    let cv = cand_vulns
                        .get(&(c.name.clone(), c.evr.clone(), c.arch.clone()))
                        .cloned()
                        .unwrap_or_default();
                    let resolves_cves: Vec<String> = installed_vulns_by_pkg
                        .get(&c.name)
                        .map(|inst| {
                            inst.cve_ids
                                .iter()
                                .filter(|cid| !cv.cve_set.contains(*cid))
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({
                        "name": c.name,
                        "epoch": c.epoch,
                        "version": c.version,
                        "release": c.release,
                        "arch": c.arch,
                        "evr": c.evr,
                        "repo_name": c.repo_id,
                        "size": c.size,
                        "cve_count": cv.cve_ids.len(),
                        "max_severity": cv.max_severity,
                        "has_kev": cv.has_kev,
                        "fixed_evr": cv.fixed_evr,
                        "cves": cv.cves,
                        "resolves_cve_count": resolves_cves.len(),
                        "resolves_cves": resolves_cves,
                    })
                })
                .collect();
            send_serde_json(
                stream,
                200,
                &json!({
                    "query": q,
                    "os_version": os_version,
                    "repos": repos,
                    "total": total,
                    "count": packages.len(),
                    "packages": packages,
                    "errors": errors,
                }),
            );
        }
        ("GET", ["agents", agent_id, "installed-vulns"]) => {
            if StorageName::new(agent_id).is_err() {
                send_error(stream, 400, "invalid agent_id");
                return;
            }
            match summarize_agent_installed_vulns(state, agent_id) {
                Some((os_version, arch, total_findings, mut by_pkg)) => {
                    let req_repos: Vec<String> = query
                        .get("repos")
                        .map(|s| {
                            s.split(',')
                                .map(str::trim)
                                .filter(|r| !r.is_empty())
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let check_repos: Vec<String> = if !req_repos.is_empty() {
                        req_repos
                    } else {
                        let pinned = state.node_ops.get_pinned_repos(agent_id);
                        if !pinned.is_empty() {
                            pinned
                        } else {
                            default_eus_repos_for_agent(&os_version, &arch, false)
                        }
                    };
                    let external_sources = configured_external_sources(state);
                    let mut loaded_repos: Vec<(String, crate::stream_delivery::MirrorRepoIndex)> =
                        Vec::new();
                    for rid in &check_repos {
                        if let Ok(idx) = state
                            .stream_gateway
                            .load_repo_index_with_sources(rid, &external_sources)
                        {
                            loaded_repos.push((rid.clone(), idx));
                        }
                    }

                    let mut updatable_packages = 0usize;
                    if !loaded_repos.is_empty() {
                        if let Some(installed) =
                            extract_installed_packages_from_snapshot(state, agent_id)
                        {
                            for inst in &installed {
                                if inst.name == "gpg-pubkey" {
                                    continue;
                                }
                                let mut best: Option<(&str, &crate::stream_delivery::MirrorPkg)> =
                                    None;
                                for (rid, idx) in &loaded_repos {
                                    if let Some(ids) = idx.by_name.get(&inst.name) {
                                        for &i in ids {
                                            let cand = &idx.packages[i];
                                            let arch_ok = if inst.arch.is_empty() {
                                                cand.arch == arch || cand.arch == "noarch"
                                            } else {
                                                cand.arch == inst.arch || cand.arch == "noarch"
                                            };
                                            if !arch_ok {
                                                continue;
                                            }
                                            if best.is_none_or(|(_, b)| {
                                                compare_evr(
                                                    &cand.epoch,
                                                    &cand.version,
                                                    &cand.release,
                                                    &b.epoch,
                                                    &b.version,
                                                    &b.release,
                                                ) == std::cmp::Ordering::Greater
                                            }) {
                                                best = Some((rid.as_str(), cand));
                                            }
                                        }
                                    }
                                }
                                if let Some((best_repo, cand)) = best {
                                    if compare_evr(
                                        &cand.epoch,
                                        &cand.version,
                                        &cand.release,
                                        &inst.epoch,
                                        &inst.version,
                                        &inst.release,
                                    ) == std::cmp::Ordering::Greater
                                    {
                                        let entry = by_pkg.entry(inst.name.clone()).or_default();
                                        if !entry.update_available {
                                            updatable_packages += 1;
                                        }
                                        entry.update_available = true;
                                        entry.available_evr = cand.evr();
                                        entry.available_repo = best_repo.to_string();
                                    }
                                }
                            }
                        }
                    }

                    let vulnerable_packages =
                        by_pkg.values().filter(|v| !v.cve_ids.is_empty()).count();
                    let fixable_vuln_packages = by_pkg
                        .values()
                        .filter(|v| v.update_available && !v.cve_ids.is_empty())
                        .count();
                    let checked_repo_ids: Vec<String> =
                        loaded_repos.into_iter().map(|(r, _)| r).collect();
                    let map_json: serde_json::Map<String, Value> = by_pkg
                        .iter()
                        .map(|(k, v)| (k.clone(), v.to_json()))
                        .collect();
                    send_serde_json(
                        stream,
                        200,
                        &json!({
                            "agent_id": agent_id,
                            "os_version": os_version,
                            "arch": arch,
                            "vulnerable_packages": vulnerable_packages,
                            "updatable_packages": updatable_packages,
                            "fixable_vuln_packages": fixable_vuln_packages,
                            "checked_repos": checked_repo_ids,
                            "total_findings": total_findings,
                            "by_package": map_json,
                        }),
                    );
                }
                None => send_serde_json(
                    stream,
                    200,
                    &json!({
                        "agent_id": agent_id,
                        "vulnerable_packages": 0,
                        "updatable_packages": 0,
                        "fixable_vuln_packages": 0,
                        "checked_repos": Vec::<String>::new(),
                        "total_findings": 0,
                        "by_package": {},
                    }),
                ),
            }
        }
        ("POST", ["custom-repos"]) => {
            let req: CustomRepoPayload = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    send_error(stream, 400, &format!("invalid custom repo json: {e}"));
                    return;
                }
            };
            let repo_id = req.repo_id.trim().to_string();
            if StorageName::new(&repo_id).is_err() {
                send_error(
                    stream,
                    400,
                    "invalid repo_id (use letters, digits, -, _, .)",
                );
                return;
            }
            let source_url = match validate_custom_repo_url(&req.source_url) {
                Ok(u) => u,
                Err(e) => {
                    send_error(stream, 400, &e);
                    return;
                }
            };
            let display_name = if req.name.trim().is_empty() {
                repo_id.clone()
            } else {
                req.name.trim().to_string()
            };
            let entry = RepoEntryConfig {
                repo_id: repo_id.clone(),
                name: display_name.clone(),
                source_url: source_url.clone(),
                priority: req.priority.unwrap_or(50).clamp(1, 999),
                enabled: req.enabled,
            };
            let resolved_url = {
                let mut current = state.repo_config.write().unwrap();
                let mut updated = current.clone();
                updated.upsert_repo(entry);
                if let Err(e) = updated.save(&state.repo_config_path) {
                    send_error(stream, 500, &format!("failed to save repo config: {e}"));
                    return;
                }
                let resolved = updated.resolve_url(&source_url);
                *current = updated;
                resolved
            };
            let (source_kind, group, group_order) = classify_custom_repo_source(&resolved_url);
            state.audit.record(
                admin_actor,
                "node_ops.custom_repo.upsert",
                &repo_id,
                "ok",
                &format!("kind={source_kind} url={resolved_url}"),
            );
            send_serde_json(
                stream,
                201,
                &json!({
                    "repo": MirrorRepoEntry {
                        id: repo_id,
                        name: display_name,
                        source_kind: source_kind.to_string(),
                        url: resolved_url,
                        group: group.to_string(),
                        group_order,
                        minor: String::new(),
                        is_eus: false,
                        enabled: req.enabled,
                        package_count: None,
                        bytes: None,
                        published: true,
                        updated_at: None,
                    }
                }),
            );
        }
        ("GET", ["jobs"]) => {
            let agent_filter = query
                .get("agent_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            if let Some(aid) = agent_filter {
                if StorageName::new(aid).is_err() {
                    send_error(stream, 400, "invalid agent_id");
                    return;
                }
            }
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .map(|n| n.clamp(1, 500));
            match state.node_ops.list_jobs(agent_filter) {
                Ok(mut jobs) => {
                    if let Some(max_n) = limit {
                        jobs.truncate(max_n);
                    }
                    send_serde_json(stream, 200, &jobs);
                }
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("GET", ["jobs", job_id]) => {
            if StorageName::new(job_id).is_err() {
                send_error(stream, 400, "invalid job_id");
                return;
            }
            match state.node_ops.get_job(job_id) {
                Ok(Some(job)) => send_serde_json(stream, 200, &job),
                Ok(None) => send_error(stream, 404, "job not found"),
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("GET", ["jobs", job_id, "logs"]) => {
            if StorageName::new(job_id).is_err() {
                send_error(stream, 400, "invalid job_id");
                return;
            }
            match state.node_ops.get_job(job_id) {
                Ok(None) => send_error(stream, 404, "job not found"),
                Ok(Some(_)) => match state.node_ops.get_job_logs(job_id) {
                    Ok(logs) => send_serde_json(
                        stream,
                        200,
                        &json!({
                            "job_id": job_id,
                            "count": logs.len(),
                            "logs": logs,
                        }),
                    ),
                    Err(e) => send_error(stream, 500, &e),
                },
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("GET", ["agents", agent_id, "jobs"]) => {
            if StorageName::new(agent_id).is_err() {
                send_error(stream, 400, "invalid agent_id");
                return;
            }
            match state.node_ops.list_jobs(Some(agent_id)) {
                Ok(jobs) => send_serde_json(stream, 200, &jobs),
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("POST", ["batch-jobs"]) => {
            handle_create_batch_node_jobs(stream, body, admin_actor, state);
        }
        ("GET", ["agents", agent_id, "repos"]) => {
            if StorageName::new(agent_id).is_err() {
                send_error(stream, 400, "invalid agent_id");
                return;
            }
            let pinned_repos = state.node_ops.get_pinned_repos(agent_id);
            send_serde_json(
                stream,
                200,
                &json!({
                    "agent_id": agent_id,
                    "pinned_repos": pinned_repos,
                }),
            );
        }
        ("PUT" | "POST", ["agents", agent_id, "repos"]) => {
            if StorageName::new(agent_id).is_err() {
                send_error(stream, 400, "invalid agent_id");
                return;
            }
            if state.auth.get_agent(agent_id).is_none() {
                send_error(stream, 404, "agent not found");
                return;
            }
            #[derive(Deserialize)]
            struct PinnedReposPayload {
                #[serde(default)]
                repos: Vec<String>,
            }
            let req: PinnedReposPayload = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    send_error(stream, 400, &format!("invalid repos json: {e}"));
                    return;
                }
            };
            match state
                .node_ops
                .set_pinned_repos(agent_id, &req.repos, admin_actor)
            {
                Ok(pinned) => {
                    state.audit.record(
                        admin_actor,
                        "node_ops.pinned_repos.set",
                        agent_id,
                        "ok",
                        &format!("count={} repos={}", pinned.len(), pinned.join(",")),
                    );
                    send_serde_json(
                        stream,
                        200,
                        &json!({
                            "agent_id": agent_id,
                            "pinned_repos": pinned,
                        }),
                    );
                }
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("POST", ["agents", agent_id, "jobs"]) => {
            handle_create_node_job(stream, agent_id, body, admin_actor, state);
        }
        ("POST", ["agents", agent_id, "plan-preview"]) => {
            handle_plan_preview(stream, agent_id, body, state);
        }
        ("GET", ["agents", agent_id, "next"]) => {
            let Some(agent) = authorize_agent(stream, agent_id, scan_agent) else {
                return;
            };
            let hdr_ver = req_headers
                .get("x-agent-version")
                .map(|s| s.trim())
                .unwrap_or("");
            let hdr_sha = req_headers
                .get("x-agent-binary-sha256")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .unwrap_or_default();
            if !hdr_ver.is_empty() || !hdr_sha.is_empty() {
                state
                    .node_ops
                    .record_agent_binary_report(&agent.agent_id, hdr_ver, &hdr_sha);
            }

            match state.node_ops.claim_next_job(&agent.agent_id) {
                Ok(Some(job)) => send_serde_json(
                    stream,
                    200,
                    &json!({
                        "job": {
                            "job_id": job.job_id,
                            "agent_id": job.agent_id,
                            "action_kind": job.action_kind,
                            "signed_envelope": job.signed_envelope_json,
                        }
                    }),
                ),
                Ok(None) => {
                    if let Some(auto_job) =
                        maybe_schedule_auto_agent_self_update(state, agent, &hdr_sha)
                    {
                        send_serde_json(
                            stream,
                            200,
                            &json!({
                                "job": {
                                    "job_id": auto_job.job_id,
                                    "agent_id": auto_job.agent_id,
                                    "action_kind": auto_job.action_kind,
                                    "signed_envelope": auto_job.signed_envelope_json,
                                }
                            }),
                        );
                    } else {
                        send_serde_json(stream, 200, &json!({ "job": Value::Null }));
                    }
                }
                Err(e) => send_error(stream, 500, &e),
            }
        }
        ("POST", ["agents", agent_id, "jobs", job_id, "status"]) => {
            let Some(agent) = authorize_agent(stream, agent_id, scan_agent) else {
                return;
            };
            if StorageName::new(job_id).is_err() {
                send_error(stream, 400, "invalid job_id");
                return;
            }
            let payload: AgentStatusPayload = match serde_json::from_slice(body) {
                Ok(p) => p,
                Err(e) => {
                    send_error(stream, 400, &format!("invalid status json: {e}"));
                    return;
                }
            };
            let update = NodeJobStatusUpdate {
                status: payload.status,
                before_json: payload.before,
                after_json: payload.after,
                tx_id: payload.tx_id,
                bytes_streamed: payload.bytes_streamed,
                cache_hits: payload.cache_hits,
                cache_misses: payload.cache_misses,
                error_reason: payload.error_reason,
                logs: payload.logs,
            };
            match state
                .node_ops
                .update_job_status(&state.audit, &agent.agent_id, job_id, update)
            {
                Ok(job) => {
                    if matches!(job.status.as_str(), "failed" | "rejected") {
                        crate::alerts::emit_alert_async(
                            state.state_dir.clone(),
                            "job_failed".to_string(),
                            format!(
                                "패치 작업 {} 실패 (호스트 {}, 작업={})",
                                job.job_id, agent.hostname, job.action_kind
                            ),
                            json!({
                                "job_id": job.job_id,
                                "agent_id": agent.agent_id,
                                "hostname": agent.hostname,
                                "status": job.status,
                                "action_kind": job.action_kind,
                                "error_reason": job.error_reason,
                            }),
                        );
                    }
                    send_serde_json(stream, 200, &json!({ "ok": true, "job": job }));
                }
                Err(e) if e.contains("not found") => send_error(stream, 404, &e),
                Err(e) if e.contains("does not belong") => send_error(stream, 403, &e),
                Err(e) => send_error(stream, 400, &e),
            }
        }
        _ => send_error(stream, 404, "unknown node-ops endpoint"),
    }
}

fn authorize_agent<'a>(
    stream: &mut TcpStream,
    agent_id: &str,
    scan_agent: Option<&'a AgentRecord>,
) -> Option<&'a AgentRecord> {
    if StorageName::new(agent_id).is_err() {
        send_error(stream, 400, "invalid agent_id");
        return None;
    }
    let Some(agt) = scan_agent else {
        send_error(stream, 401, "agent bearer authentication required");
        return None;
    };
    if agt.revoked {
        send_error(stream, 401, "agent token revoked");
        return None;
    }
    if agt.agent_id != agent_id {
        send_error(stream, 403, "bearer token does not match target agent");
        return None;
    }
    Some(agt)
}

fn handle_create_node_job(
    stream: &mut TcpStream,
    agent_id: &str,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let req: CreateNodeJobPayload = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            send_error(stream, 400, &format!("invalid node job json: {e}"));
            return;
        }
    };
    match create_signed_node_job(state, agent_id, admin_actor, req) {
        Ok(job) => send_serde_json(stream, 201, &job),
        Err(CreateNodeJobError::Protected(blocked)) => {
            send_serde_json(
                stream,
                400,
                &json!({
                    "error": format!("protected_package: removal of {:?} is blocked", blocked),
                    "code": "protected_package",
                    "packages": blocked,
                }),
            );
        }
        Err(CreateNodeJobError::NotInstalled { action, packages }) => {
            send_serde_json(
                stream,
                400,
                &json!({
                    "error": format_not_installed_error(&action, &packages),
                    "code": "not_installed_package",
                    "action_kind": action,
                    "packages": packages,
                }),
            );
        }
        Err(CreateNodeJobError::Http(code, msg)) => send_error(stream, code, &msg),
    }
}

pub(super) enum CreateNodeJobError {
    Protected(Vec<String>),
    NotInstalled { action: String, packages: Vec<String> },
    Http(u16, String),
}

pub(super) struct PackageJobSpec<'a> {
    pub agent_id: &'a str,
    pub admin_actor: &'a str,
    pub action_kind: &'a str,
    pub repos: Vec<String>,
    pub packages: Vec<String>,
    pub reason: String,
    pub expires_in_secs: Option<u64>,
}

pub(super) fn create_signed_package_job(
    state: &AppState,
    spec: PackageJobSpec<'_>,
) -> Result<NodeJobRecord, (u16, String)> {
    let req = CreateNodeJobPayload {
        action_kind: spec.action_kind.to_string(),
        batch_id: None,
        reason: spec.reason,
        repos: spec.repos,
        packages: spec.packages,
        allow_erasing: false,
        target_releasever: String::new(),
        config_files: Vec::new(),
        services: Vec::new(),
        service_op: String::new(),
        expires_in_secs: spec.expires_in_secs,
    };
    create_signed_node_job(state, spec.agent_id, spec.admin_actor, req).map_err(|e| match e {
        CreateNodeJobError::Protected(blocked) => (
            400,
            format!("protected_package: removal of {:?} is blocked", blocked),
        ),
        CreateNodeJobError::NotInstalled { action, packages } => {
            (400, format_not_installed_error(&action, &packages))
        }
        CreateNodeJobError::Http(code, msg) => (code, msg),
    })
}

fn create_signed_node_job(
    state: &AppState,
    agent_id: &str,
    admin_actor: &str,
    req: CreateNodeJobPayload,
) -> Result<NodeJobRecord, CreateNodeJobError> {
    if StorageName::new(agent_id).is_err() {
        return Err(CreateNodeJobError::Http(
            400,
            "invalid agent_id".to_string(),
        ));
    }
    let Some(agent) = state.auth.get_agent(agent_id) else {
        return Err(CreateNodeJobError::Http(404, "agent not found".to_string()));
    };
    if agent.revoked {
        return Err(CreateNodeJobError::Http(
            400,
            "agent is revoked".to_string(),
        ));
    }
    if !is_valid_action_kind(&req.action_kind) {
        return Err(CreateNodeJobError::Http(
            400,
            format!("unsupported action_kind: {}", req.action_kind),
        ));
    }

    let mut req = req;
    if matches!(
        req.action_kind.as_str(),
        "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall"
    ) && req.repos.is_empty()
    {
        let pinned = state.node_ops.get_pinned_repos(&agent.agent_id);
        if !pinned.is_empty() {
            req.repos = pinned;
        }
    }

    let installed_snapshot = extract_installed_packages_from_snapshot(state, agent_id);
    let installed_slice = installed_snapshot.as_deref().unwrap_or(&[]);

    let now = unix_now();
    let ttl = req.expires_in_secs.unwrap_or(3600).clamp(60, 86_400);

    let mut resolved_blobs = Vec::new();
    let mut resolved_repodata = None;
    let mut resolved_nevras = Vec::new();
    let mut resolved_configs = Vec::new();
    let mut resolved_services = Vec::new();
    let mut resolved_agent_update: Option<AgentBinaryUpdatePlan> = None;

    let external_sources = configured_external_sources(state);

    match req.action_kind.as_str() {
        "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall" => {
            if matches!(
                req.action_kind.as_str(),
                "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall"
            ) && installed_snapshot.is_some()
            {
                let missing = find_uninstalled_packages(&req.packages, installed_slice);
                if !missing.is_empty() {
                    state.audit.record(
                        admin_actor,
                        &format!("node_ops.{}.create", req.action_kind),
                        agent_id,
                        "denied",
                        &format!("not_installed_package blocked={missing:?}"),
                    );
                    return Err(CreateNodeJobError::NotInstalled {
                        action: req.action_kind.clone(),
                        packages: missing,
                    });
                }
            }
            match resolve_package_action_with_sources(
                &state.stream_gateway,
                &req.repos,
                &req.packages,
                &req.action_kind,
                &agent.arch,
                installed_slice,
                &external_sources,
            ) {
                Ok(plan) => {
                    resolved_blobs = plan.blobs;
                    resolved_repodata = Some(plan.repodata);
                    resolved_nevras = plan.selected_nevras;
                }
                Err(e) => return Err(CreateNodeJobError::Http(400, e)),
            }
        }
        "pkg_remove" => {
            if req.packages.is_empty() {
                return Err(CreateNodeJobError::Http(
                    400,
                    "packages array must not be empty".to_string(),
                ));
            }
            let blocked: Vec<String> = req
                .packages
                .iter()
                .filter(|p| is_protected_package(p))
                .cloned()
                .collect();
            if !blocked.is_empty() {
                state.audit.record(
                    admin_actor,
                    "node_ops.pkg_remove.create",
                    agent_id,
                    "denied",
                    &format!("protected_package blocked={blocked:?}"),
                );
                return Err(CreateNodeJobError::Protected(blocked));
            }
            if installed_snapshot.is_some() {
                let missing = find_uninstalled_packages(&req.packages, installed_slice);
                if !missing.is_empty() {
                    state.audit.record(
                        admin_actor,
                        "node_ops.pkg_remove.create",
                        agent_id,
                        "denied",
                        &format!("not_installed_package blocked={missing:?}"),
                    );
                    return Err(CreateNodeJobError::NotInstalled {
                        action: "pkg_remove".to_string(),
                        packages: missing,
                    });
                }
            }
        }
        "os_minor_upgrade" => {
            let rv = req.target_releasever.trim();
            if rv.is_empty()
                || rv.len() > 32
                || rv.contains("..")
                || !rv
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(CreateNodeJobError::Http(
                    400,
                    "invalid target_releasever".to_string(),
                ));
            }
            if installed_slice.is_empty() {
                return Err(CreateNodeJobError::Http(
                    400,
                    "agent snapshot is required before os_minor_upgrade".to_string(),
                ));
            }
            match resolve_os_minor_upgrade_with_sources(
                &state.stream_gateway,
                &req.repos,
                &agent.arch,
                installed_slice,
                &external_sources,
            ) {
                Ok(plan) => {
                    resolved_blobs = plan.blobs;
                    resolved_repodata = Some(plan.repodata);
                    resolved_nevras = plan.selected_nevras;
                }
                Err(e) => return Err(CreateNodeJobError::Http(400, e)),
            }
        }
        "config_apply" => {
            if req.config_files.is_empty() {
                return Err(CreateNodeJobError::Http(
                    400,
                    "config_files array must not be empty".to_string(),
                ));
            }
            for cf in &req.config_files {
                let path =
                    validate_config_path(&cf.path).map_err(|e| CreateNodeJobError::Http(400, e))?;
                if !VALID_CONFIG_VALIDATORS.contains(&cf.validator.as_str()) {
                    return Err(CreateNodeJobError::Http(
                        400,
                        format!("unsupported config validator: {}", cf.validator),
                    ));
                }
                let decoded = BASE64.decode(cf.content_b64.as_bytes()).map_err(|e| {
                    CreateNodeJobError::Http(400, format!("invalid content_b64 for {path}: {e}"))
                })?;
                let mode = parse_mode_value(cf.mode.as_ref())
                    .map_err(|e| CreateNodeJobError::Http(400, e))?;
                resolved_configs.push(ConfigFilePlan {
                    path,
                    content_b64: cf.content_b64.clone(),
                    content_sha256: sha256_hex(&decoded),
                    mode,
                    validator: cf.validator.clone(),
                });
            }
        }
        "service_action" => {
            if req.services.is_empty() {
                return Err(CreateNodeJobError::Http(
                    400,
                    "services array must not be empty".to_string(),
                ));
            }
            if !matches!(
                req.service_op.as_str(),
                "start" | "stop" | "restart" | "reload" | "enable" | "disable"
            ) {
                return Err(CreateNodeJobError::Http(
                    400,
                    "invalid service_op".to_string(),
                ));
            }
            for svc in &req.services {
                let unit = validate_unit_name(svc).map_err(|e| CreateNodeJobError::Http(400, e))?;
                if matches!(req.service_op.as_str(), "stop" | "disable")
                    && is_protected_service(&unit)
                {
                    return Err(CreateNodeJobError::Http(
                        400,
                        format!("protected service cannot be stopped/disabled: {unit}"),
                    ));
                }
                resolved_services.push(unit);
            }
        }
        "agent_self_update" => {
            let dirs = crate::bootstrap::candidate_bin_dirs(state);
            let artifact =
                match crate::bootstrap::resolve_agent_artifact_for_arch(&dirs, &agent.arch) {
                    Ok(Some(art)) => art,
                    Ok(None) => {
                        return Err(CreateNodeJobError::Http(
                            404,
                            format!("no agent binary artifact available for arch {}", agent.arch),
                        ));
                    }
                    Err((code, msg)) => return Err(CreateNodeJobError::Http(code, msg)),
                };
            resolved_agent_update = Some(AgentBinaryUpdatePlan {
                version: artifact.version,
                arch: artifact.arch,
                filename: artifact.filename,
                sha256: artifact.sha256,
                size: artifact.size_bytes,
                download_path: artifact.download_path,
            });
        }
        "force_refresh" => {
            let mode = req.service_op.trim();
            if !matches!(mode, "" | "fast" | "full" | "deep") {
                return Err(CreateNodeJobError::Http(
                    400,
                    format!("unsupported force_refresh mode: {mode} (allowed: fast, full, deep)"),
                ));
            }
        }
        _ => {
            return Err(CreateNodeJobError::Http(
                400,
                "unsupported action_kind".to_string(),
            ));
        }
    }

    let job_id = state
        .node_ops
        .allocate_job_id()
        .map_err(|e| CreateNodeJobError::Http(500, e))?;
    let plan_id = format!("plan-{job_id}");

    let gpg_keys_pem = match req.action_kind.as_str() {
        "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall" | "os_minor_upgrade" => {
            match state.trust_pki.verify_and_collect_gpg_keys(
                state.stream_gateway.mirror_root(),
                &req.repos,
                now,
            ) {
                Ok(keys) => keys,
                Err(e) => {
                    state.audit.record(
                        admin_actor,
                        "node_ops.gpg_keyring.verify",
                        agent_id,
                        "denied",
                        &e,
                    );
                    return Err(CreateNodeJobError::Http(400, e));
                }
            }
        }
        _ => Vec::new(),
    };

    let plan = ActionPlan {
        schema_version: 1,
        plan_id,
        job_id: job_id.clone(),
        agent_id: agent.agent_id.clone(),
        action_kind: req.action_kind.clone(),
        issued_at: now,
        expires_at: now.saturating_add(ttl),
        repos: req.repos.clone(),
        packages: req.packages.clone(),
        allow_erasing: req.allow_erasing,
        target_releasever: req.target_releasever.trim().to_string(),
        blobs: resolved_blobs.clone(),
        repodata: resolved_repodata,
        config_files: resolved_configs,
        services: resolved_services,
        service_op: req.service_op.clone(),
        gpg_keys_pem,
        agent_update: resolved_agent_update.clone(),
    };

    let envelope = state
        .trust_pki
        .sign_action_plan(&plan)
        .map_err(|e| CreateNodeJobError::Http(500, e))?;
    let signed_envelope_json = serde_json::to_string(&envelope)
        .map_err(|e| CreateNodeJobError::Http(500, format!("serialize signed envelope: {e}")))?;

    let total_blob_bytes: u64 = if let Some(ref au) = resolved_agent_update {
        au.size
    } else {
        resolved_blobs.iter().map(|b| b.size).sum()
    };
    let spec_json = json!({
        "repos": req.repos,
        "packages": req.packages,
        "allow_erasing": req.allow_erasing,
        "target_releasever": req.target_releasever.trim(),
        "blobs_count": resolved_blobs.len(),
        "total_blob_bytes": total_blob_bytes,
        "resolved_nevras": resolved_nevras,
        "config_paths": plan.config_files.iter().map(|c| &c.path).collect::<Vec<_>>(),
        "services": plan.services,
        "service_op": plan.service_op,
        "agent_update": resolved_agent_update,
    });

    let created = state
        .node_ops
        .create_job(
            &state.audit,
            rhel_control::node_ops::CreateNodeJobRequest {
                job_id: Some(job_id),
                batch_id: req.batch_id.clone(),
                agent_id: agent.agent_id.clone(),
                action_kind: req.action_kind.clone(),
                actor: admin_actor.to_string(),
                reason: req.reason,
                spec_json,
                signed_envelope_json,
                plan_sha256: envelope.plan_sha256,
                signature_hex: envelope.signature_hex,
                cache_hits: 0,
                cache_misses: 0,
            },
        )
        .map_err(|e| CreateNodeJobError::Http(500, e))?;

    // Remember repositories used on this host so subsequent installs/upgrades stay consistent!
    if matches!(
        req.action_kind.as_str(),
        "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall" | "os_minor_upgrade"
    ) && !req.repos.is_empty()
    {
        let replace_rhel_minor = req.action_kind == "os_minor_upgrade";
        let _ = state.node_ops.merge_pinned_repos(
            &agent.agent_id,
            &req.repos,
            replace_rhel_minor,
            admin_actor,
        );
    }
    Ok(created)
}

#[derive(Debug, Deserialize)]
struct PlanPreviewPayload {
    action_kind: String,
    #[serde(default)]
    repos: Vec<String>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    auto_match_os_repos: bool,
}

#[derive(Debug, Deserialize)]
struct BatchNodeJobsPayload {
    #[serde(default)]
    batch_title: String,
    #[serde(default)]
    batch_reason: String,
    #[serde(default)]
    scenario: String,
    #[serde(default)]
    rollout_mode: String,
    #[serde(default)]
    auto_match_os_repos: bool,
    #[serde(default)]
    targets: Vec<BatchNodeJobTarget>,
}

#[derive(Debug, Deserialize)]
struct BatchNodeJobTarget {
    agent_id: String,
    action_kind: String,
    #[serde(default)]
    repos: Vec<String>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    allow_erasing: bool,
    #[serde(default)]
    target_releasever: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    expires_in_secs: Option<u64>,
}

fn is_rhel_base_minor_repo(repo_id: &str) -> bool {
    let low = repo_id.to_ascii_lowercase();
    (low.starts_with("rhel-9.") || low.starts_with("rhel-8.") || low.starts_with("rhel-7"))
        && (low.contains("-baseos-")
            || low.contains("-appstream-")
            || low.contains("-codeready-builder-")
            || low.contains("-server-rpms-")
            || low.contains("-extras-"))
}

fn default_eus_repos_for_agent(os_version: &str, arch: &str, include_crb: bool) -> Vec<String> {
    let ar = if arch.trim().is_empty() {
        "x86_64"
    } else {
        arch.trim()
    };
    let mut parts = os_version.trim().split('.');
    let major = parts.next().unwrap_or("9");
    let minor = parts.next().unwrap_or("");
    if major == "7" {
        return vec![
            format!("rhel-7-server-rpms-{ar}"),
            format!("rhel-7-server-extras-rpms-{ar}"),
            format!("rhel-7-baseos-{ar}"),
        ];
    }
    let prefix = if major == "9" && matches!(minor, "2" | "4" | "6" | "8") {
        format!("rhel-9.{minor}-eus")
    } else if major == "8" && matches!(minor, "4" | "6" | "8" | "10") {
        format!("rhel-8.{minor}-eus")
    } else {
        format!("rhel-{major}")
    };
    let mut out = vec![
        format!("{prefix}-baseos-{ar}"),
        format!("{prefix}-appstream-{ar}"),
    ];
    if include_crb {
        out.push(format!("{prefix}-codeready-builder-{ar}"));
    }
    out
}

fn adapt_repos_for_agent_os(
    repos: &[String],
    os_version: &str,
    arch: &str,
    auto_match_os_repos: bool,
) -> Vec<String> {
    if repos.is_empty() {
        return default_eus_repos_for_agent(os_version, arch, false);
    }
    if !auto_match_os_repos {
        return repos.to_vec();
    }
    let has_rhel_minor = repos.iter().any(|r| is_rhel_base_minor_repo(r));
    let include_crb = repos
        .iter()
        .any(|r| r.to_ascii_lowercase().contains("-codeready-builder-"));
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if has_rhel_minor {
        for r in default_eus_repos_for_agent(os_version, arch, include_crb) {
            if seen.insert(r.clone()) {
                out.push(r);
            }
        }
    }
    for r in repos {
        if has_rhel_minor && is_rhel_base_minor_repo(r) {
            continue;
        }
        if seen.insert(r.clone()) {
            out.push(r.clone());
        }
    }
    if out.is_empty() {
        return default_eus_repos_for_agent(os_version, arch, false);
    }
    out
}

fn handle_create_batch_node_jobs(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let req: BatchNodeJobsPayload = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            send_error(stream, 400, &format!("invalid batch jobs json: {e}"));
            return;
        }
    };
    if req.targets.is_empty() {
        send_error(stream, 400, "targets array must not be empty");
        return;
    }
    if req.targets.len() > 200 {
        send_error(stream, 400, "batch limit is 200 targets per request");
        return;
    }

    let scenario = if req.scenario.trim().is_empty() {
        "batch_ops".to_string()
    } else {
        req.scenario.trim().to_string()
    };
    let rollout_mode = if req.rollout_mode.trim().is_empty() {
        if req.targets.len() == 1 {
            "single".to_string()
        } else {
            "parallel".to_string()
        }
    } else {
        req.rollout_mode.trim().to_string()
    };
    let batch_title = if !req.batch_title.trim().is_empty() {
        req.batch_title.trim().to_string()
    } else if !req.batch_reason.trim().is_empty() {
        req.batch_reason.trim().to_string()
    } else {
        format!("일괄 패치 배치 ({}대)", req.targets.len())
    };
    let batch_rec = match state.node_ops.create_batch(
        &state.audit,
        CreateNodeBatchRequest {
            batch_id: None,
            title: batch_title,
            scenario,
            rollout_mode,
            actor: admin_actor.to_string(),
            reason: req.batch_reason.trim().to_string(),
            target_count: req.targets.len(),
        },
    ) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 500, &e);
            return;
        }
    };
    let batch_id = batch_rec.batch_id.clone();
    let mut results: Vec<Value> = Vec::with_capacity(req.targets.len());
    let mut succeeded = 0usize;
    let mut failed = 0usize;

    for target in req.targets {
        let agt = state.auth.get_agent(&target.agent_id);
        let (hostname, os_ver, arch) = agt
            .as_ref()
            .map(|a| (a.hostname.clone(), a.os_version.clone(), a.arch.clone()))
            .unwrap_or_else(|| (target.agent_id.clone(), String::new(), "x86_64".to_string()));

        let effective_repos = if matches!(
            target.action_kind.as_str(),
            "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall"
        ) {
            let base_repos = if target.repos.is_empty() {
                state.node_ops.get_pinned_repos(&target.agent_id)
            } else {
                target.repos.clone()
            };
            adapt_repos_for_agent_os(&base_repos, &os_ver, &arch, req.auto_match_os_repos)
        } else {
            target.repos.clone()
        };

        let base_reason = if !target.reason.trim().is_empty() {
            target.reason.trim().to_string()
        } else if !req.batch_reason.trim().is_empty() {
            req.batch_reason.trim().to_string()
        } else {
            format!("batch:{}:{}", target.action_kind, target.packages.join(","))
        };

        let job_req = CreateNodeJobPayload {
            action_kind: target.action_kind.clone(),
            batch_id: Some(batch_id.clone()),
            reason: base_reason,
            repos: effective_repos.clone(),
            packages: target.packages.clone(),
            allow_erasing: target.allow_erasing,
            target_releasever: target.target_releasever.clone(),
            config_files: Vec::new(),
            services: Vec::new(),
            service_op: String::new(),
            expires_in_secs: target.expires_in_secs,
        };

        match create_signed_node_job(state, &target.agent_id, admin_actor, job_req) {
            Ok(job) => {
                succeeded += 1;
                results.push(json!({
                    "agent_id": target.agent_id,
                    "hostname": hostname,
                    "os_version": os_ver,
                    "ok": true,
                    "job_id": job.job_id,
                    "repos": effective_repos,
                    "error": "",
                }));
            }
            Err(err) => {
                failed += 1;
                let msg = match err {
                    CreateNodeJobError::Protected(blocked) => {
                        format!("protected_package: removal of {:?} is blocked", blocked)
                    }
                    CreateNodeJobError::NotInstalled { action, packages } => {
                        format_not_installed_error(&action, &packages)
                    }
                    CreateNodeJobError::Http(_, m) => m,
                };
                results.push(json!({
                    "agent_id": target.agent_id,
                    "hostname": hostname,
                    "os_version": os_ver,
                    "ok": false,
                    "job_id": "",
                    "repos": effective_repos,
                    "error": msg,
                }));
            }
        }
    }

    state.audit.record(
        admin_actor,
        "node_ops.batch.create",
        &batch_id,
        if failed == 0 { "ok" } else { "partial" },
        &format!(
            "total={} succeeded={} failed={}",
            results.len(),
            succeeded,
            failed
        ),
    );

    let status_code = if succeeded > 0 { 201 } else { 400 };
    send_serde_json(
        stream,
        status_code,
        &json!({
            "batch_id": batch_id,
            "total": results.len(),
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
        }),
    );
}

fn handle_plan_preview(stream: &mut TcpStream, agent_id: &str, body: &[u8], state: &AppState) {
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
    let req: PlanPreviewPayload = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            send_error(stream, 400, &format!("invalid plan preview json: {e}"));
            return;
        }
    };
    if req.packages.is_empty() {
        send_error(stream, 400, "packages array must not be empty");
        return;
    }

    let mut req = req;
    if matches!(
        req.action_kind.as_str(),
        "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall"
    ) && req.repos.is_empty()
    {
        let pinned = state.node_ops.get_pinned_repos(&agent.agent_id);
        if !pinned.is_empty() {
            req.repos = pinned;
        }
    }

    let installed_snapshot = extract_installed_packages_from_snapshot(state, agent_id);
    let installed_slice = installed_snapshot.as_deref().unwrap_or(&[]);
    let not_installed_list = if installed_snapshot.is_some() {
        find_uninstalled_packages(&req.packages, installed_slice)
    } else {
        Vec::new()
    };
    if matches!(
        req.action_kind.as_str(),
        "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall"
    ) && !not_installed_list.is_empty()
    {
        send_serde_json(
            stream,
            400,
            &json!({
                "error": format_not_installed_error(&req.action_kind, &not_installed_list),
                "code": "not_installed_package",
                "action_kind": req.action_kind,
                "packages": not_installed_list,
            }),
        );
        return;
    }
    let mut installed_by_name: BTreeMap<String, &InstalledPackage> = BTreeMap::new();
    for p in installed_slice {
        if p.name != "gpg-pubkey" {
            installed_by_name.entry(p.name.clone()).or_insert(p);
        }
    }
    let (os_version, target_arch, installed_vulns_by_pkg) =
        if let Some((ov, ar, _, map)) = summarize_agent_installed_vulns(state, agent_id) {
            (
                if ov.is_empty() {
                    agent.os_version.clone()
                } else {
                    ov
                },
                if ar.is_empty() {
                    agent.arch.clone()
                } else {
                    ar
                },
                map,
            )
        } else {
            (
                agent.os_version.clone(),
                agent.arch.clone(),
                BTreeMap::new(),
            )
        };

    match req.action_kind.as_str() {
        "pkg_remove" => {
            let blocked: Vec<String> = req
                .packages
                .iter()
                .filter(|p| is_protected_package(p))
                .cloned()
                .collect();
            let mut items: Vec<Value> = Vec::new();
            for spec in &req.packages {
                let name = parse_nevra(spec)
                    .map(|p| p.name)
                    .unwrap_or_else(|| spec.trim().to_string());
                let inst = installed_by_name.get(&name).copied();
                let inst_evr = inst.map(|p| p.evr()).unwrap_or_default();
                let arch = inst.map(|p| p.arch.clone()).unwrap_or_default();
                let protected = is_protected_package(spec) || is_protected_package(&name);
                let cv = installed_vulns_by_pkg
                    .get(&name)
                    .cloned()
                    .unwrap_or_default();
                items.push(json!({
                    "name": name,
                    "requested": true,
                    "change": if inst.is_some() { "remove" } else { "not_installed" },
                    "installed_evr": inst_evr,
                    "target_evr": "",
                    "arch": arch,
                    "size": 0u64,
                    "protected": protected,
                    "cve_count": cv.cve_ids.len(),
                    "max_severity": cv.max_severity,
                    "has_kev": cv.has_kev,
                    "cves": cv.cves,
                    "resolves_cve_count": 0usize,
                    "resolves_cves": Vec::<String>::new(),
                }));
            }
            send_serde_json(
                stream,
                200,
                &json!({
                    "agent_id": agent.agent_id,
                    "hostname": agent.hostname,
                    "os_version": os_version,
                    "action_kind": req.action_kind,
                    "ready": blocked.is_empty() && not_installed_list.is_empty(),
                    "blocked_protected": blocked,
                    "not_installed_packages": not_installed_list,
                    "gpg_ok": true,
                    "gpg_key_count": 0usize,
                    "gpg_error": "",
                    "total_packages": items.len(),
                    "requested_count": items.len(),
                    "dependency_count": 0usize,
                    "total_bytes": 0u64,
                    "total_resolves_cves": Vec::<String>::new(),
                    "remaining_cves_count": 0usize,
                    "items": items,
                }),
            );
        }
        "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall" => {
            let base_repos = if req.repos.is_empty() {
                state.node_ops.get_pinned_repos(&agent.agent_id)
            } else {
                req.repos.clone()
            };
            let effective_repos = adapt_repos_for_agent_os(
                &base_repos,
                &os_version,
                &target_arch,
                req.auto_match_os_repos,
            );
            let external_sources = configured_external_sources(state);
            let plan = match resolve_package_action_with_sources(
                &state.stream_gateway,
                &effective_repos,
                &req.packages,
                &req.action_kind,
                &agent.arch,
                installed_slice,
                &external_sources,
            ) {
                Ok(p) => p,
                Err(e) => {
                    send_error(stream, 400, &e);
                    return;
                }
            };

            let now = unix_now();
            let (gpg_ok, gpg_key_count, gpg_error) = match state
                .trust_pki
                .verify_and_collect_gpg_keys(
                    state.stream_gateway.mirror_root(),
                    &effective_repos,
                    now,
                ) {
                Ok(keys) => (true, keys.len(), String::new()),
                Err(e) => (false, 0, e),
            };

            let mut requested_names: HashSet<String> = HashSet::new();
            for spec in &req.packages {
                let s = spec.trim();
                if !s.is_empty() {
                    requested_names.insert(s.to_string());
                    if let Some(parsed) = parse_nevra(s) {
                        requested_names.insert(parsed.name);
                    }
                }
            }

            struct ResolvedRow {
                name: String,
                epoch: String,
                version: String,
                release: String,
                arch: String,
                evr: String,
                nevra: String,
                filename: String,
                size: u64,
                requested: bool,
                installed_evr: String,
                change: &'static str,
            }

            let mut rows: Vec<ResolvedRow> = Vec::with_capacity(plan.selected_nevras.len());
            for (idx, nevra) in plan.selected_nevras.iter().enumerate() {
                let blob = plan.blobs.get(idx);
                let size = blob.map(|b| b.size).unwrap_or(0);
                let filename = blob.map(|b| b.filename.clone()).unwrap_or_default();
                let Some(parsed) = parse_nevra(nevra) else {
                    continue;
                };
                let epoch = if parsed.epoch.is_empty() {
                    "0".to_string()
                } else {
                    parsed.epoch
                };
                let evr = format!("{}:{}-{}", epoch, parsed.version, parsed.release);
                let requested = requested_names.contains(&parsed.name)
                    || requested_names.contains(nevra.as_str());
                let inst_evr = installed_by_name
                    .get(&parsed.name)
                    .map(|p| p.evr())
                    .unwrap_or_default();
                let change = if inst_evr.is_empty() {
                    "install"
                } else if inst_evr == evr {
                    "same"
                } else {
                    "upgrade"
                };
                rows.push(ResolvedRow {
                    name: parsed.name,
                    epoch,
                    version: parsed.version,
                    release: parsed.release,
                    arch: parsed.arch,
                    evr,
                    nevra: nevra.clone(),
                    filename,
                    size,
                    requested,
                    installed_evr: inst_evr,
                    change,
                });
            }

            // Sort requested packages first, then automatic dependencies alphabetically.
            rows.sort_by(|a, b| {
                b.requested
                    .cmp(&a.requested)
                    .then_with(|| a.name.cmp(&b.name))
                    .then_with(|| a.arch.cmp(&b.arch))
            });

            // Match every resolved package in the transaction against Sec-DB for target OS version.
            let cand_scan = HostScan {
                scan_id: "plan-preview".to_string(),
                hostname: agent.hostname.clone(),
                os_name: "Red Hat Enterprise Linux".to_string(),
                os_version: os_version.clone(),
                arch: target_arch.clone(),
                kernel: String::new(),
                scanned_at: String::new(),
                scanner_version: String::new(),
                meta: TargetMeta::default(),
                packages: rows
                    .iter()
                    .map(|r| InstalledPackage {
                        source_rpm: None,
                        name: r.name.clone(),
                        epoch: r.epoch.clone(),
                        version: r.version.clone(),
                        release: r.release.clone(),
                        arch: r.arch.clone(),
                        install_time: String::new(),
                        provides: Vec::new(),
                        requires: Vec::new(),
                    })
                    .collect(),
                services: Vec::new(),
            };
            let cand_summary = state.matcher.read().unwrap().analyze(&cand_scan);
            let mut cand_vulns: BTreeMap<(String, String, String), PkgCveSummary> = BTreeMap::new();
            for f in &cand_summary.findings {
                cand_vulns
                    .entry((
                        f.package_name.clone(),
                        f.installed_evr.clone(),
                        f.arch.clone(),
                    ))
                    .or_default()
                    .absorb(f);
            }

            let mut total_resolves_set: BTreeSet<String> = BTreeSet::new();
            let mut remaining_cves_set: BTreeSet<String> = BTreeSet::new();
            let mut requested_count = 0usize;
            let mut dependency_count = 0usize;
            let mut total_bytes = 0u64;

            let items: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    if r.requested {
                        requested_count += 1;
                    } else {
                        dependency_count += 1;
                    }
                    total_bytes = total_bytes.saturating_add(r.size);
                    let cv = cand_vulns
                        .get(&(r.name.clone(), r.evr.clone(), r.arch.clone()))
                        .cloned()
                        .unwrap_or_default();
                    for cid in &cv.cve_ids {
                        remaining_cves_set.insert(cid.clone());
                    }
                    let resolves_cves: Vec<String> = installed_vulns_by_pkg
                        .get(&r.name)
                        .map(|inst| {
                            inst.cve_ids
                                .iter()
                                .filter(|cid| !cv.cve_set.contains(*cid))
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    for cid in &resolves_cves {
                        total_resolves_set.insert(cid.clone());
                    }
                    json!({
                        "name": r.name,
                        "nevra": r.nevra,
                        "filename": r.filename,
                        "arch": r.arch,
                        "requested": r.requested,
                        "change": r.change,
                        "installed_evr": r.installed_evr,
                        "target_evr": r.evr,
                        "size": r.size,
                        "protected": false,
                        "cve_count": cv.cve_ids.len(),
                        "max_severity": cv.max_severity,
                        "has_kev": cv.has_kev,
                        "fixed_evr": cv.fixed_evr,
                        "cves": cv.cves,
                        "resolves_cve_count": resolves_cves.len(),
                        "resolves_cves": resolves_cves,
                    })
                })
                .collect();

            let total_resolves_cves: Vec<String> = total_resolves_set.into_iter().collect();
            send_serde_json(
                stream,
                200,
                &json!({
                    "agent_id": agent.agent_id,
                    "hostname": agent.hostname,
                    "os_version": os_version,
                    "action_kind": req.action_kind,
                    "repos": effective_repos,
                    "ready": gpg_ok,
                    "blocked_protected": Vec::<String>::new(),
                    "gpg_ok": gpg_ok,
                    "gpg_key_count": gpg_key_count,
                    "gpg_error": gpg_error,
                    "total_packages": items.len(),
                    "requested_count": requested_count,
                    "dependency_count": dependency_count,
                    "total_bytes": total_bytes,
                    "total_resolves_cves": total_resolves_cves,
                    "remaining_cves_count": remaining_cves_set.len(),
                    "items": items,
                }),
            );
        }
        _ => send_error(
            stream,
            400,
            "plan-preview supports pkg_install, pkg_upgrade, pkg_downgrade, pkg_reinstall, pkg_remove",
        ),
    }
}

fn maybe_schedule_auto_agent_self_update(
    state: &AppState,
    agent: &AgentRecord,
    reported_sha: &str,
) -> Option<NodeJobRecord> {
    if agent.revoked || reported_sha.len() != 64 {
        return None;
    }
    let policy = state.node_ops.get_agent_update_policy();
    if !policy.auto_update_enabled {
        return None;
    }
    let dirs = crate::bootstrap::candidate_bin_dirs(state);
    let artifact = match crate::bootstrap::resolve_agent_artifact_for_arch(&dirs, &agent.arch) {
        Ok(Some(a)) => a,
        _ => return None,
    };
    if artifact.sha256.eq_ignore_ascii_case(reported_sha) {
        return None;
    }
    if state.node_ops.has_active_job_for_agent(&agent.agent_id) {
        return None;
    }
    let now = unix_now();
    if let Some(st) = state.node_ops.get_agent_binary_status(&agent.agent_id) {
        if st
            .last_auto_attempt_sha256
            .eq_ignore_ascii_case(&artifact.sha256)
            && now.saturating_sub(st.last_auto_attempt_at) < policy.cooldown_secs
        {
            return None;
        }
    }
    state
        .node_ops
        .record_auto_update_attempt(&agent.agent_id, &artifact.sha256);

    let req = CreateNodeJobPayload {
        action_kind: "agent_self_update".to_string(),
        batch_id: None,
        reason: format!(
            "자동 에이전트 바이너리 최신화 ({} -> {})",
            &reported_sha[..reported_sha.len().min(12)],
            &artifact.sha256[..artifact.sha256.len().min(12)]
        ),
        repos: Vec::new(),
        packages: Vec::new(),
        allow_erasing: false,
        target_releasever: String::new(),
        config_files: Vec::new(),
        services: Vec::new(),
        service_op: String::new(),
        expires_in_secs: Some(900),
    };
    match create_signed_node_job(state, &agent.agent_id, "auto-agent-updater", req) {
        Ok(_created) => state
            .node_ops
            .claim_next_job(&agent.agent_id)
            .ok()
            .flatten(),
        Err(_) => None,
    }
}

fn handle_agent_binary_status(stream: &mut TcpStream, state: &AppState) {
    let policy = state.node_ops.get_agent_update_policy();
    let artifacts = crate::bootstrap::list_agent_artifacts(state);
    let art_by_arch: std::collections::HashMap<String, &crate::bootstrap::AgentArtifactInfo> =
        artifacts.iter().map(|a| (a.arch.clone(), a)).collect();
    let bin_status_map = state.node_ops.list_all_agent_binary_status();
    let agents = state.auth.list_agents();

    let mut agents_total = 0usize;
    let mut agents_up_to_date = 0usize;
    let mut agents_outdated = 0usize;
    let mut agents_unknown = 0usize;
    let mut outdated_agent_ids = Vec::new();

    for agt in &agents {
        if agt.revoked {
            continue;
        }
        agents_total += 1;
        let norm_arch = match agt.arch.trim() {
            "aarch64" | "arm64" => "aarch64",
            _ => "x86_64",
        };
        let Some(art) = art_by_arch.get(norm_arch) else {
            agents_unknown += 1;
            continue;
        };
        let cur_sha = bin_status_map
            .get(&agt.agent_id)
            .map(|b| b.binary_sha256.as_str())
            .unwrap_or("");
        if cur_sha.is_empty() {
            agents_unknown += 1;
        } else if cur_sha.eq_ignore_ascii_case(&art.sha256) {
            agents_up_to_date += 1;
        } else {
            agents_outdated += 1;
            outdated_agent_ids.push(agt.agent_id.clone());
        }
    }

    send_serde_json(
        stream,
        200,
        &json!({
            "policy": policy,
            "artifacts": artifacts,
            "agents_total": agents_total,
            "agents_up_to_date": agents_up_to_date,
            "agents_outdated": agents_outdated,
            "agents_unknown": agents_unknown,
            "outdated_agent_ids": outdated_agent_ids,
        }),
    );
}

#[derive(Deserialize)]
struct UpdateAgentBinaryPolicyPayload {
    auto_update_enabled: bool,
    #[serde(default)]
    cooldown_secs: Option<u64>,
}

fn handle_update_agent_binary_policy(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let Ok(req) = serde_json::from_slice::<UpdateAgentBinaryPolicyPayload>(body) else {
        send_error(stream, 400, "invalid agent binary policy payload");
        return;
    };
    let current = state.node_ops.get_agent_update_policy();
    let cooldown = req.cooldown_secs.unwrap_or(current.cooldown_secs);
    match state
        .node_ops
        .set_agent_update_policy(req.auto_update_enabled, cooldown, admin_actor)
    {
        Ok(policy) => {
            state.audit.record(
                admin_actor,
                "node_ops.agent_binary.policy",
                "global",
                "ok",
                &format!(
                    "auto_update_enabled={} cooldown_secs={}",
                    policy.auto_update_enabled, policy.cooldown_secs
                ),
            );
            send_serde_json(stream, 200, &json!({ "policy": policy }));
        }
        Err(e) => send_error(stream, 500, &e),
    }
}

#[derive(Deserialize)]
struct DeployAgentBinaryPayload {
    #[serde(default)]
    agent_ids: Vec<String>,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    reason: String,
}

fn handle_force_refresh_hosts(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    #[derive(Deserialize)]
    struct RefreshReq {
        #[serde(default)]
        agent_ids: Vec<String>,
        #[serde(default)]
        mode: String,
        #[serde(default)]
        reason: String,
    }
    let req: RefreshReq = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid refresh request: {e}"));
            return;
        }
    };
    let mode = match req.mode.trim() {
        "" | "full" => "full",
        "fast" => "fast",
        "deep" => "deep",
        other => {
            send_error(
                stream,
                400,
                &format!("unsupported refresh mode: {other} (use fast, full, or deep)"),
            );
            return;
        }
    };
    let mut target_ids: Vec<String> = req
        .agent_ids
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    target_ids.sort();
    target_ids.dedup();
    if target_ids.is_empty() {
        target_ids = state
            .auth
            .list_agents()
            .into_iter()
            .filter(|a| !a.revoked)
            .map(|a| a.agent_id)
            .collect();
    }
    if target_ids.is_empty() {
        send_error(stream, 400, "no active agents to refresh");
        return;
    }

    let reason = if req.reason.trim().is_empty() {
        format!("manual force_refresh ({mode})")
    } else {
        req.reason.trim().to_string()
    };

    let mut dispatched = Vec::new();
    let mut skipped = Vec::new();
    for aid in &target_ids {
        let Some(agent) = state.auth.get_agent(aid) else {
            skipped.push(json!({"agent_id": aid, "reason": "not_found"}));
            continue;
        };
        if agent.revoked {
            skipped.push(json!({"agent_id": aid, "hostname": agent.hostname, "reason": "revoked"}));
            continue;
        }
        let payload = CreateNodeJobPayload {
            action_kind: "force_refresh".to_string(),
            batch_id: None,
            reason: reason.clone(),
            repos: Vec::new(),
            packages: Vec::new(),
            allow_erasing: false,
            target_releasever: String::new(),
            config_files: Vec::new(),
            services: Vec::new(),
            service_op: mode.to_string(),
            expires_in_secs: Some(600),
        };
        match create_signed_node_job(state, aid, admin_actor, payload) {
            Ok(job) => {
                dispatched.push(json!({
                    "job_id": job.job_id,
                    "agent_id": agent.agent_id,
                    "hostname": agent.hostname,
                    "mode": mode,
                    "status": job.status,
                }));
            }
            Err(CreateNodeJobError::Http(_, msg)) => {
                skipped.push(json!({
                    "agent_id": aid,
                    "hostname": agent.hostname,
                    "reason": msg,
                }));
            }
            Err(CreateNodeJobError::Protected(p)) => {
                skipped.push(json!({
                    "agent_id": aid,
                    "hostname": agent.hostname,
                    "reason": format!("protected: {p:?}"),
                }));
            }
            Err(CreateNodeJobError::NotInstalled { action, packages }) => {
                skipped.push(json!({
                    "agent_id": aid,
                    "hostname": agent.hostname,
                    "reason": format_not_installed_error(&action, &packages),
                }));
            }
        }
    }

    send_serde_json(
        stream,
        200,
        &json!({
            "mode": mode,
            "dispatched_count": dispatched.len(),
            "skipped_count": skipped.len(),
            "dispatched": dispatched,
            "skipped": skipped,
        }),
    );
}

fn handle_deploy_agent_binary(
    stream: &mut TcpStream,
    body: &[u8],
    admin_actor: &str,
    state: &AppState,
) {
    let req: DeployAgentBinaryPayload = if body.is_empty() {
        DeployAgentBinaryPayload {
            agent_ids: Vec::new(),
            mode: "parallel".to_string(),
            force: false,
            reason: String::new(),
        }
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                send_error(stream, 400, "invalid deploy agent binary payload");
                return;
            }
        }
    };

    let canary = req.mode.trim().eq_ignore_ascii_case("canary");
    let artifacts = crate::bootstrap::list_agent_artifacts(state);
    let art_by_arch: std::collections::HashMap<String, &crate::bootstrap::AgentArtifactInfo> =
        artifacts.iter().map(|a| (a.arch.clone(), a)).collect();
    let bin_status_map = state.node_ops.list_all_agent_binary_status();

    let target_ids: Vec<String> = if !req.agent_ids.is_empty() {
        let mut dedup = Vec::new();
        let mut seen = HashSet::new();
        for id in &req.agent_ids {
            let t = id.trim();
            if !t.is_empty() && seen.insert(t.to_string()) {
                dedup.push(t.to_string());
            }
        }
        dedup
    } else {
        state
            .auth
            .list_agents()
            .into_iter()
            .filter(|a| {
                if a.revoked {
                    return false;
                }
                if req.force {
                    return true;
                }
                let norm_arch = match a.arch.trim() {
                    "aarch64" | "arm64" => "aarch64",
                    _ => "x86_64",
                };
                let Some(art) = art_by_arch.get(norm_arch) else {
                    return false;
                };
                let cur_sha = bin_status_map
                    .get(&a.agent_id)
                    .map(|b| b.binary_sha256.as_str())
                    .unwrap_or("");
                cur_sha.is_empty() || !cur_sha.eq_ignore_ascii_case(&art.sha256)
            })
            .map(|a| a.agent_id)
            .collect()
    };

    let (dispatch_ids, remaining_ids): (Vec<String>, Vec<String>) =
        if canary && target_ids.len() > 1 {
            (target_ids[..1].to_vec(), target_ids[1..].to_vec())
        } else {
            (target_ids, Vec::new())
        };

    let reason = if req.reason.trim().is_empty() {
        if canary {
            "에이전트 바이너리 카나리 배포 (1대 우선)".to_string()
        } else {
            "에이전트 바이너리 일괄 배포".to_string()
        }
    } else {
        req.reason.trim().to_string()
    };

    let batch_id_opt = if !dispatch_ids.is_empty() {
        state
            .node_ops
            .create_batch(
                &state.audit,
                CreateNodeBatchRequest {
                    batch_id: None,
                    title: reason.clone(),
                    scenario: "agent_update".to_string(),
                    rollout_mode: if canary {
                        "canary".to_string()
                    } else {
                        "parallel".to_string()
                    },
                    actor: admin_actor.to_string(),
                    reason: reason.clone(),
                    target_count: dispatch_ids.len(),
                },
            )
            .ok()
            .map(|b| b.batch_id)
    } else {
        None
    };

    let mut jobs = Vec::new();
    let mut errors = Vec::new();
    for aid in &dispatch_ids {
        let payload = CreateNodeJobPayload {
            action_kind: "agent_self_update".to_string(),
            batch_id: batch_id_opt.clone(),
            reason: reason.clone(),
            repos: Vec::new(),
            packages: Vec::new(),
            allow_erasing: false,
            target_releasever: String::new(),
            config_files: Vec::new(),
            services: Vec::new(),
            service_op: String::new(),
            expires_in_secs: Some(900),
        };
        match create_signed_node_job(state, aid, admin_actor, payload) {
            Ok(job) => jobs.push(job),
            Err(CreateNodeJobError::Http(_, msg)) => {
                errors.push(json!({ "agent_id": aid, "error": msg }));
            }
            Err(CreateNodeJobError::Protected(p)) => {
                errors.push(json!({ "agent_id": aid, "error": format!("protected: {p:?}") }));
            }
            Err(CreateNodeJobError::NotInstalled { action, packages }) => {
                errors.push(json!({ "agent_id": aid, "error": format_not_installed_error(&action, &packages) }));
            }
        }
    }

    state.audit.record(
        admin_actor,
        "node_ops.agent_binary.deploy",
        if canary { "canary" } else { "parallel" },
        if errors.is_empty() { "ok" } else { "partial" },
        &format!(
            "dispatched={} errors={} remaining={}",
            jobs.len(),
            errors.len(),
            remaining_ids.len()
        ),
    );

    send_serde_json(
        stream,
        200,
        &json!({
            "batch_id": batch_id_opt.unwrap_or_default(),
            "mode": if canary { "canary" } else { "parallel" },
            "dispatched": jobs.len(),
            "jobs": jobs,
            "remaining_agent_ids": remaining_ids,
            "errors": errors,
        }),
    );
}

fn csv_escape_cell(raw: &str) -> String {
    if raw.contains(',') || raw.contains('"') || raw.contains('\n') || raw.contains('\r') {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_string()
    }
}

fn build_job_evidence_json(state: &AppState, job: &NodeJobRecord, include_logs: bool) -> Value {
    let agt = state.auth.get_agent(&job.agent_id);
    let logs = if include_logs {
        state.node_ops.get_job_logs(&job.job_id).unwrap_or_default()
    } else {
        Vec::new()
    };
    let duration_secs = match (job.started_at.or(Some(job.created_at)), job.finished_at) {
        (Some(s), Some(f)) if f >= s => Some(f - s),
        _ => None,
    };
    json!({
        "job_id": job.job_id,
        "batch_id": job.batch_id,
        "agent_id": job.agent_id,
        "hostname": agt.as_ref().map(|a| a.hostname.as_str()).unwrap_or(&job.agent_id),
        "os_version": agt.as_ref().map(|a| a.os_version.as_str()).unwrap_or(""),
        "arch": agt.as_ref().map(|a| a.arch.as_str()).unwrap_or(""),
        "action_kind": job.action_kind,
        "status": job.status,
        "actor": job.actor,
        "reason": job.reason,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "finished_at": job.finished_at,
        "duration_secs": duration_secs,
        "tx_id": job.tx_id,
        "bytes_streamed": job.bytes_streamed,
        "plan_sha256": job.plan_sha256,
        "signature_hex": job.signature_hex,
        "spec": job.spec_json,
        "before": job.before_json,
        "after": job.after_json,
        "error_reason": job.error_reason,
        "logs": logs,
    })
}

fn render_evidence_csv(
    jobs: &[Value],
    batch_meta: Option<&Value>,
    chain_valid: bool,
    chain_len: usize,
) -> Vec<u8> {
    let mut out = String::from("\u{FEFF}");
    out.push_str("batch_id,batch_title,job_id,hostname,agent_id,os_version,action_kind,status,actor,reason,created_at,started_at,finished_at,duration_secs,tx_id,bytes_streamed,packages,plan_sha256,error_reason,audit_chain_valid,audit_chain_entries\n");
    let b_id = batch_meta
        .and_then(|b| b.get("batch_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let b_title = batch_meta
        .and_then(|b| b.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("");
    for j in jobs {
        let pkgs = j["spec"]["packages"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(";")
            })
            .unwrap_or_default();
        let cols = [
            j["batch_id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or(b_id)
                .to_string(),
            b_title.to_string(),
            j["job_id"].as_str().unwrap_or("").to_string(),
            j["hostname"].as_str().unwrap_or("").to_string(),
            j["agent_id"].as_str().unwrap_or("").to_string(),
            j["os_version"].as_str().unwrap_or("").to_string(),
            j["action_kind"].as_str().unwrap_or("").to_string(),
            j["status"].as_str().unwrap_or("").to_string(),
            j["actor"].as_str().unwrap_or("").to_string(),
            j["reason"].as_str().unwrap_or("").to_string(),
            j["created_at"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_default(),
            j["started_at"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_default(),
            j["finished_at"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_default(),
            j["duration_secs"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_default(),
            j["tx_id"].as_str().unwrap_or("").to_string(),
            j["bytes_streamed"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_default(),
            pkgs,
            j["plan_sha256"].as_str().unwrap_or("").to_string(),
            j["error_reason"].as_str().unwrap_or("").to_string(),
            if chain_valid { "true" } else { "false" }.to_string(),
            chain_len.to_string(),
        ];
        out.push_str(
            &cols
                .iter()
                .map(|c| csv_escape_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out.into_bytes()
}

fn handle_list_batches(stream: &mut TcpStream, query: &BTreeMap<String, String>, state: &AppState) {
    let limit = query
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let batches = match state.node_ops.list_batches(limit) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 500, &e);
            return;
        }
    };
    let all_jobs = state.node_ops.list_jobs(None).unwrap_or_default();
    let mut by_batch: BTreeMap<String, Vec<&NodeJobRecord>> = BTreeMap::new();
    for j in &all_jobs {
        if !j.batch_id.is_empty() {
            by_batch.entry(j.batch_id.clone()).or_default().push(j);
        }
    }

    let mut out = Vec::with_capacity(batches.len());
    for b in batches {
        let jobs = by_batch.remove(&b.batch_id).unwrap_or_default();
        let total = jobs.len().max(b.target_count);
        let mut completed = 0usize;
        let mut failed = 0usize;
        let mut running = 0usize;
        let mut bytes_streamed = 0u64;
        let mut started_at: Option<u64> = None;
        let mut finished_at: Option<u64> = None;
        let mut all_terminal = !jobs.is_empty();
        for j in &jobs {
            bytes_streamed = bytes_streamed.saturating_add(j.bytes_streamed);
            if let Some(st) = j.started_at {
                started_at = Some(started_at.map_or(st, |cur| cur.min(st)));
            }
            if let Some(ft) = j.finished_at {
                finished_at = Some(finished_at.map_or(ft, |cur| cur.max(ft)));
            }
            match j.status.as_str() {
                "completed" => completed += 1,
                "failed" | "rejected" | "rolled_back" => failed += 1,
                _ => {
                    running += 1;
                    all_terminal = false;
                }
            }
        }
        let status = if running > 0 {
            "running"
        } else if failed > 0 && completed > 0 {
            "partial"
        } else if failed > 0 {
            "failed"
        } else if completed > 0 {
            "completed"
        } else {
            "queued"
        };
        let duration_secs = if all_terminal {
            match (started_at.or(Some(b.created_at)), finished_at) {
                (Some(s), Some(f)) if f >= s => Some(f - s),
                _ => None,
            }
        } else {
            None
        };
        out.push(json!({
            "batch_id": b.batch_id,
            "title": b.title,
            "scenario": b.scenario,
            "rollout_mode": b.rollout_mode,
            "actor": b.actor,
            "reason": b.reason,
            "created_at": b.created_at,
            "started_at": started_at,
            "finished_at": if all_terminal { finished_at } else { None },
            "duration_secs": duration_secs,
            "status": status,
            "total": total,
            "completed": completed,
            "running": running,
            "failed": failed,
            "bytes_streamed": bytes_streamed,
            "job_ids": jobs.iter().map(|j| j.job_id.as_str()).collect::<Vec<_>>(),
        }));
    }
    send_serde_json(stream, 200, &json!({ "batches": out }));
}

fn handle_batch_evidence(
    stream: &mut TcpStream,
    batch_id: &str,
    query: &BTreeMap<String, String>,
    state: &AppState,
) {
    if StorageName::new(batch_id).is_err() {
        send_error(stream, 400, "invalid batch_id");
        return;
    }
    let Some(batch) = state.node_ops.get_batch(batch_id).ok().flatten() else {
        send_error(stream, 404, "batch not found");
        return;
    };
    let jobs = state
        .node_ops
        .list_jobs_by_batch(batch_id)
        .unwrap_or_default();
    let (chain_valid, chain_entries) = state.audit.verify_chain();
    let job_evidences: Vec<Value> = jobs
        .iter()
        .map(|j| build_job_evidence_json(state, j, true))
        .collect();
    let batch_json = serde_json::to_value(&batch).unwrap_or_else(|_| json!({}));

    if query
        .get("format")
        .is_some_and(|f| f.eq_ignore_ascii_case("csv"))
    {
        let csv_bytes = render_evidence_csv(
            &job_evidences,
            Some(&batch_json),
            chain_valid,
            chain_entries,
        );
        let disp = format!("attachment; filename=\"audit-evidence-{batch_id}.csv\"");
        send_response(
            stream,
            200,
            "text/csv; charset=utf-8",
            &csv_bytes,
            Some(&disp),
        );
        return;
    }

    let report = json!({
        "evidence_schema": "rhel-manager-audit-evidence/v1",
        "generated_at": unix_now(),
        "audit_chain_valid": chain_valid,
        "audit_chain_entries": chain_entries,
        "batch": batch_json,
        "jobs": job_evidences,
    });
    let disp = format!("attachment; filename=\"audit-evidence-{batch_id}.json\"");
    let bytes = serde_json::to_vec_pretty(&report).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        200,
        "application/json; charset=utf-8",
        &bytes,
        Some(&disp),
    );
}

fn handle_job_evidence(
    stream: &mut TcpStream,
    job_id: &str,
    query: &BTreeMap<String, String>,
    state: &AppState,
) {
    if StorageName::new(job_id).is_err() {
        send_error(stream, 400, "invalid job_id");
        return;
    }
    let Some(job) = state.node_ops.get_job(job_id).ok().flatten() else {
        send_error(stream, 404, "job not found");
        return;
    };
    let (chain_valid, chain_entries) = state.audit.verify_chain();
    let job_ev = build_job_evidence_json(state, &job, true);
    let batch_opt = if !job.batch_id.is_empty() {
        state
            .node_ops
            .get_batch(&job.batch_id)
            .ok()
            .flatten()
            .and_then(|b| serde_json::to_value(b).ok())
    } else {
        None
    };

    if query
        .get("format")
        .is_some_and(|f| f.eq_ignore_ascii_case("csv"))
    {
        let csv_bytes =
            render_evidence_csv(&[job_ev], batch_opt.as_ref(), chain_valid, chain_entries);
        let disp = format!("attachment; filename=\"audit-evidence-{job_id}.csv\"");
        send_response(
            stream,
            200,
            "text/csv; charset=utf-8",
            &csv_bytes,
            Some(&disp),
        );
        return;
    }

    let report = json!({
        "evidence_schema": "rhel-manager-audit-evidence/v1",
        "generated_at": unix_now(),
        "audit_chain_valid": chain_valid,
        "audit_chain_entries": chain_entries,
        "batch": batch_opt,
        "job": job_ev,
    });
    let disp = format!("attachment; filename=\"audit-evidence-{job_id}.json\"");
    let bytes = serde_json::to_vec_pretty(&report).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        200,
        "application/json; charset=utf-8",
        &bytes,
        Some(&disp),
    );
}

fn handle_retry_failed_batch(
    stream: &mut TcpStream,
    batch_id: &str,
    admin_actor: &str,
    state: &AppState,
) {
    if StorageName::new(batch_id).is_err() {
        send_error(stream, 400, "invalid batch_id");
        return;
    }
    let Some(orig_batch) = state.node_ops.get_batch(batch_id).ok().flatten() else {
        send_error(stream, 404, "batch not found");
        return;
    };
    let jobs = state
        .node_ops
        .list_jobs_by_batch(batch_id)
        .unwrap_or_default();
    let failed_jobs: Vec<&NodeJobRecord> = jobs
        .iter()
        .filter(|j| matches!(j.status.as_str(), "failed" | "rejected" | "rolled_back"))
        .collect();
    if failed_jobs.is_empty() {
        send_error(stream, 400, "no failed jobs to retry in this batch");
        return;
    }

    let retry_batch = match state.node_ops.create_batch(
        &state.audit,
        CreateNodeBatchRequest {
            batch_id: None,
            title: format!("재시도: {} ({}대)", orig_batch.title, failed_jobs.len()),
            scenario: format!("retry:{}", orig_batch.scenario),
            rollout_mode: "parallel".to_string(),
            actor: admin_actor.to_string(),
            reason: format!("retry failed targets from {batch_id}"),
            target_count: failed_jobs.len(),
        },
    ) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 500, &e);
            return;
        }
    };

    let mut retried = Vec::new();
    let mut errors = Vec::new();
    for fj in failed_jobs {
        let repos: Vec<String> = fj.spec_json["repos"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let packages: Vec<String> = fj.spec_json["packages"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let req = CreateNodeJobPayload {
            action_kind: fj.action_kind.clone(),
            batch_id: Some(retry_batch.batch_id.clone()),
            reason: format!("retry {batch_id}/{}: {}", fj.job_id, fj.reason),
            repos,
            packages,
            allow_erasing: fj.spec_json["allow_erasing"].as_bool().unwrap_or(false),
            target_releasever: fj.spec_json["target_releasever"]
                .as_str()
                .unwrap_or("")
                .to_string(),
            config_files: Vec::new(),
            services: Vec::new(),
            service_op: String::new(),
            expires_in_secs: Some(3600),
        };
        match create_signed_node_job(state, &fj.agent_id, admin_actor, req) {
            Ok(nj) => retried.push(nj),
            Err(CreateNodeJobError::Http(_, m)) => {
                errors.push(json!({ "agent_id": fj.agent_id, "error": m }));
            }
            Err(CreateNodeJobError::Protected(p)) => {
                errors
                    .push(json!({ "agent_id": fj.agent_id, "error": format!("protected: {p:?}") }));
            }
            Err(CreateNodeJobError::NotInstalled { action, packages }) => {
                errors.push(json!({ "agent_id": fj.agent_id, "error": format_not_installed_error(&action, &packages) }));
            }
        }
    }
    send_serde_json(
        stream,
        201,
        &json!({
            "source_batch_id": batch_id,
            "batch_id": retry_batch.batch_id,
            "retried": retried.len(),
            "jobs": retried,
            "errors": errors,
        }),
    );
}

pub(super) type MirrorPkgMap = std::collections::HashMap<String, (String, String)>;
pub(super) type AgentMirrorUpgradeMap = std::collections::HashMap<String, (bool, MirrorPkgMap)>;

/// For every active enrolled agent, checks its pinned (or default EUS) local mirror repos
/// and returns `agent_id -> (checked_any_repo, pkg_name -> (best_mirror_evr, repo_id))`
/// containing ONLY packages where the mirror repo has a strictly newer EVR than installed.
pub(super) fn build_agent_mirror_upgrade_map(state: &AppState) -> AgentMirrorUpgradeMap {
    let agents = state.auth.list_agents();
    let pinned_map = state.node_ops.list_all_pinned_repos();
    let external_sources = configured_external_sources(state);
    let mut repo_cache: std::collections::HashMap<
        String,
        Option<crate::stream_delivery::MirrorRepoIndex>,
    > = std::collections::HashMap::new();
    let mut out = std::collections::HashMap::new();

    for agt in agents {
        if agt.revoked {
            continue;
        }
        let Some(installed) = extract_installed_packages_from_snapshot(state, &agt.agent_id) else {
            continue;
        };
        let check_repos: Vec<String> = match pinned_map.get(&agt.agent_id) {
            Some(p) if !p.is_empty() => p.clone(),
            _ => default_eus_repos_for_agent(&agt.os_version, &agt.arch, false),
        };
        for rid in &check_repos {
            repo_cache.entry(rid.clone()).or_insert_with(|| {
                state
                    .stream_gateway
                    .load_repo_index_with_sources(rid, &external_sources)
                    .ok()
            });
        }
        let checked_repos: Vec<&String> = check_repos
            .iter()
            .filter(|rid| repo_cache.get(*rid).and_then(Option::as_ref).is_some())
            .collect();
        let checked_any = !checked_repos.is_empty();
        let mut pkg_map = std::collections::HashMap::new();
        if checked_any {
            for inst in &installed {
                if inst.name == "gpg-pubkey" {
                    continue;
                }
                let mut best: Option<(&str, &crate::stream_delivery::MirrorPkg)> = None;
                for rid in &checked_repos {
                    let Some(idx) = repo_cache.get(*rid).and_then(Option::as_ref) else {
                        continue;
                    };
                    if let Some(ids) = idx.by_name.get(&inst.name) {
                        for &i in ids {
                            let cand = &idx.packages[i];
                            let arch_ok = if inst.arch.is_empty() {
                                cand.arch == agt.arch || cand.arch == "noarch"
                            } else {
                                cand.arch == inst.arch || cand.arch == "noarch"
                            };
                            if !arch_ok {
                                continue;
                            }
                            if best.is_none_or(|(_, b)| {
                                compare_evr(
                                    &cand.epoch,
                                    &cand.version,
                                    &cand.release,
                                    &b.epoch,
                                    &b.version,
                                    &b.release,
                                ) == std::cmp::Ordering::Greater
                            }) {
                                best = Some((rid.as_str(), cand));
                            }
                        }
                    }
                }
                if let Some((repo_id, cand)) = best {
                    if compare_evr(
                        &cand.epoch,
                        &cand.version,
                        &cand.release,
                        &inst.epoch,
                        &inst.version,
                        &inst.release,
                    ) == std::cmp::Ordering::Greater
                    {
                        let evr = if cand.epoch.is_empty() || cand.epoch == "0" {
                            format!("{}-{}", cand.version, cand.release)
                        } else {
                            format!("{}:{}-{}", cand.epoch, cand.version, cand.release)
                        };
                        pkg_map.insert(inst.name.clone(), (evr, repo_id.to_string()));
                    }
                }
            }
        }
        out.insert(agt.agent_id, (checked_any, pkg_map));
    }
    out
}

fn handle_fleet_updates(stream: &mut TcpStream, state: &AppState) {
    let agents = state.auth.list_agents();
    let pinned_map = state.node_ops.list_all_pinned_repos();
    let external_sources = configured_external_sources(state);
    let mut repo_cache: std::collections::HashMap<
        String,
        Option<crate::stream_delivery::MirrorRepoIndex>,
    > = std::collections::HashMap::new();

    let mut hosts_out = Vec::new();
    let mut total_updatable_packages = 0usize;
    let mut total_security_updatable = 0usize;
    let mut hosts_with_updates = 0usize;

    for agt in agents {
        if agt.revoked {
            continue;
        }
        let Some(installed) = extract_installed_packages_from_snapshot(state, &agt.agent_id) else {
            continue;
        };
        let vuln_map = summarize_agent_installed_vulns(state, &agt.agent_id)
            .map(|(_, _, _, m)| m)
            .unwrap_or_default();
        let check_repos: Vec<String> = match pinned_map.get(&agt.agent_id) {
            Some(p) if !p.is_empty() => p.clone(),
            _ => default_eus_repos_for_agent(&agt.os_version, &agt.arch, false),
        };
        for rid in &check_repos {
            repo_cache.entry(rid.clone()).or_insert_with(|| {
                state
                    .stream_gateway
                    .load_repo_index_with_sources(rid, &external_sources)
                    .ok()
            });
        }
        let mut updatable_list = Vec::new();
        let mut sec_cnt = 0usize;
        let mut checked_repos = Vec::new();
        for rid in &check_repos {
            if repo_cache.get(rid).and_then(Option::as_ref).is_some() {
                checked_repos.push(rid.clone());
            }
        }
        for inst in &installed {
            if inst.name == "gpg-pubkey" {
                continue;
            }
            let mut best: Option<(&str, &crate::stream_delivery::MirrorPkg)> = None;
            for rid in &checked_repos {
                let Some(idx) = repo_cache.get(rid).and_then(Option::as_ref) else {
                    continue;
                };
                if let Some(ids) = idx.by_name.get(&inst.name) {
                    for &i in ids {
                        let cand = &idx.packages[i];
                        let arch_ok = if inst.arch.is_empty() {
                            cand.arch == agt.arch || cand.arch == "noarch"
                        } else {
                            cand.arch == inst.arch || cand.arch == "noarch"
                        };
                        if !arch_ok {
                            continue;
                        }
                        if best.is_none_or(|(_, b)| {
                            compare_evr(
                                &cand.epoch,
                                &cand.version,
                                &cand.release,
                                &b.epoch,
                                &b.version,
                                &b.release,
                            ) == std::cmp::Ordering::Greater
                        }) {
                            best = Some((rid.as_str(), cand));
                        }
                    }
                }
            }
            if let Some((repo_id, cand)) = best {
                if compare_evr(
                    &cand.epoch,
                    &cand.version,
                    &cand.release,
                    &inst.epoch,
                    &inst.version,
                    &inst.release,
                ) == std::cmp::Ordering::Greater
                {
                    let v = vuln_map.get(&inst.name);
                    let cve_cnt = v.map(|x| x.cve_ids.len()).unwrap_or(0);
                    let has_kev = v.is_some_and(|x| x.has_kev);
                    if cve_cnt > 0 {
                        sec_cnt += 1;
                    }
                    updatable_list.push(json!({
                        "name": inst.name,
                        "installed_evr": format!("{}:{}-{}", inst.epoch, inst.version, inst.release),
                        "available_evr": cand.evr(),
                        "repo": repo_id,
                        "cve_count": cve_cnt,
                        "has_kev": has_kev,
                    }));
                }
            }
        }
        updatable_list.sort_by(|a, b| {
            b["has_kev"]
                .as_bool()
                .cmp(&a["has_kev"].as_bool())
                .then_with(|| b["cve_count"].as_u64().cmp(&a["cve_count"].as_u64()))
                .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
        });
        if !updatable_list.is_empty() {
            hosts_with_updates += 1;
            total_updatable_packages += updatable_list.len();
            total_security_updatable += sec_cnt;
        }
        hosts_out.push(json!({
            "agent_id": agt.agent_id,
            "hostname": agt.hostname,
            "os_version": agt.os_version,
            "arch": agt.arch,
            "checked_repos": checked_repos,
            "updatable_count": updatable_list.len(),
            "security_updatable_count": sec_cnt,
            "bugfix_updatable_count": updatable_list.len().saturating_sub(sec_cnt),
            "packages": updatable_list,
        }));
    }

    send_serde_json(
        stream,
        200,
        &json!({
            "hosts_total": hosts_out.len(),
            "hosts_with_updates": hosts_with_updates,
            "total_updatable_packages": total_updatable_packages,
            "total_security_updatable": total_security_updatable,
            "hosts": hosts_out,
        }),
    );
}
