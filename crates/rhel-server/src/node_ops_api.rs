//! HTTP handlers and signed action plan builder for `/api/v1/node-ops/*` endpoints.

use std::net::TcpStream;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rhel_control::node_ops::{
    is_valid_action_kind, NewNodeJobLog, NodeJobRecord, NodeJobStatusUpdate,
};
use rhel_core::model::{AgentRecord, InstalledPackage};
use rhel_core::rpmver::parse_nevra;
use rhel_core::sha256::sha256_hex;
use rhel_core::storage_path::StorageName;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::stream_delivery::{
    resolve_os_minor_upgrade, resolve_package_action, ActionPlan, ConfigFilePlan,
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

pub(super) fn handle_node_ops_route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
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
                    "signing_pubkey_hex": state.node_ops_signer.pubkey_hex(),
                }),
            );
        }
        ("GET", ["cache", "stats"]) => {
            send_serde_json(stream, 200, &state.stream_gateway.cache_stats());
        }
        ("GET", ["jobs"]) => match state.node_ops.list_jobs(None) {
            Ok(jobs) => send_serde_json(stream, 200, &jobs),
            Err(e) => send_error(stream, 500, &e),
        },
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
        ("POST", ["agents", agent_id, "jobs"]) => {
            handle_create_node_job(stream, agent_id, body, admin_actor, state);
        }
        ("GET", ["agents", agent_id, "next"]) => {
            let Some(agent) = authorize_agent(stream, agent_id, scan_agent) else {
                return;
            };
            match state.node_ops.claim_next_job(&agent.agent_id) {
                Ok(None) => send_serde_json(stream, 200, &json!({ "job": Value::Null })),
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
                Ok(job) => send_serde_json(stream, 200, &json!({ "ok": true, "job": job })),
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
        Err(CreateNodeJobError::Http(code, msg)) => send_error(stream, code, &msg),
    }
}

pub(super) enum CreateNodeJobError {
    Protected(Vec<String>),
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

    let installed_snapshot = extract_installed_packages_from_snapshot(state, agent_id);
    let installed_slice = installed_snapshot.as_deref().unwrap_or(&[]);

    let now = unix_now();
    let ttl = req.expires_in_secs.unwrap_or(3600).clamp(60, 86_400);

    let mut resolved_blobs = Vec::new();
    let mut resolved_repodata = None;
    let mut resolved_nevras = Vec::new();
    let mut resolved_configs = Vec::new();
    let mut resolved_services = Vec::new();

    match req.action_kind.as_str() {
        "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall" => {
            match resolve_package_action(
                &state.stream_gateway,
                &req.repos,
                &req.packages,
                &req.action_kind,
                &agent.arch,
                installed_slice,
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
            match resolve_os_minor_upgrade(
                &state.stream_gateway,
                &req.repos,
                &agent.arch,
                installed_slice,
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
    };

    let envelope = state
        .node_ops_signer
        .sign_plan(&plan)
        .map_err(|e| CreateNodeJobError::Http(500, e))?;
    let signed_envelope_json = serde_json::to_string(&envelope)
        .map_err(|e| CreateNodeJobError::Http(500, format!("serialize signed envelope: {e}")))?;

    let total_blob_bytes: u64 = resolved_blobs.iter().map(|b| b.size).sum();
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
    });

    state
        .node_ops
        .create_job(
            &state.audit,
            rhel_control::node_ops::CreateNodeJobRequest {
                job_id: Some(job_id),
                agent_id: agent.agent_id,
                action_kind: req.action_kind,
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
        .map_err(|e| CreateNodeJobError::Http(500, e))
}
