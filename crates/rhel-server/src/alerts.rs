//! Operational alerting webhooks (Slack / Teams / generic JSON webhook) for
//! patch job failures, CISA KEV detections, and offline host events.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertWebhookConfig {
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default = "default_true")]
    pub on_job_failure: bool,
    #[serde(default = "default_true")]
    pub on_kev_detected: bool,
    #[serde(default)]
    pub on_agent_offline: bool,
}

fn default_true() -> bool {
    true
}

impl Default for AlertWebhookConfig {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            on_job_failure: true,
            on_kev_detected: true,
            on_agent_offline: false,
        }
    }
}

pub fn config_path(state_dir: &Path) -> PathBuf {
    state_dir.join("alerts.json")
}

pub fn load_config(state_dir: &Path) -> AlertWebhookConfig {
    let p = config_path(state_dir);
    fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn validate_webhook_url(url: &str) -> Result<(), String> {
    let u = url.trim();
    if u.is_empty() {
        return Ok(());
    }
    if !(u.starts_with("https://") || u.starts_with("http://")) {
        return Err("webhook_url must start with http:// or https://".to_string());
    }
    if u.len() > 2048 || u.chars().any(char::is_whitespace) {
        return Err("webhook_url is invalid or too long".to_string());
    }
    Ok(())
}

pub fn save_config(state_dir: &Path, cfg: &AlertWebhookConfig) -> Result<(), String> {
    validate_webhook_url(&cfg.webhook_url)?;
    fs::create_dir_all(state_dir).map_err(|e| format!("create state dir: {e}"))?;
    let p = config_path(state_dir);
    let tmp = p.with_extension("json.tmp");
    let raw = serde_json::to_string_pretty(cfg).map_err(|e| format!("serialize alerts: {e}"))?;
    fs::write(&tmp, raw).map_err(|e| format!("write alerts tmp: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &p).map_err(|e| format!("commit alerts config: {e}"))?;
    Ok(())
}

pub fn send_webhook_sync(
    cfg: &AlertWebhookConfig,
    event: &str,
    title: &str,
    details: &Value,
) -> Result<u16, String> {
    let url = cfg.webhook_url.trim();
    if url.is_empty() {
        return Err("webhook_url is not configured".to_string());
    }
    validate_webhook_url(url)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent("EL-Manager-Alert/1.0")
        .build()
        .map_err(|e| format!("build http client: {e}"))?;
    let payload = json!({
        "text": format!("[EL-Manager][{event}] {title}"),
        "source": "el-manager",
        "event": event,
        "title": title,
        "details": details,
        "timestamp": jiff::Timestamp::now().to_string(),
    });
    let body = serde_json::to_vec(&payload).map_err(|e| format!("encode alert payload: {e}"))?;
    let resp = client
        .post(url)
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .map_err(|e| format!("webhook send failed: {e}"))?;
    let code = resp.status().as_u16();
    if resp.status().is_success() {
        Ok(code)
    } else {
        Err(format!("webhook returned HTTP {code}"))
    }
}

pub fn emit_alert_async(state_dir: PathBuf, event: String, title: String, details: Value) {
    let cfg = load_config(&state_dir);
    if cfg.webhook_url.trim().is_empty() {
        return;
    }
    let enabled = match event.as_str() {
        "job_failed" => cfg.on_job_failure,
        "kev_detected" => cfg.on_kev_detected,
        "agent_offline" => cfg.on_agent_offline,
        _ => true,
    };
    if !enabled {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("el-alert-webhook".into())
        .spawn(move || {
            if let Err(e) = send_webhook_sync(&cfg, &event, &title, &details) {
                eprintln!("[alerts] webhook dispatch ({event}) failed: {e}");
            }
        });
}
