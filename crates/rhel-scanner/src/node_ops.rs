//! Agent-side Ed25519 plan verification, replay protection, streaming TAR/Range download,
//! local SHA-256 CAS, DNF/config/OS-minor execution engine, and automatic rollback.

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rhel_core::rpmver::parse_nevra;
use rhel_core::sha256::sha256_hex;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::agent::{unix_now, AgentConfig};
use crate::spool::ensure_private_dir;

const LARGE_BLOB_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
const STREAM_BUF_BYTES: usize = 128 * 1024;
const MAX_REPLAY_JOURNAL_ENTRIES: usize = 4096;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobRef {
    pub sha256: String,
    pub size: u64,
    pub filename: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigFilePlan {
    pub path: String,
    pub content_b64: String,
    pub content_sha256: String,
    pub mode: u32,
    pub validator: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoMetadataPlan {
    pub repomd_xml_b64: String,
    pub primary_xml_gz_b64: String,
    pub repomd_sha256: String,
    pub primary_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBinaryUpdatePlan {
    pub version: String,
    pub arch: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub download_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionPlan {
    pub schema_version: u32,
    pub plan_id: String,
    pub job_id: String,
    pub agent_id: String,
    pub action_kind: String,
    pub issued_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub allow_erasing: bool,
    #[serde(default)]
    pub target_releasever: String,
    #[serde(default)]
    pub blobs: Vec<BlobRef>,
    #[serde(default)]
    pub repodata: Option<RepoMetadataPlan>,
    #[serde(default)]
    pub config_files: Vec<ConfigFilePlan>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub service_op: String,
    #[serde(default)]
    pub gpg_keys_pem: Vec<String>,
    #[serde(default)]
    pub agent_update: Option<AgentBinaryUpdatePlan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    Idle,
    JobExecuted,
    RestartSelf { target_bin: PathBuf },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegatedSigningKey {
    pub key_id: String,
    pub pubkey_hex: String,
    #[serde(default)]
    pub label: String,
    pub not_before: u64,
    pub not_after: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustPolicyDoc {
    pub schema_version: u32,
    pub generation: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub active_key_id: String,
    #[serde(default)]
    pub delegated_keys: Vec<DelegatedSigningKey>,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTrustPolicy {
    pub policy_json: String,
    pub policy_sha256: String,
    pub root_pubkey_hex: String,
    pub root_signature_hex: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TrustPolicyCheckpoint {
    generation: u64,
    #[serde(default)]
    revoked_key_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedActionEnvelope {
    pub schema_version: u32,
    pub job_id: String,
    pub plan_id: String,
    pub plan_sha256: String,
    pub signature_hex: String,
    pub pubkey_hex: String,
    #[serde(default)]
    pub signing_key_id: String,
    #[serde(default)]
    pub trust_policy: Option<SignedTrustPolicy>,
    pub plan_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogLine {
    phase: String,
    seq: u64,
    ts: u64,
    stream: String,
    message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ExecutedPlansJournal {
    plan_ids: Vec<String>,
}

struct LogCollector {
    seq: u64,
    lines: Vec<LogLine>,
}

impl LogCollector {
    fn new() -> Self {
        Self {
            seq: 0,
            lines: Vec::new(),
        }
    }

    fn push(&mut self, phase: &str, stream: &str, message: impl Into<String>) {
        self.seq += 1;
        self.lines.push(LogLine {
            phase: phase.to_string(),
            seq: self.seq,
            ts: unix_now(),
            stream: stream.to_string(),
            message: message.into(),
        });
    }

    fn push_output(&mut self, phase: &str, stream: &str, text: &str) {
        for line in text.lines() {
            let t = line.trim_end();
            if !t.is_empty() {
                self.push(phase, stream, t);
            }
        }
    }

    fn drain(&mut self) -> Vec<LogLine> {
        std::mem::take(&mut self.lines)
    }
}

pub fn make_streaming_http_agent() -> ureq::Agent {
    let cfg = ureq::config::Config::builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .timeout_global(None)
        .timeout_recv_body(None)
        .http_status_as_error(false)
        .build();
    ureq::Agent::new_with_config(cfg)
}

pub fn fetch_signing_pubkey(http: &ureq::Agent, server_url: &str) -> Result<String> {
    let url = format!(
        "{}/api/v1/node-ops/pubkey",
        server_url.trim_end_matches('/')
    );
    let mut resp = http
        .get(&url)
        .call()
        .context("GET /api/v1/node-ops/pubkey")?;
    let status = resp.status().as_u16();
    let bytes = resp.body_mut().read_to_vec()?;
    if !(200..300).contains(&status) {
        bail!(
            "fetch node-ops pubkey failed HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let val: Value = serde_json::from_slice(&bytes)?;
    let key = val["signing_pubkey_hex"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    validate_pubkey_hex(&key)?;
    Ok(key)
}

fn validate_pubkey_hex(hex_str: &str) -> Result<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        bail!("signing_pubkey_hex must be 64 hex chars");
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut out).map_err(|_| anyhow!("invalid signing_pubkey_hex"))?;
    Ok(out)
}

fn validate_sha256_hex(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 digest: {raw}");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_safe_filename(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 240
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || matches!(trimmed, "." | "..")
    {
        bail!("unsafe blob filename: {raw}");
    }
    Ok(trimmed.to_string())
}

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

pub fn validate_config_path(raw: &str) -> Result<String> {
    if raw.is_empty()
        || raw.len() > 512
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.contains("//")
        || raw.ends_with('/')
        || !raw.starts_with("/etc/")
    {
        bail!("config path not allowed: {raw}");
    }
    let parts: Vec<&str> = raw[1..].split('/').collect();
    if parts.len() < 3 || parts[0] != "etc" {
        bail!("config path must target a file under an allowed /etc subdirectory: {raw}");
    }
    for part in &parts {
        if part.is_empty()
            || matches!(*part, "." | "..")
            || part.starts_with('.')
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            bail!("unsafe component in config path: {raw}");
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
        bail!("config path outside allowlist: {raw}");
    }
    Ok(raw.to_string())
}

fn load_replay_journal(path: &Path) -> ExecutedPlansJournal {
    fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn record_replay_journal(path: &Path, plan_id: &str) -> Result<()> {
    let mut journal = load_replay_journal(path);
    if !journal.plan_ids.iter().any(|p| p == plan_id) {
        journal.plan_ids.push(plan_id.to_string());
        if journal.plan_ids.len() > MAX_REPLAY_JOURNAL_ENTRIES {
            let drain = journal.plan_ids.len() - MAX_REPLAY_JOURNAL_ENTRIES;
            journal.plan_ids.drain(0..drain);
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(&serde_json::to_vec_pretty(&journal)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow!("persist replay journal {}: {}", path.display(), e.error))?;
    Ok(())
}

fn load_trust_checkpoint(path: &Path) -> TrustPolicyCheckpoint {
    fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<TrustPolicyCheckpoint>(&b).ok())
        .unwrap_or_default()
}

fn save_trust_checkpoint(path: &Path, cp: &TrustPolicyCheckpoint) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("trust checkpoint has no parent"))?;
    ensure_private_dir(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(&serde_json::to_vec_pretty(cp)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow!("persist trust checkpoint {}: {}", path.display(), e.error))?;
    Ok(())
}

/// Verifies Root -> Delegated Signing Key trust chain (monotonic generation + revocation),
/// Ed25519 signature, plan SHA-256, target `agent_id`, expiration, replay journal,
/// and action-specific safety guards.
pub fn verify_envelope_and_plan(
    envelope: &SignedActionEnvelope,
    cfg: &AgentConfig,
    now_unix: u64,
    replay_journal_path: &Path,
) -> Result<ActionPlan> {
    let pubkey_bytes = if !cfg.root_pubkey_hex.trim().is_empty() {
        let root_pk_bytes = validate_pubkey_hex(&cfg.root_pubkey_hex)?;
        let tp = envelope
            .trust_policy
            .as_ref()
            .ok_or_else(|| anyhow!("missing_trust_policy_for_pinned_root"))?;
        if !tp
            .root_pubkey_hex
            .trim()
            .eq_ignore_ascii_case(cfg.root_pubkey_hex.trim())
        {
            bail!("root_pubkey_mismatch");
        }
        if !sha256_hex(tp.policy_json.as_bytes()).eq_ignore_ascii_case(tp.policy_sha256.trim()) {
            bail!("trust_policy_sha256_mismatch");
        }
        let root_sig_hex = tp.root_signature_hex.trim();
        if root_sig_hex.len() != 128 {
            bail!("malformed_root_signature");
        }
        let mut root_sig_bytes = [0u8; 64];
        hex::decode_to_slice(root_sig_hex, &mut root_sig_bytes)
            .map_err(|_| anyhow!("malformed_root_signature"))?;
        if UnparsedPublicKey::new(&ED25519, &root_pk_bytes)
            .verify(tp.policy_json.as_bytes(), &root_sig_bytes)
            .is_err()
        {
            bail!("invalid_root_ed25519_signature");
        }

        let policy: TrustPolicyDoc = serde_json::from_str(&tp.policy_json)
            .map_err(|e| anyhow!("invalid_trust_policy_json: {e}"))?;
        if policy.schema_version != 1 {
            bail!("unsupported_trust_policy_schema");
        }
        if policy.issued_at > policy.expires_at || now_unix >= policy.expires_at {
            bail!("trust_policy_expired");
        }

        let cp_path = cfg.state_dir.join("trust-policy.checkpoint.json");
        let cp = load_trust_checkpoint(&cp_path);
        if policy.generation < cp.generation {
            bail!("trust_policy_rollback");
        }
        for prev_rev in &cp.revoked_key_ids {
            if !policy.revoked_key_ids.iter().any(|r| r == prev_rev) {
                bail!("trust_revocation_rollback");
            }
        }

        let key_id = envelope.signing_key_id.trim();
        if key_id.is_empty() {
            bail!("missing_signing_key_id");
        }
        if policy.revoked_key_ids.iter().any(|r| r == key_id) {
            bail!("signing_key_revoked");
        }
        let delegated = policy
            .delegated_keys
            .iter()
            .find(|k| k.key_id == key_id)
            .ok_or_else(|| anyhow!("unknown_signing_key"))?;
        if delegated.revoked {
            bail!("signing_key_revoked");
        }
        if now_unix < delegated.not_before || now_unix >= delegated.not_after {
            bail!("signing_key_expired");
        }
        if !envelope.pubkey_hex.trim().is_empty()
            && !envelope
                .pubkey_hex
                .trim()
                .eq_ignore_ascii_case(delegated.pubkey_hex.trim())
        {
            bail!("signing_pubkey_mismatch");
        }

        if policy.generation > cp.generation
            || policy.revoked_key_ids.len() > cp.revoked_key_ids.len()
        {
            let _ = save_trust_checkpoint(
                &cp_path,
                &TrustPolicyCheckpoint {
                    generation: policy.generation,
                    revoked_key_ids: policy.revoked_key_ids.clone(),
                },
            );
        }
        validate_pubkey_hex(&delegated.pubkey_hex)?
    } else {
        if cfg.signing_pubkey_hex.trim().is_empty() {
            bail!("missing_pinned_signing_pubkey");
        }
        let pk = validate_pubkey_hex(&cfg.signing_pubkey_hex)?;
        if !envelope.pubkey_hex.trim().is_empty()
            && !envelope
                .pubkey_hex
                .trim()
                .eq_ignore_ascii_case(cfg.signing_pubkey_hex.trim())
        {
            bail!("signing_pubkey_mismatch");
        }
        pk
    };

    let computed_sha = sha256_hex(envelope.plan_json.as_bytes());
    if !computed_sha.eq_ignore_ascii_case(envelope.plan_sha256.trim()) {
        bail!("plan_sha256_mismatch");
    }

    let sig_hex = envelope.signature_hex.trim();
    if sig_hex.len() != 128 {
        bail!("malformed_signature");
    }
    let mut sig_bytes = [0u8; 64];
    hex::decode_to_slice(sig_hex, &mut sig_bytes).map_err(|_| anyhow!("malformed_signature"))?;

    let verifier = UnparsedPublicKey::new(&ED25519, &pubkey_bytes);
    if verifier
        .verify(envelope.plan_json.as_bytes(), &sig_bytes)
        .is_err()
    {
        bail!("invalid_ed25519_signature");
    }

    let plan: ActionPlan =
        serde_json::from_str(&envelope.plan_json).map_err(|e| anyhow!("invalid_plan_json: {e}"))?;
    if plan.schema_version != 1 {
        bail!("unsupported_plan_schema_version: {}", plan.schema_version);
    }
    if plan.job_id != envelope.job_id || plan.plan_id != envelope.plan_id {
        bail!("envelope_plan_id_mismatch");
    }
    if plan.agent_id != cfg.agent_id {
        bail!("agent_id_mismatch");
    }
    if plan.issued_at > plan.expires_at || now_unix >= plan.expires_at {
        bail!("plan_expired");
    }

    let journal = load_replay_journal(replay_journal_path);
    if journal.plan_ids.iter().any(|p| p == &plan.plan_id) {
        bail!("replay_detected: plan_id {} already executed", plan.plan_id);
    }

    if plan.action_kind == "pkg_remove" {
        for pkg in &plan.packages {
            if is_protected_package(pkg) {
                bail!("protected_package_blocked: {pkg}");
            }
        }
    }
    if plan.action_kind == "config_apply" {
        for cf in &plan.config_files {
            validate_config_path(&cf.path)?;
            if cf.mode > 0o777 || (cf.mode & 0o002) != 0 {
                bail!("disallowed config file mode {:o}", cf.mode);
            }
            let decoded = BASE64
                .decode(cf.content_b64.as_bytes())
                .map_err(|e| anyhow!("invalid config content_b64: {e}"))?;
            if !sha256_hex(&decoded).eq_ignore_ascii_case(&cf.content_sha256) {
                bail!("config_content_sha256_mismatch for {}", cf.path);
            }
        }
    }
    if plan.action_kind == "agent_self_update" {
        let au = plan
            .agent_update
            .as_ref()
            .ok_or_else(|| anyhow!("missing_agent_update_spec"))?;
        if au.sha256.len() != 64 || !au.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid_agent_update_sha256");
        }
        if au.size == 0 || au.size > 128 * 1024 * 1024 {
            bail!("invalid_agent_update_size: {}", au.size);
        }
        if !au.download_path.starts_with("/downloads/")
            || au.download_path.contains("..")
            || au.download_path.contains('\0')
        {
            bail!(
                "disallowed_agent_update_download_path: {}",
                au.download_path
            );
        }
        let expected_arch = env::consts::ARCH;
        if !au.arch.eq_ignore_ascii_case(expected_arch) {
            bail!(
                "agent_update_arch_mismatch: plan={} host={}",
                au.arch,
                expected_arch
            );
        }
    }
    if plan.action_kind == "force_refresh" {
        let mode = plan.service_op.trim();
        if !matches!(mode, "" | "fast" | "full" | "deep") {
            bail!("unsupported_force_refresh_mode: {mode}");
        }
    }

    Ok(plan)
}

#[derive(Default)]
struct StreamOutcome {
    bytes_streamed: u64,
    cache_hits: u64,
    cache_misses: u64,
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn stage_blobs_and_repodata(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    plan: &ActionPlan,
    stage_repo_dir: &Path,
    logs: &mut LogCollector,
) -> Result<StreamOutcome> {
    let cas_sha_root = cfg.state_dir.join("cas").join("sha256");
    let cas_tmp_dir = cfg.state_dir.join("cas").join("tmp");
    ensure_private_dir(&cas_sha_root)?;
    ensure_private_dir(&cas_tmp_dir)?;

    let packages_dir = stage_repo_dir.join("Packages");
    let repodata_dir = stage_repo_dir.join("repodata");
    fs::create_dir_all(&packages_dir)?;
    fs::create_dir_all(&repodata_dir)?;

    let mut outcome = StreamOutcome::default();
    let mut small_missing: Vec<BlobRef> = Vec::new();
    let mut large_missing: Vec<BlobRef> = Vec::new();

    for blob in &plan.blobs {
        let sha = validate_sha256_hex(&blob.sha256)?;
        let fname = validate_safe_filename(&blob.filename)?;
        let cas_bucket = cas_sha_root.join(&sha[..2]);
        fs::create_dir_all(&cas_bucket)?;
        let cas_path = cas_bucket.join(format!("{sha}.rpm"));

        let cached_ok = match fs::symlink_metadata(&cas_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                meta.len() == blob.size && sha256_file(&cas_path).is_ok_and(|s| s == sha)
            }
            Ok(_) => {
                let _ = fs::remove_file(&cas_path);
                false
            }
            Err(_) => false,
        };

        if cached_ok {
            continue;
        }
        let normalized = BlobRef {
            sha256: sha,
            size: blob.size,
            filename: fname,
        };
        if normalized.size < LARGE_BLOB_THRESHOLD_BYTES {
            small_missing.push(normalized);
        } else {
            large_missing.push(normalized);
        }
    }

    if !small_missing.is_empty() {
        stream_batch_into_cas(
            http,
            cfg,
            &small_missing,
            &cas_sha_root,
            &cas_tmp_dir,
            &mut outcome,
            logs,
        )?;
    }
    for blob in &large_missing {
        download_large_blob_with_resume(
            http,
            cfg,
            blob,
            &cas_sha_root,
            &cas_tmp_dir,
            &mut outcome,
            logs,
        )?;
    }

    // Hardlink (or copy) verified CAS blobs into stage Packages/
    for blob in &plan.blobs {
        let sha = validate_sha256_hex(&blob.sha256)?;
        let fname = validate_safe_filename(&blob.filename)?;
        let cas_path = cas_sha_root.join(&sha[..2]).join(format!("{sha}.rpm"));
        let dest = packages_dir.join(&fname);
        if dest.exists() {
            let _ = fs::remove_file(&dest);
        }
        if fs::hard_link(&cas_path, &dest).is_err() {
            fs::copy(&cas_path, &dest)?;
        }
    }

    if let Some(ref rd) = plan.repodata {
        let repomd_bytes = BASE64
            .decode(rd.repomd_xml_b64.as_bytes())
            .context("decode repomd_xml_b64")?;
        if !sha256_hex(&repomd_bytes).eq_ignore_ascii_case(&rd.repomd_sha256) {
            bail!("repomd_sha256_mismatch");
        }
        let primary_bytes = BASE64
            .decode(rd.primary_xml_gz_b64.as_bytes())
            .context("decode primary_xml_gz_b64")?;
        if !sha256_hex(&primary_bytes).eq_ignore_ascii_case(&rd.primary_sha256) {
            bail!("primary_sha256_mismatch");
        }
        fs::write(repodata_dir.join("repomd.xml"), repomd_bytes)?;
        fs::write(repodata_dir.join("primary.xml.gz"), primary_bytes)?;
    }

    Ok(outcome)
}

fn stream_batch_into_cas(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    blobs: &[BlobRef],
    cas_sha_root: &Path,
    cas_tmp_dir: &Path,
    outcome: &mut StreamOutcome,
    logs: &mut LogCollector,
) -> Result<()> {
    let url = format!(
        "{}/api/v1/stream/batch",
        cfg.server_url.trim_end_matches('/')
    );
    let req_body = serde_json::to_vec(&json!({
        "blobs": blobs.iter().map(|b| json!({"sha256": b.sha256, "filename": b.filename})).collect::<Vec<_>>()
    }))?;
    logs.push(
        "stream",
        "event",
        format!(
            "streaming batch of {} RPM blob(s) via /api/v1/stream/batch",
            blobs.len()
        ),
    );

    let mut resp = http
        .post(&url)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("Authorization", &format!("Bearer {}", cfg.agent_token))
        .send(&req_body)
        .context("POST /api/v1/stream/batch")?;
    let status = resp.status().as_u16();
    if status != 200 {
        let err_bytes = resp.body_mut().read_to_vec().unwrap_or_default();
        bail!(
            "stream batch HTTP {status}: {}",
            String::from_utf8_lossy(&err_bytes)
        );
    }

    if let Some(h) = resp
        .headers()
        .get("x-cache-hits")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
    {
        outcome.cache_hits += h;
    }
    if let Some(m) = resp
        .headers()
        .get("x-cache-misses")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
    {
        outcome.cache_misses += m;
    }

    let expected_by_name: HashMap<String, &BlobRef> =
        blobs.iter().map(|b| (b.filename.clone(), b)).collect();
    let mut received_shas = BTreeSet::new();

    let mut archive = tar::Archive::new(resp.body_mut().as_reader());
    let mut buf = vec![0u8; STREAM_BUF_BYTES];

    for entry_res in archive.entries()? {
        let mut entry = entry_res.context("read tar stream entry")?;
        let entry_path = entry.path()?.into_owned();
        let fname = entry_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("invalid tar entry path: {}", entry_path.display()))?
            .to_string();
        let expected = expected_by_name
            .get(&fname)
            .ok_or_else(|| anyhow!("unexpected tar entry received: {fname}"))?;

        let mut tmp = NamedTempFile::new_in(cas_tmp_dir)?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            tmp.write_all(&buf[..n])?;
            written += n as u64;
        }
        outcome.bytes_streamed += written;
        let actual_sha = format!("{:x}", hasher.finalize());
        if actual_sha != expected.sha256 || written != expected.size {
            drop(tmp);
            bail!(
                "blob_sha256_mismatch for {}: expected {} ({} bytes), got {} ({} bytes)",
                fname,
                expected.sha256,
                expected.size,
                actual_sha,
                written
            );
        }
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
        tmp.as_file().sync_all()?;
        let cas_path = cas_sha_root
            .join(&expected.sha256[..2])
            .join(format!("{}.rpm", expected.sha256));
        match tmp.persist_noclobber(&cas_path) {
            Ok(_) => {}
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(anyhow!(
                    "persist cas blob {}: {}",
                    cas_path.display(),
                    e.error
                ));
            }
        }
        received_shas.insert(expected.sha256.clone());
    }

    for blob in blobs {
        if !received_shas.contains(&blob.sha256) {
            bail!(
                "truncated_tar_stream: missing expected blob {} ({})",
                blob.filename,
                blob.sha256
            );
        }
    }
    Ok(())
}

fn download_large_blob_with_resume(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    blob: &BlobRef,
    cas_sha_root: &Path,
    cas_tmp_dir: &Path,
    outcome: &mut StreamOutcome,
    logs: &mut LogCollector,
) -> Result<()> {
    let url = format!(
        "{}/api/v1/blobs/sha256/{}",
        cfg.server_url.trim_end_matches('/'),
        blob.sha256
    );
    let part_path = cas_tmp_dir.join(format!("{}.part", blob.sha256));
    let cas_path = cas_sha_root
        .join(&blob.sha256[..2])
        .join(format!("{}.rpm", blob.sha256));

    logs.push(
        "stream",
        "event",
        format!(
            "downloading large blob {} ({} bytes) with Range resume",
            blob.filename, blob.size
        ),
    );

    for attempt in 1..=3 {
        let existing_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
        if existing_len >= blob.size {
            break;
        }

        let mut req = http
            .get(&url)
            .header("Authorization", &format!("Bearer {}", cfg.agent_token));
        if existing_len > 0 {
            req = req.header("Range", &format!("bytes={existing_len}-"));
        }

        let mut resp = match req.call() {
            Ok(r) => r,
            Err(e) if attempt < 3 => {
                logs.push(
                    "stream",
                    "stderr",
                    format!("blob fetch attempt {attempt} failed: {e}"),
                );
                continue;
            }
            Err(e) => return Err(anyhow!("fetch large blob {}: {e}", blob.sha256)),
        };

        let status = resp.status().as_u16();
        if let Some(h) = resp
            .headers()
            .get("x-cache-hits")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            outcome.cache_hits += h;
        }
        if let Some(m) = resp
            .headers()
            .get("x-cache-misses")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            outcome.cache_misses += m;
        }

        let mut file = if status == 206 && existing_len > 0 {
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&part_path)?
        } else if status == 200 {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&part_path)?
        } else {
            let err_body = resp.body_mut().read_to_vec().unwrap_or_default();
            bail!(
                "blob GET HTTP {status}: {}",
                String::from_utf8_lossy(&err_body)
            );
        };

        let mut reader = resp.body_mut().as_reader();
        let mut buf = vec![0u8; STREAM_BUF_BYTES];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    file.write_all(&buf[..n])?;
                    outcome.bytes_streamed += n as u64;
                }
                Err(e) if attempt < 3 => {
                    logs.push(
                        "stream",
                        "stderr",
                        format!("stream interrupted at attempt {attempt}: {e}"),
                    );
                    break;
                }
                Err(e) => return Err(anyhow!("read large blob stream: {e}")),
            }
        }
        file.sync_all()?;
        if fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0) >= blob.size {
            break;
        }
    }

    let final_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
    let actual_sha = sha256_file(&part_path)?;
    if final_len != blob.size || actual_sha != blob.sha256 {
        let _ = fs::remove_file(&part_path);
        bail!(
            "blob_sha256_mismatch for {}: expected {} ({} bytes), got {} ({} bytes)",
            blob.filename,
            blob.sha256,
            blob.size,
            actual_sha,
            final_len
        );
    }

    fs::set_permissions(&part_path, fs::Permissions::from_mode(0o644))?;
    fs::rename(&part_path, &cas_path)?;
    Ok(())
}

fn capture_host_state(cfg: &AgentConfig) -> Value {
    let os_version = read_os_version();
    let redhat_release = fs::read_to_string("/etc/redhat-release")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let mut packages: Vec<String> = Vec::new();
    if let Ok(out) = Command::new("rpm")
        .args([
            "-qa",
            "--qf",
            "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n",
        ])
        .output()
    {
        if out.status.success() {
            packages = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            packages.sort();
        }
    }

    let releasever_var = fs::read_to_string("/etc/dnf/vars/releasever")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    json!({
        "os_version": os_version,
        "redhat_release": redhat_release,
        "releasever_var": releasever_var,
        "rpmdb_path": cfg.rpmdb_path,
        "package_count": packages.len(),
        "packages": packages,
    })
}

fn read_os_version() -> String {
    let content = fs::read_to_string("/etc/os-release")
        .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    for line in content.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            if k.trim() == "VERSION_ID" {
                return v.trim().trim_matches('"').to_string();
            }
        }
    }
    String::new()
}

fn read_latest_dnf_tx_id() -> String {
    let Ok(out) = Command::new("dnf").args(["history", "list"]).output() else {
        return String::new();
    };
    if !out.status.success() {
        return String::new();
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if let Some((first, _)) = trimmed.split_once('|') {
            let candidate = first.trim();
            if !candidate.is_empty() && candidate.bytes().all(|b| b.is_ascii_digit()) {
                return candidate.to_string();
            }
        }
    }
    String::new()
}

fn write_stage_repo_file(
    repos_d_dir: &Path,
    stage_repo_dir: &Path,
    gpg_keys_pem: &[String],
) -> Result<()> {
    fs::create_dir_all(repos_d_dir)?;
    let canon_repo = stage_repo_dir.canonicalize()?;
    let mut content = format!(
        "[rhelmgr-stage]\nname=RHEL Manager Signed Stage Repo\nbaseurl=file://{}\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\nskip_if_unavailable=0\n",
        canon_repo.display()
    );

    let mut gpg_urls: Vec<String> = Vec::new();
    let redhat_key = Path::new("/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release");
    if redhat_key.is_file() {
        gpg_urls.push("file:///etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release".to_string());
    }

    if !gpg_keys_pem.is_empty() {
        let keys_dir = canon_repo.join("gpg-keys");
        fs::create_dir_all(&keys_dir)?;
        for (idx, raw_pem) in gpg_keys_pem.iter().enumerate() {
            let trimmed = raw_pem.trim();
            if trimmed.is_empty()
                || trimmed.contains('\0')
                || !trimmed.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
                || !trimmed.contains("-----END PGP PUBLIC KEY BLOCK-----")
            {
                continue;
            }
            let key_path = keys_dir.join(format!("key-{idx}.asc"));
            fs::write(&key_path, format!("{trimmed}\n"))?;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644))?;
            gpg_urls.push(format!("file://{}", key_path.display()));
        }
    }

    if !gpg_urls.is_empty() {
        content.push_str("gpgkey=");
        content.push_str(&gpg_urls.join("\n       "));
        content.push('\n');
    }

    fs::write(repos_d_dir.join("rhelmgr-stage.repo"), content)?;
    Ok(())
}

fn ensure_safe_directory(root: &Path, dir: &Path) -> Result<()> {
    if !dir.starts_with(root) {
        bail!("path {} outside root {}", dir.display(), root.display());
    }
    let rel = dir.strip_prefix(root)?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    bail!(
                        "path component {} is a symlink or non-directory",
                        cur.display()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub fn validate_config_content(validator: &str, path: &Path, bytes: &[u8]) -> Result<()> {
    match validator {
        "none" => Ok(()),
        "json" => serde_json::from_slice::<Value>(bytes)
            .map(|_| ())
            .map_err(|e| anyhow!("json validation failed for {}: {e}", path.display())),
        "ini" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| anyhow!("ini validation failed (non-UTF8): {e}"))?;
            for (idx, line) in text.lines().enumerate() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                    continue;
                }
                if t.starts_with('[') {
                    if !t.ends_with(']') || t.len() <= 2 {
                        bail!(
                            "ini syntax error at line {}: malformed section header",
                            idx + 1
                        );
                    }
                    continue;
                }
                let Some((k, _)) = t.split_once('=') else {
                    bail!("ini syntax error at line {}: expected key = value", idx + 1);
                };
                if k.trim().is_empty() {
                    bail!("ini syntax error at line {}: empty key", idx + 1);
                }
            }
            Ok(())
        }
        "dnf-vars" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| anyhow!("dnf-vars validation failed (non-UTF8): {e}"))?;
            let val = text.trim_end_matches('\n');
            if val.is_empty()
                || val.len() > 128
                || val.contains('\n')
                || val.contains('\r')
                || val.contains('/')
                || val.contains("..")
                || val.bytes().any(|b| b.is_ascii_control())
            {
                bail!("dnf-vars validation failed: invalid variable content");
            }
            Ok(())
        }
        "sysctl" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| anyhow!("sysctl validation failed (non-UTF8): {e}"))?;
            for (idx, line) in text.lines().enumerate() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                    continue;
                }
                let Some((k, _)) = t.split_once('=') else {
                    bail!(
                        "sysctl syntax error at line {}: expected key = value",
                        idx + 1
                    );
                };
                if k.trim().is_empty() {
                    bail!("sysctl syntax error at line {}: empty key", idx + 1);
                }
            }
            run_external_validator("sysctl", &["--system"])
        }
        "sshd" => run_external_validator("sshd", &["-t"]),
        "nginx" => run_external_validator("nginx", &["-t"]),
        "httpd" => run_external_validator("httpd", &["-t"]),
        "systemd-verify" => {
            let p_str = path.to_string_lossy().into_owned();
            run_external_validator("systemd-analyze", &["verify", &p_str])
        }
        other => bail!("unsupported config validator: {other}"),
    }
}

fn run_external_validator(bin: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("execute validator `{bin}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "{bin} {} failed ({}): {} {}",
            args.join(" "),
            out.status,
            stderr.trim(),
            stdout.trim()
        );
    }
    Ok(())
}

/// Applies `config_files` under `root_dir` (usually `/`), backing up existing files and
/// atomically rolling back ALL changes if any symlink check, hash check, write, or validator fails.
pub fn apply_config_files_under_root(
    root_dir: &Path,
    files: &[ConfigFilePlan],
    logs: &mut Vec<(String, String)>,
) -> std::result::Result<(), String> {
    struct BackupEntry {
        target: PathBuf,
        previous: Option<(Vec<u8>, u32)>,
    }

    let mut backups: Vec<BackupEntry> = Vec::with_capacity(files.len());
    let rollback = |backups: &[BackupEntry], logs: &mut Vec<(String, String)>| {
        for b in backups.iter().rev() {
            match &b.previous {
                Some((bytes, mode)) => {
                    if let Some(parent) = b.target.parent() {
                        if let Ok(mut tmp) = NamedTempFile::new_in(parent) {
                            let _ = tmp.write_all(bytes);
                            let _ = tmp
                                .as_file()
                                .set_permissions(fs::Permissions::from_mode(*mode));
                            let _ = tmp.as_file().sync_all();
                            let _ = tmp.persist(&b.target);
                        }
                    }
                    logs.push((
                        "event".to_string(),
                        format!("rolled back {} to previous content", b.target.display()),
                    ));
                }
                None => {
                    let _ = fs::remove_file(&b.target);
                    logs.push((
                        "event".to_string(),
                        format!(
                            "removed newly created {} during rollback",
                            b.target.display()
                        ),
                    ));
                }
            }
        }
    };

    for cf in files {
        if let Err(e) = validate_config_path(&cf.path) {
            rollback(&backups, logs);
            return Err(e.to_string());
        }
        let decoded = match BASE64.decode(cf.content_b64.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                rollback(&backups, logs);
                return Err(format!("invalid base64 for {}: {e}", cf.path));
            }
        };
        if !sha256_hex(&decoded).eq_ignore_ascii_case(&cf.content_sha256) {
            rollback(&backups, logs);
            return Err(format!("content_sha256 mismatch for {}", cf.path));
        }

        let rel = cf.path.trim_start_matches('/');
        let target = root_dir.join(rel);
        let Some(parent) = target.parent() else {
            rollback(&backups, logs);
            return Err(format!("missing parent directory for {}", target.display()));
        };
        if let Err(e) = ensure_safe_directory(root_dir, parent) {
            rollback(&backups, logs);
            return Err(format!("unsafe parent dir for {}: {e}", target.display()));
        }

        let previous = match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    rollback(&backups, logs);
                    return Err(format!(
                        "target config {} is a symlink or non-regular file",
                        target.display()
                    ));
                }
                let prev_bytes = match fs::read(&target) {
                    Ok(b) => b,
                    Err(e) => {
                        rollback(&backups, logs);
                        return Err(format!("backup read {}: {e}", target.display()));
                    }
                };
                Some((prev_bytes, meta.permissions().mode() & 0o777))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                rollback(&backups, logs);
                return Err(format!("stat {}: {e}", target.display()));
            }
        };
        backups.push(BackupEntry {
            target: target.clone(),
            previous,
        });

        let write_res: Result<()> = (|| {
            let mut tmp = NamedTempFile::new_in(parent)?;
            tmp.write_all(&decoded)?;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(cf.mode))?;
            tmp.as_file().sync_all()?;
            tmp.persist(&target)
                .map_err(|e| anyhow!("persist {}: {}", target.display(), e.error))?;
            fs::set_permissions(&target, fs::Permissions::from_mode(cf.mode))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            rollback(&backups, logs);
            return Err(format!("write config {}: {e}", target.display()));
        }

        logs.push((
            "event".to_string(),
            format!(
                "applied {} ({} bytes, mode {:04o}, validator={})",
                target.display(),
                decoded.len(),
                cf.mode,
                cf.validator
            ),
        ));

        if let Err(e) = validate_config_content(&cf.validator, &target, &decoded) {
            logs.push(("stderr".to_string(), e.to_string()));
            rollback(&backups, logs);
            return Err(e.to_string());
        }
    }

    Ok(())
}

struct JobStatusReport<'a> {
    job_id: &'a str,
    status: &'a str,
    before: Option<&'a Value>,
    after: Option<&'a Value>,
    tx_id: Option<&'a str>,
    outcome: &'a StreamOutcome,
    error_reason: Option<&'a str>,
}

fn post_job_status(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    report: JobStatusReport<'_>,
    logs: &mut LogCollector,
) {
    let url = format!(
        "{}/api/v1/node-ops/agents/{}/jobs/{}/status",
        cfg.server_url.trim_end_matches('/'),
        cfg.agent_id,
        report.job_id
    );
    let drained = logs.drain();
    let mut payload = json!({
        "status": report.status,
        "bytes_streamed": report.outcome.bytes_streamed,
        "cache_hits": report.outcome.cache_hits,
        "cache_misses": report.outcome.cache_misses,
        "logs": drained,
    });
    if let Some(b) = report.before {
        payload["before"] = b.clone();
    }
    if let Some(a) = report.after {
        payload["after"] = a.clone();
    }
    if let Some(tid) = report.tx_id.filter(|s| !s.is_empty()) {
        payload["tx_id"] = Value::String(tid.to_string());
    }
    if let Some(err) = report.error_reason.filter(|s| !s.is_empty()) {
        payload["error_reason"] = Value::String(err.to_string());
    }
    if let Ok(body) = serde_json::to_vec(&payload) {
        let _ = http
            .post(&url)
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Authorization", &format!("Bearer {}", cfg.agent_token))
            .send(&body);
    }
}

fn current_binary_sha256() -> String {
    static BIN_SHA: OnceLock<String> = OnceLock::new();
    BIN_SHA
        .get_or_init(|| {
            let Ok(exe) = env::current_exe() else {
                return String::new();
            };
            sha256_file(&exe).unwrap_or_default()
        })
        .clone()
}

fn resolve_self_binary_path(cfg: &AgentConfig) -> Result<PathBuf> {
    if let Ok(exe) = env::current_exe() {
        let s = exe.to_string_lossy();
        if let Some(stripped) = s.strip_suffix(" (deleted)") {
            return Ok(PathBuf::from(stripped));
        }
        return Ok(exe);
    }
    if let Some(ref installed) = cfg.installed_bin {
        return Ok(installed.clone());
    }
    bail!("cannot determine current agent binary path")
}

fn verify_elf64_for_host(path: &Path) -> Result<()> {
    let mut f =
        File::open(path).with_context(|| format!("open staged binary {}", path.display()))?;
    let mut hdr = [0u8; 20];
    f.read_exact(&mut hdr)
        .context("staged binary too small for ELF header")?;
    if &hdr[0..4] != b"\x7fELF" {
        bail!("staged binary is not an ELF executable");
    }
    if hdr[4] != 2 {
        bail!("staged binary is not 64-bit ELF (class={})", hdr[4]);
    }
    let e_machine = u16::from_le_bytes([hdr[18], hdr[19]]);
    let expected_machine = match env::consts::ARCH {
        "x86_64" => 0x3Eu16,
        "aarch64" => 0xB7u16,
        _ => e_machine,
    };
    if e_machine != expected_machine {
        bail!(
            "staged ELF machine mismatch: got 0x{:x}, expected 0x{:x}",
            e_machine,
            expected_machine
        );
    }
    Ok(())
}

fn perform_agent_self_update(
    stream_http: &ureq::Agent,
    cfg: &AgentConfig,
    au: &AgentBinaryUpdatePlan,
    logs: &mut LogCollector,
) -> Result<(PathBuf, String, u64)> {
    let target_bin = resolve_self_binary_path(cfg)?;
    let parent = target_bin
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            anyhow!(
                "target binary has no parent directory: {}",
                target_bin.display()
            )
        })?;

    let url = format!(
        "{}{}",
        cfg.server_url.trim_end_matches('/'),
        au.download_path
    );
    logs.push(
        "stream",
        "event",
        format!(
            "downloading signed agent binary {} ({} bytes, sha256={}...)",
            au.filename,
            au.size,
            &au.sha256[..au.sha256.len().min(12)]
        ),
    );
    let mut resp = stream_http
        .get(&url)
        .header("Authorization", &format!("Bearer {}", cfg.agent_token))
        .call()
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let body = resp.body_mut().read_to_vec().unwrap_or_default();
        bail!(
            "download agent binary failed HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("create staged temp binary in {}", parent.display()))?;
    let mut reader = resp.body_mut().as_reader();
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).context("read agent binary stream")?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > au.size {
            bail!(
                "downloaded binary exceeds signed size (expected {}, got >{})",
                au.size,
                total
            );
        }
        hasher.update(&buf[..n]);
        tmp.write_all(&buf[..n])
            .context("write staged agent binary")?;
    }
    if total != au.size {
        bail!(
            "downloaded binary size mismatch (expected {}, got {})",
            au.size,
            total
        );
    }
    let actual_sha = format!("{:x}", hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(&au.sha256) {
        bail!(
            "agent binary sha256 mismatch (expected {}, got {})",
            au.sha256,
            actual_sha
        );
    }
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o755))
        .context("chmod 0755 staged binary")?;
    tmp.as_file().sync_all().context("fsync staged binary")?;
    // Close the writable file descriptor before executing `--version` so Linux never returns ETXTBSY.
    let staged_path = tmp.into_temp_path();
    logs.push("verify", "event", format!("verified SHA-256 {actual_sha}"));

    verify_elf64_for_host(&staged_path)?;
    logs.push("verify", "event", "verified ELF64 host architecture header");

    let ver_out = Command::new(&staged_path)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .context("run staged binary --version health check")?;
    if !ver_out.status.success() {
        bail!(
            "staged binary --version health check failed ({}): {}",
            ver_out.status,
            String::from_utf8_lossy(&ver_out.stderr).trim()
        );
    }
    let ver_stdout = String::from_utf8_lossy(&ver_out.stdout).trim().to_string();
    if !ver_stdout.contains("rhel-sec-scanner") {
        bail!("staged binary --version returned unexpected output: {ver_stdout}");
    }
    logs.push(
        "verify",
        "event",
        format!("health check passed: {ver_stdout}"),
    );

    // Preserve previous binary as `<target_bin>.prev` for instant rollback if needed.
    if target_bin.exists() {
        let mut prev_os = target_bin.as_os_str().to_os_string();
        prev_os.push(".prev");
        let prev_path = PathBuf::from(prev_os);
        if let Err(e) = fs::copy(&target_bin, &prev_path) {
            logs.push(
                "execute",
                "stderr",
                format!(
                    "warning: could not save backup {}: {e}",
                    prev_path.display()
                ),
            );
        } else {
            let _ = fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o755));
            logs.push(
                "execute",
                "event",
                format!("backed up previous binary to {}", prev_path.display()),
            );
        }
    }

    staged_path
        .persist(&target_bin)
        .map_err(|e| anyhow!("atomic rename into {}: {}", target_bin.display(), e.error))?;
    logs.push(
        "execute",
        "event",
        format!(
            "atomically swapped binary at {}; scheduling seamless execve restart",
            target_bin.display()
        ),
    );
    Ok((target_bin, ver_stdout, total))
}

/// Polls `/api/v1/node-ops/agents/:id/next` once. Returns `PollOutcome` so the daemon
/// knows whether a job ran or a seamless `execve` self-restart is required.
pub fn poll_and_execute_once(http: &ureq::Agent, cfg: &AgentConfig) -> Result<PollOutcome> {
    let url = format!(
        "{}/api/v1/node-ops/agents/{}/next",
        cfg.server_url.trim_end_matches('/'),
        cfg.agent_id
    );
    let bin_sha = current_binary_sha256();
    let mut req = http
        .get(&url)
        .header("Authorization", &format!("Bearer {}", cfg.agent_token))
        .header("X-Agent-Version", crate::SCANNER_VERSION);
    if !bin_sha.is_empty() {
        req = req.header("X-Agent-Binary-Sha256", &bin_sha);
    }
    let mut resp = req.call().context("GET /api/v1/node-ops/agents/:id/next")?;
    let status = resp.status().as_u16();
    if status == 204 {
        return Ok(PollOutcome::Idle);
    }
    let bytes = resp.body_mut().read_to_vec()?;
    if !(200..300).contains(&status) {
        bail!(
            "poll node-ops next HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let val: Value = serde_json::from_slice(&bytes)?;
    let Some(job_obj) = val.get("job").filter(|v| !v.is_null()) else {
        return Ok(PollOutcome::Idle);
    };

    let job_id = job_obj["job_id"]
        .as_str()
        .context("missing job_id in next job")?
        .to_string();
    let mut logs = LogCollector::new();
    let outcome = StreamOutcome::default();

    let envelope: SignedActionEnvelope =
        match serde_json::from_value(job_obj["signed_envelope"].clone()) {
            Ok(env) => env,
            Err(e) => {
                let reason = format!("malformed_signed_envelope: {e}");
                logs.push("verify", "stderr", &reason);
                post_job_status(
                    http,
                    cfg,
                    JobStatusReport {
                        job_id: &job_id,
                        status: "rejected",
                        before: None,
                        after: None,
                        tx_id: None,
                        outcome: &outcome,
                        error_reason: Some(&reason),
                    },
                    &mut logs,
                );
                return Ok(PollOutcome::JobExecuted);
            }
        };

    let replay_path = cfg.state_dir.join("executed_plans.json");
    let plan = match verify_envelope_and_plan(&envelope, cfg, unix_now(), &replay_path) {
        Ok(p) => p,
        Err(e) => {
            let reason = format!("{e}");
            logs.push("verify", "stderr", &reason);
            post_job_status(
                http,
                cfg,
                JobStatusReport {
                    job_id: &job_id,
                    status: "rejected",
                    before: None,
                    after: None,
                    tx_id: None,
                    outcome: &outcome,
                    error_reason: Some(&reason),
                },
                &mut logs,
            );
            return Ok(PollOutcome::JobExecuted);
        }
    };

    logs.push(
        "verify",
        "event",
        format!(
            "verified Ed25519 signature for plan_id={} action={}",
            plan.plan_id, plan.action_kind
        ),
    );
    if let Some(target_bin) = execute_verified_plan(http, cfg, &plan, &replay_path, &mut logs) {
        Ok(PollOutcome::RestartSelf { target_bin })
    } else {
        Ok(PollOutcome::JobExecuted)
    }
}

fn execute_verified_plan(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    plan: &ActionPlan,
    replay_path: &Path,
    logs: &mut LogCollector,
) -> Option<PathBuf> {
    let stream_http = make_streaming_http_agent();
    let stage_root = cfg.state_dir.join("stage").join(&plan.job_id);
    let stage_repo_dir = stage_root.join("repo");
    let stage_repos_d = stage_root.join("repos.d");
    let stage_cache_dir = stage_root.join("cache");
    let mut outcome = StreamOutcome::default();

    let before = capture_host_state(cfg);

    if !plan.blobs.is_empty() || plan.repodata.is_some() {
        post_job_status(
            http,
            cfg,
            JobStatusReport {
                job_id: &plan.job_id,
                status: "streaming",
                before: Some(&before),
                after: None,
                tx_id: None,
                outcome: &outcome,
                error_reason: None,
            },
            logs,
        );
        match stage_blobs_and_repodata(&stream_http, cfg, plan, &stage_repo_dir, logs) {
            Ok(out) => outcome = out,
            Err(e) => {
                let reason = format!("{e:#}");
                logs.push("stream", "stderr", &reason);
                let _ = fs::remove_dir_all(&stage_root);
                post_job_status(
                    http,
                    cfg,
                    JobStatusReport {
                        job_id: &plan.job_id,
                        status: "failed",
                        before: Some(&before),
                        after: None,
                        tx_id: None,
                        outcome: &outcome,
                        error_reason: Some(&reason),
                    },
                    logs,
                );
                return None;
            }
        }
    }

    let apply_phase = if plan.action_kind == "config_apply" {
        "configuring"
    } else {
        "applying"
    };
    post_job_status(
        http,
        cfg,
        JobStatusReport {
            job_id: &plan.job_id,
            status: apply_phase,
            before: Some(&before),
            after: None,
            tx_id: None,
            outcome: &outcome,
            error_reason: None,
        },
        logs,
    );

    let mut tx_id = String::new();
    let mut final_status = "completed".to_string();
    let mut error_reason = String::new();
    let mut restart_target: Option<PathBuf> = None;
    let mut self_update_after: Option<Value> = None;

    match plan.action_kind.as_str() {
        "pkg_install" | "pkg_upgrade" | "pkg_downgrade" | "pkg_reinstall" => {
            if let Err(e) =
                write_stage_repo_file(&stage_repos_d, &stage_repo_dir, &plan.gpg_keys_pem)
            {
                final_status = "failed".to_string();
                error_reason = format!("write stage repo file: {e}");
                logs.push("execute", "stderr", &error_reason);
            } else {
                let verb = match plan.action_kind.as_str() {
                    "pkg_install" => "install",
                    "pkg_upgrade" => "upgrade",
                    "pkg_downgrade" => "downgrade",
                    _ => "reinstall",
                };
                let mut args = vec![
                    "-y".to_string(),
                    "--disablerepo=*".to_string(),
                    "--enablerepo=rhelmgr-stage".to_string(),
                    format!("--setopt=reposdir={}", stage_repos_d.display()),
                    format!("--setopt=cachedir={}", stage_cache_dir.display()),
                    "--setopt=gpgcheck=1".to_string(),
                    "--setopt=localpkg_gpgcheck=1".to_string(),
                    "--setopt=history_record=1".to_string(),
                    verb.to_string(),
                ];
                if plan.allow_erasing {
                    args.push("--allowerasing".to_string());
                }
                let is_upgrade_all = plan.action_kind == "pkg_upgrade"
                    && !plan.packages.is_empty()
                    && plan.packages.iter().all(|p| p.trim() == "*");
                if !is_upgrade_all {
                    args.extend(plan.packages.clone());
                }
                run_dnf_command(
                    &args,
                    &mut tx_id,
                    &mut final_status,
                    &mut error_reason,
                    logs,
                );
            }
        }
        "pkg_remove" => {
            let mut args = vec![
                "-y".to_string(),
                "--disablerepo=*".to_string(),
                "--setopt=history_record=1".to_string(),
                "remove".to_string(),
            ];
            args.extend(plan.packages.clone());
            run_dnf_command(
                &args,
                &mut tx_id,
                &mut final_status,
                &mut error_reason,
                logs,
            );
        }
        "os_minor_upgrade" => {
            if let Err(e) =
                write_stage_repo_file(&stage_repos_d, &stage_repo_dir, &plan.gpg_keys_pem)
            {
                final_status = "failed".to_string();
                error_reason = format!("write stage repo file: {e}");
                logs.push("execute", "stderr", &error_reason);
            } else {
                let vars_dir = Path::new("/etc/dnf/vars");
                let rv_path = vars_dir.join("releasever");
                let prev_releasever: Option<(Vec<u8>, u32)> = match fs::symlink_metadata(&rv_path) {
                    Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                        fs::read(&rv_path)
                            .ok()
                            .map(|b| (b, meta.permissions().mode() & 0o777))
                    }
                    _ => None,
                };
                if let Err(e) = (|| -> Result<()> {
                    ensure_safe_directory(Path::new("/etc"), vars_dir)?;
                    let mut tmp = NamedTempFile::new_in(vars_dir)?;
                    tmp.write_all(format!("{}\n", plan.target_releasever).as_bytes())?;
                    tmp.as_file()
                        .set_permissions(fs::Permissions::from_mode(0o644))?;
                    tmp.as_file().sync_all()?;
                    tmp.persist(&rv_path)
                        .map_err(|e| anyhow!("persist releasever: {}", e.error))?;
                    Ok(())
                })() {
                    final_status = "failed".to_string();
                    error_reason = format!("update /etc/dnf/vars/releasever: {e}");
                    logs.push("execute", "stderr", &error_reason);
                } else {
                    let mut args = vec![
                        "-y".to_string(),
                        "--disablerepo=*".to_string(),
                        "--enablerepo=rhelmgr-stage".to_string(),
                        format!("--setopt=reposdir={}", stage_repos_d.display()),
                        format!("--setopt=cachedir={}", stage_cache_dir.display()),
                        "--setopt=gpgcheck=1".to_string(),
                        "--setopt=localpkg_gpgcheck=1".to_string(),
                        "--setopt=history_record=1".to_string(),
                        format!("--releasever={}", plan.target_releasever),
                        "distro-sync".to_string(),
                    ];
                    if plan.allow_erasing {
                        args.push("--allowerasing".to_string());
                    }
                    run_dnf_command(
                        &args,
                        &mut tx_id,
                        &mut final_status,
                        &mut error_reason,
                        logs,
                    );
                    if final_status != "completed" {
                        match prev_releasever {
                            Some((bytes, mode)) => {
                                if let Ok(mut tmp) = NamedTempFile::new_in(vars_dir) {
                                    let _ = tmp.write_all(&bytes);
                                    let _ = tmp
                                        .as_file()
                                        .set_permissions(fs::Permissions::from_mode(mode));
                                    let _ = tmp.persist(&rv_path);
                                }
                            }
                            None => {
                                let _ = fs::remove_file(&rv_path);
                            }
                        }
                        logs.push(
                            "execute",
                            "event",
                            "restored previous /etc/dnf/vars/releasever after distro-sync failure",
                        );
                    }
                }
            }
        }
        "config_apply" => {
            let mut cfg_logs = Vec::new();
            if let Err(err_msg) =
                apply_config_files_under_root(Path::new("/"), &plan.config_files, &mut cfg_logs)
            {
                final_status = "rolled_back".to_string();
                error_reason = err_msg;
            }
            for (stream_kind, msg) in cfg_logs {
                logs.push("config", &stream_kind, msg);
            }
        }
        "service_action" => {
            for unit in &plan.services {
                logs.push(
                    "execute",
                    "event",
                    format!("systemctl {} {}", plan.service_op, unit),
                );
                match Command::new("systemctl")
                    .args([plan.service_op.as_str(), unit.as_str()])
                    .output()
                {
                    Ok(out) => {
                        logs.push_output(
                            "execute",
                            "stdout",
                            &String::from_utf8_lossy(&out.stdout),
                        );
                        logs.push_output(
                            "execute",
                            "stderr",
                            &String::from_utf8_lossy(&out.stderr),
                        );
                        if !out.status.success() {
                            final_status = "failed".to_string();
                            error_reason = format!(
                                "systemctl {} {} failed ({})",
                                plan.service_op, unit, out.status
                            );
                            break;
                        }
                    }
                    Err(e) => {
                        final_status = "failed".to_string();
                        error_reason = format!("run systemctl: {e}");
                        logs.push("execute", "stderr", &error_reason);
                        break;
                    }
                }
            }
        }
        "agent_self_update" => {
            if let Some(ref au) = plan.agent_update {
                match perform_agent_self_update(&stream_http, cfg, au, logs) {
                    Ok((swapped_path, new_ver_line, bytes_dl)) => {
                        outcome.bytes_streamed = bytes_dl;
                        outcome.cache_misses = 1;
                        self_update_after = Some(json!({
                            "previous_version": crate::SCANNER_VERSION,
                            "previous_sha256": current_binary_sha256(),
                            "new_version": new_ver_line,
                            "new_sha256": au.sha256,
                            "swapped_path": swapped_path.display().to_string(),
                            "restart_mode": "execve",
                        }));
                        restart_target = Some(swapped_path);
                    }
                    Err(e) => {
                        final_status = "failed".to_string();
                        error_reason = format!("{e:#}");
                        logs.push("execute", "stderr", &error_reason);
                    }
                }
            } else {
                final_status = "failed".to_string();
                error_reason = "missing agent_update specification".to_string();
                logs.push("execute", "stderr", &error_reason);
            }
        }
        "force_refresh" => {
            let mode = match plan.service_op.trim() {
                "fast" => "fast",
                "deep" => "deep",
                _ => "full",
            };
            logs.push(
                "execute",
                "event",
                format!("starting forced host inventory refresh (mode={mode})"),
            );
            let res = match mode {
                "fast" => crate::agent::upload_fast_rpmdb_snapshot_with_trigger(
                    http,
                    cfg,
                    "force_refresh_fast",
                )
                .map(|(sid, pkgs, ms)| (sid, pkgs, 0usize, ms)),
                "deep" => crate::agent::upload_full_snapshot_now(
                    http,
                    cfg,
                    true,
                    "force_refresh_deep",
                ),
                _ => crate::agent::upload_full_snapshot_now(
                    http,
                    cfg,
                    false,
                    "force_refresh_full",
                ),
            };
            match res {
                Ok((snap_id, pkg_cnt, non_rpm_cnt, ms)) => {
                    logs.push(
                        "execute",
                        "stdout",
                        format!(
                            "refresh complete: snapshot={snap_id} mode={mode} rpms={pkg_cnt} non_rpm={non_rpm_cnt} duration={ms}ms"
                        ),
                    );
                }
                Err(e) => {
                    final_status = "failed".to_string();
                    error_reason = format!("force_refresh failed: {e:#}");
                    logs.push("execute", "stderr", &error_reason);
                }
            }
        }
        other => {
            final_status = "rejected".to_string();
            error_reason = format!("unsupported action_kind: {other}");
            logs.push("execute", "stderr", &error_reason);
        }
    }

    let _ = fs::remove_dir_all(&stage_root);
    let _ = record_replay_journal(replay_path, &plan.plan_id);
    let after = self_update_after.unwrap_or_else(|| capture_host_state(cfg));
    if matches!(
        plan.action_kind.as_str(),
        "pkg_install"
            | "pkg_upgrade"
            | "pkg_downgrade"
            | "pkg_reinstall"
            | "pkg_remove"
            | "os_minor_upgrade"
    ) {
        match crate::agent::upload_fast_rpmdb_snapshot(http, cfg) {
            Ok((snap_id, pkg_count, ms)) => {
                logs.push(
                    "verify",
                    "event",
                    format!("fast rpmdb snapshot synced before completion: {snap_id} (pkgs={pkg_count}, {ms}ms)"),
                );
            }
            Err(e) => {
                logs.push(
                    "verify",
                    "stderr",
                    format!("fast post-job rpmdb sync warning: {e}"),
                );
            }
        }
    }
    post_job_status(
        http,
        cfg,
        JobStatusReport {
            job_id: &plan.job_id,
            status: &final_status,
            before: Some(&before),
            after: Some(&after),
            tx_id: if tx_id.is_empty() { None } else { Some(&tx_id) },
            outcome: &outcome,
            error_reason: if error_reason.is_empty() {
                None
            } else {
                Some(&error_reason)
            },
        },
        logs,
    );
    restart_target
}

fn detect_pkg_manager() -> &'static str {
    if Path::new("/usr/bin/dnf").is_file() || Path::new("/bin/dnf").is_file() {
        "dnf"
    } else if Path::new("/usr/bin/yum").is_file() || Path::new("/bin/yum").is_file() {
        "yum"
    } else {
        "dnf"
    }
}

fn run_dnf_command(
    args: &[String],
    tx_id: &mut String,
    final_status: &mut String,
    error_reason: &mut String,
    logs: &mut LogCollector,
) {
    let pm = detect_pkg_manager();
    let effective_args: Vec<String> = if pm == "yum" {
        args.iter()
            .filter(|a| a.as_str() != "--allowerasing")
            .cloned()
            .collect()
    } else {
        args.to_vec()
    };
    logs.push(
        "execute",
        "event",
        format!("running: {pm} {}", effective_args.join(" ")),
    );
    match Command::new(pm).args(&effective_args).output() {
        Ok(out) => {
            logs.push_output("execute", "stdout", &String::from_utf8_lossy(&out.stdout));
            logs.push_output("execute", "stderr", &String::from_utf8_lossy(&out.stderr));
            *tx_id = read_latest_dnf_tx_id();
            if !out.status.success() {
                *final_status = "failed".to_string();
                *error_reason = format!("{pm} exited with {}", out.status);
            }
        }
        Err(e) => {
            *final_status = "failed".to_string();
            *error_reason = format!("execute {pm}: {e}");
            logs.push("execute", "stderr", error_reason.as_str());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn test_cfg(dir: &Path, pubkey_hex: &str) -> AgentConfig {
        AgentConfig {
            server_url: "http://127.0.0.1:8080".into(),
            agent_id: "agt-test-1".into(),
            hostname: "test-host".into(),
            agent_token: "rhel_agt_secret".into(),
            signing_pubkey_hex: pubkey_hex.into(),
            root_pubkey_hex: String::new(),
            job_poll_secs: 2,
            tags: vec![],
            owner: "".into(),
            mac_mode: Default::default(),
            interval_secs: 600,
            jitter_secs: 0,
            non_rpm_interval_secs: 43_200,
            service_mode: "daemon".into(),
            state_dir: dir.to_path_buf(),
            pid_file: dir.join("rhel-agent.pid"),
            log_file: dir.join("rhel-agent.log"),
            rpmdb_path: None,
            installed_bin: None,
        }
    }

    fn sign_test_plan(keypair: &Ed25519KeyPair, plan: &ActionPlan) -> SignedActionEnvelope {
        let plan_json = serde_json::to_string(plan).unwrap();
        let plan_sha256 = sha256_hex(plan_json.as_bytes());
        let sig = keypair.sign(plan_json.as_bytes());
        SignedActionEnvelope {
            schema_version: 1,
            job_id: plan.job_id.clone(),
            plan_id: plan.plan_id.clone(),
            plan_sha256,
            signature_hex: hex::encode(sig.as_ref()),
            pubkey_hex: hex::encode(keypair.public_key().as_ref()),
            signing_key_id: String::new(),
            trust_policy: None,
            plan_json,
        }
    }

    #[test]
    fn root_chain_accepts_rotated_key_and_rejects_revoked_and_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let rng = SystemRandom::new();
        let root_kp =
            Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref())
                .unwrap();
        let root_pub = hex::encode(root_kp.public_key().as_ref());
        let sk1_kp =
            Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref())
                .unwrap();
        let sk1_pub = hex::encode(sk1_kp.public_key().as_ref());
        let sk2_kp =
            Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref())
                .unwrap();
        let sk2_pub = hex::encode(sk2_kp.public_key().as_ref());

        let sign_policy = |pol: &TrustPolicyDoc| -> SignedTrustPolicy {
            let policy_json = serde_json::to_string(pol).unwrap();
            let policy_sha256 = sha256_hex(policy_json.as_bytes());
            let sig = root_kp.sign(policy_json.as_bytes());
            SignedTrustPolicy {
                policy_json,
                policy_sha256,
                root_pubkey_hex: root_pub.clone(),
                root_signature_hex: hex::encode(sig.as_ref()),
            }
        };

        let mut cfg = test_cfg(tmp.path(), &sk1_pub);
        cfg.root_pubkey_hex = root_pub.clone();
        let journal = tmp.path().join("executed_plans.json");

        let pol_gen2 = TrustPolicyDoc {
            schema_version: 1,
            generation: 2,
            issued_at: 1000,
            expires_at: 5000,
            active_key_id: "key-2".into(),
            delegated_keys: vec![
                DelegatedSigningKey {
                    key_id: "key-1".into(),
                    pubkey_hex: sk1_pub.clone(),
                    label: "old".into(),
                    not_before: 900,
                    not_after: 5000,
                    revoked: true,
                    revoked_at: Some(1100),
                },
                DelegatedSigningKey {
                    key_id: "key-2".into(),
                    pubkey_hex: sk2_pub.clone(),
                    label: "new".into(),
                    not_before: 900,
                    not_after: 5000,
                    revoked: false,
                    revoked_at: None,
                },
            ],
            revoked_key_ids: vec!["key-1".into()],
        };
        let signed_pol2 = sign_policy(&pol_gen2);

        let plan_ok = base_plan("agt-test-1", "pkg_upgrade");
        let mut env_ok = sign_test_plan(&sk2_kp, &plan_ok);
        env_ok.signing_key_id = "key-2".into();
        env_ok.trust_policy = Some(signed_pol2.clone());
        verify_envelope_and_plan(&env_ok, &cfg, 1500, &journal).unwrap();

        let mut plan_rev = base_plan("agt-test-1", "pkg_upgrade");
        plan_rev.plan_id = "plan-rev-1".into();
        let mut env_rev = sign_test_plan(&sk1_kp, &plan_rev);
        env_rev.signing_key_id = "key-1".into();
        env_rev.trust_policy = Some(signed_pol2);
        let err = verify_envelope_and_plan(&env_rev, &cfg, 1500, &journal)
            .unwrap_err()
            .to_string();
        assert!(err.contains("signing_key_revoked"), "{err}");

        let pol_gen1 = TrustPolicyDoc {
            schema_version: 1,
            generation: 1,
            issued_at: 900,
            expires_at: 5000,
            active_key_id: "key-1".into(),
            delegated_keys: vec![DelegatedSigningKey {
                key_id: "key-1".into(),
                pubkey_hex: sk1_pub,
                label: "old".into(),
                not_before: 900,
                not_after: 5000,
                revoked: false,
                revoked_at: None,
            }],
            revoked_key_ids: vec![],
        };
        let mut env_rb = sign_test_plan(&sk1_kp, &plan_rev);
        env_rb.signing_key_id = "key-1".into();
        env_rb.trust_policy = Some(sign_policy(&pol_gen1));
        let err_rb = verify_envelope_and_plan(&env_rb, &cfg, 1500, &journal)
            .unwrap_err()
            .to_string();
        assert!(err_rb.contains("trust_policy_rollback"), "{err_rb}");
    }

    fn base_plan(agent_id: &str, action_kind: &str) -> ActionPlan {
        ActionPlan {
            schema_version: 1,
            plan_id: "plan-njob-000001".into(),
            job_id: "njob-000001".into(),
            agent_id: agent_id.into(),
            action_kind: action_kind.into(),
            issued_at: 1000,
            expires_at: 2000,
            repos: vec![],
            packages: vec![],
            allow_erasing: false,
            target_releasever: String::new(),
            blobs: vec![],
            repodata: None,
            config_files: vec![],
            services: vec![],
            service_op: String::new(),
            gpg_keys_pem: vec![],
            agent_update: None,
        }
    }

    #[test]
    fn rejects_invalid_signature_wrong_agent_expired_and_replay() {
        let tmp = tempfile::tempdir().unwrap();
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(keypair.public_key().as_ref());
        let cfg = test_cfg(tmp.path(), &pub_hex);
        let journal = tmp.path().join("executed_plans.json");

        let plan = base_plan("agt-test-1", "pkg_install");
        let valid_env = sign_test_plan(&keypair, &plan);
        assert!(verify_envelope_and_plan(&valid_env, &cfg, 1500, &journal).is_ok());

        // 1. Mutated plan JSON fails SHA/Ed25519 verification.
        let mut tampered = valid_env.clone();
        tampered.plan_json = tampered.plan_json.replace("pkg_install", "pkg_remove");
        assert!(verify_envelope_and_plan(&tampered, &cfg, 1500, &journal).is_err());

        // 2. Wrong signature fails Ed25519 verification.
        let mut bad_sig = valid_env.clone();
        bad_sig.signature_hex = "00".repeat(64);
        assert!(verify_envelope_and_plan(&bad_sig, &cfg, 1500, &journal)
            .unwrap_err()
            .to_string()
            .contains("invalid_ed25519_signature"));

        // 3. Expired plan rejected.
        assert!(verify_envelope_and_plan(&valid_env, &cfg, 2500, &journal)
            .unwrap_err()
            .to_string()
            .contains("plan_expired"));

        // 4. Wrong agent_id rejected.
        let other_plan = base_plan("agt-other-2", "pkg_install");
        let other_env = sign_test_plan(&keypair, &other_plan);
        assert!(verify_envelope_and_plan(&other_env, &cfg, 1500, &journal)
            .unwrap_err()
            .to_string()
            .contains("agent_id_mismatch"));

        // 5. Replay rejected after recording plan_id.
        record_replay_journal(&journal, &plan.plan_id).unwrap();
        assert!(verify_envelope_and_plan(&valid_env, &cfg, 1500, &journal)
            .unwrap_err()
            .to_string()
            .contains("replay_detected"));
    }

    #[test]
    fn agent_side_protected_package_guard_blocks_critical_rpms() {
        let tmp = tempfile::tempdir().unwrap();
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(keypair.public_key().as_ref());
        let cfg = test_cfg(tmp.path(), &pub_hex);
        let journal = tmp.path().join("executed_plans.json");

        for critical in [
            "glibc",
            "rpm",
            "dnf",
            "systemd",
            "kernel-core",
            "bash",
            "openssl-libs",
            "rhel-agent-helper",
        ] {
            let mut plan = base_plan("agt-test-1", "pkg_remove");
            plan.packages = vec![critical.to_string()];
            let env = sign_test_plan(&keypair, &plan);
            let err = verify_envelope_and_plan(&env, &cfg, 1500, &journal)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("protected_package_blocked"),
                "expected protected block for {critical}, got {err}"
            );
        }

        let mut safe_plan = base_plan("agt-test-1", "pkg_remove");
        safe_plan.packages = vec!["jq".to_string()];
        let safe_env = sign_test_plan(&keypair, &safe_plan);
        assert!(verify_envelope_and_plan(&safe_env, &cfg, 1500, &journal).is_ok());
    }

    #[test]
    fn config_apply_validates_and_rolls_back_on_invalid_json() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("etc/rhel-manager/managed.d")).unwrap();

        let good_bytes = br#"{"enabled":true}"#;
        let good_cf = ConfigFilePlan {
            path: "/etc/rhel-manager/managed.d/test-app.json".into(),
            content_b64: BASE64.encode(good_bytes),
            content_sha256: sha256_hex(good_bytes),
            mode: 0o644,
            validator: "json".into(),
        };
        let mut logs = Vec::new();
        apply_config_files_under_root(root, &[good_cf], &mut logs).unwrap();
        let target = root.join("etc/rhel-manager/managed.d/test-app.json");
        assert_eq!(fs::read(&target).unwrap(), good_bytes);

        // Now push broken JSON; must automatically restore previous valid JSON.
        let bad_bytes = br#"{bad json"#;
        let bad_cf = ConfigFilePlan {
            path: "/etc/rhel-manager/managed.d/test-app.json".into(),
            content_b64: BASE64.encode(bad_bytes),
            content_sha256: sha256_hex(bad_bytes),
            mode: 0o644,
            validator: "json".into(),
        };
        let err = apply_config_files_under_root(root, &[bad_cf], &mut logs).unwrap_err();
        assert!(err.contains("json validation failed"), "{err}");
        assert_eq!(fs::read(&target).unwrap(), good_bytes);
    }

    #[test]
    fn rejects_tar_stream_and_range_download_on_sha256_mismatch() {
        use std::io::Read as _;
        use std::net::TcpListener;

        let tmp = tempfile::tempdir().unwrap();
        let expected_bytes = b"authentic-rpm-payload";
        let expected_sha = sha256_hex(expected_bytes);

        // Build a valid TAR archive whose entry bytes are tampered!
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let tampered = b"tampered!!rpm-payload";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(tampered.len() as u64);
            hdr.set_mode(0o644);
            builder
                .append_data(&mut hdr, "jq-1.6-14.el9.x86_64.rpm", &tampered[..])
                .unwrap();
            builder.finish().unwrap();
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).unwrap();
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.starts_with("POST /api/v1/stream/batch") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-tar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        tar_buf.len()
                    );
                    sock.write_all(hdr.as_bytes()).unwrap();
                    sock.write_all(&tar_buf).unwrap();
                } else {
                    let tampered_large = b"tampered!!rpm-payload";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-rpm\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        tampered_large.len()
                    );
                    sock.write_all(hdr.as_bytes()).unwrap();
                    sock.write_all(tampered_large).unwrap();
                }
            }
        });

        let mut cfg = test_cfg(tmp.path(), &"00".repeat(32));
        cfg.server_url = format!("http://{addr}");
        let http = make_streaming_http_agent();
        let cas_sha_root = tmp.path().join("cas/sha256");
        let cas_tmp = tmp.path().join("cas/tmp");
        fs::create_dir_all(&cas_sha_root).unwrap();
        fs::create_dir_all(&cas_tmp).unwrap();
        let mut outcome = StreamOutcome::default();
        let mut logs = LogCollector::new();

        let small_blob = BlobRef {
            sha256: expected_sha.clone(),
            size: expected_bytes.len() as u64,
            filename: "jq-1.6-14.el9.x86_64.rpm".into(),
        };
        let err = stream_batch_into_cas(
            &http,
            &cfg,
            std::slice::from_ref(&small_blob),
            &cas_sha_root,
            &cas_tmp,
            &mut outcome,
            &mut logs,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("blob_sha256_mismatch"), "{err}");
        assert!(!cas_sha_root
            .join(&expected_sha[..2])
            .join(format!("{expected_sha}.rpm"))
            .exists());

        let err2 = download_large_blob_with_resume(
            &http,
            &cfg,
            &small_blob,
            &cas_sha_root,
            &cas_tmp,
            &mut outcome,
            &mut logs,
        )
        .unwrap_err()
        .to_string();
        assert!(err2.contains("blob_sha256_mismatch"), "{err2}");
        assert!(!cas_tmp.join(format!("{expected_sha}.part")).exists());

        server_thread.join().unwrap();
    }

    #[test]
    fn write_stage_repo_file_embeds_signed_third_party_gpg_keys_with_gpgcheck_on() {
        let tmp = tempfile::tempdir().unwrap();
        let repos_d = tmp.path().join("repos.d");
        let stage_repo = tmp.path().join("stage-repo");
        fs::create_dir_all(&stage_repo).unwrap();
        let keys = vec![
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nFAKE-TEMURIN-KEY\n-----END PGP PUBLIC KEY BLOCK-----"
                .to_string(),
            "not-a-valid-key".to_string(),
        ];
        write_stage_repo_file(&repos_d, &stage_repo, &keys).unwrap();
        let repo_txt = fs::read_to_string(repos_d.join("rhelmgr-stage.repo")).unwrap();
        assert!(repo_txt.contains("gpgcheck=1"));
        assert!(repo_txt.contains("gpgkey="));
        assert!(repo_txt.contains("gpg-keys/key-0.asc"));
        assert!(!repo_txt.contains("key-1.asc"));
        let staged_key = fs::read_to_string(stage_repo.join("gpg-keys").join("key-0.asc")).unwrap();
        assert!(staged_key.contains("FAKE-TEMURIN-KEY"));
    }

    #[test]
    fn agent_self_update_plan_validation_and_elf_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(keypair.public_key().as_ref());
        let cfg = test_cfg(tmp.path(), &pub_hex);
        let journal = tmp.path().join("executed_plans.json");

        // Missing spec must fail closed.
        let missing = base_plan("agt-test-1", "agent_self_update");
        let env_missing = sign_test_plan(&keypair, &missing);
        let err = verify_envelope_and_plan(&env_missing, &cfg, 1500, &journal)
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing_agent_update_spec"), "{err}");

        // Disallowed path traversal must fail closed.
        let mut bad_path = base_plan("agt-test-1", "agent_self_update");
        bad_path.agent_update = Some(AgentBinaryUpdatePlan {
            version: "0.5.0".into(),
            arch: env::consts::ARCH.into(),
            filename: "rhel-sec-scanner-linux-x86_64".into(),
            sha256: "a".repeat(64),
            size: 1024,
            download_path: "/downloads/../etc/passwd".into(),
        });
        let env_bad_path = sign_test_plan(&keypair, &bad_path);
        assert!(
            verify_envelope_and_plan(&env_bad_path, &cfg, 1500, &journal)
                .unwrap_err()
                .to_string()
                .contains("disallowed_agent_update_download_path")
        );

        // Arch mismatch must fail closed.
        let mut bad_arch = base_plan("agt-test-1", "agent_self_update");
        bad_arch.agent_update = Some(AgentBinaryUpdatePlan {
            version: "0.5.0".into(),
            arch: "s390x".into(),
            filename: "rhel-sec-scanner-linux-s390x".into(),
            sha256: "a".repeat(64),
            size: 1024,
            download_path: "/downloads/rhel-sec-scanner-linux-s390x".into(),
        });
        let env_bad_arch = sign_test_plan(&keypair, &bad_arch);
        assert!(
            verify_envelope_and_plan(&env_bad_arch, &cfg, 1500, &journal)
                .unwrap_err()
                .to_string()
                .contains("agent_update_arch_mismatch")
        );

        // Valid signed plan passes verification.
        let mut valid = base_plan("agt-test-1", "agent_self_update");
        valid.agent_update = Some(AgentBinaryUpdatePlan {
            version: "0.5.0-agent-self-update".into(),
            arch: env::consts::ARCH.into(),
            filename: format!("rhel-sec-scanner-linux-{}", env::consts::ARCH),
            sha256: "b".repeat(64),
            size: 2048,
            download_path: format!("/downloads/rhel-sec-scanner-linux-{}", env::consts::ARCH),
        });
        let env_valid = sign_test_plan(&keypair, &valid);
        let parsed = verify_envelope_and_plan(&env_valid, &cfg, 1500, &journal).unwrap();
        assert_eq!(parsed.action_kind, "agent_self_update");

        // Non-ELF file must be rejected by verify_elf64_for_host.
        let fake_elf = tmp.path().join("not-elf");
        fs::write(&fake_elf, b"#!/bin/sh\necho hi\n").unwrap();
        assert!(verify_elf64_for_host(&fake_elf).is_err());

        // Current test binary itself is a valid host ELF64 binary.
        let exe = env::current_exe().unwrap();
        assert!(verify_elf64_for_host(&exe).is_ok());
    }
}
