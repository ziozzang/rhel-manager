//! K3s-style node bootstrapping, auto-service/daemon lifecycle, periodic jittered scanning,
//! local spooling, and clean uninstallation for `rhel-sec-scanner`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use clap::{Parser, Subcommand};
use flate2::write::GzEncoder;
use flate2::Compression;
use rhel_agent_exec::system::is_effective_root;
use rhel_core::model::InstalledPackage;
use rhel_core::sha256::sha256_hex;
use rhel_proc::{Endpoint, Redactor};
use rhel_rpmdb::{open_regular, select_backend, Backend};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::host_facts::{self, MacMode};
use crate::spool::{ensure_private_dir, SpoolManager};

const DEFAULT_INTERVAL_SECS: u64 = 21_600;
const DEFAULT_JITTER_SECS: u64 = 900;
const DEFAULT_JOB_POLL_SECS: u64 = 10;
const DEFAULT_NON_RPM_INTERVAL_SECS: u64 = 43_200;
const RPMDB_WATCH_TICK_SECS: u64 = 1;
const RPMDB_DEBOUNCE_SECS: u64 = 4;
const MAX_NON_RPM_PACKAGES: usize = 2000;
const MAX_BACKOFF_SECS: u64 = 900;
const MAX_RAW_RPMDB_READ: u64 = 64 << 20;
const RPMDB_CANDIDATE_DIRS: [&str; 3] = ["/var/lib/rpm", "/usr/lib/sysimage/rpm", "/usr/share/rpm"];
const SYSTEM_UNIT_PATH: &str = "/etc/systemd/system/rhel-agent.service";

static SCAN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceMode {
    SystemdSystem,
    SystemdUser,
    DetachedDaemon,
}

impl ServiceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemdSystem => "systemd-system",
            Self::SystemdUser => "systemd-user",
            Self::DetachedDaemon => "daemon",
        }
    }
}

/// Pure testable detector for service management mode across root, non-root, and container hosts.
pub fn detect_service_mode_with(
    is_root: bool,
    pid1_comm: Option<&str>,
    run_systemd_dir: bool,
    systemctl_system_ok: bool,
    systemctl_user_ok: bool,
) -> ServiceMode {
    if !run_systemd_dir {
        return ServiceMode::DetachedDaemon;
    }
    if is_root {
        if pid1_comm == Some("systemd") || systemctl_system_ok {
            ServiceMode::SystemdSystem
        } else {
            ServiceMode::DetachedDaemon
        }
    } else if systemctl_user_ok {
        ServiceMode::SystemdUser
    } else {
        ServiceMode::DetachedDaemon
    }
}

pub fn detect_service_mode() -> ServiceMode {
    let is_root = is_effective_root();
    let run_systemd_dir = Path::new("/run/systemd/system").is_dir();
    let pid1_comm = fs::read_to_string("/proc/1/comm")
        .ok()
        .map(|s| s.trim().to_string());
    let has_systemctl = Command::new("systemctl")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let sys_ok = if is_root && run_systemd_dir && has_systemctl {
        Command::new("systemctl")
            .args(["is-system-running", "--quiet"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    } else {
        false
    };
    let user_ok = if !is_root && run_systemd_dir && has_systemctl {
        Command::new("systemctl")
            .args(["--user", "status"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| matches!(s.code(), Some(0 | 3 | 4)))
    } else {
        false
    };
    detect_service_mode_with(
        is_root,
        pid1_comm.as_deref(),
        run_systemd_dir,
        sys_ok,
        user_ok,
    )
}

pub fn render_systemd_unit(
    bin_path: &Path,
    config_path: &Path,
    state_dir: &Path,
    is_user_unit: bool,
) -> String {
    let exec_line = format!(
        "{} agent-daemon --config {}",
        bin_path.display(),
        config_path.display()
    );
    let wanted_by = if is_user_unit {
        "default.target"
    } else {
        "multi-user.target"
    };
    let rw_line = if is_user_unit {
        String::new()
    } else {
        format!("ReadWritePaths={}\n", state_dir.display())
    };
    format!(
        "[Unit]\n\
         Description=RHEL Manager Security Scanner Agent\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_line}\n\
         Restart=always\n\
         RestartSec=10\n\
         Nice=10\n\
         MemoryMax=128M\n\
         CPUQuota=20%\n\
         UMask=0077\n\
         {rw_line}\n\
         [Install]\n\
         WantedBy={wanted_by}\n"
    )
}

fn default_job_poll_secs() -> u64 {
    DEFAULT_JOB_POLL_SECS
}

fn default_non_rpm_interval_secs() -> u64 {
    DEFAULT_NON_RPM_INTERVAL_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server_url: String,
    pub agent_id: String,
    pub hostname: String,
    pub agent_token: String,
    #[serde(default)]
    pub signing_pubkey_hex: String,
    #[serde(default)]
    pub root_pubkey_hex: String,
    #[serde(default = "default_job_poll_secs")]
    pub job_poll_secs: u64,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub mac_mode: MacMode,
    pub interval_secs: u64,
    pub jitter_secs: u64,
    #[serde(default = "default_non_rpm_interval_secs")]
    pub non_rpm_interval_secs: u64,
    pub service_mode: String,
    pub state_dir: PathBuf,
    pub pid_file: PathBuf,
    pub log_file: PathBuf,
    #[serde(default)]
    pub rpmdb_path: Option<PathBuf>,
    #[serde(default)]
    pub installed_bin: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct LastScanState {
    last_success_unix: Option<u64>,
    #[serde(default)]
    last_non_rpm_unix: Option<u64>,
    last_state_hash: String,
    last_scan_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct RpmdbFingerprint {
    entries: Vec<(PathBuf, u64, i64, i64, u64)>,
}

/// Captures a lightweight stat-based fingerprint of the active rpmdb files (including SQLite WAL/SHM).
pub(crate) fn capture_rpmdb_fingerprint(explicit_rpmdb: Option<&Path>) -> RpmdbFingerprint {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(p) = explicit_rpmdb {
        paths.push(p.to_path_buf());
        let mut wal = p.as_os_str().to_owned();
        wal.push("-wal");
        paths.push(PathBuf::from(wal));
        let mut shm = p.as_os_str().to_owned();
        shm.push("-shm");
        paths.push(PathBuf::from(shm));
    } else if let Some(db) = find_rpmdb_path(None) {
        paths.push(db.clone());
        let mut wal = db.as_os_str().to_owned();
        wal.push("-wal");
        paths.push(PathBuf::from(wal));
        let mut shm = db.as_os_str().to_owned();
        shm.push("-shm");
        paths.push(PathBuf::from(shm));
    } else {
        for dir in RPMDB_CANDIDATE_DIRS {
            for f in ["rpmdb.sqlite", "rpmdb.sqlite-wal", "Packages"] {
                paths.push(Path::new(dir).join(f));
            }
        }
    }
    let mut entries = Vec::new();
    for p in paths {
        if let Ok(md) = fs::metadata(&p) {
            if md.is_file() {
                entries.push((p, md.len(), md.mtime(), md.mtime_nsec(), md.ino()));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    RpmdbFingerprint { entries }
}

/// Pure, testable debounce state machine for real-time rpmdb change detection.
#[derive(Debug, Clone)]
pub(crate) struct RpmdbWatchState {
    last_synced: RpmdbFingerprint,
    pending_fp: Option<RpmdbFingerprint>,
    pending_since: Option<std::time::Instant>,
}

impl RpmdbWatchState {
    pub(crate) fn new(initial: RpmdbFingerprint) -> Self {
        Self {
            last_synced: initial,
            pending_fp: None,
            pending_since: None,
        }
    }

    /// Observes the current rpmdb fingerprint. Returns `true` only after a change from
    /// `last_synced` has remained stable (unchanged) for at least `debounce`.
    pub(crate) fn observe(
        &mut self,
        now: std::time::Instant,
        current: RpmdbFingerprint,
        debounce: Duration,
    ) -> bool {
        if current.entries.is_empty() || current == self.last_synced {
            self.pending_fp = None;
            self.pending_since = None;
            return false;
        }
        if self.pending_fp.as_ref() != Some(&current) {
            self.pending_fp = Some(current);
            self.pending_since = Some(now);
            return false;
        }
        if let Some(since) = self.pending_since {
            now.saturating_duration_since(since) >= debounce
        } else {
            self.pending_since = Some(now);
            false
        }
    }

    pub(crate) fn mark_synced(&mut self, fp: RpmdbFingerprint) {
        self.last_synced = fp;
        self.pending_fp = None;
        self.pending_since = None;
    }

    pub(crate) fn defer_pending(&mut self, now: std::time::Instant) {
        self.pending_since = Some(now);
    }
}

#[derive(Parser)]
#[command(name = "rhel-sec-scanner")]
struct AgentCli {
    #[command(subcommand)]
    cmd: AgentCmd,
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Enroll host with a one-time token, upload initial scan, and register service/daemon.
    Bootstrap {
        #[arg(long)]
        server: String,
        #[arg(long, default_value = "RHEL_TOKEN")]
        token_env: String,
        #[arg(long, default_value = "")]
        tags: String,
        #[arg(long, default_value = "")]
        owner: String,
        #[arg(long, value_enum, default_value_t = MacMode::Off)]
        mac_mode: MacMode,
        #[arg(long, default_value_t = DEFAULT_INTERVAL_SECS)]
        interval: u64,
        #[arg(long, default_value_t = DEFAULT_JITTER_SECS)]
        jitter: u64,
        #[arg(long, default_value_t = DEFAULT_JOB_POLL_SECS)]
        job_poll_secs: u64,
        #[arg(long)]
        no_service: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long)]
        rpmdb: Option<PathBuf>,
        #[arg(long)]
        simulate_root: bool,
    },
    /// Run periodic jittered host snapshot scans and upload to control server.
    #[command(name = "agent-daemon")]
    AgentDaemon {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        once: bool,
    },
    /// Stop and disable service/daemon, remove config/state, and clean up agent binary.
    Uninstall {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        keep_binary: bool,
    },
}

pub fn run_subcommand(sub: &str) -> Result<()> {
    let argv: Vec<std::ffi::OsString> = env::args_os().collect();
    let cli =
        AgentCli::try_parse_from(&argv).with_context(|| format!("parse `{sub}` arguments"))?;
    match cli.cmd {
        AgentCmd::Bootstrap {
            server,
            token_env,
            tags,
            owner,
            mac_mode,
            interval,
            jitter,
            job_poll_secs,
            no_service,
            config,
            state_dir,
            hostname,
            rpmdb,
            simulate_root,
        } => run_bootstrap(BootstrapOpts {
            server,
            token_env,
            tags,
            owner,
            mac_mode,
            interval: interval.max(5),
            jitter,
            job_poll_secs: job_poll_secs.max(1),
            no_service,
            config,
            state_dir,
            hostname,
            rpmdb,
            simulate_root,
        }),
        AgentCmd::AgentDaemon { config, once } => run_daemon(config, once),
        AgentCmd::Uninstall {
            config,
            keep_binary,
        } => run_uninstall(config, keep_binary),
    }
}

struct BootstrapOpts {
    server: String,
    token_env: String,
    tags: String,
    owner: String,
    mac_mode: MacMode,
    interval: u64,
    jitter: u64,
    job_poll_secs: u64,
    no_service: bool,
    config: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    hostname: Option<String>,
    rpmdb: Option<PathBuf>,
    simulate_root: bool,
}

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn default_config_path(is_root: bool) -> PathBuf {
    if is_root {
        PathBuf::from("/etc/rhel-manager/agent.json")
    } else {
        home_dir().join(".config/rhel-manager/agent.json")
    }
}

pub fn default_state_dir(is_root: bool) -> PathBuf {
    if is_root {
        PathBuf::from("/var/lib/rhel-manager-agent")
    } else if let Some(xdg) = env::var_os("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
        PathBuf::from(xdg).join("rhel-manager-agent")
    } else {
        home_dir().join(".local/state/rhel-manager-agent")
    }
}

fn user_unit_path() -> PathBuf {
    home_dir().join(".config/systemd/user/rhel-agent.service")
}

pub fn write_config_0600(path: &Path, cfg: &AgentConfig) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let body = serde_json::to_vec_pretty(cfg)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(&body)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow!("persist config {}: {}", path.display(), e.error))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn load_config_0600(path: &Path) -> Result<AgentConfig> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat agent config {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "agent config {} must be a regular non-symlink file",
            path.display()
        );
    }
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "agent config {} permissions {:o} are too permissive; expected 0600",
            path.display(),
            mode & 0o777
        );
    }
    let raw = fs::read(path).with_context(|| format!("read agent config {}", path.display()))?;
    let cfg: AgentConfig =
        serde_json::from_slice(&raw).with_context(|| format!("parse {}", path.display()))?;
    Ok(cfg)
}

/// Deterministic-bounds jitter in `0..=jitter_secs` using a supplied seed value.
pub fn compute_jitter_with_seed(jitter_secs: u64, rand_u64: u64) -> u64 {
    if jitter_secs == 0 {
        return 0;
    }
    if jitter_secs == u64::MAX {
        rand_u64
    } else {
        rand_u64 % (jitter_secs + 1)
    }
}

/// Generates uniform random jitter in `0..=jitter_secs` via OS CSPRNG (`getrandom`).
pub fn compute_jitter_secs(jitter_secs: u64) -> u64 {
    if jitter_secs == 0 {
        return 0;
    }
    let mut buf = [0u8; 8];
    if getrandom::getrandom(&mut buf).is_err() {
        return 0;
    }
    compute_jitter_with_seed(jitter_secs, u64::from_le_bytes(buf))
}

/// Returns true when the last successful scan is missing or older than `interval_secs`.
pub fn should_catch_up(last_success_unix: Option<u64>, now_unix: u64, interval_secs: u64) -> bool {
    last_success_unix.is_none_or(|ts| now_unix.saturating_sub(ts) >= interval_secs)
}

/// Computes the next sleep delay in seconds, factoring in catch-up and jitter.
pub fn next_cycle_delay_secs(
    last_success_unix: Option<u64>,
    now_unix: u64,
    interval_secs: u64,
    jitter: u64,
) -> u64 {
    if should_catch_up(last_success_unix, now_unix, interval_secs) {
        jitter
    } else {
        let last = last_success_unix.unwrap_or(now_unix);
        interval_secs
            .saturating_sub(now_unix.saturating_sub(last))
            .saturating_add(jitter)
    }
}

/// Computes exponential backoff in seconds (5s * 2^failures, capped at 900s + bounded jitter).
pub fn backoff_secs_with_seed(consecutive_failures: u32, jitter_secs: u64, rand_u64: u64) -> u64 {
    let exp = consecutive_failures.min(8);
    let base = 5u64.saturating_mul(1u64 << exp).min(MAX_BACKOFF_SECS);
    base.saturating_add(compute_jitter_with_seed(jitter_secs.min(30), rand_u64))
}

fn backoff_secs(consecutive_failures: u32, jitter_secs: u64) -> u64 {
    let mut buf = [0u8; 8];
    let seed = if getrandom::getrandom(&mut buf).is_ok() {
        u64::from_le_bytes(buf)
    } else {
        0
    };
    backoff_secs_with_seed(consecutive_failures, jitter_secs, seed)
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn make_http_agent() -> ureq::Agent {
    let cfg = ureq::config::Config::builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .build();
    ureq::Agent::new_with_config(cfg)
}

fn http_post_json(
    agent: &ureq::Agent,
    url: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let mut req = agent
        .post(url)
        .header("Content-Type", "application/json; charset=utf-8");
    if let Some(tok) = bearer.filter(|s| !s.is_empty()) {
        req = req.header("Authorization", &format!("Bearer {tok}"));
    }
    let mut resp = req.send(body).with_context(|| format!("HTTP POST {url}"))?;
    let status = resp.status().as_u16();
    let bytes = resp.body_mut().read_to_vec()?;
    Ok((status, bytes))
}

fn read_hostname(override_host: Option<&str>) -> String {
    if let Some(h) = override_host.map(str::trim).filter(|s| !s.is_empty()) {
        return h.to_string();
    }
    if let Ok(h) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() && trimmed != "(none)" {
            return trimmed.to_string();
        }
    }
    if let Ok(h) = fs::read_to_string("/etc/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    super::run_cmd_trim("hostname", &[]).unwrap_or_else(|| "rhel-node".to_string())
}

fn read_kernel() -> String {
    if let Ok(k) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let t = k.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    super::run_cmd_trim("uname", &["-r"]).unwrap_or_default()
}

fn read_arch() -> String {
    super::run_cmd_trim("uname", &["-m"]).unwrap_or_else(|| env::consts::ARCH.to_string())
}

fn read_os_release_map() -> (String, String, Value) {
    let mut map = BTreeMap::new();
    let content = fs::read_to_string("/etc/os-release")
        .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    let os_name = map
        .get("NAME")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Red Hat Enterprise Linux".to_string());
    let os_ver = map
        .get("VERSION_ID")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "9".to_string());
    let os_json = json!({
        "id": map.get("ID").cloned().unwrap_or_default(),
        "name": os_name,
        "version_id": os_ver,
        "pretty_name": map.get("PRETTY_NAME").cloned().unwrap_or_default(),
        "platform_id": map.get("PLATFORM_ID").cloned().unwrap_or_default(),
        "cpe_name": map.get("CPE_NAME").cloned().unwrap_or_default(),
    });
    (os_name, os_ver, os_json)
}

fn read_machine_id() -> String {
    fs::read_to_string("/etc/machine-id")
        .or_else(|_| fs::read_to_string("/var/lib/dbus/machine-id"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn find_rpmdb_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    let mut sqlite: Option<(SystemTime, PathBuf)> = None;
    let mut bdb: Option<(SystemTime, PathBuf)> = None;
    let mut seen = BTreeSet::new();
    for dir in RPMDB_CANDIDATE_DIRS {
        let dir_path = Path::new(dir);
        let Ok(canon_dir) = dir_path.canonicalize() else {
            continue;
        };
        if !seen.insert(canon_dir) {
            continue;
        }
        for (name, slot) in [("rpmdb.sqlite", &mut sqlite), ("Packages", &mut bdb)] {
            let candidate = dir_path.join(name);
            if let Ok(meta) = fs::symlink_metadata(&candidate) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    if let Ok(mtime) = meta.modified() {
                        if slot.as_ref().is_none_or(|(old, _)| mtime > *old) {
                            *slot = Some((mtime, candidate));
                        }
                    }
                }
            }
        }
    }
    select_backend(sqlite.as_ref().map(|x| x.0), bdb.as_ref().map(|x| x.0)).and_then(
        |sel| match sel.backend {
            Backend::Sqlite => sqlite.map(|x| x.1),
            Backend::BerkeleyDb => bdb.map(|x| x.1),
        },
    )
}

fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = open_regular(path).with_context(|| format!("open {}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        bail!("{} exceeds {} byte limit", path.display(), max_bytes);
    }
    Ok(buf)
}

fn gzip_compress(raw: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw)?;
    Ok(enc.finish()?)
}

fn collect_rpm_and_raw(
    explicit_rpmdb: Option<&Path>,
) -> (Vec<InstalledPackage>, usize, Option<Value>, String) {
    if let Some(db_path) = find_rpmdb_path(explicit_rpmdb) {
        if let Ok(raw_bytes) = read_bounded_regular(&db_path, MAX_RAW_RPMDB_READ) {
            let wal_path = {
                let mut os = db_path.as_os_str().to_owned();
                os.push("-wal");
                PathBuf::from(os)
            };
            let wal_bytes = read_bounded_regular(&wal_path, MAX_RAW_RPMDB_READ)
                .ok()
                .filter(|w| !w.is_empty());

            let mut wal_cur = wal_bytes.as_ref().map(std::io::Cursor::new);
            if let Ok(snap) = rhel_rpmdb::read_snapshot(
                std::io::Cursor::new(&raw_bytes),
                wal_cur.as_mut().map(|c| c as &mut dyn rhel_rpmdb::ReadSeek),
            ) {
                let backend = match snap.backend {
                    Backend::Sqlite => "sqlite",
                    Backend::BerkeleyDb => "bdb",
                };
                let mut packages: Vec<InstalledPackage> = snap
                    .packages
                    .into_iter()
                    .map(rhel_rpmdb::Package::into_installed)
                    .collect();
                packages.sort_by(|a, b| a.name.cmp(&b.name));
                let raw_sha = sha256_hex(&raw_bytes);
                if let Ok(gz) = gzip_compress(&raw_bytes) {
                    let mut raw_obj = json!({
                        "present": true,
                        "backend": backend,
                        "compression": "gzip",
                        "sha256": raw_sha,
                        "uncompressed_bytes": raw_bytes.len(),
                        "compressed_bytes": gz.len(),
                        "bad_blobs": snap.bad_blobs,
                        "data_b64": BASE64.encode(&gz),
                    });
                    if let Some(wb) = wal_bytes {
                        if let Ok(wgz) = gzip_compress(&wb) {
                            raw_obj["wal_b64"] = Value::String(BASE64.encode(&wgz));
                        }
                    }
                    return (packages, snap.bad_blobs, Some(raw_obj), raw_sha);
                }
            }
        }
    }

    // Fallback to live `rpm` CLI if direct rpmdb is unavailable.
    if let Ok(scan) = super::collect_live_rhel_cli("", "host", "", "", "") {
        let hash_material: String = scan
            .packages
            .iter()
            .map(|p| format!("{}:{}-{}.{}\n", p.name, p.epoch, p.version, p.release))
            .collect();
        let pkg_sha = sha256_hex(hash_material.as_bytes());
        return (scan.packages, 0, None, pkg_sha);
    }
    (Vec::new(), 0, None, sha256_hex(b"empty"))
}

fn collect_proc_context() -> (Value, Vec<Value>, bool) {
    let Ok(snap) = rhel_proc::collect(Path::new("/proc"), &Redactor::default()) else {
        return (
            json!({"available": false, "processes": [], "mapped_libs": [], "listeners": [], "services": []}),
            Vec::new(),
            false,
        );
    };

    let mut all_mapped_libs = BTreeSet::new();
    let mut deleted_libs_all = BTreeSet::new();
    let mut service_units: BTreeMap<String, (Vec<u32>, BTreeSet<String>)> = BTreeMap::new();
    let mut processes_json = Vec::new();

    for p in &snap.processes {
        let libs: Vec<String> = p
            .mappings
            .libraries
            .iter()
            .map(|path| {
                let s = path.to_string_lossy().into_owned();
                all_mapped_libs.insert(s.clone());
                s
            })
            .collect();
        let del_libs: Vec<String> = p
            .mappings
            .deleted_libraries
            .iter()
            .map(|path| {
                let s = path.to_string_lossy().into_owned();
                deleted_libs_all.insert(s.clone());
                s
            })
            .collect();
        if let Some(unit) = &p.cgroup.unit {
            let entry = service_units.entry(unit.clone()).or_default();
            entry.0.push(p.id.pid);
            for d in &del_libs {
                entry.1.insert(d.clone());
            }
        }
        processes_json.push(json!({
            "pid": p.id.pid,
            "ppid": p.ppid,
            "comm": p.comm,
            "uid": p.uid,
            "unit": p.cgroup.unit,
            "container_id": p.cgroup.container_id,
            "exe": p.exe.as_ref().map(|e| e.path.to_string_lossy().into_owned()),
            "deleted_exe": p.exe.as_ref().is_some_and(|e| e.deleted),
            "mapped_libs": libs,
            "deleted_libs": del_libs,
        }));
    }

    let listeners_json: Vec<Value> = snap
        .listeners
        .iter()
        .filter_map(|s| match s.socket.endpoint {
            Endpoint::Inet(addr) => Some(json!({
                "endpoint": addr.to_string(),
                "protocol": s.socket.protocol.name(),
                "netns": s.netns_inode,
                "pids": s.owners.iter().map(|o| o.pid).collect::<Vec<_>>(),
            })),
            _ => None,
        })
        .collect();

    let mut services_json = Vec::new();
    for (unit, (pids, del)) in service_units {
        let state = if del.is_empty() {
            "running"
        } else {
            "needs-restart"
        };
        services_json.push(json!({
            "unit": unit,
            "state": state,
            "pids": pids,
            "deleted_libs": del.into_iter().collect::<Vec<_>>(),
            "packages": Vec::<String>::new(),
        }));
    }

    let mapped_libs_vec: Vec<String> = all_mapped_libs.into_iter().collect();
    let proc_json = json!({
        "available": true,
        "partial": snap.coverage.partial(),
        "privilege": format!("{:?}", snap.credentials.level),
        "process_count": processes_json.len(),
        "processes": processes_json,
        "mapped_libs": mapped_libs_vec,
        "deleted_libs": deleted_libs_all.into_iter().collect::<Vec<_>>(),
        "listeners": listeners_json,
        "services": services_json,
    });
    let reboot_hint = false;
    (proc_json, services_json, reboot_hint)
}

fn ecosystem_label(eco: rhel_sbom::Ecosystem) -> &'static str {
    match eco {
        rhel_sbom::Ecosystem::PyPi => "python",
        rhel_sbom::Ecosystem::Npm => "npm",
        rhel_sbom::Ecosystem::Maven => "java",
        rhel_sbom::Ecosystem::Golang => "golang",
        rhel_sbom::Ecosystem::Cargo => "rust",
    }
}

/// Scans the host rootfs for non-RPM software artifacts (Python, Node.js, Java JAR, Go/Rust binaries)
/// excluding files already owned by installed RPM packages.
pub(crate) fn collect_non_rpm_inventory(explicit_rpmdb: Option<&Path>) -> Value {
    let started = std::time::Instant::now();
    let ts = unix_now();
    let mut owners: BTreeMap<PathBuf, Option<usize>> = BTreeMap::new();
    let mut rpmdb_rel: Option<PathBuf> = None;

    if let Some(db_path) = find_rpmdb_path(explicit_rpmdb) {
        if let Ok(rel) = db_path.strip_prefix("/") {
            rpmdb_rel = Some(rel.to_path_buf());
        }
        if let Ok(raw_bytes) = read_bounded_regular(&db_path, MAX_RAW_RPMDB_READ) {
            let wal_path = {
                let mut os = db_path.as_os_str().to_owned();
                os.push("-wal");
                PathBuf::from(os)
            };
            let wal_bytes = read_bounded_regular(&wal_path, MAX_RAW_RPMDB_READ)
                .ok()
                .filter(|w| !w.is_empty());
            let mut wal_cur = wal_bytes.as_ref().map(std::io::Cursor::new);
            if let Ok(snap) = rhel_rpmdb::read_snapshot(
                std::io::Cursor::new(&raw_bytes),
                wal_cur.as_mut().map(|c| c as &mut dyn rhel_rpmdb::ReadSeek),
            ) {
                for (idx, pkg) in snap.packages.iter().enumerate() {
                    for file in pkg.files.iter().filter(|f| f.is_installed()) {
                        let p = PathBuf::from(std::ffi::OsString::from_vec(file.path()));
                        owners
                            .entry(p)
                            .and_modify(|slot| *slot = None)
                            .or_insert(Some(idx));
                    }
                }
            }
        }
    }

    let Ok(root_dir) = fs::File::open("/") else {
        return json!({
            "scanned_at": ts,
            "duration_ms": started.elapsed().as_millis() as u64,
            "total_count": 0,
            "truncated": false,
            "skipped_rpm_owned": 0,
            "ecosystems": {},
            "packages": [],
            "error": "cannot open rootfs /",
        });
    };
    let root = rhel_inventory_container::Rootfs::from_dir(root_dir);
    let deep_res = crate::deep::scan_rootfs(
        &root,
        &owners,
        &[],
        rpmdb_rel.as_deref(),
        crate::deep::DeepOptions {
            deep: true,
            include_rpm_owned: false,
        },
    );

    let mut eco_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let total_count = deep_res.extras.len();
    let truncated = total_count > MAX_NON_RPM_PACKAGES;
    let mut pkgs_json = Vec::with_capacity(total_count.min(MAX_NON_RPM_PACKAGES));
    for (idx, pkg) in deep_res.extras.into_iter().enumerate() {
        let eco = ecosystem_label(pkg.ecosystem);
        *eco_counts.entry(eco).or_insert(0) += 1;
        if idx < MAX_NON_RPM_PACKAGES {
            pkgs_json.push(json!({
                "ecosystem": eco,
                "name": pkg.name,
                "version": pkg.version.unwrap_or_default(),
                "purl": pkg.purl,
                "origin_file": pkg.origin_file.unwrap_or_default(),
                "sha256": pkg.sha256.unwrap_or_default(),
            }));
        }
    }

    json!({
        "scanned_at": ts,
        "duration_ms": started.elapsed().as_millis() as u64,
        "total_count": total_count,
        "truncated": truncated,
        "skipped_rpm_owned": deep_res.skipped_rpm_owned,
        "ecosystems": eco_counts,
        "packages": pkgs_json,
    })
}

/// Fast post-patch rpmdb snapshot: reads rpmdb directly in-process via `rhel-rpmdb`
/// plus `/etc/os-release` and `/proc` runtime context, skipping slow hardware/DNF CLI probes
/// so the server's rpmdb & CVE verdicts are updated within ~50-100ms right after `dnf` finishes.
pub(crate) fn upload_fast_rpmdb_snapshot(
    http: &ureq::Agent,
    cfg: &AgentConfig,
) -> Result<(String, usize, u128)> {
    upload_fast_rpmdb_snapshot_with_trigger(http, cfg, "post_patch")
}

pub(crate) fn upload_fast_rpmdb_snapshot_with_trigger(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    sync_trigger: &str,
) -> Result<(String, usize, u128)> {
    let started = std::time::Instant::now();
    let ts = unix_now();
    let seq = SCAN_SEQ.fetch_add(1, Ordering::Relaxed);
    let snapshot_id = format!("{}-snap-{ts}-{seq}", super::sanitize_id(&cfg.hostname));
    let (os_name, os_version, os_release) = read_os_release_map();
    let kernel = read_kernel();
    let arch = read_arch();
    let machine_id = read_machine_id();
    let root_capable = is_effective_root();
    let is_container =
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();

    let (packages, bad_blobs, raw_rpmdb, rpmdb_sha) =
        collect_rpm_and_raw(cfg.rpmdb_path.as_deref());
    let pkg_count = packages.len();
    let (proc_val, services_val, reboot_required) = collect_proc_context();
    let state_hash = sha256_hex(format!("{rpmdb_sha}|{kernel}|{os_version}").as_bytes());
    let pkgs_json: Vec<Value> = packages
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "epoch": p.epoch,
                "version": p.version,
                "release": p.release,
                "arch": p.arch,
                "install_time": p.install_time,
                "source_rpm": p.source_rpm,
                "provides": p.provides,
                "requires": p.requires,
            })
        })
        .collect();

    let mut body = json!({
        "snapshot_id": snapshot_id,
        "scan_id": snapshot_id,
        "hostname": cfg.hostname,
        "os_name": os_name,
        "os_version": os_version,
        "arch": arch,
        "kernel": kernel,
        "scanned_at": ts,
        "scanner_version": super::SCANNER_VERSION,
        "state_hash": state_hash,
        "sync_trigger": sync_trigger,
        "owner": cfg.owner,
        "tags": cfg.tags,
        "service_mode": cfg.service_mode,
        "root_capable": root_capable,
        "reboot_required": reboot_required,
        "meta": {
            "target_type": if is_container { "container" } else { "host" },
            "machine_id": machine_id,
            "tags": cfg.tags,
            "rpmdb_bad_blobs": bad_blobs,
            "sync_trigger": sync_trigger,
        },
        "os_release": os_release,
        "packages": pkgs_json,
        "services": services_val,
        "proc": proc_val,
    });
    if let Some(raw) = raw_rpmdb {
        body["raw_rpmdb"] = raw;
    }
    let bytes = serde_json::to_vec(&body)?;
    let resp = upload_payload_bytes(http, cfg, &bytes)?;
    let prev = load_last_scan_state(&cfg.state_dir);
    let st = LastScanState {
        last_success_unix: Some(unix_now()),
        last_non_rpm_unix: prev.last_non_rpm_unix,
        last_state_hash: state_hash,
        last_scan_id: snapshot_id.clone(),
    };
    let _ = save_last_scan_state(&cfg.state_dir, &st);
    let resp_id = resp
        .get("snapshot_id")
        .and_then(Value::as_str)
        .unwrap_or(&snapshot_id)
        .to_string();
    Ok((resp_id, pkg_count, started.elapsed().as_millis()))
}

#[cfg(test)]
fn build_snapshot_payload(cfg: &AgentConfig) -> Result<(String, String, Vec<u8>)> {
    let (id, hash, bytes, _pkg_cnt, _non_rpm_cnt) =
        build_snapshot_payload_with_options(cfg, false, "periodic")?;
    Ok((id, hash, bytes))
}

fn build_snapshot_payload_with_options(
    cfg: &AgentConfig,
    include_non_rpm: bool,
    sync_trigger: &str,
) -> Result<(String, String, Vec<u8>, usize, usize)> {
    let ts = unix_now();
    let seq = SCAN_SEQ.fetch_add(1, Ordering::Relaxed);
    let snapshot_id = format!("{}-snap-{ts}-{seq}", super::sanitize_id(&cfg.hostname));
    let (os_name, os_version, os_release) = read_os_release_map();
    let kernel = read_kernel();
    let arch = read_arch();
    let machine_id = read_machine_id();
    let hardware_facts = host_facts::collect_hardware_facts(cfg.mac_mode);
    let ip_addrs = host_facts::flatten_ip_addrs(&hardware_facts.network);
    let root_capable = is_effective_root();
    let is_container =
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();

    let (packages, bad_blobs, raw_rpmdb, rpmdb_sha) =
        collect_rpm_and_raw(cfg.rpmdb_path.as_deref());
    let pkg_count = packages.len();
    let (proc_val, services_val, reboot_required) = collect_proc_context();
    let dnf_ctx = host_facts::collect_dnf_context(&kernel);
    let dnf_val = serde_json::to_value(&dnf_ctx).unwrap_or_else(|_| json!({}));
    let hw_val = serde_json::to_value(&hardware_facts).unwrap_or_else(|_| json!({}));
    let (non_rpm_opt, non_rpm_count) = if include_non_rpm {
        let inv = collect_non_rpm_inventory(cfg.rpmdb_path.as_deref());
        let cnt = inv.get("total_count").and_then(Value::as_u64).unwrap_or(0) as usize;
        (Some(inv), cnt)
    } else {
        (None, 0)
    };

    let state_hash = sha256_hex(format!("{rpmdb_sha}|{kernel}|{os_version}").as_bytes());
    let pkgs_json: Vec<Value> = packages
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "epoch": p.epoch,
                "version": p.version,
                "release": p.release,
                "arch": p.arch,
                "install_time": p.install_time,
                "source_rpm": p.source_rpm,
                "provides": p.provides,
                "requires": p.requires,
            })
        })
        .collect();

    let mut body = json!({
        "snapshot_id": snapshot_id,
        "scan_id": snapshot_id,
        "hostname": cfg.hostname,
        "os_name": os_name,
        "os_version": os_version,
        "arch": arch,
        "kernel": kernel,
        "scanned_at": ts,
        "scanner_version": super::SCANNER_VERSION,
        "state_hash": state_hash,
        "sync_trigger": sync_trigger,
        "owner": cfg.owner,
        "tags": cfg.tags,
        "service_mode": cfg.service_mode,
        "root_capable": root_capable,
        "reboot_required": reboot_required,
        "meta": {
            "target_type": if is_container { "container" } else { "host" },
            "machine_id": machine_id,
            "ip_addrs": ip_addrs,
            "tags": cfg.tags,
            "rpmdb_bad_blobs": bad_blobs,
            "sync_trigger": sync_trigger,
        },
        "os_release": os_release,
        "packages": pkgs_json,
        "services": services_val,
        "proc": proc_val,
        "dnf": dnf_val,
        "dnf_context": dnf_val,
        "hardware_facts": hw_val,
    });
    if let Some(nr) = non_rpm_opt {
        body["non_rpm_inventory"] = nr;
    }
    if let Some(raw) = raw_rpmdb {
        body["raw_rpmdb"] = raw;
    }

    let bytes = serde_json::to_vec(&body)?;
    Ok((snapshot_id, state_hash, bytes, pkg_count, non_rpm_count))
}

/// Immediately uploads a full host snapshot (hardware, accounts, dmesg, storage, DNF, rpmdb,
/// and optional non-RPM scan) — used by the signed `force_refresh` action.
pub(crate) fn upload_full_snapshot_now(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    include_non_rpm: bool,
    sync_trigger: &str,
) -> Result<(String, usize, usize, u128)> {
    let started = std::time::Instant::now();
    let (snapshot_id, state_hash, bytes, pkg_count, non_rpm_count) =
        build_snapshot_payload_with_options(cfg, include_non_rpm, sync_trigger)?;
    let resp = upload_payload_bytes(http, cfg, &bytes)?;
    let now = unix_now();
    let prev = load_last_scan_state(&cfg.state_dir);
    let st = LastScanState {
        last_success_unix: Some(now),
        last_non_rpm_unix: if include_non_rpm {
            Some(now)
        } else {
            prev.last_non_rpm_unix
        },
        last_state_hash: state_hash,
        last_scan_id: snapshot_id.clone(),
    };
    let _ = save_last_scan_state(&cfg.state_dir, &st);
    let resp_id = resp
        .get("snapshot_id")
        .and_then(Value::as_str)
        .unwrap_or(&snapshot_id)
        .to_string();
    Ok((resp_id, pkg_count, non_rpm_count, started.elapsed().as_millis()))
}

fn load_last_scan_state(state_dir: &Path) -> LastScanState {
    let path = state_dir.join("last_scan.json");
    fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_last_scan_state(state_dir: &Path, st: &LastScanState) -> Result<()> {
    ensure_private_dir(state_dir)?;
    let path = state_dir.join("last_scan.json");
    let mut tmp = tempfile::NamedTempFile::new_in(state_dir)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(&serde_json::to_vec_pretty(st)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path)
        .map_err(|e| anyhow!("persist last_scan.json: {}", e.error))?;
    Ok(())
}

fn upload_payload_bytes(http: &ureq::Agent, cfg: &AgentConfig, bytes: &[u8]) -> Result<Value> {
    let url = format!(
        "{}/api/v1/agents/{}/snapshot",
        cfg.server_url.trim_end_matches('/'),
        cfg.agent_id
    );
    let (status, resp_bytes) = http_post_json(http, &url, Some(&cfg.agent_token), bytes)?;
    if status == 409 {
        return Ok(json!({"status": "already_uploaded"}));
    }
    if !(200..300).contains(&status) {
        bail!(
            "snapshot upload HTTP {status}: {}",
            String::from_utf8_lossy(&resp_bytes)
        );
    }
    let val: Value = serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| json!({}));
    Ok(val)
}

fn flush_spool(http: &ureq::Agent, cfg: &AgentConfig, spool: &SpoolManager) -> usize {
    let Ok(pending) = spool.list_pending() else {
        return 0;
    };
    let mut flushed = 0usize;
    for (path, _size) in pending {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if upload_payload_bytes(http, cfg, &bytes).is_ok() {
            let _ = spool.remove(&path);
            flushed += 1;
        } else {
            break;
        }
    }
    flushed
}

fn collect_and_upload_or_spool(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    spool: &SpoolManager,
) -> Result<Value> {
    collect_and_upload_or_spool_with_options(http, cfg, spool, false, "periodic")
}

fn collect_and_upload_or_spool_with_options(
    http: &ureq::Agent,
    cfg: &AgentConfig,
    spool: &SpoolManager,
    include_non_rpm: bool,
    sync_trigger: &str,
) -> Result<Value> {
    let (snapshot_id, state_hash, bytes, _pkg_cnt, _non_rpm_cnt) =
        build_snapshot_payload_with_options(cfg, include_non_rpm, sync_trigger)?;
    match upload_payload_bytes(http, cfg, &bytes) {
        Ok(resp) => {
            let now = unix_now();
            let prev = load_last_scan_state(&cfg.state_dir);
            let st = LastScanState {
                last_success_unix: Some(now),
                last_non_rpm_unix: if include_non_rpm {
                    Some(now)
                } else {
                    prev.last_non_rpm_unix
                },
                last_state_hash: state_hash,
                last_scan_id: snapshot_id,
            };
            let _ = save_last_scan_state(&cfg.state_dir, &st);
            let _ = flush_spool(http, cfg, spool);
            Ok(resp)
        }
        Err(err) => {
            let _ = spool.push(&snapshot_id, &bytes);
            Err(err)
        }
    }
}

fn run_bootstrap(opts: BootstrapOpts) -> Result<()> {
    let server_url = opts.server.trim().trim_end_matches('/').to_string();
    if !server_url.starts_with("http://") && !server_url.starts_with("https://") {
        bail!("--server must start with http:// or https://");
    }

    let enroll_token = Zeroizing::new(
        env::var(&opts.token_env)
            .with_context(|| format!("environment variable {} is not set", opts.token_env))?,
    );
    if enroll_token.trim().is_empty() {
        bail!("enrollment token in {} is empty", opts.token_env);
    }

    let is_root = is_effective_root() || opts.simulate_root;
    let detected_mode = detect_service_mode();
    let reported_mode = if opts.no_service {
        "manual".to_string()
    } else {
        detected_mode.as_str().to_string()
    };

    let hostname = read_hostname(opts.hostname.as_deref());
    let (os_name, os_version, _) = read_os_release_map();
    let arch = read_arch();
    let kernel = read_kernel();
    let machine_id = read_machine_id();
    let hardware_facts = host_facts::collect_hardware_facts(opts.mac_mode);
    let dnf_ctx = host_facts::collect_dnf_context(&kernel);
    let ip_addrs = host_facts::flatten_ip_addrs(&hardware_facts.network);
    let tags: Vec<String> = opts
        .tags
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let is_container =
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();

    let enroll_body = json!({
        "enrollment_token": enroll_token.trim(),
        "hostname": hostname,
        "os_name": os_name,
        "os_version": os_version,
        "arch": arch,
        "kernel": kernel,
        "root_capable": is_root,
        "service_mode": reported_mode,
        "owner": opts.owner.trim(),
        "tags": tags,
        "hardware_facts": hardware_facts,
        "dnf_context": dnf_ctx,
        "meta": {
            "target_type": if is_container { "container" } else { "host" },
            "machine_id": machine_id,
            "ip_addrs": ip_addrs,
            "tags": tags,
        }
    });
    let enroll_bytes = Zeroizing::new(serde_json::to_vec(&enroll_body)?);
    drop(enroll_token);

    let http = make_http_agent();
    let enroll_url = format!("{server_url}/api/v1/agents/enroll");
    let (status, resp_bytes) = http_post_json(&http, &enroll_url, None, &enroll_bytes)?;
    drop(enroll_bytes);
    if !(200..300).contains(&status) {
        bail!(
            "enrollment failed HTTP {status}: {}",
            String::from_utf8_lossy(&resp_bytes)
        );
    }

    let resp_json: Value = serde_json::from_slice(&resp_bytes)?;
    let agent_id = resp_json["agent"]["agent_id"]
        .as_str()
        .context("missing agent.agent_id in enroll response")?
        .to_string();
    let agent_token = resp_json["agent_token"]
        .as_str()
        .context("missing agent_token in enroll response")?
        .to_string();
    let signing_pubkey_hex = match resp_json["signing_pubkey_hex"]
        .as_str()
        .map(str::trim)
        .filter(|s| s.len() == 64)
    {
        Some(pk) => pk.to_ascii_lowercase(),
        None => crate::node_ops::fetch_signing_pubkey(&http, &server_url)?,
    };
    let root_pubkey_hex = resp_json["root_pubkey_hex"]
        .as_str()
        .map(str::trim)
        .filter(|s| s.len() == 64)
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let final_tags: Vec<String> = resp_json["agent"]["tags"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or(tags);
    let final_owner = resp_json["agent"]["owner"]
        .as_str()
        .unwrap_or(opts.owner.trim())
        .to_string();

    let config_path = opts
        .config
        .unwrap_or_else(|| default_config_path(is_effective_root()));
    let state_dir = opts
        .state_dir
        .unwrap_or_else(|| default_state_dir(is_effective_root()));
    ensure_private_dir(&state_dir)?;
    let pid_file = state_dir.join("rhel-agent.pid");
    let log_file = state_dir.join("rhel-agent.log");
    let current_bin = env::current_exe().ok();

    let cfg = AgentConfig {
        server_url,
        agent_id: agent_id.clone(),
        hostname: hostname.clone(),
        agent_token,
        signing_pubkey_hex,
        root_pubkey_hex,
        job_poll_secs: opts.job_poll_secs.max(1),
        tags: final_tags,
        owner: final_owner,
        mac_mode: opts.mac_mode,
        interval_secs: opts.interval,
        jitter_secs: opts.jitter,
        non_rpm_interval_secs: DEFAULT_NON_RPM_INTERVAL_SECS,
        service_mode: reported_mode.clone(),
        state_dir: state_dir.clone(),
        pid_file: pid_file.clone(),
        log_file: log_file.clone(),
        rpmdb_path: opts.rpmdb,
        installed_bin: current_bin.clone(),
    };
    write_config_0600(&config_path, &cfg)?;

    let spool = SpoolManager::new(state_dir.join("spool"));
    let initial_scan = collect_and_upload_or_spool(&http, &cfg, &spool)
        .context("initial snapshot upload failed")?;

    let mut daemon_pid: Option<u32> = None;
    if !opts.no_service {
        let bin_path = current_bin
            .as_deref()
            .unwrap_or_else(|| Path::new("/usr/local/bin/rhel-sec-scanner"));
        match detected_mode {
            ServiceMode::SystemdSystem => {
                let unit = render_systemd_unit(bin_path, &config_path, &state_dir, false);
                fs::write(SYSTEM_UNIT_PATH, unit)
                    .with_context(|| format!("write {SYSTEM_UNIT_PATH}"))?;
                run_systemctl(&["daemon-reload"])?;
                run_systemctl(&["enable", "--now", "rhel-agent.service"])?;
            }
            ServiceMode::SystemdUser => {
                let upath = user_unit_path();
                if let Some(parent) = upath.parent() {
                    fs::create_dir_all(parent)?;
                }
                let unit = render_systemd_unit(bin_path, &config_path, &state_dir, true);
                fs::write(&upath, unit).with_context(|| format!("write {}", upath.display()))?;
                run_systemctl(&["--user", "daemon-reload"])?;
                run_systemctl(&["--user", "enable", "--now", "rhel-agent.service"])?;
            }
            ServiceMode::DetachedDaemon => {
                stop_pid_daemon(&pid_file);
                daemon_pid = Some(spawn_detached_daemon(
                    bin_path,
                    &config_path,
                    &pid_file,
                    &log_file,
                )?);
            }
        }
    }

    let summary = json!({
        "status": "bootstrapped",
        "agent_id": agent_id,
        "hostname": hostname,
        "config_path": config_path,
        "state_dir": state_dir,
        "service_mode": reported_mode,
        "daemon_pid": daemon_pid,
        "initial_snapshot_id": initial_scan.get("snapshot_id").and_then(Value::as_str).unwrap_or(""),
        "initial_package_count": initial_scan.get("package_count").and_then(Value::as_u64).unwrap_or(0),
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("run systemctl {}", args.join(" ")))?;
    if !out.status.success() {
        bail!(
            "systemctl {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn spawn_detached_daemon(
    bin_path: &Path,
    config_path: &Path,
    pid_file: &Path,
    log_file: &Path,
) -> Result<u32> {
    if let Some(parent) = log_file.parent() {
        ensure_private_dir(parent)?;
    }
    let out_file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(log_file)
        .with_context(|| format!("open daemon log {}", log_file.display()))?;
    let err_file = out_file.try_clone()?;

    let mut cmd = Command::new(bin_path);
    cmd.args(["agent-daemon", "--config"])
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .process_group(0);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn {} agent-daemon", bin_path.display()))?;
    let child_pid = child.id();

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()? {
            bail!("agent-daemon exited prematurely with {status}");
        }
        if let Ok(raw) = fs::read_to_string(pid_file) {
            if let Ok(pid) = raw.trim().parse::<u32>() {
                if pid == child_pid && is_daemon_pid_alive(pid) {
                    return Ok(pid);
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    if is_daemon_pid_alive(child_pid) {
        return Ok(child_pid);
    }
    bail!("agent-daemon did not become ready within 5 seconds")
}

fn is_daemon_pid_alive(pid: u32) -> bool {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if !proc_dir.exists() {
        return false;
    }
    if let Ok(status) = fs::read_to_string(proc_dir.join("status")) {
        if status
            .lines()
            .any(|l| l.starts_with("State:") && l.contains('Z'))
        {
            return false;
        }
    }
    if let Ok(cmdline) = fs::read(proc_dir.join("cmdline")) {
        let joined = String::from_utf8_lossy(&cmdline);
        return joined.contains("agent-daemon");
    }
    false
}

struct PidGuard {
    path: PathBuf,
}

impl PidGuard {
    fn write(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let pid = std::process::id();
        let mut tmp =
            tempfile::NamedTempFile::new_in(path.parent().unwrap_or_else(|| Path::new(".")))?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        writeln!(tmp, "{pid}")?;
        tmp.as_file().sync_all()?;
        tmp.persist(path)
            .map_err(|e| anyhow!("persist pid file {}: {}", path.display(), e.error))?;
        Ok(Self {
            path: path.to_path_buf(),
        })
    }
}

impl Drop for PidGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn run_daemon(config_opt: Option<PathBuf>, once: bool) -> Result<()> {
    let config_path = config_opt.unwrap_or_else(|| default_config_path(is_effective_root()));
    let cfg = load_config_0600(&config_path)?;
    ensure_private_dir(&cfg.state_dir)?;

    let lock_path = cfg.state_dir.join("agent.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    lock_file
        .try_lock()
        .context("another rhel-sec-scanner agent-daemon instance is already running")?;

    let _pid_guard = PidGuard::write(&cfg.pid_file)?;
    let spool = SpoolManager::new(cfg.state_dir.join("spool"));
    let http = make_http_agent();

    if once {
        let _ = flush_spool(&http, &cfg, &spool);
        let res = collect_and_upload_or_spool(&http, &cfg, &spool)?;
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }

    // Safe, zero-unsafe signal handling via blocked SigSet + dedicated waiter thread.
    let stop_flag = Arc::new(AtomicBool::new(false));
    let wake = Arc::new((Mutex::new(false), Condvar::new()));
    {
        use nix::sys::signal::{SigSet, Signal};
        let mut sigset = SigSet::empty();
        sigset.add(Signal::SIGTERM);
        sigset.add(Signal::SIGINT);
        sigset
            .thread_block()
            .context("block SIGTERM/SIGINT on daemon thread")?;
        let stop_ref = Arc::clone(&stop_flag);
        let wake_ref = Arc::clone(&wake);
        thread::Builder::new()
            .name("signal-waiter".to_string())
            .spawn(move || {
                if let Ok(_sig) = sigset.wait() {
                    stop_ref.store(true, Ordering::SeqCst);
                    let (lock, cv) = &*wake_ref;
                    if let Ok(mut g) = lock.lock() {
                        *g = true;
                        cv.notify_all();
                    }
                }
            })?;
    }

    let mut consecutive_failures: u32 = 0;
    let last_st = load_last_scan_state(&cfg.state_dir);
    let now_unix = unix_now();
    let initial_delay = next_cycle_delay_secs(
        last_st.last_success_unix,
        now_unix,
        cfg.interval_secs,
        compute_jitter_secs(cfg.jitter_secs),
    );
    let non_rpm_interval = cfg.non_rpm_interval_secs.max(300);
    let initial_non_rpm_delay = next_cycle_delay_secs(
        last_st.last_non_rpm_unix,
        now_unix,
        non_rpm_interval,
        compute_jitter_secs(cfg.jitter_secs.min(60)),
    );
    let boot_inst = std::time::Instant::now();
    let mut next_scan_at = boot_inst + Duration::from_secs(initial_delay);
    let mut next_non_rpm_at = boot_inst + Duration::from_secs(initial_non_rpm_delay);
    let mut next_job_poll_at = boot_inst;
    let job_poll_dur = Duration::from_secs(cfg.job_poll_secs.max(1));
    let rpmdb_watch_tick = Duration::from_secs(RPMDB_WATCH_TICK_SECS);
    let rpmdb_debounce = Duration::from_secs(RPMDB_DEBOUNCE_SECS);
    let mut rpmdb_watch =
        RpmdbWatchState::new(capture_rpmdb_fingerprint(cfg.rpmdb_path.as_deref()));
    let mut restart_self_target: Option<PathBuf> = None;

    while !stop_flag.load(Ordering::Relaxed) {
        let now_inst = std::time::Instant::now();

        // 1. Poll for signed central node-ops jobs (and flush spooled snapshots) every `job_poll_secs`.
        if now_inst >= next_job_poll_at {
            let _ = flush_spool(&http, &cfg, &spool);
            match crate::node_ops::poll_and_execute_once(&http, &cfg) {
                Ok(crate::node_ops::PollOutcome::RestartSelf { target_bin }) => {
                    restart_self_target = Some(target_bin);
                    break;
                }
                Ok(crate::node_ops::PollOutcome::JobExecuted) => {
                    consecutive_failures = 0;
                    rpmdb_watch.mark_synced(capture_rpmdb_fingerprint(cfg.rpmdb_path.as_deref()));
                    let next_d = cfg
                        .interval_secs
                        .saturating_add(compute_jitter_secs(cfg.jitter_secs));
                    next_scan_at = std::time::Instant::now() + Duration::from_secs(next_d);
                }
                Ok(crate::node_ops::PollOutcome::Idle) => {}
                Err(e) => {
                    eprintln!("[agent-daemon] job poll failed: {e:#}");
                }
            }
            next_job_poll_at = std::time::Instant::now() + job_poll_dur;
        }

        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        // 2. Real-time rpmdb change watcher with stabilization debounce (catches manual `dnf`/`rpm`).
        let watch_now = std::time::Instant::now();
        let current_fp = capture_rpmdb_fingerprint(cfg.rpmdb_path.as_deref());
        if rpmdb_watch.observe(watch_now, current_fp, rpmdb_debounce) {
            match upload_fast_rpmdb_snapshot_with_trigger(&http, &cfg, "rpmdb_watch") {
                Ok((snap_id, pkg_count, ms)) => {
                    consecutive_failures = 0;
                    rpmdb_watch.mark_synced(capture_rpmdb_fingerprint(cfg.rpmdb_path.as_deref()));
                    eprintln!(
                        "[agent-daemon] rpmdb change stabilized -> uploaded {snap_id} (pkgs={pkg_count}, {ms}ms)"
                    );
                }
                Err(e) => {
                    eprintln!("[agent-daemon] rpmdb_watch upload deferred: {e:#}");
                    rpmdb_watch.defer_pending(std::time::Instant::now());
                }
            }
        }

        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        // 3. Periodic full host snapshot & slower periodic non-RPM software inventory report.
        let now_inst = std::time::Instant::now();
        let non_rpm_due = now_inst >= next_non_rpm_at;
        let full_due = now_inst >= next_scan_at;
        if full_due || non_rpm_due {
            let trigger = if non_rpm_due {
                "non_rpm_periodic"
            } else {
                "periodic"
            };
            match collect_and_upload_or_spool_with_options(
                &http,
                &cfg,
                &spool,
                non_rpm_due,
                trigger,
            ) {
                Ok(resp) => {
                    consecutive_failures = 0;
                    rpmdb_watch.mark_synced(capture_rpmdb_fingerprint(cfg.rpmdb_path.as_deref()));
                    eprintln!(
                        "[agent-daemon] uploaded snapshot {} (pkgs={}, trigger={trigger})",
                        resp.get("snapshot_id")
                            .and_then(Value::as_str)
                            .unwrap_or("-"),
                        resp.get("package_count")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                    );
                    let delay = cfg
                        .interval_secs
                        .saturating_add(compute_jitter_secs(cfg.jitter_secs));
                    next_scan_at = std::time::Instant::now() + Duration::from_secs(delay);
                    if non_rpm_due {
                        let nr_delay = non_rpm_interval
                            .saturating_add(compute_jitter_secs(cfg.jitter_secs));
                        next_non_rpm_at =
                            std::time::Instant::now() + Duration::from_secs(nr_delay);
                    }
                }
                Err(e) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    eprintln!(
                        "[agent-daemon] upload failed (attempt={}): {e:#}",
                        consecutive_failures
                    );
                    let delay = backoff_secs(consecutive_failures, cfg.jitter_secs);
                    let retry_at = std::time::Instant::now() + Duration::from_secs(delay);
                    next_scan_at = retry_at;
                    if non_rpm_due {
                        next_non_rpm_at = retry_at;
                    }
                }
            }
        }

        let now_sleep = std::time::Instant::now();
        let next_event = next_job_poll_at.min(next_scan_at).min(next_non_rpm_at);
        let wait_dur = next_event
            .saturating_duration_since(now_sleep)
            .min(rpmdb_watch_tick);
        if !wait_dur.is_zero() && wait_or_stop(&wake, &stop_flag, wait_dur) {
            break;
        }
    }

    if let Some(target_bin) = restart_self_target {
        // Release daemon PID file & advisory lock before seamless in-place execve(2).
        drop(_pid_guard);
        drop(lock_file);
        {
            use nix::sys::signal::{SigSet, Signal};
            let mut sigset = SigSet::empty();
            sigset.add(Signal::SIGTERM);
            sigset.add(Signal::SIGINT);
            let _ = sigset.thread_unblock();
        }
        eprintln!(
            "[agent-daemon] self-upgrade complete; re-execing {} (pid={})",
            target_bin.display(),
            std::process::id()
        );
        let err = Command::new(&target_bin)
            .args(["agent-daemon", "--config"])
            .arg(&config_path)
            .exec();
        eprintln!(
            "[agent-daemon] execve({}) failed: {err}; attempting rollback from .prev",
            target_bin.display()
        );
        let mut prev_os = target_bin.as_os_str().to_os_string();
        prev_os.push(".prev");
        let prev_path = PathBuf::from(prev_os);
        if prev_path.exists() {
            let _ = fs::rename(&prev_path, &target_bin);
        }
        return Err(anyhow!("re-exec after self-upgrade failed: {err}"));
    }

    eprintln!("[agent-daemon] shutting down cleanly");
    Ok(())
}

fn wait_or_stop(wake: &(Mutex<bool>, Condvar), stop_flag: &AtomicBool, dur: Duration) -> bool {
    let (lock, cv) = wake;
    let Ok(guard) = lock.lock() else {
        return true;
    };
    let (guard, _) = cv
        .wait_timeout_while(guard, dur, |stopped| {
            !*stopped && !stop_flag.load(Ordering::Relaxed)
        })
        .unwrap_or_else(|e| e.into_inner());
    *guard || stop_flag.load(Ordering::Relaxed)
}

fn stop_pid_daemon(pid_file: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(pid_file) else {
        return false;
    };
    let Ok(pid_num) = raw.trim().parse::<i32>() else {
        let _ = fs::remove_file(pid_file);
        return false;
    };
    if pid_num <= 1 {
        let _ = fs::remove_file(pid_file);
        return false;
    }
    let Some(pid) = rustix::process::Pid::from_raw(pid_num) else {
        let _ = fs::remove_file(pid_file);
        return false;
    };
    if !is_daemon_pid_alive(pid_num as u32) {
        let _ = fs::remove_file(pid_file);
        return false;
    }

    let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if !is_daemon_pid_alive(pid_num as u32) {
            let _ = fs::remove_file(pid_file);
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    let _ = fs::remove_file(pid_file);
    true
}

fn run_uninstall(config_opt: Option<PathBuf>, keep_binary: bool) -> Result<()> {
    let is_root = is_effective_root();
    let config_path = config_opt.unwrap_or_else(|| default_config_path(is_root));
    let loaded_cfg = load_config_0600(&config_path).ok();
    let state_dir = loaded_cfg
        .as_ref()
        .map(|c| c.state_dir.clone())
        .unwrap_or_else(|| default_state_dir(is_root));
    let pid_file = loaded_cfg
        .as_ref()
        .map(|c| c.pid_file.clone())
        .unwrap_or_else(|| state_dir.join("rhel-agent.pid"));

    let mut stopped_systemd = false;
    if Path::new(SYSTEM_UNIT_PATH).exists() && is_root {
        let _ = run_systemctl(&["disable", "--now", "rhel-agent.service"]);
        let _ = fs::remove_file(SYSTEM_UNIT_PATH);
        let _ = run_systemctl(&["daemon-reload"]);
        stopped_systemd = true;
    }
    let u_unit = user_unit_path();
    if u_unit.exists() {
        let _ = run_systemctl(&["--user", "disable", "--now", "rhel-agent.service"]);
        let _ = fs::remove_file(&u_unit);
        let _ = run_systemctl(&["--user", "daemon-reload"]);
        stopped_systemd = true;
    }

    let stopped_pid = stop_pid_daemon(&pid_file);
    let _ = fs::remove_file(&config_path);
    if let Some(parent) = config_path.parent() {
        let _ = fs::remove_dir(parent);
    }
    if state_dir.exists() {
        let _ = fs::remove_dir_all(&state_dir);
    }

    let mut removed_binary = None;
    if !keep_binary {
        let standard_bin = if is_root {
            PathBuf::from("/usr/local/bin/rhel-sec-scanner")
        } else {
            home_dir().join(".local/bin/rhel-sec-scanner")
        };
        let bin_target = loaded_cfg
            .as_ref()
            .and_then(|c| c.installed_bin.clone())
            .filter(|p| p.exists())
            .or_else(|| standard_bin.exists().then_some(standard_bin));
        if let Some(bin) = bin_target {
            if fs::remove_file(&bin).is_ok() {
                removed_binary = Some(bin);
            }
        }
    }

    let out = json!({
        "status": "uninstalled",
        "stopped_systemd": stopped_systemd,
        "stopped_pid_daemon": stopped_pid,
        "removed_config": config_path,
        "removed_state_dir": state_dir,
        "removed_binary": removed_binary,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_mode_detection_covers_root_nonroot_and_container() {
        assert_eq!(
            detect_service_mode_with(true, Some("systemd"), true, true, false),
            ServiceMode::SystemdSystem
        );
        assert_eq!(
            detect_service_mode_with(false, Some("systemd"), true, false, true),
            ServiceMode::SystemdUser
        );
        assert_eq!(
            detect_service_mode_with(true, Some("sleep"), false, false, false),
            ServiceMode::DetachedDaemon
        );
        assert_eq!(
            detect_service_mode_with(false, Some("bash"), false, false, false),
            ServiceMode::DetachedDaemon
        );
    }

    #[test]
    fn systemd_unit_generation_includes_restart_limits_and_execstart() {
        let sys_unit = render_systemd_unit(
            Path::new("/usr/local/bin/rhel-sec-scanner"),
            Path::new("/etc/rhel-manager/agent.json"),
            Path::new("/var/lib/rhel-manager-agent"),
            false,
        );
        assert!(sys_unit.contains("Restart=always"));
        assert!(sys_unit.contains("Nice=10"));
        assert!(sys_unit.contains("MemoryMax=128M"));
        assert!(sys_unit.contains(
            "ExecStart=/usr/local/bin/rhel-sec-scanner agent-daemon --config /etc/rhel-manager/agent.json"
        ));
        assert!(sys_unit.contains("WantedBy=multi-user.target"));

        let usr_unit = render_systemd_unit(
            Path::new("/home/alice/.local/bin/rhel-sec-scanner"),
            Path::new("/home/alice/.config/rhel-manager/agent.json"),
            Path::new("/home/alice/.local/state/rhel-manager-agent"),
            true,
        );
        assert!(usr_unit.contains("WantedBy=default.target"));
        assert!(usr_unit.contains("Restart=always"));
    }

    #[test]
    fn config_permissions_enforce_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("agent.json");
        let cfg = AgentConfig {
            server_url: "http://127.0.0.1:8080".into(),
            agent_id: "agt-test-1".into(),
            hostname: "test-host".into(),
            agent_token: "rhel_agt_secret".into(),
            signing_pubkey_hex: "00".repeat(32),
            root_pubkey_hex: String::new(),
            job_poll_secs: 5,
            tags: vec!["prod".into()],
            owner: "qa".into(),
            mac_mode: MacMode::Off,
            interval_secs: 60,
            jitter_secs: 5,
            non_rpm_interval_secs: DEFAULT_NON_RPM_INTERVAL_SECS,
            service_mode: "daemon".into(),
            state_dir: tmp.path().join("state"),
            pid_file: tmp.path().join("state/rhel-agent.pid"),
            log_file: tmp.path().join("state/rhel-agent.log"),
            rpmdb_path: None,
            installed_bin: None,
        };
        write_config_0600(&cfg_path, &cfg).unwrap();
        let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = load_config_0600(&cfg_path).unwrap();
        assert_eq!(loaded.agent_id, "agt-test-1");

        // Relaxing permissions to 0644 must be rejected.
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_config_0600(&cfg_path).is_err());
    }

    #[test]
    fn jitter_bounds_catch_up_and_backoff_math() {
        assert_eq!(compute_jitter_secs(0), 0);
        for seed in [0, 1, 2, 100, u64::MAX] {
            let j = compute_jitter_with_seed(900, seed);
            assert!(j <= 900);
            let j2 = compute_jitter_with_seed(2, seed);
            assert!(j2 <= 2);
        }

        // Catch-up: None or >= interval triggers immediate cycle (delay = jitter).
        assert!(should_catch_up(None, 1000, 300));
        assert!(should_catch_up(Some(600), 1000, 300));
        assert!(!should_catch_up(Some(900), 1000, 300));
        assert_eq!(next_cycle_delay_secs(Some(900), 1000, 300, 5), 205);
        assert_eq!(next_cycle_delay_secs(Some(600), 1000, 300, 5), 5);

        // Exponential backoff bounded at MAX_BACKOFF_SECS + capped jitter.
        let b1 = backoff_secs_with_seed(1, 900, 0);
        assert_eq!(b1, 10);
        let b_max = backoff_secs_with_seed(20, 900, 29);
        assert!((MAX_BACKOFF_SECS..=MAX_BACKOFF_SECS + 30).contains(&b_max));
    }

    #[test]
    fn snapshot_payload_includes_hardware_facts_and_dnf_context() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = AgentConfig {
            server_url: "http://127.0.0.1:8080".into(),
            agent_id: "agt-test-hw".into(),
            hostname: "gpu-node01".into(),
            agent_token: "rhel_agt_secret".into(),
            signing_pubkey_hex: "00".repeat(32),
            root_pubkey_hex: String::new(),
            job_poll_secs: 5,
            tags: vec!["gpu".into()],
            owner: "ml-team".into(),
            mac_mode: MacMode::Off,
            interval_secs: 60,
            jitter_secs: 0,
            non_rpm_interval_secs: DEFAULT_NON_RPM_INTERVAL_SECS,
            service_mode: "daemon".into(),
            state_dir: tmp.path().join("state"),
            pid_file: tmp.path().join("state/rhel-agent.pid"),
            log_file: tmp.path().join("state/rhel-agent.log"),
            rpmdb_path: None,
            installed_bin: None,
        };
        let (_snap_id, _hash, bytes) = build_snapshot_payload(&cfg).unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(val["hardware_facts"].is_object());
        assert_eq!(val["hardware_facts"]["mac_mode"], "off");
        assert!(val["hardware_facts"]["cpu"]["logical_cores"].is_u64());
        assert!(val["hardware_facts"]["memory"]["total_mib"].is_u64());
        assert!(val["hardware_facts"]["disks"].is_array());
        assert!(val["hardware_facts"]["network"].is_array());
        assert!(val["hardware_facts"]["gpu"].is_object());
        assert!(val["hardware_facts"]["infiniband"].is_array());
        assert!(val["dnf_context"].is_object());
        assert!(val["dnf_context"]["running_kernel"].is_string());
        if let Some(ifaces) = val["hardware_facts"]["network"].as_array() {
            for iface in ifaces {
                assert!(iface.get("mac").is_none());
            }
        }
        assert!(val["hardware_facts"]["accounts"].is_object());
        assert!(val["hardware_facts"]["dmesg"].is_object());
        assert!(val["hardware_facts"]["system_posture"].is_object());
    }

    #[test]
    fn rpmdb_watch_state_debounces_until_stable() {
        let base = RpmdbFingerprint {
            entries: vec![(PathBuf::from("/var/lib/rpm/rpmdb.sqlite"), 100, 10, 0, 1)],
        };
        let mut st = RpmdbWatchState::new(base.clone());
        let t0 = std::time::Instant::now();
        let debounce = Duration::from_secs(4);

        // No change -> false
        assert!(!st.observe(t0, base.clone(), debounce));

        // First change -> pending, not yet stable
        let changed1 = RpmdbFingerprint {
            entries: vec![(PathBuf::from("/var/lib/rpm/rpmdb.sqlite"), 120, 11, 0, 1)],
        };
        assert!(!st.observe(t0, changed1.clone(), debounce));
        assert!(!st.observe(t0 + Duration::from_secs(2), changed1.clone(), debounce));

        // Another mid-transaction write resets debounce timer
        let changed2 = RpmdbFingerprint {
            entries: vec![(PathBuf::from("/var/lib/rpm/rpmdb.sqlite"), 140, 13, 0, 1)],
        };
        assert!(!st.observe(t0 + Duration::from_secs(3), changed2.clone(), debounce));
        assert!(!st.observe(t0 + Duration::from_secs(6), changed2.clone(), debounce));

        // Stable for >= 4s -> triggers upload!
        assert!(st.observe(t0 + Duration::from_secs(7), changed2.clone(), debounce));

        // After mark_synced -> quiet again
        st.mark_synced(changed2.clone());
        assert!(!st.observe(t0 + Duration::from_secs(12), changed2, debounce));
    }
}
