#![allow(unsafe_code)] // POSIX process control is isolated in this module.
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use rhel_core::json::{self, obj, JsonValue};

pub const DEFAULT_SERVER_BIN_NAME: &str = "rhel-sec-server";
pub const DEFAULT_PID_FILE: &str = "data/run/rhel-sec-server.pid";
pub const DEFAULT_LOG_FILE: &str = "data/run/rhel-sec-server.log";
pub const DEFAULT_STOP_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_BIND_RETRY_MS: u64 = 2_000;

#[cfg(unix)]
mod posix {
    use std::ffi::c_char;

    pub const SIGHUP: i32 = 1;
    pub const SIGKILL: i32 = 9;
    pub const SIGTERM: i32 = 15;
    pub const SIG_IGN: usize = 1;

    extern "C" {
        pub fn setsid() -> i32;
        pub fn getuid() -> u32;
        pub fn geteuid() -> u32;
        pub fn getgid() -> u32;
        pub fn getegid() -> u32;
        pub fn setgid(gid: u32) -> i32;
        pub fn setuid(uid: u32) -> i32;
        pub fn signal(sig: i32, handler: usize) -> usize;
        pub fn isatty(fd: i32) -> i32;
        pub fn chown(path: *const c_char, owner: u32, group: u32) -> i32;
        pub fn kill(pid: i32, sig: i32) -> i32;
    }

    #[cfg(target_os = "linux")]
    extern "C" {
        pub fn setgroups(size: usize, list: *const u32) -> i32;
        pub fn umask(mask: u32) -> u32;
    }

    #[cfg(target_os = "macos")]
    extern "C" {
        pub fn setgroups(size: i32, list: *const u32) -> i32;
        pub fn umask(mask: u16) -> u16;
        pub fn proc_pidpath(pid: i32, buffer: *mut u8, buffersize: u32) -> i32;
    }

    pub unsafe fn clear_supplementary_groups(gid: u32) -> i32 {
        #[cfg(target_os = "linux")]
        {
            setgroups(1usize, &gid as *const u32)
        }
        #[cfg(target_os = "macos")]
        {
            setgroups(1i32, &gid as *const u32)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = gid;
            0
        }
    }

    pub unsafe fn apply_safe_umask() {
        #[cfg(target_os = "linux")]
        {
            let _ = umask(0o027);
        }
        #[cfg(target_os = "macos")]
        {
            let _ = umask(0o027);
        }
    }
}

#[derive(Clone, Debug)]
pub struct PrivilegeStatus {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub is_non_root: bool,
    pub session_detached: bool,
    pub dropped_from_root: bool,
}

impl PrivilegeStatus {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("uid", JsonValue::Number(self.uid as f64)),
            ("euid", JsonValue::Number(self.euid as f64)),
            ("gid", JsonValue::Number(self.gid as f64)),
            ("egid", JsonValue::Number(self.egid as f64)),
            ("is_non_root", JsonValue::Bool(self.is_non_root)),
            ("session_detached", JsonValue::Bool(self.session_detached)),
            ("dropped_from_root", JsonValue::Bool(self.dropped_from_root)),
        ])
    }
}

/// Ignores `SIGHUP` so closing an interactive terminal or SSH session never terminates the server.
pub fn ignore_sighup() {
    #[cfg(unix)]
    unsafe {
        let _ = posix::signal(posix::SIGHUP, posix::SIG_IGN);
    }
}

pub fn current_privilege_status(dropped_from_root: bool) -> PrivilegeStatus {
    #[cfg(unix)]
    unsafe {
        let uid = posix::getuid();
        let euid = posix::geteuid();
        let gid = posix::getgid();
        let egid = posix::getegid();
        let detached = posix::isatty(0) == 0 && posix::isatty(1) == 0 && posix::isatty(2) == 0;
        PrivilegeStatus {
            uid,
            euid,
            gid,
            egid,
            is_non_root: euid != 0 && uid != 0,
            session_detached: detached,
            dropped_from_root,
        }
    }
    #[cfg(not(unix))]
    {
        PrivilegeStatus {
            uid: 1000,
            euid: 1000,
            gid: 1000,
            egid: 1000,
            is_non_root: true,
            session_detached: true,
            dropped_from_root,
        }
    }
}

/// Resolves a username or `"uid[:gid]"` specification into `(uid, gid)` on Linux (`/etc/passwd` + `id`)
/// and macOS (`id -u` / `id -g` + `/etc/passwd`).
pub fn resolve_non_root_account(spec: &str) -> Result<(u32, u32, String), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("빈 사용자 계정 지정".to_string());
    }

    // 1. Numeric "uid" or "uid:gid"
    if let Some((u_str, g_str)) = trimmed.split_once(':') {
        if let (Ok(u), Ok(g)) = (u_str.trim().parse::<u32>(), g_str.trim().parse::<u32>()) {
            if u == 0 {
                return Err("non-root 실행 정책 위반: UID 0(root)은 허용되지 않습니다".to_string());
            }
            return Ok((u, g, format!("{}:{}", u, g)));
        }
    } else if let Ok(u) = trimmed.parse::<u32>() {
        if u == 0 {
            return Err("non-root 실행 정책 위반: UID 0(root)은 허용되지 않습니다".to_string());
        }
        return Ok((u, u, u.to_string()));
    }

    // 2. Parse `/etc/passwd` directly (fast zero-fork path for Linux/RHEL)
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 4 && cols[0] == trimmed {
                if let (Ok(u), Ok(g)) = (cols[2].parse::<u32>(), cols[3].parse::<u32>()) {
                    if u == 0 {
                        return Err(format!(
                            "계정 '{}'의 UID가 0(root)이므로 non-root 데몬 계정으로 사용할 수 없습니다",
                            trimmed
                        ));
                    }
                    return Ok((u, g, trimmed.to_string()));
                }
            }
        }
    }

    // 3. POSIX `id -u` / `id -g` fallback (covers macOS OpenDirectory & RHEL SSSD/LDAP)
    let uid_out = Command::new("id")
        .args(["-u", trimmed])
        .output()
        .map_err(|e| format!("failed to run `id -u {}`: {}", trimmed, e))?;
    let gid_out = Command::new("id")
        .args(["-g", trimmed])
        .output()
        .map_err(|e| format!("failed to run `id -g {}`: {}", trimmed, e))?;

    if !uid_out.status.success() || !gid_out.status.success() {
        return Err(format!("시스템 사용자 '{}'를 찾을 수 없습니다", trimmed));
    }

    let uid = String::from_utf8_lossy(&uid_out.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("사용자 '{}'의 UID 파싱 실패", trimmed))?;
    let gid = String::from_utf8_lossy(&gid_out.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("사용자 '{}'의 GID 파싱 실패", trimmed))?;

    if uid == 0 {
        return Err(format!(
            "계정 '{}'의 UID가 0(root)이므로 non-root 데몬 계정으로 사용할 수 없습니다",
            trimmed
        ));
    }
    Ok((uid, gid, trimmed.to_string()))
}

/// Discovers an appropriate non-root `(uid, gid, label)` when the binary is launched as `root` (`euid == 0`):
/// 1) Explicit `--run-user <user>` / `RHEL_RUN_USER`
/// 2) Calling `SUDO_UID` / `SUDO_GID` if invoked via `sudo`
/// 3) Dedicated system service accounts (`rhelsec`, `nobody`) if present
pub fn determine_target_non_root_user(
    explicit_run_user: &str,
) -> Result<Option<(u32, u32, String)>, String> {
    let status = current_privilege_status(false);
    if status.is_non_root {
        if !explicit_run_user.trim().is_empty() {
            let (req_uid, _, _) = resolve_non_root_account(explicit_run_user)?;
            if req_uid != status.euid {
                return Err(format!(
                    "현재 non-root 계정(uid={})에서는 다른 계정('{}', uid={})으로 setuid 전환할 수 없습니다",
                    status.euid, explicit_run_user, req_uid
                ));
            }
        }
        return Ok(None);
    }

    // Running as root (euid == 0): resolve target non-root user!
    if !explicit_run_user.trim().is_empty() {
        return resolve_non_root_account(explicit_run_user).map(Some);
    }

    if let (Ok(su), Ok(sg)) = (std::env::var("SUDO_UID"), std::env::var("SUDO_GID")) {
        if let (Ok(uid), Ok(gid)) = (su.trim().parse::<u32>(), sg.trim().parse::<u32>()) {
            if uid > 0 {
                let sname =
                    std::env::var("SUDO_USER").unwrap_or_else(|_| format!("{}:{}", uid, gid));
                return Ok(Some((uid, gid, sname)));
            }
        }
    }

    for candidate in ["rhelsec", "nobody"] {
        if let Ok(found) = resolve_non_root_account(candidate) {
            return Ok(Some(found));
        }
    }

    Err(
        "보안 정책에 의해 rhel-sec-server는 root(UID 0)로 직접 구동할 수 없습니다. 일반 계정으로 실행하거나 --run-user <계정명>을 지정하세요."
            .to_string(),
    )
}

/// Ensures runtime directories/files are owned by `(uid, gid)` before dropping root privileges.
pub fn chown_runtime_paths(paths: &[&Path], uid: u32, gid: u32) {
    #[cfg(unix)]
    for p in paths {
        if p.as_os_str().is_empty() {
            continue;
        }
        if let Ok(c_path) = CString::new(p.to_string_lossy().as_bytes()) {
            unsafe {
                let _ = posix::chown(c_path.as_ptr(), uid, gid);
            }
        }
    }
}

/// Enforces non-root execution in the current process:
/// - If already non-root (`euid != 0`), succeeds immediately.
/// - If running as root (`euid == 0`) and `allow_root` is false, drops privileges permanently
///   (`setgroups` -> `setgid` -> `setuid`) to `run_user` / `SUDO_UID` / `nobody`, and verifies
///   that `setuid(0)` is impossible afterward!
pub fn enforce_non_root_in_current_process(
    run_user: &str,
    allow_root: bool,
    writable_dirs: &[&Path],
) -> Result<PrivilegeStatus, String> {
    ignore_sighup();
    let initial = current_privilege_status(false);
    if initial.is_non_root {
        let _ = determine_target_non_root_user(run_user)?;
        return Ok(initial);
    }

    if allow_root && run_user.trim().is_empty() {
        return Ok(initial);
    }

    let Some((target_uid, target_gid, label)) = determine_target_non_root_user(run_user)? else {
        return Ok(initial);
    };

    for dir in writable_dirs {
        if !dir.as_os_str().is_empty() {
            let _ = fs::create_dir_all(dir);
        }
    }
    chown_runtime_paths(writable_dirs, target_uid, target_gid);

    #[cfg(unix)]
    unsafe {
        posix::apply_safe_umask();
        if posix::clear_supplementary_groups(target_gid) != 0 {
            return Err(format!(
                "setgroups({}) 실패: {}",
                target_gid,
                std::io::Error::last_os_error()
            ));
        }
        if posix::setgid(target_gid) != 0 {
            return Err(format!(
                "setgid({}) 실패: {}",
                target_gid,
                std::io::Error::last_os_error()
            ));
        }
        if posix::setuid(target_uid) != 0 {
            return Err(format!(
                "setuid({}) 실패: {}",
                target_uid,
                std::io::Error::last_os_error()
            ));
        }
        // Verify root cannot be regained!
        if posix::geteuid() == 0 || posix::setuid(0) == 0 {
            return Err("권한 강등 검증 실패: root 권한이 완전히 해제되지 않았습니다".to_string());
        }
    }

    println!(
        "[security] dropped root privileges permanently -> user={} (uid={}, gid={})",
        label, target_uid, target_gid
    );
    Ok(current_privilege_status(true))
}

#[derive(Clone, Debug)]
pub struct PidRecord {
    pub pid: u32,
    pub uid: u32,
    pub addr: String,
    pub exe_name: String,
    pub version: String,
    pub started_at: u64,
}

impl PidRecord {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("pid", JsonValue::Number(self.pid as f64)),
            ("uid", JsonValue::Number(self.uid as f64)),
            ("addr", JsonValue::String(self.addr.clone())),
            ("exe_name", JsonValue::String(self.exe_name.clone())),
            ("version", JsonValue::String(self.version.clone())),
            ("started_at", JsonValue::Number(self.started_at as f64)),
        ])
    }

    pub fn parse_raw(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(plain_pid) = trimmed.parse::<u32>() {
            if plain_pid > 0 {
                return Some(Self {
                    pid: plain_pid,
                    uid: 0,
                    addr: String::new(),
                    exe_name: DEFAULT_SERVER_BIN_NAME.to_string(),
                    version: String::new(),
                    started_at: 0,
                });
            }
        }
        let v = json::parse(trimmed).ok()?;
        let pid = v.get_f64("pid") as u32;
        if pid == 0 {
            return None;
        }
        let exe_name = {
            let s = v.get_str("exe_name");
            if s.is_empty() {
                DEFAULT_SERVER_BIN_NAME.to_string()
            } else {
                s
            }
        };
        Some(Self {
            pid,
            uid: v.get_f64("uid") as u32,
            addr: v.get_str("addr"),
            exe_name,
            version: v.get_str("version"),
            started_at: v.get_f64("started_at") as u64,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessIdentity {
    NotRunning,
    OwnedServer { pid: u32, command: String },
    ForeignProcess { pid: u32, command: String },
}

#[derive(Clone, Debug)]
pub struct DetectedServer {
    pub pid: u32,
    pub uid: u32,
    pub tty: String,
    pub addr: String,
    pub version: String,
    pub started_at: u64,
    pub source: String,
    pub command: String,
}

impl DetectedServer {
    pub fn to_json(&self) -> JsonValue {
        let detached = self.tty.is_empty() || self.tty == "?" || self.tty == "??";
        obj(vec![
            ("running", JsonValue::Bool(true)),
            ("pid", JsonValue::Number(self.pid as f64)),
            ("uid", JsonValue::Number(self.uid as f64)),
            ("is_non_root", JsonValue::Bool(self.uid != 0)),
            ("tty", JsonValue::String(self.tty.clone())),
            ("session_detached", JsonValue::Bool(detached)),
            ("addr", JsonValue::String(self.addr.clone())),
            ("version", JsonValue::String(self.version.clone())),
            ("started_at", JsonValue::Number(self.started_at as f64)),
            ("source", JsonValue::String(self.source.clone())),
            ("command", JsonValue::String(self.command.clone())),
        ])
    }
}

#[derive(Clone, Debug)]
pub enum DetectError {
    PortHeldByForeignProcess {
        port: u16,
        pid: u32,
        command: String,
    },
}

impl DetectError {
    pub fn message(&self) -> String {
        match self {
            DetectError::PortHeldByForeignProcess { port, pid, command } => format!(
                "포트 {}가 외부 프로세스(pid={}, cmd='{}')에 의해 점유 중이므로 안전을 위해 강제 종료를 중단했습니다.",
                port, pid, command
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub struct StopOutcome {
    pub pid: u32,
    pub signal_used: String,
    pub elapsed_ms: u64,
    pub command: String,
}

impl StopOutcome {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("stopped_pid", JsonValue::Number(self.pid as f64)),
            ("signal", JsonValue::String(self.signal_used.clone())),
            ("elapsed_ms", JsonValue::Number(self.elapsed_ms as f64)),
            ("command", JsonValue::String(self.command.clone())),
        ])
    }
}

pub struct PidFileGuard {
    path: PathBuf,
    pid: u32,
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        remove_pid_file_if_matches(&self.path, self.pid);
    }
}

#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        if posix::kill(pid as i32, 0) == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(1)
    }
}

#[cfg(target_os = "macos")]
fn macos_proc_exe_path(pid: u32) -> Option<String> {
    let mut buf = [0u8; 4096];
    let len = unsafe { posix::proc_pidpath(pid as i32, buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 {
        let s = String::from_utf8_lossy(&buf[..len as usize])
            .trim()
            .to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

/// Queries `(uid, tty)` of an active PID for daemon/non-root inspection.
pub fn inspect_pid_uid_and_tty(pid: u32) -> (u32, String) {
    if Path::new("/proc").is_dir() {
        let status_path = Path::new("/proc").join(pid.to_string()).join("status");
        if let Ok(raw) = fs::read_to_string(status_path) {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    if let Some(uid_tok) = rest.split_whitespace().next() {
                        if let Ok(u) = uid_tok.parse::<u32>() {
                            return (u, "?".to_string());
                        }
                    }
                }
            }
        }
    }

    if let Ok(out) = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "uid=,tty="])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut parts = text.split_whitespace();
            if let Some(u) = parts.next().and_then(|s| s.parse::<u32>().ok()) {
                let tty = parts.next().unwrap_or("?").to_string();
                return (u, tty);
            }
        }
    }

    #[cfg(unix)]
    if pid_is_alive(pid) {
        let cur = current_privilege_status(false);
        return (cur.euid, "??".to_string());
    }

    (0, "?".to_string())
}

/// Inspects a POSIX PID via Linux `/proc/<pid>` (fast-path), macOS XNU `proc_pidpath` + `kill(pid, 0)`,
/// or `ps` fallback, verifying both liveness (excluding zombie `'Z'` state) and expected binary identity.
pub fn inspect_pid_with_expectation(pid: u32, expected_bin: &str) -> ProcessIdentity {
    if pid == 0 {
        return ProcessIdentity::NotRunning;
    }

    let proc_dir = Path::new("/proc").join(pid.to_string());
    if Path::new("/proc").is_dir() {
        if !proc_dir.exists() {
            return ProcessIdentity::NotRunning;
        }
        if let Ok(stat_raw) = fs::read_to_string(proc_dir.join("stat")) {
            if let Some(rparen) = stat_raw.rfind(')') {
                let rest = stat_raw[rparen + 1..].trim_start();
                if rest.starts_with('Z') {
                    return ProcessIdentity::NotRunning;
                }
            }
        }
        let comm = fs::read_to_string(proc_dir.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let cmdline = fs::read(proc_dir.join("cmdline"))
            .map(|bytes| {
                bytes
                    .split(|b| *b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let combined = if !cmdline.is_empty() {
            cmdline
        } else {
            comm.clone()
        };
        if combined.is_empty() {
            return ProcessIdentity::NotRunning;
        }
        if matches_expected_binary(&combined, &comm, expected_bin) {
            return ProcessIdentity::OwnedServer {
                pid,
                command: combined,
            };
        }
        return ProcessIdentity::ForeignProcess {
            pid,
            command: combined,
        };
    }

    #[cfg(unix)]
    if !pid_is_alive(pid) {
        return ProcessIdentity::NotRunning;
    }

    if let Ok(st) = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "state="])
        .output()
    {
        if st.status.success() {
            let state_str = String::from_utf8_lossy(&st.stdout).trim().to_string();
            if state_str.is_empty() || state_str.starts_with('Z') {
                return ProcessIdentity::NotRunning;
            }

            let comm_str = Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "comm="])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();

            let cmd_str = Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "command="])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| comm_str.clone());

            if !cmd_str.is_empty() {
                if matches_expected_binary(&cmd_str, &comm_str, expected_bin) {
                    return ProcessIdentity::OwnedServer {
                        pid,
                        command: cmd_str,
                    };
                }
                return ProcessIdentity::ForeignProcess {
                    pid,
                    command: cmd_str,
                };
            }
        }
    }

    #[cfg(target_os = "macos")]
    if let Some(exe_path) = macos_proc_exe_path(pid) {
        if matches_expected_binary(&exe_path, &exe_path, expected_bin) {
            return ProcessIdentity::OwnedServer {
                pid,
                command: exe_path,
            };
        }
        return ProcessIdentity::ForeignProcess {
            pid,
            command: exe_path,
        };
    }

    ProcessIdentity::NotRunning
}

fn matches_expected_binary(cmdline: &str, comm: &str, expected_bin: &str) -> bool {
    if expected_bin.is_empty() {
        return false;
    }
    let first_tok = cmdline.split_whitespace().next().unwrap_or("");
    let first_base = Path::new(first_tok)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let comm_base = Path::new(comm)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    first_base == expected_bin
        || comm_base == expected_bin
        || first_base.starts_with(expected_bin)
        || comm_base.starts_with(expected_bin)
}

pub fn extract_port(addr: &str) -> Option<u16> {
    let port_str = addr.rsplit(':').next()?;
    port_str.trim().parse::<u16>().ok()
}

pub fn find_listening_pids_on_port(port: u16) -> Vec<u32> {
    if port == 0 {
        return Vec::new();
    }
    let mut pids = Vec::new();

    if let Ok(out) = Command::new("lsof")
        .args(["-nP", &format!("-iTCP:{}", port), "-sTCP:LISTEN", "-t"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Ok(p) = line.trim().parse::<u32>() {
                    if p > 0 && !pids.contains(&p) {
                        pids.push(p);
                    }
                }
            }
            if !pids.is_empty() {
                return pids;
            }
        }
    }

    if let Ok(out) = Command::new("ss")
        .args(["-lptn", &format!("sport = :{}", port)])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for seg in text.split("pid=") {
                let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(p) = digits.parse::<u32>() {
                    if p > 0 && !pids.contains(&p) {
                        pids.push(p);
                    }
                }
            }
        }
    }

    pids
}

pub fn detect_existing_server(
    pid_file: &Path,
    addr: &str,
) -> Result<Option<DetectedServer>, DetectError> {
    detect_existing_server_ext(pid_file, addr, DEFAULT_SERVER_BIN_NAME, true)
}

pub fn detect_existing_server_ext(
    pid_file: &Path,
    addr: &str,
    expected_bin: &str,
    scan_port: bool,
) -> Result<Option<DetectedServer>, DetectError> {
    let self_pid = std::process::id();

    if pid_file.exists() {
        if let Ok(raw) = fs::read_to_string(pid_file) {
            if let Some(rec) = PidRecord::parse_raw(&raw) {
                if rec.pid != self_pid {
                    match inspect_pid_with_expectation(rec.pid, expected_bin) {
                        ProcessIdentity::OwnedServer { pid, command } => {
                            let effective_addr = if rec.addr.is_empty() {
                                addr.to_string()
                            } else {
                                rec.addr
                            };
                            let (live_uid, tty) = inspect_pid_uid_and_tty(pid);
                            let uid = if live_uid > 0 { live_uid } else { rec.uid };
                            return Ok(Some(DetectedServer {
                                pid,
                                uid,
                                tty,
                                addr: effective_addr,
                                version: rec.version,
                                started_at: rec.started_at,
                                source: "pid_file".to_string(),
                                command,
                            }));
                        }
                        ProcessIdentity::NotRunning | ProcessIdentity::ForeignProcess { .. } => {
                            let _ = fs::remove_file(pid_file);
                        }
                    }
                }
            } else {
                let _ = fs::remove_file(pid_file);
            }
        }
    }

    if scan_port {
        if let Some(port) = extract_port(addr).filter(|p| *p > 0) {
            for lpid in find_listening_pids_on_port(port) {
                if lpid == self_pid {
                    continue;
                }
                match inspect_pid_with_expectation(lpid, expected_bin) {
                    ProcessIdentity::OwnedServer { pid, command } => {
                        let (uid, tty) = inspect_pid_uid_and_tty(pid);
                        return Ok(Some(DetectedServer {
                            pid,
                            uid,
                            tty,
                            addr: addr.to_string(),
                            version: String::new(),
                            started_at: 0,
                            source: "port_scan".to_string(),
                            command,
                        }));
                    }
                    ProcessIdentity::ForeignProcess { pid, command } => {
                        return Err(DetectError::PortHeldByForeignProcess { port, pid, command });
                    }
                    ProcessIdentity::NotRunning => {}
                }
            }
        }
    }

    Ok(None)
}

pub fn stop_server_process(
    pid: u32,
    pid_file: Option<&Path>,
    timeout_ms: u64,
) -> Result<StopOutcome, String> {
    stop_server_process_ext(pid, pid_file, timeout_ms, DEFAULT_SERVER_BIN_NAME)
}

pub fn stop_server_process_ext(
    pid: u32,
    pid_file: Option<&Path>,
    timeout_ms: u64,
    expected_bin: &str,
) -> Result<StopOutcome, String> {
    let start = Instant::now();
    let command = match inspect_pid_with_expectation(pid, expected_bin) {
        ProcessIdentity::NotRunning => {
            if let Some(pf) = pid_file {
                remove_pid_file_if_matches(pf, pid);
            }
            return Ok(StopOutcome {
                pid,
                signal_used: "ALREADY_EXITED".to_string(),
                elapsed_ms: 0,
                command: String::new(),
            });
        }
        ProcessIdentity::ForeignProcess { pid, command } => {
            return Err(format!(
                "안전 보호 작동: PID {} 프로세스('{}')가 '{}'와 일치하지 않아 종료를 거부했습니다 (OS PID 재사용 보호)",
                pid, command, expected_bin
            ));
        }
        ProcessIdentity::OwnedServer { command, .. } => command,
    };

    send_posix_signal(pid, "TERM")?;

    let grace = Duration::from_millis(timeout_ms.max(100));
    while start.elapsed() < grace {
        if matches!(
            inspect_pid_with_expectation(pid, expected_bin),
            ProcessIdentity::NotRunning
        ) {
            if let Some(pf) = pid_file {
                remove_pid_file_if_matches(pf, pid);
            }
            return Ok(StopOutcome {
                pid,
                signal_used: "SIGTERM".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                command,
            });
        }
        thread::sleep(Duration::from_millis(40));
    }

    send_posix_signal(pid, "KILL")?;
    let kill_deadline = Instant::now() + Duration::from_millis(1_500);
    while Instant::now() < kill_deadline {
        if matches!(
            inspect_pid_with_expectation(pid, expected_bin),
            ProcessIdentity::NotRunning
        ) {
            if let Some(pf) = pid_file {
                remove_pid_file_if_matches(pf, pid);
            }
            return Ok(StopOutcome {
                pid,
                signal_used: "SIGKILL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                command,
            });
        }
        thread::sleep(Duration::from_millis(40));
    }

    Err(format!(
        "PID {} ('{}') 프로세스가 SIGTERM 및 SIGKILL 이후에도 종료되지 않았습니다",
        pid, command
    ))
}

fn send_posix_signal(pid: u32, sig_name: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        let sig_num = match sig_name {
            "HUP" | "SIGHUP" => posix::SIGHUP,
            "KILL" | "SIGKILL" => posix::SIGKILL,
            _ => posix::SIGTERM,
        };
        let rc = unsafe { posix::kill(pid as i32, sig_num) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(3 /* ESRCH: No such process */) {
            return Ok(());
        }
        Err(format!("posix kill({}, {}) failed: {}", pid, sig_name, err))
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, sig_name);
        Ok(())
    }
}

pub fn write_pid_file(
    pid_file: &Path,
    addr: &str,
    version: &str,
) -> Result<(PidRecord, PidFileGuard), String> {
    if let Some(parent) = pid_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create pid dir {}: {}", parent.display(), e))?;
    }
    let pid = std::process::id();
    let priv_st = current_privilege_status(false);
    let rec = PidRecord {
        pid,
        uid: priv_st.euid,
        addr: addr.to_string(),
        exe_name: DEFAULT_SERVER_BIN_NAME.to_string(),
        version: version.to_string(),
        started_at: unix_now(),
    };
    let tmp = pid_file.with_extension("pid.tmp");
    fs::write(&tmp, rec.to_json().to_json_pretty())
        .map_err(|e| format!("write temp pid file {}: {}", tmp.display(), e))?;
    fs::rename(&tmp, pid_file)
        .map_err(|e| format!("rename pid file {}: {}", pid_file.display(), e))?;

    Ok((
        rec,
        PidFileGuard {
            path: pid_file.to_path_buf(),
            pid,
        },
    ))
}

pub fn remove_pid_file_if_matches(pid_file: &Path, expected_pid: u32) {
    if let Ok(raw) = fs::read_to_string(pid_file) {
        if let Some(rec) = PidRecord::parse_raw(&raw) {
            if rec.pid == expected_pid {
                let _ = fs::remove_file(pid_file);
            }
        }
    }
}

pub fn bind_with_retry(addr: &str, max_wait_ms: u64) -> Result<TcpListener, String> {
    let start = Instant::now();
    let budget = Duration::from_millis(max_wait_ms);
    loop {
        match TcpListener::bind(addr) {
            Ok(listener) => return Ok(listener),
            Err(e) if e.kind() == ErrorKind::AddrInUse && start.elapsed() < budget => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("bind {} failed: {}", addr, e)),
        }
    }
}

/// Spawns a native POSIX session-detached (`setsid`), `SIGHUP`-immune, **non-root** daemon worker.
/// Survives interactive console/SSH logout on both Linux and macOS.
pub fn spawn_background_daemon(
    exe_override: Option<&Path>,
    raw_args: &[String],
    pid_file: &Path,
    log_file: &Path,
    run_user: &str,
    allow_root: bool,
    writable_dirs: &[&Path],
) -> Result<(PidRecord, u32, String), String> {
    if let Some(parent) = log_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create log dir {}: {}", parent.display(), e))?;
    }
    if let Some(parent) = pid_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create pid dir {}: {}", parent.display(), e))?;
    }

    // Resolve non-root UID/GID before spawning!
    let cur_priv = current_privilege_status(false);
    let drop_target = if !cur_priv.is_non_root && (!allow_root || !run_user.trim().is_empty()) {
        Some(
            determine_target_non_root_user(run_user)?
                .ok_or_else(|| "non-root 대상 계정을 결정할 수 없습니다".to_string())?,
        )
    } else {
        let _ = determine_target_non_root_user(run_user)?;
        None
    };

    let exe = match exe_override {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe().map_err(|e| format!("resolve current_exe: {}", e))?,
    };

    let mut child_args: Vec<String> = Vec::new();
    let mut has_pid_arg = false;
    let mut idx = 1;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "--daemon" | "--background" | "--restart" | "--self-update" | "--check-update" => {
                idx += 1;
            }
            "--pid-file" if idx + 1 < raw_args.len() => {
                has_pid_arg = true;
                child_args.push("--pid-file".to_string());
                child_args.push(raw_args[idx + 1].clone());
                idx += 2;
            }
            _ => {
                child_args.push(raw_args[idx].clone());
                idx += 1;
            }
        }
    }
    if !has_pid_arg {
        child_args.push("--pid-file".to_string());
        child_args.push(pid_file.to_string_lossy().to_string());
    }
    child_args.push("--no-replace".to_string());
    child_args.push("--skip-update-check".to_string());

    let out_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file)
        .map_err(|e| format!("open log file {}: {}", log_file.display(), e))?;
    let err_file = out_file
        .try_clone()
        .map_err(|e| format!("clone log file handle: {}", e))?;

    let mut effective_uid = cur_priv.euid;
    let mut effective_user_label = format!("uid:{}", cur_priv.euid);

    if let Some((uid, gid, ref label)) = drop_target {
        effective_uid = uid;
        effective_user_label = label.clone();
        let mut chown_list: Vec<&Path> = writable_dirs.to_vec();
        chown_list.push(log_file);
        if let Some(p) = pid_file.parent() {
            chown_list.push(p);
        }
        chown_runtime_paths(&chown_list, uid, gid);
    }

    let mut cmd = Command::new(&exe);
    cmd.args(&child_args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file));

    #[cfg(unix)]
    {
        if let Some((uid, gid, _)) = drop_target {
            cmd.uid(uid).gid(gid);
        }
        // Native POSIX session detachment (`setsid`) + `SIGHUP` immunity (`SIG_IGN` survives `execve`) + safe `umask`
        unsafe {
            cmd.pre_exec(|| {
                posix::apply_safe_umask();
                let _ = posix::signal(posix::SIGHUP, posix::SIG_IGN);
                if posix::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn detached daemon {}: {}", exe.display(), e))?;

    let expected_pid = child.id();
    let deadline = Instant::now() + Duration::from_millis(2_500);
    while Instant::now() < deadline {
        if let Ok(Some(exit_status)) = child.try_wait() {
            return Err(format!(
                "백그라운드 데몬이 기동 직후 종료되었습니다 (status={}, log={})",
                exit_status,
                log_file.display()
            ));
        }
        if let Ok(raw) = fs::read_to_string(pid_file) {
            if let Some(rec) = PidRecord::parse_raw(&raw) {
                if rec.pid == expected_pid {
                    return Ok((rec, effective_uid, effective_user_label));
                }
            }
        }
        thread::sleep(Duration::from_millis(50));
    }

    Ok((
        PidRecord {
            pid: expected_pid,
            uid: effective_uid,
            addr: String::new(),
            exe_name: DEFAULT_SERVER_BIN_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            started_at: unix_now(),
        },
        effective_uid,
        effective_user_label,
    ))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stale_pid_file_is_detected_and_cleaned_up() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_path = tmp.path().join("rhel-sec-server.pid");

        let stale = PidRecord {
            pid: 999_991,
            uid: 1000,
            addr: "127.0.0.1:18080".to_string(),
            exe_name: DEFAULT_SERVER_BIN_NAME.to_string(),
            version: "0.1.0".to_string(),
            started_at: 1700000000,
        };
        fs::write(&pid_path, stale.to_json().to_json_pretty()).unwrap();
        assert!(pid_path.exists());

        let detected =
            detect_existing_server_ext(&pid_path, "127.0.0.1:0", DEFAULT_SERVER_BIN_NAME, false)
                .expect("detect stale");
        assert!(detected.is_none());
        assert!(
            !pid_path.exists(),
            "stale PID file must be removed automatically"
        );
    }

    #[test]
    fn test_pid_reuse_protection_refuses_to_kill_foreign_process() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_path = tmp.path().join("rhel-sec-server.pid");

        let mut sleeper = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let sleep_pid = sleeper.id();

        let recycled = PidRecord {
            pid: sleep_pid,
            uid: 1000,
            addr: "127.0.0.1:18081".to_string(),
            exe_name: DEFAULT_SERVER_BIN_NAME.to_string(),
            version: "0.1.0".to_string(),
            started_at: 1700000001,
        };
        fs::write(&pid_path, recycled.to_json().to_json_pretty()).unwrap();

        let detected =
            detect_existing_server_ext(&pid_path, "127.0.0.1:0", DEFAULT_SERVER_BIN_NAME, false)
                .expect("detect recycled pid");
        assert!(detected.is_none());
        assert!(!pid_path.exists());

        let err = stop_server_process_ext(sleep_pid, None, 500, DEFAULT_SERVER_BIN_NAME)
            .expect_err("must refuse to kill foreign process");
        assert!(err.contains("거부"));
        assert!(
            sleeper.try_wait().unwrap().is_none(),
            "foreign sleep process must remain untouched"
        );

        let _ = sleeper.kill();
        let _ = sleeper.wait();
    }

    #[test]
    fn test_native_daemon_setsid_survives_sighup_and_runs_non_root() {
        // Verify non-root policy rejects UID 0 explicitly
        assert!(resolve_non_root_account("0").is_err());
        assert!(resolve_non_root_account("root").is_err());

        let cur = current_privilege_status(false);
        assert!(cur.is_non_root, "test runner must execute as non-root");

        // Spawn a detached process using the exact same `setsid` + `SIGHUP` ignore `pre_exec` hook
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                let _ = posix::signal(posix::SIGHUP, posix::SIG_IGN);
                if posix::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut daemon_child = cmd.spawn().expect("spawn setsid daemon");
        let dpid = daemon_child.id();
        thread::sleep(Duration::from_millis(80));

        // 1) Verify controlling TTY is detached (`?` on Linux, `??` on macOS) and UID != 0
        let (uid, tty) = inspect_pid_uid_and_tty(dpid);
        assert_ne!(uid, 0, "daemon must run as non-root UID");
        assert!(
            tty == "?" || tty == "??" || tty.is_empty(),
            "daemon must have no controlling tty, got '{}'",
            tty
        );

        // 2) Simulate console/SSH session hangup by sending SIGHUP directly to the daemon!
        send_posix_signal(dpid, "HUP").expect("send SIGHUP");
        thread::sleep(Duration::from_millis(120));
        assert!(
            daemon_child.try_wait().unwrap().is_none(),
            "daemonized process must survive SIGHUP when console closes!"
        );

        // 3) Verify graceful SIGTERM replacement stops it cleanly
        let reaper = thread::spawn(move || {
            let _ = daemon_child.wait();
        });
        let stopped =
            stop_server_process_ext(dpid, None, 2_000, "sleep").expect("graceful SIGTERM stop");
        assert_eq!(stopped.signal_used, "SIGTERM");
        let _ = reaper.join();
    }

    #[test]
    fn test_pid_file_write_and_raii_guard_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_path = tmp.path().join("run/server.pid");
        {
            let (rec, _guard) =
                write_pid_file(&pid_path, "0.0.0.0:8080", "0.1.0").expect("write pid file");
            assert_eq!(rec.pid, std::process::id());
            assert_ne!(rec.uid, 0);
            assert!(pid_path.exists());
        }
        assert!(
            !pid_path.exists(),
            "PidFileGuard must remove PID file when dropped"
        );
    }
}
