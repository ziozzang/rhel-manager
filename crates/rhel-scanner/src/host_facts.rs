//! Pure-Rust Linux procfs/sysfs auto-facts collector for CPU, memory, disk, network,
//! NVIDIA GPUs, InfiniBand/RDMA HCAs, and DNF/OS policy context.
//! Designed to degrade gracefully on containers, VMs, and non-GPU hosts with zero panics.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

const NVIDIA_VENDOR_ID: &str = "0x10de";
const NVIDIA_SMI_TIMEOUT: Duration = Duration::from_secs(2);
const DMESG_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_DISK_MOUNTS: &[&str] = &["/", "/var", "/data"];
const MAX_ACCOUNT_ROWS: usize = 128;
const MAX_DMESG_LINES: usize = 50;
const MAX_DMESG_LINE_CHARS: usize = 240;
const MAX_DMESG_BYTES: usize = 16 * 1024;
const SKIP_FSTYPES: &[&str] = &[
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "tmpfs",
    "cgroup",
    "cgroup2",
    "pstore",
    "efivarfs",
    "bpf",
    "tracefs",
    "debugfs",
    "securityfs",
    "configfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "autofs",
    "rpc_pipefs",
    "nsfs",
    "ramfs",
    "binfmt_misc",
    "selinuxfs",
    "squashfs",
    "fuse.lxcfs",
    "fuse.portal",
];

/// Controls whether network interface MAC addresses are included in collected facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum MacMode {
    #[default]
    Off,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CpuFacts {
    pub model_name: String,
    pub logical_cores: u32,
    pub physical_sockets: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct MemoryFacts {
    pub total_mib: u64,
    pub available_mib: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct DiskMountFact {
    pub mountpoint: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub fstype: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub avail_bytes: u64,
    pub used_pct: f64,
    #[serde(default)]
    pub inodes_total: u64,
    #[serde(default)]
    pub inodes_free: u64,
    #[serde(default)]
    pub inode_used_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct BlockDeviceFact {
    pub name: String,
    pub size_bytes: u64,
    pub rotational: bool,
    pub transport: String,
    pub vendor: String,
    pub model: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct LocalAccountFact {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub is_login_shell: bool,
    #[serde(default)]
    pub sudo_groups: Vec<String>,
    #[serde(default)]
    pub ssh_authorized_keys_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AccountInventory {
    pub total_passwd_accounts: usize,
    pub login_accounts_count: usize,
    #[serde(default)]
    pub sudo_members: Vec<String>,
    #[serde(default)]
    pub sudoers_d_files: Vec<String>,
    #[serde(default)]
    pub accounts: Vec<LocalAccountFact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DmesgSummary {
    pub available: bool,
    #[serde(default)]
    pub note: String,
    pub error_count: usize,
    pub warn_count: usize,
    pub oom_events: usize,
    pub disk_io_errors: usize,
    pub gpu_xid_errors: usize,
    #[serde(default)]
    pub recent_lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SystemPosture {
    pub uptime_secs: u64,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
    pub selinux_mode: String,
    pub fips_enabled: bool,
    pub timezone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NetworkInterfaceFact {
    pub name: String,
    pub operstate: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NvidiaPciDevice {
    pub pci_slot: String,
    pub vendor: String,
    pub device: String,
    pub class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct GpuDeviceFact {
    pub name: String,
    pub memory_total_mib: u64,
    pub driver_version: String,
    pub uuid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct GpuFacts {
    pub gpu_count: usize,
    pub driver_version: Option<String>,
    pub pci_devices: Vec<NvidiaPciDevice>,
    pub devices: Vec<GpuDeviceFact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct InfiniBandPortFact {
    pub port: String,
    pub state: String,
    pub link_rate: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct InfiniBandHcaFact {
    pub name: String,
    pub ports: Vec<InfiniBandPortFact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct HardwareFacts {
    pub cpu: CpuFacts,
    pub memory: MemoryFacts,
    pub disks: Vec<DiskMountFact>,
    #[serde(default)]
    pub block_devices: Vec<BlockDeviceFact>,
    pub network: Vec<NetworkInterfaceFact>,
    pub mac_mode: MacMode,
    pub gpu: GpuFacts,
    pub infiniband: Vec<InfiniBandHcaFact>,
    #[serde(default)]
    pub accounts: AccountInventory,
    #[serde(default)]
    pub dmesg: DmesgSummary,
    #[serde(default)]
    pub system_posture: SystemPosture,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DnfModuleInfo {
    pub name: String,
    pub stream: String,
    pub state: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DnfRepoInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DnfContext {
    pub releasever: Option<String>,
    pub installonly_limit: Option<String>,
    pub running_kernel: String,
    pub active_modules: Vec<String>,
    pub versionlock: Vec<String>,
    pub dnf_conf: BTreeMap<String, String>,
    pub modules: Vec<DnfModuleInfo>,
    pub vars: BTreeMap<String, String>,
    pub repos: Vec<DnfRepoInfo>,
}

/// Collects live Linux hardware auto-facts from procfs/sysfs/statvfs and optional `nvidia-smi`.
pub fn collect_hardware_facts(mac_mode: MacMode) -> HardwareFacts {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let cpu = parse_cpuinfo(&cpuinfo, Some(Path::new("/sys/devices/system/cpu")));

    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let memory = parse_meminfo(&meminfo);

    let disks = collect_mounted_disks();
    let block_devices = scan_block_devices(Path::new("/sys/block"));

    let ip_output = Command::new("ip")
        .args(["-o", "addr", "show"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let network = collect_network_with(Path::new("/sys/class/net"), ip_output.as_deref(), mac_mode);

    let pci_devices = scan_nvidia_pci_devices(Path::new("/sys/bus/pci/devices"));
    let mut driver_version = read_nvidia_driver_version(Path::new("/proc/driver/nvidia/version"));
    let smi_devices = query_nvidia_smi(NVIDIA_SMI_TIMEOUT);
    if driver_version.is_none() {
        driver_version = smi_devices
            .iter()
            .map(|d| d.driver_version.trim())
            .find(|v| !v.is_empty())
            .map(str::to_owned);
    }
    let gpu_count = smi_devices.len().max(pci_devices.len());
    let gpu = GpuFacts {
        gpu_count,
        driver_version,
        pci_devices,
        devices: smi_devices,
    };

    let infiniband = scan_infiniband(Path::new("/sys/class/infiniband"));
    let accounts = collect_accounts_from(
        Path::new("/etc/passwd"),
        Path::new("/etc/group"),
        Path::new("/etc/sudoers.d"),
    );
    let dmesg = collect_dmesg_summary(DMESG_TIMEOUT);
    let system_posture = collect_system_posture();

    HardwareFacts {
        cpu,
        memory,
        disks,
        block_devices,
        network,
        mac_mode,
        gpu,
        infiniband,
        accounts,
        dmesg,
        system_posture,
    }
}

/// Collects DNF and OS policy context from `/etc/dnf`, `/etc/yum.repos.d`, and running kernel.
pub fn collect_dnf_context(running_kernel: &str) -> DnfContext {
    let resolved_kernel = if running_kernel.trim().is_empty() {
        read_running_kernel()
    } else {
        running_kernel.trim().to_string()
    };
    collect_dnf_context_from(
        Path::new("/etc/dnf"),
        Path::new("/etc/yum.repos.d"),
        &resolved_kernel,
    )
}

pub fn read_running_kernel() -> String {
    if let Ok(k) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let t = k.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

pub fn parse_cpuinfo(content: &str, sys_cpu_dir: Option<&Path>) -> CpuFacts {
    let mut model_name = String::new();
    let mut logical_cores: u32 = 0;
    let mut sockets = BTreeSet::new();

    for line in content.lines() {
        let Some((raw_k, raw_v)) = line.split_once(':') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v.trim();
        if key.eq_ignore_ascii_case("processor") {
            logical_cores = logical_cores.saturating_add(1);
        } else if key.eq_ignore_ascii_case("model name")
            || (model_name.is_empty()
                && (key.eq_ignore_ascii_case("Processor") || key.eq_ignore_ascii_case("Hardware")))
        {
            if !val.is_empty() && model_name.is_empty() {
                model_name = val.to_string();
            }
        } else if key.eq_ignore_ascii_case("physical id") && !val.is_empty() {
            sockets.insert(val.to_string());
        }
    }

    if let Some(cpu_dir) = sys_cpu_dir {
        if let Ok(entries) = fs::read_dir(cpu_dir) {
            let mut sys_cores: u32 = 0;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if let Some(suffix) = name_str.strip_prefix("cpu") {
                    if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
                        sys_cores = sys_cores.saturating_add(1);
                        if sockets.is_empty() {
                            let pkg_path = entry.path().join("topology/physical_package_id");
                            if let Ok(pkg) = fs::read_to_string(pkg_path) {
                                let pkg_id = pkg.trim();
                                if !pkg_id.is_empty() {
                                    sockets.insert(pkg_id.to_string());
                                }
                            }
                        }
                    }
                }
            }
            if logical_cores == 0 {
                logical_cores = sys_cores;
            }
        }
    }

    let physical_sockets = if !sockets.is_empty() {
        sockets.len() as u32
    } else if logical_cores > 0 {
        1
    } else {
        0
    };

    CpuFacts {
        model_name,
        logical_cores,
        physical_sockets,
    }
}

pub fn parse_meminfo(content: &str) -> MemoryFacts {
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_avail_kb: Option<u64> = None;
    let mut mem_free_kb: u64 = 0;
    let mut buffers_kb: u64 = 0;
    let mut cached_kb: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let num = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok());
        let Some(kb) = num else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kb = Some(kb),
            "MemAvailable" => mem_avail_kb = Some(kb),
            "MemFree" => mem_free_kb = kb,
            "Buffers" => buffers_kb = kb,
            "Cached" => cached_kb = kb,
            _ => {}
        }
    }

    let total_kb = mem_total_kb.unwrap_or(0);
    let avail_kb = mem_avail_kb.unwrap_or_else(|| {
        mem_free_kb
            .saturating_add(buffers_kb)
            .saturating_add(cached_kb)
    });

    MemoryFacts {
        total_mib: total_kb / 1024,
        available_mib: avail_kb / 1024,
    }
}

fn unescape_proc_mount_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Parses `/proc/mounts` into `(mountpoint, device, fstype)` triples, skipping pseudo-filesystems.
pub fn parse_proc_mounts(content: &str) -> Vec<(String, String, String)> {
    let mut seen_mounts = BTreeSet::new();
    let mut out = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else { continue };
        let Some(raw_mp) = parts.next() else { continue };
        let Some(fstype) = parts.next() else { continue };
        let mp = unescape_proc_mount_field(raw_mp);
        if mp.is_empty() || seen_mounts.contains(&mp) {
            continue;
        }
        let is_root = mp == "/";
        if !is_root && SKIP_FSTYPES.contains(&fstype) {
            continue;
        }
        if !is_root
            && (mp.starts_with("/proc/")
                || mp.starts_with("/sys/")
                || mp.starts_with("/dev/")
                || mp.starts_with("/run/"))
        {
            continue;
        }
        seen_mounts.insert(mp.clone());
        out.push((mp, dev.to_string(), fstype.to_string()));
        if out.len() >= 64 {
            break;
        }
    }
    out
}

fn stat_mount(mp: &str, device: &str, fstype: &str) -> Option<DiskMountFact> {
    let p = Path::new(mp);
    if !p.is_dir() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(st) = rustix::fs::statvfs(p) {
            let frsize = if st.f_frsize > 0 {
                st.f_frsize
            } else {
                st.f_bsize
            };
            let total_bytes = st.f_blocks.saturating_mul(frsize);
            let free_bytes = st.f_bfree.saturating_mul(frsize);
            let avail_bytes = st.f_bavail.saturating_mul(frsize);
            let used_bytes = total_bytes.saturating_sub(free_bytes);
            let used_pct = if total_bytes > 0 {
                ((used_bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let inodes_total = st.f_files;
            let inodes_free = st.f_ffree;
            let inodes_used = inodes_total.saturating_sub(inodes_free);
            let inode_used_pct = if inodes_total > 0 {
                ((inodes_used as f64 / inodes_total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            return Some(DiskMountFact {
                mountpoint: mp.to_string(),
                device: device.to_string(),
                fstype: fstype.to_string(),
                total_bytes,
                free_bytes,
                avail_bytes,
                used_pct,
                inodes_total,
                inodes_free,
                inode_used_pct,
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (p, device, fstype);
    }
    None
}

pub fn collect_mounted_disks() -> Vec<DiskMountFact> {
    if let Ok(mounts_txt) = fs::read_to_string("/proc/mounts") {
        let parsed = parse_proc_mounts(&mounts_txt);
        let mut out = Vec::new();
        for (mp, dev, fstype) in parsed {
            if let Some(fact) = stat_mount(&mp, &dev, &fstype) {
                if fact.total_bytes > 0 || mp == "/" {
                    out.push(fact);
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    collect_disks(DEFAULT_DISK_MOUNTS)
}

pub fn collect_disks(mountpoints: &[&str]) -> Vec<DiskMountFact> {
    let mut out = Vec::new();
    for &mp in mountpoints {
        if let Some(fact) = stat_mount(mp, "", "") {
            out.push(fact);
        }
    }
    out
}

pub fn scan_block_devices(sys_block_dir: &Path) -> Vec<BlockDeviceFact> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(sys_block_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty()
            || name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("zram")
            || name.starts_with("dm-")
        {
            continue;
        }
        let dir = entry.path();
        let sectors = fs::read_to_string(dir.join("size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let rotational = fs::read_to_string(dir.join("queue/rotational"))
            .ok()
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let transport = if name.starts_with("nvme") {
            "nvme".to_string()
        } else if name.starts_with("vd") {
            "virtio".to_string()
        } else if name.starts_with("xvd") {
            "xen".to_string()
        } else if name.starts_with("mmc") {
            "mmc".to_string()
        } else {
            fs::read_to_string(dir.join("device/transport"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "scsi/sata".to_string())
        };
        let vendor = fs::read_to_string(dir.join("device/vendor"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let model = fs::read_to_string(dir.join("device/model"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let state = fs::read_to_string(dir.join("device/state"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        out.push(BlockDeviceFact {
            name,
            size_bytes: sectors.saturating_mul(512),
            rotational,
            transport,
            vendor,
            model,
            state,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn is_interactive_shell(shell: &str) -> bool {
    let s = shell.trim();
    if s.is_empty() {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    !(lower.ends_with("/nologin")
        || lower.ends_with("/false")
        || lower.ends_with("/sync")
        || lower.ends_with("/halt")
        || lower.ends_with("/shutdown")
        || lower == "nologin"
        || lower == "false")
}

fn count_authorized_keys(home_dir: &str) -> usize {
    if home_dir.is_empty() || home_dir == "/" || home_dir == "/nonexistent" {
        return 0;
    }
    let path = Path::new(home_dir).join(".ssh/authorized_keys");
    let Ok(raw) = fs::read_to_string(path) else {
        return 0;
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count()
}

/// Collects local account and privilege metadata from `/etc/passwd`, `/etc/group`, and `/etc/sudoers.d`.
/// Security invariant: NEVER reads `/etc/shadow`, `/etc/gshadow`, or SSH private keys.
pub fn collect_accounts_from(
    passwd_path: &Path,
    group_path: &Path,
    sudoers_dir: &Path,
) -> AccountInventory {
    let mut group_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut sudo_members_set: BTreeSet<String> = BTreeSet::new();
    if let Ok(group_txt) = fs::read_to_string(group_path) {
        for line in group_txt.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() < 4 {
                continue;
            }
            let gname = cols[0].trim();
            if matches!(gname, "wheel" | "sudo" | "admin" | "root") {
                for m in cols[3].split(',').map(str::trim).filter(|m| !m.is_empty()) {
                    group_members
                        .entry(m.to_string())
                        .or_default()
                        .push(gname.to_string());
                    if matches!(gname, "wheel" | "sudo" | "admin") {
                        sudo_members_set.insert(m.to_string());
                    }
                }
            }
        }
    }

    let mut sudoers_d_files = Vec::new();
    if let Ok(entries) = fs::read_dir(sudoers_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.is_empty() && !name.starts_with('.') && name != "README" {
                sudoers_d_files.push(name);
            }
        }
        sudoers_d_files.sort();
    }

    let mut total_passwd_accounts = 0usize;
    let mut login_accounts_count = 0usize;
    let mut accounts = Vec::new();

    if let Ok(passwd_txt) = fs::read_to_string(passwd_path) {
        for line in passwd_txt.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = trimmed.split(':').collect();
            if cols.len() < 7 {
                continue;
            }
            total_passwd_accounts += 1;
            let username = cols[0].trim().to_string();
            let uid = cols[2].trim().parse::<u32>().unwrap_or(u32::MAX);
            let gid = cols[3].trim().parse::<u32>().unwrap_or(u32::MAX);
            let home = cols[5].trim().to_string();
            let shell = cols[6].trim().to_string();
            let is_login = is_interactive_shell(&shell);
            if is_login {
                login_accounts_count += 1;
            }
            let sudo_groups = group_members.get(&username).cloned().unwrap_or_default();
            let keep = uid == 0
                || (1000..65534).contains(&uid)
                || (is_login && uid != 65534)
                || !sudo_groups.is_empty();
            if keep && accounts.len() < MAX_ACCOUNT_ROWS {
                let ssh_authorized_keys_count = count_authorized_keys(&home);
                accounts.push(LocalAccountFact {
                    username,
                    uid,
                    gid,
                    home,
                    shell,
                    is_login_shell: is_login,
                    sudo_groups,
                    ssh_authorized_keys_count,
                });
            }
        }
    }
    accounts.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.username.cmp(&b.username)));

    AccountInventory {
        total_passwd_accounts,
        login_accounts_count,
        sudo_members: sudo_members_set.into_iter().collect(),
        sudoers_d_files,
        accounts,
    }
}

/// Parses bounded kernel diagnostic lines and classifies OOM, I/O, and GPU Xid anomalies.
pub fn parse_dmesg_output(raw: &str) -> DmesgSummary {
    let mut summary = DmesgSummary {
        available: true,
        ..Default::default()
    };
    let mut kept: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let is_oom = lower.contains("out of memory")
            || lower.contains("oom-killer")
            || lower.contains("killed process");
        let is_disk_io = lower.contains("i/o error")
            || lower.contains("blk_update_request")
            || lower.contains("nvme") && (lower.contains("error") || lower.contains("resetting"))
            || lower.contains("ext4-fs error")
            || lower.contains("xfs") && lower.contains("error");
        let is_gpu_xid = lower.contains("nvrm: xid") || lower.contains("xid (pci:");
        let is_err = is_oom
            || is_disk_io
            || is_gpu_xid
            || lower.contains("error")
            || lower.contains("crit")
            || lower.contains("panic")
            || lower.contains("call trace")
            || lower.contains("segfault")
            || lower.contains("bug:")
            || lower.contains("soft lockup");
        let is_warn = !is_err
            && (lower.contains("warn")
                || lower.contains("throttl")
                || lower.contains("timeout")
                || lower.contains("failed"));

        if is_oom {
            summary.oom_events += 1;
        }
        if is_disk_io {
            summary.disk_io_errors += 1;
        }
        if is_gpu_xid {
            summary.gpu_xid_errors += 1;
        }
        if is_err {
            summary.error_count += 1;
        } else if is_warn {
            summary.warn_count += 1;
        } else {
            // `dmesg --level=err,crit,alert,emerg,warn` already filtered to warn/err.
            summary.warn_count += 1;
        }

        let truncated: String = trimmed.chars().take(MAX_DMESG_LINE_CHARS).collect();
        kept.push(truncated);
    }

    let start = kept.len().saturating_sub(MAX_DMESG_LINES);
    let mut total_bytes = 0usize;
    let mut bounded = Vec::new();
    for line in kept.into_iter().skip(start) {
        if total_bytes.saturating_add(line.len() + 1) > MAX_DMESG_BYTES {
            break;
        }
        total_bytes += line.len() + 1;
        bounded.push(line);
    }
    summary.recent_lines = bounded;
    summary
}

pub fn collect_dmesg_summary(timeout: Duration) -> DmesgSummary {
    let mut child = match Command::new("dmesg")
        .args(["--level=err,crit,alert,emerg,warn", "--time-format=iso"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return DmesgSummary {
                available: false,
                note: format!("dmesg unavailable: {e}"),
                ..Default::default()
            };
        }
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out_buf = Vec::new();
                let mut err_buf = Vec::new();
                if let Some(s) = child.stdout.take() {
                    let _ = s.take(256 * 1024).read_to_end(&mut out_buf);
                }
                if let Some(e) = child.stderr.take() {
                    let _ = e.take(4096).read_to_end(&mut err_buf);
                }
                if !status.success() {
                    let err_msg = String::from_utf8_lossy(&err_buf).trim().to_string();
                    return DmesgSummary {
                        available: false,
                        note: if err_msg.is_empty() {
                            format!("dmesg exited with {}", status)
                        } else {
                            err_msg
                        },
                        ..Default::default()
                    };
                }
                let text = String::from_utf8_lossy(&out_buf);
                return parse_dmesg_output(&text);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return DmesgSummary {
                        available: false,
                        note: "dmesg timed out".to_string(),
                        ..Default::default()
                    };
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return DmesgSummary {
                    available: false,
                    note: format!("dmesg wait failed: {e}"),
                    ..Default::default()
                };
            }
        }
    }
}

pub fn collect_system_posture() -> SystemPosture {
    let uptime_secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .map(|f| f.max(0.0) as u64)
        .unwrap_or(0);

    let (load_avg_1m, load_avg_5m, load_avg_15m) = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| {
            let mut it = s.split_whitespace();
            let a = it.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
            let b = it.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
            let c = it.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
            (a, b, c)
        })
        .unwrap_or((0.0, 0.0, 0.0));

    let selinux_mode = if let Ok(enf) = fs::read_to_string("/sys/fs/selinux/enforce") {
        match enf.trim() {
            "1" => "Enforcing".to_string(),
            "0" => "Permissive".to_string(),
            _ => "Unknown".to_string(),
        }
    } else if Path::new("/etc/selinux/config").exists() {
        "Disabled".to_string()
    } else {
        "Unavailable".to_string()
    };

    let fips_enabled = fs::read_to_string("/proc/sys/crypto/fips_enabled")
        .ok()
        .map(|s| s.trim() == "1")
        .unwrap_or(false);

    let timezone = fs::read_to_string("/etc/timezone")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            fs::read_link("/etc/localtime").ok().map(|p| {
                let s = p.to_string_lossy();
                if let Some((_, tz)) = s.rsplit_once("zoneinfo/") {
                    tz.to_string()
                } else {
                    s.into_owned()
                }
            })
        })
        .unwrap_or_else(|| "UTC".to_string());

    SystemPosture {
        uptime_secs,
        load_avg_1m,
        load_avg_5m,
        load_avg_15m,
        selinux_mode,
        fips_enabled,
        timezone,
    }
}

pub fn collect_network_with(
    sys_net_dir: &Path,
    ip_output: Option<&str>,
    mac_mode: MacMode,
) -> Vec<NetworkInterfaceFact> {
    let mut by_iface: BTreeMap<String, NetworkInterfaceFact> = BTreeMap::new();

    if let Ok(entries) = fs::read_dir(sys_net_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.is_empty() || name == "lo" {
                continue;
            }
            let iface_dir = entry.path();
            if let Ok(if_type) = fs::read_to_string(iface_dir.join("type")) {
                if if_type.trim() == "772" {
                    // ARPHRD_LOOPBACK
                    continue;
                }
            }
            let operstate = fs::read_to_string(iface_dir.join("operstate"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mac = if mac_mode == MacMode::Full {
                fs::read_to_string(iface_dir.join("address"))
                    .ok()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00")
            } else {
                None
            };
            by_iface.insert(
                name.clone(),
                NetworkInterfaceFact {
                    name,
                    operstate,
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                    mac,
                },
            );
        }
    }

    if let Some(ip_text) = ip_output {
        for line in ip_text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            // Format from `ip -o addr show`: `<idx>: <iface> <family> <addr/prefix> ...`
            let iface_raw = cols[1].split('@').next().unwrap_or(cols[1]).trim();
            if iface_raw.is_empty() || iface_raw == "lo" {
                continue;
            }
            let family = cols[2];
            let ip = cols[3].split('/').next().unwrap_or("").trim();
            if ip.is_empty() || ip == "127.0.0.1" || ip == "::1" || ip.starts_with("fe80:") {
                continue;
            }
            let entry =
                by_iface
                    .entry(iface_raw.to_string())
                    .or_insert_with(|| NetworkInterfaceFact {
                        name: iface_raw.to_string(),
                        operstate: String::new(),
                        ipv4: Vec::new(),
                        ipv6: Vec::new(),
                        mac: None,
                    });
            match family {
                "inet" if !entry.ipv4.iter().any(|x| x == ip) => {
                    entry.ipv4.push(ip.to_string());
                }
                "inet6" if !entry.ipv6.iter().any(|x| x == ip) => {
                    entry.ipv6.push(ip.to_string());
                }
                _ => {}
            }
        }
    }

    // Ensure mac_mode == Off never retains any MAC regardless of source.
    if mac_mode == MacMode::Off {
        for iface in by_iface.values_mut() {
            iface.mac = None;
        }
    }

    by_iface.into_values().collect()
}

/// Extracts unique non-loopback IP addresses from collected network interfaces.
pub fn flatten_ip_addrs(ifaces: &[NetworkInterfaceFact]) -> Vec<String> {
    let mut ips = BTreeSet::new();
    for iface in ifaces {
        for ip in &iface.ipv4 {
            ips.insert(ip.clone());
        }
        for ip in &iface.ipv6 {
            ips.insert(ip.clone());
        }
    }
    ips.into_iter().collect()
}

pub fn scan_nvidia_pci_devices(pci_dir: &Path) -> Vec<NvidiaPciDevice> {
    let mut devices = Vec::new();
    let Ok(entries) = fs::read_dir(pci_dir) else {
        return devices;
    };
    for entry in entries.flatten() {
        let dev_path = entry.path();
        let Ok(vendor) = fs::read_to_string(dev_path.join("vendor")) else {
            continue;
        };
        let vendor = vendor.trim().to_ascii_lowercase();
        if vendor != NVIDIA_VENDOR_ID {
            continue;
        }
        let class = fs::read_to_string(dev_path.join("class"))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !class.starts_with("0x0300") && !class.starts_with("0x0302") {
            continue;
        }
        let device = fs::read_to_string(dev_path.join("device"))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        devices.push(NvidiaPciDevice {
            pci_slot: entry.file_name().to_string_lossy().into_owned(),
            vendor,
            device,
            class,
        });
    }
    devices.sort_by(|a, b| a.pci_slot.cmp(&b.pci_slot));
    devices
}

pub fn read_nvidia_driver_version(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    parse_nvidia_driver_version(&raw)
}

pub fn parse_nvidia_driver_version(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(pos) = trimmed.find("Kernel Module") {
            let after = trimmed[pos + "Kernel Module".len()..].trim();
            if let Some(ver) = after.split_whitespace().next() {
                if !ver.is_empty() {
                    return Some(ver.to_string());
                }
            }
        }
        if let Some(rest) = trimmed.strip_prefix("NVRM version:") {
            let v = rest.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn parse_nvidia_smi_csv(csv: &str) -> Vec<GpuDeviceFact> {
    let mut out = Vec::new();
    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() < 4 {
            continue;
        }
        let name = parts[0].to_string();
        if name.is_empty() {
            continue;
        }
        let memory_total_mib = parts[1].parse::<u64>().unwrap_or(0);
        let driver_version = parts[2].to_string();
        let uuid = parts[3].to_string();
        out.push(GpuDeviceFact {
            name,
            memory_total_mib,
            driver_version,
            uuid,
        });
    }
    out
}

pub fn query_nvidia_smi(timeout: Duration) -> Vec<GpuDeviceFact> {
    let Ok(mut child) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.total,driver_version,uuid",
            "--format=csv,noheader,nounits",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };

    let mut stdout_handle = child.stdout.take();
    let reader_thread = stdout_handle.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let exited_ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    let bytes = reader_thread
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if !exited_ok {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    parse_nvidia_smi_csv(&text)
}

pub fn scan_infiniband(ib_dir: &Path) -> Vec<InfiniBandHcaFact> {
    let mut hcas = Vec::new();
    let Ok(entries) = fs::read_dir(ib_dir) else {
        return hcas;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() {
            continue;
        }
        let ports_dir = entry.path().join("ports");
        let mut ports = Vec::new();
        if let Ok(port_entries) = fs::read_dir(ports_dir) {
            for p_entry in port_entries.flatten() {
                let p_name = p_entry.file_name().to_string_lossy().into_owned();
                if p_name.is_empty() {
                    continue;
                }
                let state = fs::read_to_string(p_entry.path().join("state"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let link_rate = fs::read_to_string(p_entry.path().join("rate"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                ports.push(InfiniBandPortFact {
                    port: p_name,
                    state,
                    link_rate,
                });
            }
        }
        ports.sort_by(|a, b| a.port.cmp(&b.port));
        hcas.push(InfiniBandHcaFact { name, ports });
    }
    hcas.sort_by(|a, b| a.name.cmp(&b.name));
    hcas
}

pub fn collect_dnf_context_from(
    etc_dnf: &Path,
    yum_repos_d: &Path,
    running_kernel: &str,
) -> DnfContext {
    let mut dnf_conf = BTreeMap::new();
    if let Ok(raw) = fs::read_to_string(etc_dnf.join("dnf.conf")) {
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                if key.contains("password") || key.contains("secret") || key.contains("token") {
                    continue;
                }
                dnf_conf.insert(key, v.trim().to_string());
            }
        }
    }
    let installonly_limit = dnf_conf.get("installonly_limit").cloned();

    let mut modules = Vec::new();
    let mut active_modules_set = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(etc_dnf.join("modules.d")) {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|e| e.to_str()) != Some("module") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&p) else {
                continue;
            };
            parse_module_file(&raw, &mut modules, &mut active_modules_set);
        }
    }

    let mut versionlock = Vec::new();
    if let Ok(raw) = fs::read_to_string(etc_dnf.join("plugins/versionlock.list")) {
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                versionlock.push(t.to_string());
            }
        }
    }

    let mut vars = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(etc_dnf.join("vars")) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() && meta.len() <= 4096 {
                    if let Ok(val) = fs::read_to_string(entry.path()) {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() {
                            vars.insert(
                                entry.file_name().to_string_lossy().into_owned(),
                                trimmed.to_string(),
                            );
                        }
                    }
                }
            }
        }
    }
    let releasever = vars.get("releasever").cloned().filter(|s| !s.is_empty());

    let mut repos = Vec::new();
    if let Ok(entries) = fs::read_dir(yum_repos_d) {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|e| e.to_str()) != Some("repo") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&p) {
                parse_repo_file(&raw, &mut repos);
            }
        }
    }

    DnfContext {
        releasever,
        installonly_limit,
        running_kernel: running_kernel.trim().to_string(),
        active_modules: active_modules_set.into_iter().collect(),
        versionlock,
        dnf_conf,
        modules,
        vars,
        repos,
    }
}

fn parse_module_file(
    raw: &str,
    modules: &mut Vec<DnfModuleInfo>,
    active_modules_set: &mut BTreeSet<String>,
) {
    let mut cur_name = String::new();
    let mut stream = String::new();
    let mut state = String::new();
    let mut enabled_flag: Option<bool> = None;

    let flush = |cur_name: &str,
                 stream: &str,
                 state: &str,
                 enabled_flag: Option<bool>,
                 modules: &mut Vec<DnfModuleInfo>,
                 active_set: &mut BTreeSet<String>| {
        if cur_name.is_empty() {
            return;
        }
        let is_enabled = enabled_flag.unwrap_or_else(|| state.eq_ignore_ascii_case("enabled"));
        let eff_state = if !state.is_empty() {
            state.to_string()
        } else if is_enabled {
            "enabled".to_string()
        } else {
            "disabled".to_string()
        };
        if is_enabled && !stream.is_empty() {
            active_set.insert(format!("{cur_name}:{stream}"));
        }
        modules.push(DnfModuleInfo {
            name: cur_name.to_string(),
            stream: stream.to_string(),
            state: eff_state,
            enabled: is_enabled,
        });
    };

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            flush(
                &cur_name,
                &stream,
                &state,
                enabled_flag,
                modules,
                active_modules_set,
            );
            cur_name = t[1..t.len() - 1].trim().to_string();
            stream.clear();
            state.clear();
            enabled_flag = None;
        } else if let Some((k, v)) = t.split_once('=') {
            let val = v.trim();
            match k.trim() {
                "name" => cur_name = val.to_string(),
                "stream" => stream = val.to_string(),
                "state" => state = val.to_string(),
                "enabled" => {
                    enabled_flag = Some(val == "1" || val.eq_ignore_ascii_case("true"));
                }
                _ => {}
            }
        }
    }
    flush(
        &cur_name,
        &stream,
        &state,
        enabled_flag,
        modules,
        active_modules_set,
    );
}

fn parse_repo_file(raw: &str, repos: &mut Vec<DnfRepoInfo>) {
    let mut cur_id = String::new();
    let mut cur_name = String::new();
    let mut enabled = true;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            if !cur_id.is_empty() {
                repos.push(DnfRepoInfo {
                    id: std::mem::take(&mut cur_id),
                    name: std::mem::take(&mut cur_name),
                    enabled,
                });
            }
            cur_id = t[1..t.len() - 1].trim().to_string();
            cur_name.clear();
            enabled = true;
        } else if let Some((k, v)) = t.split_once('=') {
            match k.trim() {
                "name" => cur_name = v.trim().to_string(),
                "enabled" => enabled = v.trim() != "0" && !v.trim().eq_ignore_ascii_case("false"),
                _ => {}
            }
        }
    }
    if !cur_id.is_empty() {
        repos.push(DnfRepoInfo {
            id: cur_id,
            name: cur_name,
            enabled,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuinfo_and_meminfo_parse_x86_and_containers_gracefully() {
        let cpu_raw = "\
processor\t: 0
physical id\t: 0
model name\t: AMD EPYC 9654 96-Core Processor

processor\t: 1
physical id\t: 0
model name\t: AMD EPYC 9654 96-Core Processor

processor\t: 2
physical id\t: 1
model name\t: AMD EPYC 9654 96-Core Processor
";
        let cpu = parse_cpuinfo(cpu_raw, None);
        assert_eq!(cpu.model_name, "AMD EPYC 9654 96-Core Processor");
        assert_eq!(cpu.logical_cores, 3);
        assert_eq!(cpu.physical_sockets, 2);

        let empty_cpu = parse_cpuinfo("", None);
        assert_eq!(empty_cpu.logical_cores, 0);
        assert_eq!(empty_cpu.physical_sockets, 0);

        let mem_raw = "\
MemTotal:       65536000 kB
MemFree:        10240000 kB
MemAvailable:   49152000 kB
";
        let mem = parse_meminfo(mem_raw);
        assert_eq!(mem.total_mib, 64000);
        assert_eq!(mem.available_mib, 48000);

        // Fallback when MemAvailable is absent.
        let legacy_mem = parse_meminfo("MemTotal: 4096 kB\nMemFree: 1024 kB\nCached: 1024 kB\n");
        assert_eq!(legacy_mem.total_mib, 4);
        assert_eq!(legacy_mem.available_mib, 2);
    }

    #[test]
    fn network_mac_mode_respects_privacy_default_off_and_full() {
        let tmp = tempfile::tempdir().unwrap();
        let net_dir = tmp.path().join("net");
        fs::create_dir_all(net_dir.join("lo")).unwrap();
        fs::write(net_dir.join("lo/type"), "772\n").unwrap();
        fs::write(net_dir.join("lo/address"), "00:00:00:00:00:00\n").unwrap();

        fs::create_dir_all(net_dir.join("eth0")).unwrap();
        fs::write(net_dir.join("eth0/operstate"), "up\n").unwrap();
        fs::write(net_dir.join("eth0/address"), "AA:BB:CC:DD:EE:FF\n").unwrap();

        let ip_out = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever
2: eth0    inet 10.20.30.40/24 brd 10.20.30.255 scope global eth0\\       valid_lft forever
2: eth0    inet6 2001:db8::10/64 scope global\\       valid_lft forever
2: eth0    inet6 fe80::1/64 scope link\\       valid_lft forever
";

        let off_ifaces = collect_network_with(&net_dir, Some(ip_out), MacMode::Off);
        assert_eq!(off_ifaces.len(), 1);
        assert_eq!(off_ifaces[0].name, "eth0");
        assert_eq!(off_ifaces[0].operstate, "up");
        assert_eq!(off_ifaces[0].ipv4, vec!["10.20.30.40"]);
        assert_eq!(off_ifaces[0].ipv6, vec!["2001:db8::10"]);
        assert_eq!(off_ifaces[0].mac, None);
        let serialized_off = serde_json::to_string(&off_ifaces).unwrap();
        assert!(!serialized_off.contains("aa:bb:cc:dd:ee:ff"));

        let full_ifaces = collect_network_with(&net_dir, Some(ip_out), MacMode::Full);
        assert_eq!(full_ifaces[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn gpu_pci_infiniband_and_nvidia_smi_parsing_are_graceful() {
        let tmp = tempfile::tempdir().unwrap();
        let pci = tmp.path().join("pci");
        fs::create_dir_all(pci.join("0000:17:00.0")).unwrap();
        fs::write(pci.join("0000:17:00.0/vendor"), "0x10de\n").unwrap();
        fs::write(pci.join("0000:17:00.0/device"), "0x2330\n").unwrap();
        fs::write(pci.join("0000:17:00.0/class"), "0x030200\n").unwrap();

        // Non-GPU NVIDIA audio device should be ignored.
        fs::create_dir_all(pci.join("0000:17:00.1")).unwrap();
        fs::write(pci.join("0000:17:00.1/vendor"), "0x10de\n").unwrap();
        fs::write(pci.join("0000:17:00.1/class"), "0x040300\n").unwrap();

        let pci_gpus = scan_nvidia_pci_devices(&pci);
        assert_eq!(pci_gpus.len(), 1);
        assert_eq!(pci_gpus[0].pci_slot, "0000:17:00.0");

        let ver = parse_nvidia_driver_version(
            "NVRM version: NVIDIA UNIX x86_64 Kernel Module  550.90.07  Tue Jun  4 18:45:10 UTC 2024\n",
        );
        assert_eq!(ver.as_deref(), Some("550.90.07"));

        let smi = parse_nvidia_smi_csv(
            "NVIDIA H100 80GB HBM3, 81559, 550.90.07, GPU-1111-2222\n\
             NVIDIA H100 80GB HBM3, 81559, 550.90.07, GPU-3333-4444\n",
        );
        assert_eq!(smi.len(), 2);
        assert_eq!(smi[0].name, "NVIDIA H100 80GB HBM3");
        assert_eq!(smi[0].memory_total_mib, 81559);
        assert_eq!(smi[1].uuid, "GPU-3333-4444");

        let ib_dir = tmp.path().join("infiniband");
        fs::create_dir_all(ib_dir.join("mlx5_0/ports/1")).unwrap();
        fs::write(ib_dir.join("mlx5_0/ports/1/state"), "4: ACTIVE\n").unwrap();
        fs::write(ib_dir.join("mlx5_0/ports/1/rate"), "200 Gb/sec (4X HDR)\n").unwrap();
        let ib = scan_infiniband(&ib_dir);
        assert_eq!(ib.len(), 1);
        assert_eq!(ib[0].name, "mlx5_0");
        assert_eq!(ib[0].ports[0].state, "4: ACTIVE");
        assert_eq!(ib[0].ports[0].link_rate, "200 Gb/sec (4X HDR)");

        // Missing directories return empty cleanly.
        assert!(scan_nvidia_pci_devices(&tmp.path().join("missing")).is_empty());
        assert!(scan_infiniband(&tmp.path().join("missing")).is_empty());
    }

    #[test]
    fn dnf_context_extracts_releasever_versionlock_modules_and_installonly_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let etc_dnf = tmp.path().join("dnf");
        let repos_d = tmp.path().join("yum.repos.d");
        fs::create_dir_all(etc_dnf.join("plugins")).unwrap();
        fs::create_dir_all(etc_dnf.join("modules.d")).unwrap();
        fs::create_dir_all(etc_dnf.join("vars")).unwrap();
        fs::create_dir_all(&repos_d).unwrap();

        fs::write(
            etc_dnf.join("dnf.conf"),
            "[main]\ngpgcheck=1\ninstallonly_limit=3\npassword=secret\n",
        )
        .unwrap();
        fs::write(etc_dnf.join("vars/releasever"), "9.4\n").unwrap();
        fs::write(
            etc_dnf.join("plugins/versionlock.list"),
            "# pinned packages\nopenssl-1:3.0.7-27.el9_4.*\n\nkernel-5.14.0-427.el9.*\n",
        )
        .unwrap();
        fs::write(
            etc_dnf.join("modules.d/ruby.module"),
            "[ruby]\nname=ruby\nstream=3.3\nprofiles=\nenabled=1\n",
        )
        .unwrap();
        fs::write(
            etc_dnf.join("modules.d/nodejs.module"),
            "[nodejs]\nname=nodejs\nstream=18\nenabled=0\n",
        )
        .unwrap();
        fs::write(
            repos_d.join("local.repo"),
            "[local-baseos]\nname=Local BaseOS\nenabled=1\n",
        )
        .unwrap();

        let ctx = collect_dnf_context_from(&etc_dnf, &repos_d, "5.14.0-427.13.1.el9_4.x86_64");
        assert_eq!(ctx.releasever.as_deref(), Some("9.4"));
        assert_eq!(ctx.installonly_limit.as_deref(), Some("3"));
        assert_eq!(ctx.running_kernel, "5.14.0-427.13.1.el9_4.x86_64");
        assert_eq!(ctx.active_modules, vec!["ruby:3.3"]);
        assert_eq!(
            ctx.versionlock,
            vec!["openssl-1:3.0.7-27.el9_4.*", "kernel-5.14.0-427.el9.*"]
        );
        assert!(!ctx.dnf_conf.contains_key("password"));
        assert_eq!(ctx.repos.len(), 1);
        assert_eq!(ctx.repos[0].id, "local-baseos");
    }

    #[test]
    fn statvfs_disk_collection_handles_existing_and_missing_mounts() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_str = tmp.path().to_string_lossy().into_owned();
        let missing = tmp.path().join("does-not-exist");
        let missing_str = missing.to_string_lossy().into_owned();

        let disks = collect_disks(&[&dir_str, &missing_str]);
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].mountpoint, dir_str);
        assert!(disks[0].total_bytes > 0);
        assert!((0.0..=100.0).contains(&disks[0].used_pct));
    }

    #[test]
    fn proc_mounts_block_devices_accounts_and_dmesg_parsers_work() {
        let mounts_txt = "\
overlay / overlay rw 0 0
proc /proc proc rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/nvme0n1p2 /data xfs rw 0 0
10.0.0.5:/export/nas /mnt/nas nfs4 rw 0 0
";
        let mounts = parse_proc_mounts(mounts_txt);
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[0].0, "/");
        assert_eq!(mounts[1], ("/data".into(), "/dev/nvme0n1p2".into(), "xfs".into()));
        assert_eq!(mounts[2].2, "nfs4");

        let tmp = tempfile::tempdir().unwrap();
        let blk = tmp.path().join("block");
        fs::create_dir_all(blk.join("nvme0n1/queue")).unwrap();
        fs::create_dir_all(blk.join("nvme0n1/device")).unwrap();
        fs::create_dir_all(blk.join("loop0/queue")).unwrap();
        fs::write(blk.join("nvme0n1/size"), "1953525168\n").unwrap();
        fs::write(blk.join("nvme0n1/queue/rotational"), "0\n").unwrap();
        fs::write(blk.join("nvme0n1/device/model"), "Samsung PM9A3\n").unwrap();
        fs::write(blk.join("loop0/size"), "1024\n").unwrap();
        let devs = scan_block_devices(&blk);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].name, "nvme0n1");
        assert_eq!(devs[0].transport, "nvme");
        assert!(!devs[0].rotational);
        assert_eq!(devs[0].model, "Samsung PM9A3");

        let alice_home = tmp.path().join("home/alice");
        fs::create_dir_all(alice_home.join(".ssh")).unwrap();
        fs::write(
            alice_home.join(".ssh/authorized_keys"),
            "# comment\nssh-ed25519 AAAAC3Nza alice@work\nssh-ed25519 AAAAC3Nzb alice@lab\n",
        )
        .unwrap();
        let passwd = tmp.path().join("passwd");
        let group = tmp.path().join("group");
        let sudoers = tmp.path().join("sudoers.d");
        fs::create_dir_all(&sudoers).unwrap();
        fs::write(sudoers.join("10-ops"), "%wheel ALL=(ALL) NOPASSWD: ALL\n").unwrap();
        fs::write(
            &passwd,
            format!(
                "root:x:0:0:root:/root:/bin/bash\n\
                 daemon:x:2:2:daemon:/sbin:/sbin/nologin\n\
                 alice:x:1000:1000:Alice:{}:/bin/bash\n",
                alice_home.display()
            ),
        )
        .unwrap();
        fs::write(&group, "wheel:x:10:alice\n").unwrap();
        let acc = collect_accounts_from(&passwd, &group, &sudoers);
        assert_eq!(acc.total_passwd_accounts, 3);
        assert_eq!(acc.login_accounts_count, 2);
        assert_eq!(acc.sudo_members, vec!["alice"]);
        assert_eq!(acc.sudoers_d_files, vec!["10-ops"]);
        let alice = acc.accounts.iter().find(|a| a.username == "alice").unwrap();
        assert_eq!(alice.ssh_authorized_keys_count, 2);
        assert_eq!(alice.sudo_groups, vec!["wheel"]);

        let dmesg_sample = "\
2026-12-16T10:00:00,000000+09:00 kernel: Out of memory: Killed process 1234 (python3)
2026-12-16T10:01:00,000000+09:00 kernel: blk_update_request: I/O error, dev nvme0n1, sector 88
2026-12-16T10:02:00,000000+09:00 kernel: NVRM: Xid (PCI:0000:17:00): 79, GPU has fallen off the bus
2026-12-16T10:03:00,000000+09:00 kernel: thermal throttling warning
";
        let dmesg = parse_dmesg_output(dmesg_sample);
        assert!(dmesg.available);
        assert_eq!(dmesg.oom_events, 1);
        assert_eq!(dmesg.disk_io_errors, 1);
        assert_eq!(dmesg.gpu_xid_errors, 1);
        assert_eq!(dmesg.error_count, 3);
        assert_eq!(dmesg.warn_count, 1);
        assert_eq!(dmesg.recent_lines.len(), 4);
    }
}
