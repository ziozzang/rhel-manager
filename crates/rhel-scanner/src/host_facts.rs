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
const DEFAULT_DISK_MOUNTS: &[&str] = &["/", "/var", "/data"];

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
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub avail_bytes: u64,
    pub used_pct: f64,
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
    pub network: Vec<NetworkInterfaceFact>,
    pub mac_mode: MacMode,
    pub gpu: GpuFacts,
    pub infiniband: Vec<InfiniBandHcaFact>,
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

    let disks = collect_disks(DEFAULT_DISK_MOUNTS);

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

    HardwareFacts {
        cpu,
        memory,
        disks,
        network,
        mac_mode,
        gpu,
        infiniband,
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

pub fn collect_disks(mountpoints: &[&str]) -> Vec<DiskMountFact> {
    let mut out = Vec::new();
    for &mp in mountpoints {
        let p = Path::new(mp);
        if !p.exists() {
            continue;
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
                out.push(DiskMountFact {
                    mountpoint: mp.to_string(),
                    total_bytes,
                    free_bytes,
                    avail_bytes,
                    used_pct,
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = p;
        }
    }
    out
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
}
