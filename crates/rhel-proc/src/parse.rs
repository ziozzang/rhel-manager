use crate::{invalid, lines};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    io::{self, BufRead},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessId {
    pub pid: u32,
    pub start_time_ticks: u64,
}

#[derive(Debug)]
pub struct Stat {
    pub id: ProcessId,
    pub comm: String,
    pub ppid: u32,
    pub kernel_thread: bool,
    pub state: u8,
}

// PROC-01, PROC-02, PROC-03. The comm field can contain any delimiter,
// including a newline. PF_KTHREAD distinguishes threads from zombies.
pub fn parse_stat(raw: &[u8]) -> io::Result<Stat> {
    let (pid, rest) = split(raw, b'(').ok_or_else(|| invalid("missing comm"))?;
    let end = rest
        .iter()
        .rposition(|&b| b == b')')
        .ok_or_else(|| invalid("unterminated comm"))?;
    let (comm, tail) = rest.split_at(end);
    let mut fields = tail
        .get(1..)
        .unwrap_or_default()
        .split(|b| b.is_ascii_whitespace())
        .filter(|f| !f.is_empty());
    let state = fields
        .next()
        .and_then(|s| s.first())
        .copied()
        .ok_or_else(|| invalid("missing process state"))?;
    let ppid = number(fields.next())?;
    let flags: u64 = number(fields.nth(4))?;
    let start_time_ticks = number(fields.nth(12))?;
    Ok(Stat {
        id: ProcessId {
            pid: number(Some(pid.trim_ascii()))?,
            start_time_ticks,
        },
        comm: String::from_utf8_lossy(comm).into_owned(),
        ppid,
        state,
        kernel_thread: flags & 0x0020_0000 != 0,
    })
}
fn number<T: std::str::FromStr>(s: Option<&[u8]>) -> io::Result<T> {
    s.and_then(|v| std::str::from_utf8(v).ok()?.parse().ok())
        .ok_or_else(|| invalid("invalid stat number"))
}
fn split(s: &[u8], b: u8) -> Option<(&[u8], &[u8])> {
    let i = s.iter().position(|v| *v == b)?;
    let (a, rest) = s.split_at(i);
    Some((a, rest.get(1..)?))
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Cgroup {
    pub unit: Option<String>,
    pub container_id: Option<String>,
    pub conmon: bool,
}

// PROC-04: the system manager reports the first unit underneath the slices.
// A nested user unit is owned by user@UID.service at the system level.
pub fn parse_cgroup(input: &str) -> Cgroup {
    let mut result = Cgroup::default();
    let mut priority = 0;
    for line in input.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hierarchy), Some(controllers), Some(path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let rank = if controllers.split(',').any(|v| v == "name=systemd") {
            3
        } else if hierarchy == "0" && controllers.is_empty() {
            2
        } else {
            1
        };
        if rank > priority {
            if let Some(unit) = path
                .split('/')
                .find(|c| c.ends_with(".service") || c.ends_with(".scope"))
            {
                result.unit = Some(unit.to_owned());
                priority = rank;
            }
        }
        let mut parent = "";
        let k8s = path
            .split('/')
            .any(|v| v == "kubepods" || v.starts_with("kubepods-") || v == "kubepods.slice");
        for component in path.split('/') {
            result.conmon |=
                component.starts_with("libpod-conmon-") || component.starts_with("crio-conmon-");
            let stem = component.strip_suffix(".scope").unwrap_or(component);
            let id = ["libpod-", "docker-", "crio-", "cri-containerd-"]
                .iter()
                .find_map(|prefix| stem.strip_prefix(prefix))
                .or_else(|| {
                    (matches!(parent, "docker" | "libpod" | "crio" | "containerd") || k8s)
                        .then_some(stem)
                });
            if let Some(id) =
                id.filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                result.container_id = Some(id.to_owned());
            }
            parent = component;
        }
    }
    if result.conmon {
        result.container_id = None;
    }
    result
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Mappings {
    pub libraries: BTreeSet<PathBuf>,
    pub deleted_libraries: BTreeSet<PathBuf>,
    pub deleted_executable: BTreeSet<PathBuf>,
}

pub(crate) fn rpm_path(path: &[u8]) -> &[u8] {
    if let Some(i) = path.iter().rposition(|&b| b == b';') {
        let (base, tail) = path.split_at(i);
        if tail.len() >= 9 && tail.iter().skip(1).all(u8::is_ascii_hexdigit) {
            return base;
        }
    }
    path
}

// PROC-06: consume exactly the fixed columns, leaving the pathname intact.
pub fn read_maps(reader: impl BufRead) -> io::Result<Mappings> {
    let mut maps = Mappings::default();
    lines(reader, |line| {
        let mut tail = line;
        let mut perms = &[][..];
        for field in 0..5 {
            tail = tail.trim_ascii_start();
            let end = tail
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(tail.len());
            let (value, rest) = tail.split_at(end);
            if value.is_empty() {
                return Err(invalid("missing maps column"));
            }
            if field == 1 {
                perms = value
            }
            tail = rest;
        }
        let raw = tail.trim_ascii_start();
        if !raw.starts_with(b"/")
            || [
                b"/memfd:".as_slice(),
                b"/SYSV",
                b"/dev/",
                b"/[aio]",
                b"/anon_hugepage",
                b"/tmp/perf-",
                b"/tmp/jit-",
                b"/tmp/jitcache",
                b"/tmp/.jit",
                b"/tmp/hsperfdata_",
                b"/tmp/jna-",
                b"/tmp/libffi",
                b"/tmp/jffi",
            ]
            .iter()
            .any(|p| raw.starts_with(p))
        {
            return Ok(());
        }
        let deleted = raw.strip_suffix(b" (deleted)");
        let name = deleted.map(rpm_path).unwrap_or(raw);
        let path = Path::new(OsStr::from_bytes(name));
        let library = path
            .file_name()
            .map(OsStr::as_bytes)
            .is_some_and(|n| n.ends_with(b".so") || n.windows(4).any(|s| s == b".so."));
        if library {
            maps.libraries.insert(path.to_owned());
            if deleted.is_some() {
                maps.deleted_libraries.insert(path.to_owned());
            }
        }
        if deleted.is_some() && perms.get(2) == Some(&b'x') {
            maps.deleted_executable.insert(path.to_owned());
        }
        Ok(())
    })?;
    Ok(maps)
}

// TEST_BASIS 3.2-3: compare installed package times in seconds with boot time.
pub const REBOOT_PACKAGES: &[&str] = &[
    "kernel",
    "kernel-core",
    "kernel-rt",
    "glibc",
    "linux-firmware",
    "systemd",
    "dbus",
    "dbus-broker",
    "dbus-daemon",
    "microcode_ctl",
];
pub fn recommends_reboot(name: &str, installed_at: u64, boot_time: u64) -> bool {
    installed_at > boot_time && REBOOT_PACKAGES.contains(&name)
}
