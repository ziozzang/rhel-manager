use crate::{
    invalid, parse_cgroup, parse_stat, read_maps, read_sockets, Cgroup, Endpoint, Mappings,
    ProcessId, Protocol, Redactor, Socket,
};
use rustix::fs::{open, Mode, OFlags};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File},
    io::{self, BufReader, Read},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    Root,
    RestrictedRoot,
    NonRootWithCaps,
    NonRoot,
}
#[derive(Debug, Clone, Copy)]
pub struct Credentials {
    pub effective_uid: u32,
    pub effective_caps: u64,
    pub level: Privilege,
}
impl Credentials {
    pub fn parse(status: &str) -> io::Result<Self> {
        let effective_uid = uid(status, 1)?;
        let caps = status
            .lines()
            .find_map(|s| s.strip_prefix("CapEff:"))
            .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
            .ok_or_else(|| invalid("missing effective capabilities"))?;
        const REQUIRED: u64 = 1 << 2 | 1 << 19;
        let level = if effective_uid == 0 {
            if caps & REQUIRED == REQUIRED {
                Privilege::Root
            } else {
                Privilege::RestrictedRoot
            }
        } else if caps & REQUIRED == REQUIRED {
            Privilege::NonRootWithCaps
        } else {
            Privilege::NonRoot
        };
        Ok(Self {
            effective_uid,
            effective_caps: caps,
            level,
        })
    }
}
fn uid(status: &str, field: usize) -> io::Result<u32> {
    status
        .lines()
        .find_map(|s| s.strip_prefix("Uid:"))
        .and_then(|s| s.split_ascii_whitespace().nth(field))
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| invalid("missing uid"))
}

#[derive(Default, Debug)]
pub struct Access {
    pub successful: usize,
    pub failures: BTreeMap<String, usize>,
}
impl Access {
    fn observe<T>(&mut self, result: io::Result<T>) -> Option<T> {
        match result {
            Ok(v) => {
                self.successful += 1;
                Some(v)
            }
            Err(e) => {
                let reason = match e.raw_os_error() {
                    Some(13) => "EACCES".into(),
                    Some(1) => "EPERM".into(),
                    Some(2) => "ENOENT".into(),
                    Some(3) => "ESRCH".into(),
                    Some(errno) => format!("errno {errno}"),
                    None => format!("{:?}", e.kind()),
                };
                *self.failures.entry(reason).or_default() += 1;
                None
            }
        }
    }
    fn merge(&mut self, other: Self) {
        self.successful += other.successful;
        for (reason, count) in other.failures {
            *self.failures.entry(reason).or_default() += count;
        }
    }
    pub fn state(&self) -> CoverageLevel {
        match (self.successful > 0, self.failures.is_empty()) {
            (true, true) => CoverageLevel::Full,
            (true, false) => CoverageLevel::Partial,
            (false, _) => CoverageLevel::None,
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum CoverageLevel {
    Full,
    Partial,
    None,
}
#[derive(Default, Debug)]
pub struct Coverage {
    pub process_list: Access,
    pub metadata: Access,
    pub exe: Access,
    pub maps: Access,
    pub socket_owner: Access,
    pub namespaces: Access,
    pub socket_tables: Access,
    pub skipped_pids: usize,
    pub restricted_pid_view: bool,
    /// A private PID or cgroup namespace hides part of the host inventory.
    pub private_collector_namespace: bool,
}
impl Coverage {
    pub fn partial(&self) -> bool {
        self.restricted_pid_view
            || self.private_collector_namespace
            || [
                &self.process_list,
                &self.metadata,
                &self.exe,
                &self.maps,
                &self.socket_owner,
                &self.namespaces,
                &self.socket_tables,
            ]
            .iter()
            .any(|a| !a.failures.is_empty())
    }
}

#[derive(Debug)]
pub struct Executable {
    pub path: PathBuf,
    pub deleted: bool,
}
#[derive(Debug)]
pub struct Process {
    pub id: ProcessId,
    pub ppid: u32,
    pub comm: String,
    pub uid: Option<u32>,
    pub argv: Vec<String>,
    pub kernel_thread: bool,
    pub cgroup: Cgroup,
    pub mount_namespace: Option<u64>,
    pub network_namespace: Option<u64>,
    pub exe: Option<Executable>,
    pub owner_pkg: Option<String>,
    pub library_owners: BTreeMap<PathBuf, String>,
    pub mappings: Mappings,
}
impl Process {
    pub fn needs_restart(&self) -> bool {
        self.exe.as_ref().is_some_and(|e| e.deleted) || !self.mappings.deleted_executable.is_empty()
    }
    pub fn container_candidate(&self, init_mount_namespace: Option<u64>) -> bool {
        if self.cgroup.conmon {
            return false;
        }
        self.cgroup.container_id.is_some()
            || self
                .mount_namespace
                .zip(init_mount_namespace)
                .is_some_and(|(a, b)| a != b)
    }
    /// PROC-05: the lookup belongs to the caller's selected rootfs. The kernel
    /// has resolved executable and mapping symlinks. Try merged-/usr aliases
    /// in both directions when the RPM file list used the other spelling.
    pub fn package_owners<'a>(
        &self,
        mut lookup: impl FnMut(&Path) -> Option<&'a str>,
    ) -> BTreeMap<PathBuf, &'a str> {
        let mut owners = BTreeMap::new();
        for path in self
            .exe
            .iter()
            .map(|e| &e.path)
            .chain(&self.mappings.libraries)
        {
            let owner = lookup(path).or_else(|| usr_alias(path).as_deref().and_then(&mut lookup));
            if let Some(owner) = owner {
                owners.insert(path.clone(), owner);
            }
        }
        owners
    }
}
fn usr_alias(path: &Path) -> Option<PathBuf> {
    for prefix in ["bin", "sbin", "lib", "lib64"] {
        let legacy = Path::new("/").join(prefix);
        let merged = Path::new("/usr").join(prefix);
        if let Ok(rest) = path.strip_prefix(&legacy) {
            return Some(merged.join(rest));
        }
        if let Ok(rest) = path.strip_prefix(&merged) {
            return Some(legacy.join(rest));
        }
    }
    None
}

#[derive(Debug)]
pub struct OwnedSocket {
    pub netns_inode: u64,
    pub socket: Socket,
    pub owners: Vec<ProcessId>,
    pub host_published: Option<BTreeSet<std::net::SocketAddr>>,
}
#[derive(Debug)]
pub struct Snapshot {
    pub credentials: Credentials,
    pub coverage: Coverage,
    pub processes: Vec<Process>,
    pub listeners: Vec<OwnedSocket>,
    pub unix_listeners: Vec<OwnedSocket>,
    pub raw_sockets: Vec<OwnedSocket>,
    pub init_mount_namespace: Option<u64>,
}
impl Snapshot {
    pub fn exit_code(&self) -> u8 {
        if self.coverage.partial()
            || matches!(
                self.credentials.level,
                Privilege::NonRoot | Privilege::RestrictedRoot
            )
        {
            3
        } else {
            0
        }
    }
    /// PROC-06, PROC-07. Retain unowned and container processes in the report.
    pub fn restart_groups(&self) -> BTreeMap<(Option<&str>, Option<&str>), Vec<ProcessId>> {
        let mut groups = BTreeMap::new();
        for p in self.processes.iter().filter(|p| p.needs_restart()) {
            groups
                .entry((p.cgroup.container_id.as_deref(), p.cgroup.unit.as_deref()))
                .or_insert_with(Vec::new)
                .push(p.id);
        }
        groups
    }
}

fn proc_file(path: &Path) -> io::Result<File> {
    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(invalid("expected a regular procfs file"));
    }
    Ok(file)
}

fn small(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    proc_file(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(invalid("oversized procfs field"));
    }
    Ok(data)
}

fn namespace(dir: &Path, kind: &str) -> io::Result<u64> {
    let link = fs::read_link(dir.join("ns").join(kind))?;
    bracket_number(&link, kind).ok_or_else(|| invalid("invalid namespace link"))
}
fn bracket_number(path: &Path, kind: &str) -> Option<u64> {
    path.to_str()?
        .strip_prefix(kind)?
        .strip_prefix(":[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}
fn executable(dir: &Path) -> io::Result<Executable> {
    // Pin across concurrent execve before obtaining both the path and nlink.
    let fd = File::from(open(
        dir.join("exe"),
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let path = fs::read_link(fd_path(&fd))?;
    let raw = path.as_os_str().as_bytes();
    let pinned = fd.metadata()?;
    let deleted = if pinned.nlink() == 0 {
        true
    } else if raw.ends_with(b" (deleted)") {
        // The kernel suffix can also be part of a live file name.
        match fs::metadata(
            dir.join("root").join(
                path.strip_prefix("/")
                    .map_err(|_| invalid("expected absolute executable"))?,
            ),
        ) {
            Ok(live) => (live.dev(), live.ino()) != (pinned.dev(), pinned.ino()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(e) => return Err(e),
        }
    } else {
        false
    };
    let name = if deleted {
        crate::parse::rpm_path(raw.strip_suffix(b" (deleted)").unwrap_or(raw))
    } else {
        raw
    };
    Ok(Executable {
        path: PathBuf::from(OsStr::from_bytes(name)),
        deleted,
    })
}
fn fd_path(fd: &File) -> PathBuf {
    Path::new("/proc/self/fd").join(fd.as_raw_fd().to_string())
}

fn fd_inodes(dir: &Path, access: &mut Access) -> BTreeSet<u64> {
    let mut inodes = BTreeSet::new();
    if let Some(entries) = access.observe(fs::read_dir(dir.join("fd"))) {
        for entry in entries {
            let Some(entry) = access.observe(entry) else {
                continue;
            };
            let link = fs::read_link(entry.path());
            if matches!(&link,Err(e) if e.kind()==io::ErrorKind::NotFound) {
                continue;
            }
            if let Some(inode) = access
                .observe(link)
                .and_then(|p| bracket_number(&p, "socket"))
            {
                inodes.insert(inode);
            }
        }
    }
    inodes
}

fn optional_text(path: &Path) -> io::Result<String> {
    Ok(String::from_utf8_lossy(&small(path, 128 * 1024)?).into_owned())
}
fn stat(dir: &Path) -> io::Result<crate::Stat> {
    parse_stat(&small(&dir.join("stat"), 8192)?)
}

#[derive(Default)]
struct SocketInventory {
    tables: BTreeMap<(u64, Protocol), Vec<Socket>>,
    retried: BTreeSet<(u64, Protocol)>,
    owners: BTreeMap<u64, Vec<ProcessId>>,
}
impl SocketInventory {
    fn read_namespace(&mut self, dir: &Path, ns: u64, coverage: &mut Coverage) {
        for protocol in Protocol::ALL {
            let key = (ns, protocol);
            if self.tables.contains_key(&key) {
                continue;
            }
            let net = dir.join("net");
            let table = proc_file(&net.join(protocol.name()))
                .and_then(|file| read_sockets(BufReader::new(file), protocol));
            if coverage.namespaces.observe(namespace(dir, "net")) != Some(ns) {
                return;
            }
            if let Err(error) = &table {
                // With IPv6 disabled the kernel omits the whole IPv6 family.
                if error.kind() == io::ErrorKind::NotFound
                    && matches!(protocol, Protocol::Tcp6 | Protocol::Udp6 | Protocol::Raw6)
                    && net.is_dir()
                    && ["tcp6", "udp6", "raw6", "if_inet6"].iter().all(|name|
                        matches!(fs::metadata(net.join(name)), Err(e) if e.kind() == io::ErrorKind::NotFound))
                {
                    self.tables.insert(key, Vec::new());
                    continue;
                }
                // Access and lifetime can differ between representatives. Allow
                // one alternate PID, but never reparse a malformed table.
                if error.raw_os_error().is_some() && self.retried.insert(key) {
                    coverage.socket_tables.observe(table);
                    continue;
                }
            }
            let rows = coverage.socket_tables.observe(table).unwrap_or_default();
            self.tables.insert(key, rows);
        }
    }
    fn finish(self, out: &mut Snapshot) {
        for ((ns, _), sockets) in self.tables {
            for socket in sockets {
                let owners = self.owners.get(&socket.inode).cloned().unwrap_or_default();
                let list = match socket.endpoint {
                    Endpoint::Inet(_) => &mut out.listeners,
                    Endpoint::Unix(_) => &mut out.unix_listeners,
                    Endpoint::Raw { .. } => &mut out.raw_sockets,
                };
                list.push(OwnedSocket {
                    netns_inode: ns,
                    socket,
                    owners,
                    host_published: None,
                });
            }
        }
    }
}

struct PinnedProcess {
    directory: File,
    initial: crate::Stat,
}

impl PinnedProcess {
    fn open(entry: &Path, pid: u32) -> io::Result<Self> {
        let directory = File::from(open(
            entry,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let initial = stat(&fd_path(&directory))?;
        if initial.id.pid != pid {
            return Err(invalid("pid changed"));
        }
        Ok(Self { directory, initial })
    }

    fn verify_identity(&self) -> io::Result<()> {
        if stat(&fd_path(&self.directory))?.id != self.initial.id {
            return Err(invalid("process identity changed"));
        }
        Ok(())
    }
}

fn scan_pid(
    entry: &Path,
    pid: u32,
    out: &mut Snapshot,
    sockets: &mut SocketInventory,
    redactor: &Redactor,
) -> io::Result<()> {
    // PROC-01, PROC-02, PROC-14: pin proc/PID (never retargets a recycled PID).
    // Only inspect documented read-only files. Never access environ or mem.
    let pinned = PinnedProcess::open(entry, pid)?;
    let dir = fd_path(&pinned.directory);
    let before = &pinned.initial;
    let mut cov = Coverage::default();
    let uid = cov
        .metadata
        .observe(optional_text(&dir.join("status")).and_then(|s| uid(&s, 0)));
    let argv = cov
        .metadata
        .observe(
            small(&dir.join("cmdline"), crate::redact::MAX_CMDLINE)
                .and_then(|bytes| redactor.argv(&bytes)),
        )
        .unwrap_or_default();
    let cgroup = cov
        .metadata
        .observe(optional_text(&dir.join("cgroup")))
        .map(|s| parse_cgroup(&s))
        .unwrap_or_default();
    let exe = if before.kernel_thread || before.state == b'Z' {
        None
    } else {
        cov.exe.observe(executable(&dir))
    };
    let zombie = before.state == b'Z';
    let mappings = if before.kernel_thread || zombie {
        Mappings::default()
    } else {
        cov.maps
            .observe(proc_file(&dir.join("maps")).and_then(|f| read_maps(BufReader::new(f))))
            .unwrap_or_default()
    };
    let (mount_namespace, network_namespace, inodes) = if zombie {
        (None, None, BTreeSet::new())
    } else {
        (
            cov.namespaces.observe(namespace(&dir, "mnt")),
            cov.namespaces.observe(namespace(&dir, "net")),
            fd_inodes(&dir, &mut cov.socket_owner),
        )
    };
    pinned.verify_identity()?;
    for inode in inodes {
        sockets.owners.entry(inode).or_default().push(before.id);
    }
    if let Some(ns) = network_namespace {
        sockets.read_namespace(&dir, ns, &mut out.coverage);
    }
    if pid == 1 {
        out.init_mount_namespace = mount_namespace;
    }
    out.coverage.exe.merge(cov.exe);
    out.coverage.maps.merge(cov.maps);
    out.coverage.metadata.merge(cov.metadata);
    out.coverage.socket_owner.merge(cov.socket_owner);
    out.coverage.namespaces.merge(cov.namespaces);
    out.processes.push(Process {
        id: before.id,
        ppid: before.ppid,
        comm: pinned.initial.comm,
        uid,
        argv,
        kernel_thread: pinned.initial.kernel_thread,
        owner_pkg: None,
        library_owners: BTreeMap::new(),
        cgroup,
        exe,
        mappings,
        mount_namespace,
        network_namespace,
    });
    Ok(())
}

/// Collect a Linux procfs mount or a synthetic proc tree. Unreadable PID
/// fields reduce coverage while other processes and namespaces remain usable.
pub fn collect(root: &Path, redactor: &Redactor) -> io::Result<Snapshot> {
    let budget = crate::budget::CpuBudget::start();
    let credentials = Credentials::parse(&optional_text(&root.join("self/status"))?)?;
    let mut out = Snapshot {
        credentials,
        coverage: Coverage::default(),
        processes: Vec::new(),
        listeners: Vec::new(),
        unix_listeners: Vec::new(),
        raw_sockets: Vec::new(),
        init_mount_namespace: None,
    };
    // Fixed initial namespace inode numbers from Linux include/linux/proc_ns.h.
    // This is a deployment warning. Field coverage still uses actual reads.
    for (kind, initial) in [("pid", 0xEFFF_FFFC), ("cgroup", 0xEFFF_FFFB)] {
        if let Some(ino) = out
            .coverage
            .namespaces
            .observe(namespace(&root.join("self"), kind))
        {
            out.coverage.private_collector_namespace |= ino != initial;
        }
    }
    if credentials.level != Privilege::Root {
        let restricted = proc_file(&root.join("self/mountinfo")).and_then(|file| {
            let mut hidden = false;
            crate::lines_until(BufReader::new(file), |line| {
                hidden = String::from_utf8_lossy(line)
                    .split_once(" - proc ")
                    .is_some_and(|(_, opts)| {
                        opts.split([',', ' ']).any(|o| {
                            matches!(
                                o,
                                "hidepid=1"
                                    | "hidepid=2"
                                    | "hidepid=4"
                                    | "hidepid=invisible"
                                    | "hidepid=noaccess"
                                    | "hidepid=ptraceable"
                            )
                        })
                    });
                Ok(hidden)
            })?;
            Ok(hidden)
        });
        out.coverage.restricted_pid_view =
            out.coverage.metadata.observe(restricted).unwrap_or(false);
    }
    if out.coverage.restricted_pid_view {
        out.coverage
            .process_list
            .failures
            .insert("hidepid".to_owned(), 1);
    }
    let mut sockets = SocketInventory::default();
    let mut entries = Vec::new();
    let Some(directory) = out.coverage.process_list.observe(fs::read_dir(root)) else {
        return Ok(out);
    };
    for entry in directory {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                out.coverage.process_list.observe::<()>(Err(error));
                continue;
            }
        };
        if let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        {
            entries.push((pid, entry.path()));
        }
    }
    entries.sort_unstable();
    for (index, (pid, path)) in entries.into_iter().enumerate() {
        if index % 16 == 0 {
            budget.pace();
        }
        let result = scan_pid(&path, pid, &mut out, &mut sockets, redactor);
        if let Err(e) = &result {
            out.coverage.skipped_pids += 1;
            if matches!(e.raw_os_error(), Some(2 | 3)) {
                continue;
            }
        }
        out.coverage.process_list.observe(result);
    }
    sockets.finish(&mut out);
    budget.pace();
    Ok(out)
}

/// TEST_BASIS 3.2-3. Procfs fallback for dnf's boot time when only files
/// may be read. In a PID namespace PID 1 can be younger than the host kernel.
pub fn boot_time(root: &Path) -> io::Result<u64> {
    let pid1 = fs::metadata(root.join("1"))
        .ok()
        .and_then(|m| u64::try_from(m.mtime()).ok());
    let mut btime = None;
    let kernel = proc_file(&root.join("stat")).and_then(|file| {
        crate::lines_until(BufReader::new(file), |line| {
            if let Some(value) = line.strip_prefix(b"btime ") {
                btime = std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.trim().parse().ok());
            }
            Ok(btime.is_some())
        })
    });
    if pid1.is_none() {
        kernel?;
    }
    btime
        .into_iter()
        .chain(pid1)
        .max()
        .ok_or_else(|| invalid("missing boot time"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_follows_original_directory_across_pid_reuse() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let pid = root.path().join("21");
        let old = root.path().join("exited");
        let row = |start| format!("21 (app) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {start}");
        fs::create_dir(&pid)?;
        fs::write(pid.join("stat"), row(100))?;
        let pin = PinnedProcess::open(&pid, 21)?;
        fs::rename(&pid, &old)?;
        fs::create_dir(&pid)?;
        fs::write(pid.join("stat"), row(101))?;
        pin.verify_identity()?;
        fs::write(old.join("stat"), row(102))?;
        assert!(pin.verify_identity().is_err());
        fs::remove_file(old.join("stat"))?;
        assert!(pin.verify_identity().is_err());
        Ok(())
    }
}
