//! Line-oriented output for isolated oracle tests. Never print argv.
#[cfg(target_os = "linux")]
use rhel_proc::{collect, Endpoint, Redactor};
#[cfg(target_os = "linux")]
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("proc-oracle requires Linux procfs");
}

#[cfg(target_os = "linux")]
fn main() -> io::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--benchmark")) {
        use rustix::time::{clock_gettime, ClockId};
        use std::time::{Duration, Instant};
        let root = std::env::args_os()
            .nth(2)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/proc"));
        let cpu = || -> io::Result<Duration> {
            clock_gettime(ClockId::ProcessCPUTime)
                .try_into()
                .map_err(io::Error::other)
        };
        let start = Instant::now();
        let before = cpu()?;
        let report = collect(&root, &Redactor::default())?;
        let usage = (cpu()? - before).as_secs_f64();
        let wall = start.elapsed().as_secs_f64();
        let status = std::fs::read_to_string("/proc/self/status")?;
        let rss = status
            .lines()
            .find_map(|l| l.strip_prefix("VmHWM:"))
            .unwrap_or("unknown")
            .trim();
        println!(
            "{} PIDs: {wall:.3} s, {:.1}% of one CPU, {rss} peak RSS",
            report.processes.len(),
            100.0 * usage / wall
        );
        return Ok(());
    }
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/proc"));
    let mut snapshot = collect(&root, &Redactor::default())?;
    let packages = std::env::args_os()
        .nth(2)
        .map(std::fs::read_to_string)
        .transpose()?
        .unwrap_or_default();
    let packages: BTreeMap<_, _> = packages
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(path, name)| (Path::new(path), name))
        .collect();
    snapshot.attribute_packages(|_, path| packages.get(path).copied());
    println!(
        "C\t{}\t{}\t{}",
        snapshot.exit_code(),
        snapshot
            .coverage
            .exe
            .failures
            .get("EACCES")
            .copied()
            .unwrap_or(0),
        snapshot
            .coverage
            .maps
            .failures
            .get("EACCES")
            .copied()
            .unwrap_or(0)
    );
    println!("B\t{}", rhel_proc::boot_time(&root)?);
    for p in &snapshot.processes {
        println!(
            "A\t{}\t{}\t{}",
            p.id.pid,
            p.exe.is_some(),
            !p.mappings.libraries.is_empty()
        );
        println!(
            "P\t{}\t{}\t{}",
            p.id.pid,
            p.id.start_time_ticks,
            p.cgroup.unit.as_deref().unwrap_or("-")
        );
        if let Some(name) = &p.owner_pkg {
            println!("O\t{}\t{}", p.id.pid, name);
        }
        if p.needs_restart() {
            println!("R\t{}", p.id.pid);
        }
    }
    for s in snapshot
        .listeners
        .into_iter()
        .chain(snapshot.unix_listeners)
        .chain(snapshot.raw_sockets)
    {
        let (address, port) = match s.socket.endpoint {
            Endpoint::Inet(a) => (a.ip().to_string(), a.port()),
            Endpoint::Raw { local, ip_protocol } => (local.to_string(), ip_protocol),
            Endpoint::Unix(path) => (
                path.map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "*".into()),
                0,
            ),
        };
        let owners = s
            .owners
            .iter()
            .map(|o| o.pid.to_string())
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "S\t{}\t{}\t{}\t{}\t{}\t{}",
            s.netns_inode,
            s.socket.protocol.name(),
            address,
            port,
            s.socket.inode,
            owners
        );
    }
    Ok(())
}
