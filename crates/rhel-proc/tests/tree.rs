#![cfg(target_os = "linux")]

use rhel_proc::*;
use std::{
    fs::{self, File},
    io,
    os::unix::{
        fs::{symlink, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};
use tempfile::TempDir;

fn stat_text(pid: u32, start: u64, flags: u32) -> String {
    format!("{pid} (example) S 1 0 0 0 0 {flags} 0 0 0 0 0 0 0 0 0 0 0 0 {start}\n")
}
fn root() -> io::Result<TempDir> {
    let tmp = tempfile::tempdir()?;
    fs::create_dir_all(tmp.path().join("self/ns"))?;
    symlink("pid:[4026531836]", tmp.path().join("self/ns/pid"))?;
    symlink("cgroup:[4026531835]", tmp.path().join("self/ns/cgroup"))?;
    fs::write(
        tmp.path().join("self/status"),
        "Uid: 501 501 501 501\nCapEff: 0\n",
    )?;
    fs::write(
        tmp.path().join("self/mountinfo"),
        "10 9 0:1 / /proc rw - proc proc rw\n",
    )?;
    Ok(tmp)
}
fn pid(root: &Path, pid: u32, start: u64, net: u64) -> io::Result<PathBuf> {
    let dir = root.join(pid.to_string());
    for sub in ["net", "fd", "ns"] {
        fs::create_dir_all(dir.join(sub))?
    }
    symlink(format!("net:[{net}]"), dir.join("ns/net"))?;
    symlink("mnt:[50]", dir.join("ns/mnt"))?;
    fs::write(dir.join("status"), "Uid: 501 501 501 501\n")?;
    fs::write(dir.join("cmdline"), b"app\0--password=test-value\0")?;
    fs::write(dir.join("stat"), stat_text(pid, start, 0))?;
    fs::write(dir.join("cgroup"), "0::/system.slice/test.service\n")?;
    fs::write(dir.join("maps"), b"")?;
    for t in ["tcp", "tcp6", "udp", "udp6", "unix", "raw", "raw6"] {
        fs::write(dir.join("net").join(t), b"")?;
    }
    symlink("/bin/sh", dir.join("exe"))?;
    Ok(dir)
}

#[test] // PROC-01, PROC-08, PROC-09, PROC-11, PROC-14, PROC-T12
fn prefork_shared_and_transferred_descriptors_and_namespace_listeners() -> io::Result<()> {
    let tmp = root()?;
    for p in 1..=6 {
        let ns = if p < 6 { 7 } else { 8 };
        let dir = pid(tmp.path(), p, p.into(), ns)?;
        symlink("socket:[101]", dir.join("fd/3"))?;
        symlink("socket:[101]", dir.join("fd/4"))?;
        if p == 1 || p == 6 {
            let ino = if p == 1 { 101 } else { 202 };
            fs::write(
                dir.join("net/tcp"),
                format!("0: 00000000:0050 00000000:0000 0A 0:0 0:0 0 501 0 {ino}\n"),
            )?;
            fs::write(
                dir.join("net/unix"),
                "00: 2 0 00010000 0001 01 101 /run/has  spaces\n",
            )?;
            fs::write(
                dir.join("net/raw"),
                "0: 00000000:0001 00000000:0000 07 0:0 0:0 0 501 0 101\n",
            )?;
        }
    }
    let report = collect(tmp.path(), &Redactor::default())?;
    assert_eq!(report.processes.len(), 6);
    assert_eq!(report.listeners.len(), 2);
    assert_eq!(report.unix_listeners.len(), 2);
    assert_eq!(report.raw_sockets.len(), 2);
    let s = report
        .listeners
        .iter()
        .find(|s| s.netns_inode == 7)
        .ok_or(io::ErrorKind::InvalidData)?;
    assert_eq!(
        s.owners.iter().map(|o| o.pid).collect::<Vec<_>>(),
        (1..=6).collect::<Vec<_>>()
    );
    assert!(report
        .listeners
        .iter()
        .any(|s| s.netns_inode == 8 && s.owners.is_empty()));
    assert_eq!(s.socket.uid, Some(501));
    Ok(())
}

#[test] // PROC-03, PROC-05, PROC-06, PROC-T08
fn literal_suffix_and_unlinked_executables_in_same_unit() -> io::Result<()> {
    let tmp = root()?;
    let name = tmp.path().join("live (deleted)");
    File::create(&name)?;
    let deleted = tmp.path().join("other;abcD1234");
    let held = File::create(&deleted)?;
    fs::remove_file(&deleted)?;
    for (p, target) in [
        (1, name.clone()),
        (
            2,
            PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd())),
        ),
        (3, "/missing".into()),
    ] {
        let dir = pid(tmp.path(), p, 12, 1)?;
        fs::remove_file(dir.join("exe"))?;
        symlink(target, dir.join("exe"))?;
        if p == 3 {
            fs::write(dir.join("stat"), stat_text(p, 12, 0x200000))?;
        }
        fs::write(
            dir.join("maps"),
            "ab-ff r-xp 0 00:00 123 /usr/lib64/test.so\n",
        )?;
    }
    let report = collect(tmp.path(), &Redactor::default())?;
    let [linked, unlinked, kthread] = report.processes.as_slice() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    assert_eq!(
        linked.exe.as_ref().map(|e| (&e.path, e.deleted)),
        Some((&name, false))
    );
    assert!(unlinked
        .exe
        .as_ref()
        .is_some_and(|e| e.deleted && e.path == tmp.path().join("other")));
    assert!(kthread.kernel_thread && kthread.exe.is_none());
    assert_eq!(
        report
            .restart_groups()
            .into_values()
            .flatten()
            .collect::<Vec<_>>(),
        [unlinked.id]
    );
    assert_eq!(
        linked
            .package_owners(|p| (p == Path::new("/lib64/test.so")).then_some("example-libs"))
            .get(Path::new("/usr/lib64/test.so")),
        Some(&"example-libs")
    );
    Ok(())
}

#[test] // PROC-01, PROC-02, PROC-T16
fn pid_reuse_during_read_never_mixes_two_identities() -> io::Result<()> {
    let tmp = root()?;
    let dir = pid(tmp.path(), 21, 100, 1)?;
    fs::remove_file(dir.join("cmdline"))?;
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        dir.join("cmdline"),
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )?;
    std::thread::scope(|scope| -> io::Result<()> {
        let scan = scope.spawn(|| collect(tmp.path(), &Redactor::default()));
        let pipe = File::options().write(true).open(dir.join("cmdline"))?;
        fs::rename(&dir, tmp.path().join("old"))?;
        let reused = pid(tmp.path(), 21, 101, 1)?;
        fs::write(reused.join("cmdline"), "new occupant")?;
        fs::remove_file(tmp.path().join("old/stat"))?;
        drop(pipe);
        let report = scan
            .join()
            .map_err(|_| io::Error::other("collector failed"))??;
        assert!(report.processes.is_empty());
        assert_eq!(report.coverage.skipped_pids, 1);
        Ok(())
    })
}

#[test] // PRIV-01, PRIV-03, PRIV-04, PROC-T14
fn mixed_permissions_count_denials_and_keep_redacted_records() -> io::Result<()> {
    // Execute the same assertions without root's DAC override in root-run CI.
    use std::os::unix::process::CommandExt;
    let effective = Credentials::parse(&fs::read_to_string("/proc/self/status")?)?.effective_uid;
    if effective == 0 {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "mixed_permissions_count_denials_and_keep_redacted_records",
            ])
            .uid(65534)
            .gid(65534)
            .status()?;
        assert!(status.success());
        return Ok(());
    }
    let tmp = root()?;
    for p in 1..=3 {
        let dir = pid(tmp.path(), p, 1, 1)?;
        if p != 1 {
            if p == 3 {
                fs::write(dir.join("status"), "Uid: 1002 1002 1002 1002\n")?
            }
            fs::set_permissions(dir.join("maps"), fs::Permissions::from_mode(0o000))?;
            fs::set_permissions(dir.join("fd"), fs::Permissions::from_mode(0o000))?;
            fs::create_dir(dir.join("protected"))?;
            fs::write(dir.join("protected/app"), b"")?;
            fs::set_permissions(dir.join("protected"), fs::Permissions::from_mode(0o000))?;
            fs::remove_file(dir.join("exe"))?;
            symlink("protected/app", dir.join("exe"))?;
        }
    }
    let report = collect(tmp.path(), &Redactor::default())?;
    assert_eq!(report.processes.len(), 3);
    assert_eq!(report.exit_code(), 3);
    for area in [
        &report.coverage.exe,
        &report.coverage.maps,
        &report.coverage.socket_owner,
    ] {
        assert_eq!(area.state(), CoverageLevel::Partial);
        assert_eq!(area.failures.get("EACCES"), Some(&2));
    }
    assert!(report
        .processes
        .iter()
        .all(|p| p.argv == ["app", "[REDACTED]"]));
    Ok(())
}

#[test] // PROC-05, PROC-10
fn port_publication_uses_runtime_namespace_and_package_owner_uses_process_context(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = root()?;
    for (pid_num, ns) in [(1, 100), (2, 200)] {
        let dir = pid(tmp.path(), pid_num, 1, ns)?;
        fs::write(
            dir.join("net/tcp"),
            "0: 00000000:01BB 00000000:0000 0A 0:0 0:0 0 0 0 90\n",
        )?;
    }
    let mut snapshot = collect(tmp.path(), &Redactor::default())?;
    snapshot.attribute_packages(|p, _| match p.id.pid {
        1 => Some("host-shell"),
        _ => None,
    });
    let [host, container] = snapshot.processes.as_slice() else {
        return Err("missing process".into());
    };
    assert_eq!(host.owner_pkg.as_deref(), Some("host-shell"));
    assert_eq!(container.owner_pkg, None);
    let public = "127.0.0.1:8443".parse()?;
    let binding = PortBinding {
        netns_inode: 200,
        protocol: Protocol::Tcp,
        destination_ip: Some("10.0.0.1".parse()?),
        destination_port: 443,
        published: public,
    };
    snapshot.apply_port_bindings(200, &[binding]);
    let [first, second] = snapshot.listeners.as_slice() else {
        return Err("missing listener".into());
    };
    assert!(first.host_published.is_none());
    assert!(second
        .host_published
        .as_ref()
        .is_some_and(|ports| ports.contains(&public)));
    snapshot.apply_port_bindings(200, &[]);
    assert!(snapshot
        .listeners
        .iter()
        .filter(|s| s.netns_inode == 200)
        .all(|s| s.host_published.as_ref().is_some_and(|p| p.is_empty())));
    Ok(())
}

#[test] // PROC-08, PRIV-01, PRIV-03, PRIV-04
fn unreadable_network_table_retries_another_pid_and_records_missing_coverage() -> io::Result<()> {
    let tmp = root()?;
    let first = pid(tmp.path(), 1, 10, 42)?;
    let second = pid(tmp.path(), 2, 20, 42)?;
    fs::write(
        second.join("cgroup"),
        format!(
            "0::/machine.slice/libpod-conmon-{}.scope\n",
            "abcd".repeat(16)
        ),
    )?;
    fs::remove_file(second.join("ns/mnt"))?;
    symlink("mnt:[51]", second.join("ns/mnt"))?;
    fs::remove_file(first.join("net/tcp"))?;
    fs::write(
        second.join("net/tcp"),
        "0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 10 0 888\n",
    )?;
    fs::write(
        tmp.path().join("self/mountinfo"),
        "10 9 0:1 / /proc rw - proc proc rw,hidepid=2\n",
    )?;
    fs::remove_file(tmp.path().join("self/ns/cgroup"))?;
    symlink("cgroup:[12345]", tmp.path().join("self/ns/cgroup"))?;
    let report = collect(tmp.path(), &Redactor::default())?;
    assert_eq!(report.listeners.len(), 1);
    assert!(report.coverage.private_collector_namespace);
    assert!(report
        .processes
        .iter()
        .any(|p| p.cgroup.conmon && !p.container_candidate(report.init_mount_namespace)));
    assert!(report.coverage.restricted_pid_view);
    assert_eq!(report.coverage.process_list.state(), CoverageLevel::Partial);
    assert_eq!(
        report.coverage.socket_tables.failures.get("ENOENT"),
        Some(&1)
    );
    assert_eq!(report.exit_code(), 3);
    Ok(())
}
