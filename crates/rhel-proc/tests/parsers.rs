#![cfg(target_os = "linux")]

use rhel_proc::*;
use std::{
    io::{self, Cursor},
    net::IpAddr,
    path::Path,
};

#[test] // PROC-02, PROC-T01
fn stat_uses_last_parenthesis_and_kernel_thread_flag() -> io::Result<()> {
    let s=parse_stat(b"42 (a) R 1 (b has space\nand extra chars) S 11 2 3 4 5 2097152 7 8 9 10 11 12 13 14 15 16 17 18 987654321 100")?;
    assert_eq!(s.comm, "a) R 1 (b has space\nand extra chars");
    assert_eq!(
        (s.id.pid, s.ppid, s.id.start_time_ticks, s.kernel_thread),
        (42, 11, 987654321, true)
    );
    assert!(parse_stat(b"42 (truncated) S 1").is_err());
    Ok(())
}

#[test] // PROC-06, PROC-T02, PROC-T03, PROC-T04, PROC-13
fn streams_mappings_without_rewriting_paths_or_counting_data_as_code() -> io::Result<()> {
    let name = "/opt/a  b\twith;semicolon\\012/lib.so.3";
    let row = |perm: &str, path: &str| format!("ab-ff {perm} 0000000 08:01 42     {path}\n");
    let mut input = row("r-xp", &format!("{name};DEADBEEF123 (deleted)"));
    input += &row("r-xp", "/opt/lib.so;abc (deleted)");
    input += &row("r-xp", "/opt/keep;01234567.so (deleted)");
    input += &row("r-xp", "/opt/live.so;DEADBEEF");
    input += &row("rw-p", "/opt/data.so (deleted)");
    input += &row("r--p", "/usr/lib/locale/locale-archive (deleted)");
    for path in [
        "/memfd:example",
        "/SYSV123",
        "/dev/zero",
        "/[aio]",
        "/dev/shm/example",
        "/tmp/jit-cache.so",
        "[aio]",
    ] {
        input += &row("r-xp", &format!("{path} (deleted)"));
    }
    let maps = read_maps(Cursor::new(input))?;
    assert_eq!(maps.deleted_executable.len(), 3);
    for p in [name, "/opt/lib.so;abc", "/opt/keep;01234567.so"] {
        assert!(maps.deleted_executable.contains(Path::new(p)))
    }
    assert!(maps.libraries.contains(Path::new(name)));
    assert!(maps.deleted_libraries.contains(Path::new("/opt/data.so")));
    Ok(())
}

#[test] // PROC-04, PROC-T09
fn system_manager_unit_v1_v2_and_container_components() {
    let id = "a123456789abcdef".repeat(4);
    let nested = "user.slice/user-1000.slice/user@1000.service/app.slice/demo.service";
    for (path, unit) in [
        ("system.slice/foo@a:b.service", "foo@a:b.service"),
        (nested, "user@1000.service"),
        ("user.slice/session-4.scope", "session-4.scope"),
    ] {
        for cg in [
            format!("0::/{path}"),
            format!("2:cpu:/wrong.service\n5:name=systemd:/{path}"),
        ] {
            assert_eq!(parse_cgroup(&cg).unit.as_deref(), Some(unit));
        }
    }
    for cg in [
        format!("0::/docker/{id}"),
        format!("1:cpu:/kubepods/burstable/pod123/{id}"),
        format!("0::/system.slice/docker-{id}.scope"),
        format!("0::/crio-{id}.scope"),
        format!("0::/libpod-{id}.scope"),
        format!("0::/cri-containerd-{id}.scope"),
    ] {
        assert_eq!(parse_cgroup(&cg).container_id.as_deref(), Some(id.as_str()));
    }
    for prefix in ["libpod-conmon-", "crio-conmon-"] {
        assert_eq!(
            parse_cgroup(&format!("0::/docker/{id}/{prefix}{id}.scope")).container_id,
            None
        );
    }
    assert_eq!(parse_cgroup("0::/docker-bad.scope").container_id, None);
}

fn proc_addr(ip: IpAddr) -> String {
    let bytes = match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    bytes
        .chunks(4)
        .filter_map(|s| s.try_into().ok())
        .map(|word| format!("{:08X}", u32::from_ne_bytes(word)))
        .collect()
}

#[test] // PROC-08, PROC-10, PROC-T10
fn endpoints_retain_address_family_and_udp_peers_are_filtered(
) -> Result<(), Box<dyn std::error::Error>> {
    for (ip, port, protocol, kind) in [
        ("127.0.0.1", 8080, Protocol::Tcp, Exposure::Loopback),
        ("0.0.0.0", 22, Protocol::Tcp, Exposure::Wildcard),
        ("::1", 9000, Protocol::Tcp6, Exposure::Loopback),
        ("::", 443, Protocol::Tcp6, Exposure::Wildcard),
        ("192.0.2.7", 53, Protocol::Udp, Exposure::Specific),
        (
            "2001:db8:1:2:3:4:5:6",
            8053,
            Protocol::Udp6,
            Exposure::Specific,
        ),
    ] {
        let ip: IpAddr = ip.parse()?;
        let local = proc_addr(ip);
        let zero = "0".repeat(local.len());
        let udp = matches!(protocol, Protocol::Udp | Protocol::Udp6);
        let state = if udp { "07" } else { "0A" };
        let rows=format!("0: {local}:{port:04X} {zero}:0000 {state} 0:0 0:0 0 501 0 887\n1: {local}:{port:04X} {local}:0999 01 0:0 0:0 0 501 0 999\n");
        let result = read_sockets(rows.as_bytes(), protocol)?;
        let [sock] = result.as_slice() else {
            return Err("expected exactly one listener".into());
        };
        assert_eq!(sock.endpoint, Endpoint::Inet((ip, port).into()));
        assert_eq!(sock.endpoint.exposure(), Some(kind));
        assert_eq!((sock.inode, sock.uid), (887, Some(501)));
    }
    Ok(())
}

#[test] // PROC-12, PROC-T17
fn sensitive_values_are_removed_before_storage() -> io::Result<()> {
    let argv=Redactor::with_keys(["private-key"]).argv(b"mysql\0--password=one\0-pTwo\0mysql://u:three@host/\0TOKEN=four\0--secret\0five\0--private-key=six\0--debug\0")?;
    assert_eq!(
        argv,
        [
            "mysql",
            "[REDACTED]",
            "-p[REDACTED]",
            "mysql://[REDACTED]@host/",
            "[REDACTED]",
            "[REDACTED]",
            "[REDACTED]",
            "[REDACTED]",
            "--debug"
        ]
    );
    let nested =
        Redactor::default().argv(b"--query=https://db/?a=1&token=unsafe\0-pSecret\0benign\0")?;
    assert_eq!(nested, ["[REDACTED]", "-p[REDACTED]", "benign"]);
    let shell = Redactor::with_keys(["api-key"])
        .argv(b"sh\0-c\0mysql -pHiddenValue\0url?x=1&api-key=hidden\0")?;
    assert_eq!(shell, ["sh", "-c", "[REDACTED]", "[REDACTED]"]);
    assert!(Redactor::default().argv(&vec![0; 9000]).is_err());
    Ok(())
}

#[test] // PRIV-01; TEST_BASIS 3.2-3
fn capabilities_and_reboot_policy_use_the_complete_required_sets() -> io::Result<()> {
    for (effective, caps, level) in [
        (0, "0", Privilege::RestrictedRoot),
        (0, "80004", Privilege::Root),
        (1000, "80004", Privilege::NonRootWithCaps),
        (1000, "80000", Privilege::NonRoot),
        (1000, "4", Privilege::NonRoot),
    ] {
        assert_eq!(
            Credentials::parse(&format!("Uid: 2000 {effective} 0 0\nCapEff: {caps}\n"))?.level,
            level
        );
    }
    assert_eq!(REBOOT_PACKAGES.len(), 10);
    for p in [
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
    ] {
        assert!(recommends_reboot(p, 11, 10));
        assert!(!recommends_reboot(p, 10, 10));
    }
    for p in ["udev", "kernel-devel", "glibc-common"] {
        assert!(!recommends_reboot(p, 11, 10))
    }
    Ok(())
}

#[test]
fn common_credentials_and_custom_headers() -> io::Result<()> {
    let redact = Redactor::with_keys(["private-key"]);
    for cmd in [
        "curl\0-H\0Authorization: Bearer value123",
        "curl\0-u\0admin:value123",
        "curl\0--user=admin:value123",
        "gpg\0--passphrase\0value123",
        "--pass=value123",
        "--api-key=value123",
        "API_KEY=value123",
        "Private-Key: value123",
        "--my-private-key=value123",
        "postgres://admin:p/value123@db/app",
        "postgres://u:p?value123@db/",
        "postgres://u:p#value123@db/",
    ] {
        assert!(!redact.argv(cmd.as_bytes())?.join(" ").contains("value123"));
    }
    Ok(())
}

#[test]
fn hybrid_cgroup_keeps_unit_in_either_order() {
    for text in [
        "0::/foo.service\n1:name=systemd:/",
        "1:name=systemd:/\n0::/foo.service",
    ] {
        assert_eq!(parse_cgroup(text).unit.as_deref(), Some("foo.service"));
    }
}

#[test]
fn tables_limit_rows_and_total_bytes() {
    use std::io::{BufReader, Read};
    let empty_rows = BufReader::new(io::repeat(b'\n'));
    assert!(read_sockets(empty_rows, Protocol::Tcp).is_err());
    let row = format!("0-1 r-xp 0 0 1 /{}lib.so\n", "a".repeat(65536));
    let data = row.repeat(257);
    assert!(read_maps(data.as_bytes()).is_err());
    assert!(read_maps(BufReader::new(io::repeat(b'a').take(131073))).is_err());
}

#[test]
fn unix_datagrams_require_a_bound_unconnected_endpoint() -> io::Result<()> {
    let rows = b"00: 2 0 00000000 0002 01 10 /run/log\n00: 2 0 00000000 0002 01 11\n00: 2 0 00000000 0002 03 12 /run/client\n";
    let sockets = read_sockets(rows.as_slice(), Protocol::Unix)?;
    assert_eq!(sockets.iter().map(|s| s.inode).collect::<Vec<_>>(), [10]);
    Ok(())
}
