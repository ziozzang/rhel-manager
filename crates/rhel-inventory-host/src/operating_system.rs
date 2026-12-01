use crate::{
    source::{invalid, rows, scalar, text},
    Inventory,
};
use serde_json::{json, Value};
use std::{fs, io};

pub(crate) fn collect(r: &mut Inventory) {
    let s = r.section("os_release");
    let (p, t) = match text("/etc/os-release") {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ("/usr/lib/os-release", text("/usr/lib/os-release"))
        }
        t => ("/etc/os-release", t),
    };
    if let Some(t) = s.get(p, t) {
        s.lines(p, &t, release);
    }
    for (section, path, key) in [
        ("kernel", "/proc/sys/kernel/osrelease", "release"),
        ("kernel", "/proc/sys/kernel/ostype", "name"),
        ("kernel", "/proc/sys/kernel/version", "version"),
        ("selinux", "/sys/fs/selinux/enforce", "enforce"),
        ("fips", "/proc/sys/crypto/fips_enabled", "enabled"),
    ] {
        let s = r.section(section);
        if let Some(v) = scalar(s, path) {
            s.record(path, json!({key:v}));
        }
    }
    let s = r.section("selinux");
    rows(s, "/etc/selinux/config", |line| {
        let Some((key, value)) = line.trim().split_once('=') else {
            return Ok(None);
        };
        if key.trim() != "SELINUX" {
            return Ok(None);
        }
        let value = value.split('#').next().unwrap_or("").trim();
        if !matches!(value, "enforcing" | "permissive" | "disabled") {
            return Err(invalid("invalid configured SELinux mode"));
        }
        Ok(Some(json!({"configured_mode":value})))
    });
    let s = r.section("boot_arguments");
    let p = "/proc/cmdline";
    if let Some(t) = s.get(p, text(p)) {
        match boot_arguments(&t) {
            Ok(keys) => {
                s.success();
                for key in keys {
                    s.record(p, key);
                }
            }
            Err(e) => s.gap(p, e),
        }
    }
    rows(r.section("modules"), "/proc/modules", |l| {
        let mut f = l.split_whitespace();
        let name = f.next().ok_or_else(|| invalid("missing module"))?;
        let size = f
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| invalid("invalid module size"))?;
        let references = f.next().and_then(|v| v.parse::<u32>().ok());
        let _deps = f.next();
        let state = f.next().ok_or_else(|| invalid("missing module state"))?;
        Ok(Some(
            json!({"name":name,"size_bytes":size,"references":references,"state":state}),
        ))
    });
    let s = r.section("sysctl");
    for key in [
        "kernel.randomize_va_space",
        "kernel.kptr_restrict",
        "kernel.dmesg_restrict",
        "kernel.yama.ptrace_scope",
        "fs.protected_hardlinks",
        "fs.protected_symlinks",
        "net.ipv4.ip_forward",
        "net.ipv4.conf.all.rp_filter",
        "net.ipv6.conf.all.forwarding",
        "vm.swappiness",
    ] {
        let p = format!("/proc/sys/{}", key.replace('.', "/"));
        if let Some(v) = scalar(s, &p) {
            s.record(&p, json!({"name":key,"value":v}));
        }
    }
    rows(r.section("users"), "/etc/passwd", |l| account(l, true));
    rows(r.section("groups"), "/etc/group", |l| account(l, false));
    let s = r.section("sudoers");
    for p in ["/etc/sudoers", "/etc/sudoers.d"] {
        match fs::metadata(p) {
            Ok(m) => s.record(p, json!({"present":true,"directory":m.is_dir()})),
            Err(e) if e.kind() == io::ErrorKind::NotFound => s.record(p, json!({"present":false})),
            Err(e) => s.gap(p, e),
        }
    }
}
pub(crate) fn account(l: &str, user: bool) -> io::Result<Option<Value>> {
    if l.trim().is_empty() || l.starts_with('#') {
        return Ok(None);
    }
    let f: Vec<_> = l.splitn(8, ':').collect();
    if f.len() != if user { 7 } else { 4 } {
        return Err(invalid("account field count"));
    }
    let id = |i: usize| {
        f.get(i)
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or_else(|| invalid("invalid account ID"))
    };
    let name = f
        .first()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| invalid("missing account name"))?;
    Ok(Some(if user {
        json!({"name":name,"uid":id(2)?,"gid":id(3)?})
    } else {
        json!({"name":name,"gid":id(2)?})
    }))
}
fn release(l: &str) -> io::Result<Option<Value>> {
    let l = l.trim();
    if l.is_empty() || l.starts_with('#') {
        return Ok(None);
    }
    let (k, v) = l
        .split_once('=')
        .ok_or_else(|| invalid("malformed os-release"))?;
    if !matches!(
        k,
        "ID" | "VERSION_ID"
            | "CPE_NAME"
            | "PRETTY_NAME"
            | "ID_LIKE"
            | "VERSION"
            | "NAME"
            | "PLATFORM_ID"
    ) {
        return Ok(None);
    }
    let value = if let Some(q) = v.chars().next().filter(|q| matches!(q, '\'' | '"')) {
        v.strip_prefix(q)
            .and_then(|t| t.strip_suffix(q))
            .ok_or_else(|| invalid("unclosed release value"))?
    } else {
        v
    };
    Ok(Some(json!({"name":k,"value":value})))
}
// Parse kernel quoting before redaction. Init argv after "--" is private.
pub(crate) fn boot_arguments(input: &str) -> io::Result<Vec<Value>> {
    if input.len() > 65536 {
        return Err(invalid("oversized kernel command line"));
    }
    let mut arguments = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    for c in input.chars().chain(std::iter::once(' ')) {
        if c == '"' {
            quoted = !quoted;
            continue;
        }
        if !c.is_whitespace() || quoted {
            token.push(c);
            continue;
        }
        if token.is_empty() {
            continue;
        }
        if token == "--" {
            break;
        }
        let (key, raw) = token
            .split_once('=')
            .map_or((token.as_str(), None), |(k, v)| (k, Some(v)));
        if key.len() > 128
            || key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        {
            return Err(invalid("invalid kernel option name"));
        }
        let safe = raw.filter(|v| match key {
            "loglevel" | "panic" | "maxcpus" | "nr_cpus" | "audit" | "selinux" | "enforcing"
            | "fips" => v.parse::<i64>().is_ok(),
            "rootfstype" => matches!(
                *v,
                "xfs" | "ext4" | "ext3" | "btrfs" | "nfs" | "nfs4" | "tmpfs"
            ),
            "root" => v
                .strip_prefix("UUID=")
                .or_else(|| v.strip_prefix("PARTUUID="))
                .is_some_and(|id| {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
                }),
            _ => false,
        });
        arguments
            .push(json!({"argument":key,"value":safe,"redacted":raw.is_some() && safe.is_none()}));
        token.clear();
    }
    if quoted {
        Err(invalid("unclosed kernel argument"))
    } else {
        Ok(arguments)
    }
}
