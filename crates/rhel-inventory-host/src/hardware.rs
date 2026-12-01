use crate::{
    source::{invalid, names, rows, scalar, text},
    Inventory, Section,
};
use serde_json::{json, Value};
use std::{fs, io, path::Path};

pub(crate) fn dmi(s: &mut Section) {
    for (attr, key) in [
        ("sys_vendor", "manufacturer"),
        ("product_name", "model"),
        ("product_serial", "serial"),
    ] {
        let p = format!("/sys/class/dmi/id/{attr}");
        if let Some(v) = scalar(s, &p) {
            s.record(&p, json!({"attribute":key,"value":v}));
        }
    }
}

pub(crate) fn collect(r: &mut Inventory) {
    dmi(r.section("dmi"));
    let s = r.section("cpu");
    let path = "/proc/cpuinfo";
    if let Some(t) = s.get(path, text(path)) {
        for group in t.split("\n\n").filter(|g| !g.trim().is_empty()) {
            let fields: std::collections::BTreeMap<_, _> = group
                .lines()
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim(), v.trim()))
                .collect();
            if let Some(id) = fields.get("processor") {
                if let Ok(id) = id.parse::<u32>() {
                    s.record(path,json!({"logical_cpu":id,"model":fields.get("model name").or(fields.get("CPU part")),"vendor":fields.get("vendor_id").or(fields.get("CPU implementer")),"package":fields.get("physical id"),"core":fields.get("core id")}));
                } else {
                    s.gap(path, invalid("invalid processor ID"));
                }
            } else if fields.contains_key("flags") || fields.contains_key("model name") {
                s.gap(path, invalid("missing processor ID"));
            }
        }
        if s.records.is_empty() {
            s.gap(path, invalid("no logical processors found"));
        }
    }
    let s = r.section("memory");
    rows(s, "/proc/meminfo", |l| {
        let mut f = l.split_whitespace();
        let Some(key) = f.next() else { return Ok(None) };
        if !matches!(
            key,
            "MemTotal:" | "MemFree:" | "MemAvailable:" | "SwapTotal:" | "SwapFree:"
        ) {
            return Ok(None);
        }
        let n = number(f.next())?;
        if f.next() != Some("kB") {
            return Err(invalid("unknown memory unit"));
        }
        Ok(Some(json!({"name":key.trim_end_matches(':'),"kib":n})))
    });
    let s = r.section("numa");
    let base = "/sys/devices/system/node";
    for name in names(s, base) {
        if let Some(node) = name
            .strip_prefix("node")
            .and_then(|v| v.parse::<u32>().ok())
        {
            let p = format!("{base}/{name}/cpulist");
            if let Some(v) = s.get(&p, text(&p)) {
                s.record(&p, json!({"node":node,"cpu_list":v.trim()}));
            }
            let p = format!("{base}/{name}/meminfo");
            rows(s, &p, |l| {
                let mut f = l.split_whitespace().skip(2);
                if f.next() != Some("MemTotal:") {
                    return Ok(None);
                }
                Ok(Some(json!({"node":node,"total_kib":number(f.next())?})))
            });
        }
    }
    block(r, "/sys/class/block", "/run/udev/data");
    rows(r.section("mounts"), "/proc/self/mountinfo", mount);
    rows(r.section("filesystems"), "/proc/filesystems", |l| {
        let mut f = l.split_whitespace();
        let first = f.next().ok_or_else(|| invalid("empty filesystem"))?;
        let name = if first == "nodev" {
            f.next().ok_or_else(|| invalid("missing filesystem"))?
        } else {
            first
        };
        Ok(Some(json!({"name":name,"requires_device":first!="nodev"})))
    });
}

fn number(s: Option<&str>) -> io::Result<u64> {
    s.and_then(|v| v.parse().ok())
        .ok_or_else(|| invalid("invalid number"))
}

pub(crate) fn block(r: &mut Inventory, base: &str, udev: &str) {
    let devices = names(r.section("block"), base);
    for name in devices {
        let s = r.section("block");
        let dir = format!("{base}/{name}");
        let attrs = names(s, &dir);
        let p = format!("{dir}/dev");
        let dev = scalar(s, &p);
        if let Some(v) = &dev {
            s.record(&p, json!({"device":name,"major_minor":v}));
        }
        for (key, file) in [
            ("size_bytes", "size"),
            ("partition_number", "partition"),
            ("start_sector", "start"),
        ] {
            if file != "size" && !attrs.iter().any(|a| a == file) {
                continue;
            }
            let p = format!("{dir}/{file}");
            if let Some(v) = scalar(s, &p) {
                let n = v.parse::<u64>().ok().and_then(|v| {
                    if file == "size" {
                        v.checked_mul(512)
                    } else {
                        Some(v)
                    }
                });
                if let Some(n) = n {
                    s.record(&p, json!({"device":name,key:n}));
                } else {
                    s.gap(&p, invalid("invalid sector or partition number"));
                }
            }
        }
        if attrs.iter().any(|a| a == "partition") {
            if let Some(parent) = s
                .get(&dir, fs::canonicalize(&dir))
                .and_then(|p| p.parent()?.file_name()?.to_str().map(str::to_owned))
            {
                s.record(&dir, json!({"device":name,"parent":parent}));
            }
        }
        if attrs.iter().any(|a| a == "dm") {
            let p = format!("{dir}/dm/uuid");
            if let Some(uuid) = scalar(s, &p) {
                let area = if uuid.starts_with("LVM-") {
                    "lvm"
                } else {
                    "device_mapper"
                };
                let s = r.section(area);
                s.record(&p, json!({"device":name,"uuid":uuid}));
                let p = format!("{dir}/dm/name");
                if let Some(v) = scalar(s, &p) {
                    s.record(&p, json!({"device":name,"name":v}));
                }
                backing(s, &dir, &name);
            }
        }
        if attrs.iter().any(|a| a == "md") {
            let s = r.section("raid");
            for attr in ["level", "array_state", "raid_disks", "degraded"] {
                let p = format!("{dir}/md/{attr}");
                if let Some(v) = scalar(s, &p) {
                    s.record(&p, json!({"device":name,attr:v}));
                }
            }
            backing(s, &dir, &name);
        }
        if let Some(v) = dev {
            if v.split_once(':')
                .is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok())
            {
                let s = r.section("block_filesystems");
                let p = format!("{udev}/b{v}");
                rows(s, &p, |l| {
                    Ok(l.strip_prefix("E:ID_FS_TYPE=")
                        .map(|kind| json!({"device":name,"filesystem":kind})))
                });
            } else {
                r.section("block").gap(&p, invalid("invalid device number"));
            }
        }
    }
    // An unreadable device directory can hide an entire volume or array.
    let complete = r.section("block").coverage == crate::Coverage::Full;
    for area in ["raid", "lvm"] {
        let s = r.section(area);
        if complete {
            s.success();
        } else {
            s.gap(base, invalid("block inventory incomplete"));
        }
    }
}
fn backing(s: &mut Section, dir: &str, device: &str) {
    let p = format!("{dir}/slaves");
    for child in names(s, &p) {
        s.record(&p, json!({"device":device,"backing_device":child}));
    }
}
fn unescape(s: &str) -> io::Result<String> {
    let mut out = Vec::new();
    let mut it = s.bytes();
    while let Some(c) = it.next() {
        if c == b'\\' {
            let mut n = 0u16;
            for _ in 0..3 {
                let d = it
                    .next()
                    .filter(|b| matches!(b, b'0'..=b'7'))
                    .ok_or_else(|| invalid("invalid mount escape"))?;
                n = n * 8 + u16::from(d - b'0');
            }
            out.push(u8::try_from(n).map_err(|_| invalid("invalid octal byte"))?);
        } else {
            out.push(c);
        }
    }
    String::from_utf8(out).map_err(|_| invalid("non-UTF-8 mount path"))
}
pub(crate) fn mount(line: &str) -> io::Result<Option<Value>> {
    let (head, tail) = line
        .split_once(" - ")
        .ok_or_else(|| invalid("mount separator missing"))?;
    let mut a = head.split_whitespace();
    let mut b = tail.split_whitespace();
    let id = number(a.next())?;
    let parent = number(a.next())?;
    let dev = a.next().ok_or_else(|| invalid("missing device"))?;
    let root = unescape(a.next().ok_or_else(|| invalid("missing root"))?)?;
    let target = unescape(a.next().ok_or_else(|| invalid("missing mountpoint"))?)?;
    let options = a.next().ok_or_else(|| invalid("missing mount flags"))?;
    let kind = b.next().ok_or_else(|| invalid("missing filesystem type"))?;
    let source = b.next().ok_or_else(|| invalid("missing source"))?;
    // Remote sources and superblock options may include credentials.
    let device = Path::new(source)
        .starts_with("/dev")
        .then(|| unescape(source))
        .transpose()?;
    Ok(Some(
        json!({"id":id,"parent":parent,"major_minor":dev,"root":root,"target":target,"filesystem":kind,"device":device,"read_only":options.split(',').any(|v|v=="ro")}),
    ))
}
