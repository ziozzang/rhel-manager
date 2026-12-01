use crate::{
    source::{command, invalid, names, rows, text},
    Inventory, Section,
};
use quick_xml::{events::Event, Reader};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, io};

pub(crate) fn collect(r: &mut Inventory) {
    systemd(r);
    crate::firewalld::collect(r.section("firewalld_runtime"));
    cron(r.section("cron"));
    nftables(r.section("nftables"));
    let s = r.section("firewalld_zone_files");
    let mut zones = BTreeMap::new();
    for dir in ["/usr/lib/firewalld/zones", "/etc/firewalld/zones"] {
        for name in names(s, dir).into_iter().filter(|n| n.ends_with(".xml")) {
            zones.insert(name.clone(), format!("{dir}/{name}"));
        }
    }
    for (name, p) in zones {
        if let Some(summary) = s.get(&p, text(&p).and_then(|t| zone(&t))) {
            s.record(
                &p,
                json!({"zone":name.trim_end_matches(".xml"),"entries":summary}),
            );
        }
    }
}
pub(crate) fn nftables(s: &mut Section) {
    let src = "NETLINK_NETFILTER (nft -j list ruleset)";
    if let Some(t) = s.get(src, command("nft", &["-j", "list", "ruleset"])) {
        match nft(&t) {
            Ok(v) => {
                s.success();
                for row in v {
                    s.record(src, row);
                }
            }
            Err(e) => s.gap(src, e),
        }
    }
}
fn systemd(r: &mut Inventory) {
    let s = r.section("unit_files");
    let src = "systemctl --root=/ list-unit-files (system unit search path)";
    if let Some(t) = s.get(
        src,
        command(
            "systemctl",
            &[
                "--root=/",
                "--no-pager",
                "--no-legend",
                "--full",
                "list-unit-files",
            ],
        ),
    ) {
        s.lines(src, &t, |l| {
            let mut f = l.split_whitespace();
            let Some(name) = f.next() else {
                return Ok(None);
            };
            let state = f.next().ok_or_else(|| invalid("missing unit file state"))?;
            Ok(Some(json!({"unit":name,"state":state})))
        });
    } else {
        // Minimal images may ship unit files without the systemctl client.
        let mut seen = std::collections::BTreeSet::new();
        for root in [
            "/etc/systemd/system",
            "/run/systemd/system",
            "/usr/local/lib/systemd/system",
            "/usr/lib/systemd/system",
        ] {
            for name in names(s, root) {
                if !name.rsplit_once('.').is_some_and(|(_, ext)| {
                    matches!(
                        ext,
                        "service"
                            | "socket"
                            | "target"
                            | "device"
                            | "mount"
                            | "automount"
                            | "swap"
                            | "timer"
                            | "path"
                            | "slice"
                            | "scope"
                    )
                }) || !seen.insert(name.clone())
                {
                    continue;
                }
                let path = format!("{root}/{name}");
                s.record(&path, json!({"unit":name,"state":Value::Null}));
            }
        }
    }
    let src = "org.freedesktop.systemd1.Manager.ListUnits (systemctl list-units)";
    let s = r.section("units");
    let mut timers = Vec::new();
    if let Some(t) = s.get(
        src,
        command(
            "systemctl",
            &["--no-legend", "--full", "--no-pager", "--all", "list-units"],
        ),
    ) {
        s.lines(src, &t, unit);
        timers.extend(s.records.iter().filter_map(|row| {
            row.value
                .get("unit")?
                .as_str()
                .filter(|n| n.ends_with(".timer"))
                .map(str::to_owned)
        }));
        if s.coverage != crate::Coverage::Full {
            r.section("timers")
                .gap(src, invalid("timer enumeration incomplete"));
        }
    } else {
        r.section("timers")
            .gap(src, invalid("live system manager unavailable"));
        return;
    }
    let s = r.section("timers");
    s.success();
    let src = "org.freedesktop.systemd1.Timer (systemctl show)";
    for chunk in timers.chunks(64) {
        let mut args = vec!["--no-pager", "--all", "show"];
        for prop in [
            "Id",
            "ActiveState",
            "Unit",
            "NextElapseUSecRealtime",
            "NextElapseUSecMonotonic",
            "LastTriggerUSec",
        ] {
            args.extend(["-p", prop]);
        }
        args.push("--");
        args.extend(chunk.iter().map(String::as_str));
        if let Some(t) = s.get(src, command("systemctl", &args)) {
            let mut seen = std::collections::BTreeSet::new();
            for block in t.trim().split("\n\n") {
                let props: BTreeMap<_, _> =
                    block.lines().filter_map(|l| l.split_once('=')).collect();
                if let Some(id) = props.get("Id").filter(|id| chunk.iter().any(|n| n == **id)) {
                    seen.insert(*id);
                    s.record(src,json!({"unit":id,"activates":props.get("Unit"),"state":props.get("ActiveState"),"next_realtime":props.get("NextElapseUSecRealtime"),"next_monotonic":props.get("NextElapseUSecMonotonic"),"last_trigger":props.get("LastTriggerUSec")}));
                }
            }
            for missing in chunk.iter().filter(|n| !seen.contains(n.as_str())) {
                s.gap(src, invalid(format!("timer disappeared: {missing}")));
            }
        }
    }
}
pub(crate) fn unit(l: &str) -> io::Result<Option<Value>> {
    let mut f = l.split_whitespace();
    let Some(mut name) = f.next() else {
        return Ok(None);
    };
    if matches!(name, "●" | "*" | "×" | "○") {
        name = f.next().ok_or_else(|| invalid("missing unit name"))?;
    }
    let load = f.next().ok_or_else(|| invalid("missing load state"))?;
    let active = f.next().ok_or_else(|| invalid("missing active state"))?;
    let sub = f.next().ok_or_else(|| invalid("missing substate"))?;
    Ok(Some(
        json!({"unit":name,"load":load,"active":active,"sub":sub}),
    ))
}
fn cron(s: &mut Section) {
    rows(s, "/etc/crontab", |l| job(l, true));
    for (dir, system, scripts) in [
        ("/etc/cron.d", true, false),
        ("/etc/cron.hourly", true, true),
        ("/etc/cron.daily", true, true),
        ("/etc/cron.weekly", true, true),
        ("/etc/cron.monthly", true, true),
        ("/var/spool/cron", false, false),
        ("/var/spool/cron/crontabs", false, false),
    ] {
        for n in names(s, dir) {
            if n.starts_with('.') || (system && n.contains('.')) || n.ends_with('~') {
                continue;
            }
            let p = format!("{dir}/{n}");
            let Some(m) = s.get(&p, fs::symlink_metadata(&p)) else {
                continue;
            };
            if m.is_dir() {
                continue;
            }
            if !m.is_file() {
                s.gap(&p, invalid("non-regular cron entry skipped"));
                continue;
            }
            if scripts {
                s.record(&p, json!({"periodic_script":n}));
            } else {
                rows(s, &p, |l| job(l, system));
            }
        }
    }
}
pub(crate) fn job(l: &str, system: bool) -> io::Result<Option<Value>> {
    let l = l.trim();
    if l.is_empty() || l.starts_with('#') {
        return Ok(None);
    }
    if let Some((k, _)) = l.split_once('=') {
        let k = k.trim();
        if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Ok(None);
        }
    }
    let mut f = l.split_whitespace();
    let fields = if l.starts_with('@') { 1 } else { 5 };
    let schedule: Vec<_> = f.by_ref().take(fields).collect();
    if schedule.len() != fields {
        return Err(invalid("incomplete cron schedule"));
    }
    let user = if system {
        Some(f.next().ok_or_else(|| invalid("missing cron user"))?)
    } else {
        None
    };
    if f.next().is_none() {
        return Err(invalid("missing cron command"));
    }
    Ok(Some(json!({"schedule":schedule.join(" "),"user":user})))
}
pub(crate) fn nft(t: &str) -> io::Result<Vec<Value>> {
    let doc: Value = serde_json::from_str(t).map_err(|_| invalid("invalid nft JSON"))?;
    let items = doc
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("missing nftables array"))?;
    let mut chains = BTreeMap::new();
    let mut out = Vec::new();
    for item in items {
        if let Some(table) = item.get("table") {
            out.push(
                json!({"kind":"table","family":field(table,"family")?,"name":field(table,"name")?}),
            );
        } else if let Some(chain) = item.get("chain") {
            let key = (
                field(chain, "family")?,
                field(chain, "table")?,
                field(chain, "name")?,
            );
            let rec = chains
                .entry(key)
                .or_insert_with(|| (Value::Null, 0usize, BTreeMap::<&str, usize>::new()));
            rec.0 = json!({"policy":chain.get("policy"),"hook":chain.get("hook")});
        } else if let Some(rule) = item.get("rule") {
            let key = (
                field(rule, "family")?,
                field(rule, "table")?,
                field(rule, "chain")?,
            );
            let rec = chains
                .entry(key)
                .or_insert_with(|| (Value::Null, 0, BTreeMap::new()));
            rec.1 += 1;
            if let Some(expr) = rule.get("expr").and_then(Value::as_array) {
                for e in expr {
                    for verdict in ["accept", "drop", "reject", "jump", "goto", "return"] {
                        if e.get(verdict).is_some() {
                            *rec.2.entry(verdict).or_default() += 1;
                        }
                    }
                }
            }
        }
    }
    out.extend(chains.into_iter().map(|((family,table,chain),(settings,count,verdicts))|json!({"kind":"chain","family":family,"table":table,"chain":chain,"settings":settings,"rule_count":count,"verdicts":verdicts})));
    Ok(out)
}
fn field<'a>(v: &'a Value, key: &str) -> io::Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing nft object identity"))
}
pub(crate) fn zone(xml: &str) -> io::Result<BTreeMap<String, usize>> {
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut root = false;
    let mut tags = BTreeMap::new();
    loop {
        let event = reader
            .read_event()
            .map_err(|_| invalid("malformed firewalld XML"))?;
        match &event {
            Event::Empty(e) | Event::Start(e) => {
                if depth == 0 {
                    if root || e.name().as_ref() != b"zone" {
                        return Err(invalid("expected zone root"));
                    }
                    root = true;
                }
                if depth == 1
                    && matches!(
                        e.name().as_ref(),
                        b"service"
                            | b"port"
                            | b"protocol"
                            | b"rule"
                            | b"forward-port"
                            | b"source-port"
                            | b"source"
                            | b"interface"
                            | b"icmp-block"
                            | b"masquerade"
                            | b"forward"
                    )
                {
                    *tags
                        .entry(String::from_utf8_lossy(e.name().as_ref()).into_owned())
                        .or_default() += 1;
                }
                if matches!(event, Event::Start(_)) {
                    depth += 1;
                }
            }
            Event::End(_) => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| invalid("unexpected close tag"))?
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !root || depth != 0 {
        return Err(invalid("incomplete firewalld zone"));
    }
    Ok(tags)
}
