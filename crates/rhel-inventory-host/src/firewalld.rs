//! Query an already running firewalld daemon. Every request disables D-Bus activation.
use crate::{
    source::{command, invalid},
    Section,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io,
    time::{Duration, Instant},
};

const INTERFACE: &str = "org.fedoraproject.FirewallD1.zone";
fn call(method: &str, params: &[&str]) -> io::Result<Value> {
    let mut args = vec![
        "--system",
        "--auto-start=no",
        "--allow-interactive-authorization=no",
        "--timeout=1s",
        "--json=short",
        "--",
        "call",
        "org.fedoraproject.FirewallD1",
        "/org/fedoraproject/FirewallD1",
        INTERFACE,
        method,
    ];
    args.extend_from_slice(params);
    let doc: Value = serde_json::from_str(&command("busctl", &args)?)
        .map_err(|_| invalid("invalid D-Bus JSON"))?;
    doc.pointer("/data/0")
        .cloned()
        .ok_or_else(|| invalid("empty D-Bus response"))
}
pub(crate) fn collect(s: &mut Section) {
    let src = format!("{INTERFACE}.getZones");
    let Some(zones) = s.get(
        &src,
        call("getZones", &[]).and_then(|v| {
            serde_json::from_value::<Vec<String>>(v).map_err(|_| invalid("invalid zone list"))
        }),
    ) else {
        return;
    };
    s.success();
    let start = Instant::now();
    for zone in zones {
        if start.elapsed() > Duration::from_secs(3) {
            s.gap(
                &src,
                io::Error::new(io::ErrorKind::TimedOut, "zone query time limit reached"),
            );
            break;
        }
        let src = format!("{INTERFACE}.getZoneSettings2({zone})");
        let Some(settings) = s.get(
            &src,
            call("getZoneSettings2", &["s", &zone]).and_then(|v| summary(&v)),
        ) else {
            continue;
        };
        s.record(&src, json!({"zone":zone,"settings":settings}));
    }
}
pub(crate) fn summary(v: &Value) -> io::Result<BTreeMap<&'static str, Value>> {
    let props = v
        .as_object()
        .ok_or_else(|| invalid("invalid zone settings"))?;
    let mut result = BTreeMap::new();
    for key in [
        "target",
        "services",
        "ports",
        "protocols",
        "interfaces",
        "rich_rules",
        "forward_ports",
        "sources",
        "masquerade",
    ] {
        if let Some(variant) = props.get(key) {
            let data = variant
                .get("data")
                .ok_or_else(|| invalid("invalid D-Bus variant"))?;
            let value = match key {
                "rich_rules" | "sources" | "forward_ports" => json!(data
                    .as_array()
                    .ok_or_else(|| invalid("expected rule list"))?
                    .len()),
                _ => data.clone(),
            };
            result.insert(key, value);
        }
    }
    Ok(result)
}
