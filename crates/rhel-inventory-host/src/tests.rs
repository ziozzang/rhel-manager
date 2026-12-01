use super::*;
use crate::listeners::*;
use serde_json::json;
use std::fs;

fn empty() -> Inventory {
    Inventory {
        schema_version: 2,
        captured_at_unix_ms: 0,
        sections: BTreeMap::new(),
    }
}

#[test]
fn mounts_keep_good_rows_and_explain_omissions() {
    let mut s = Section::default();
    s.lines(
        "fixture",
        include_str!("../tests/fixtures/mountinfo"),
        hardware::mount,
    );
    assert_eq!(s.coverage, Coverage::Partial);
    assert_eq!(s.records.len(), 2);
    assert_eq!(s.gaps.len(), 1);
    assert_eq!(
        s.records.first().and_then(|r| r.value.get("target")),
        Some(&json!("/srv/a b"))
    );
    assert!(s.records.iter().all(|r| r.source == "fixture"
        && r.captured_at_unix_ms > 0
        && !r.value.to_string().contains("SECRET")));
}

#[test]
fn filesystems_and_stacked_devices() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("block");
    let udev = temp.path().join("udev");
    fs::create_dir(&udev)?;
    for (device, dev) in [("dm-0", "253:0"), ("md0", "9:0"), ("sda1", "8:1")] {
        let path = root.join(device);
        fs::create_dir_all(&path)?;
        fs::write(path.join("size"), "8")?;
        fs::write(path.join("dev"), dev)?;
        fs::write(udev.join(format!("b{dev}")), "E:ID_FS_TYPE=xfs\n")?;
    }
    for path in ["dm-0/dm", "dm-0/slaves/md0", "md0/md", "md0/slaves/sda1"] {
        fs::create_dir_all(root.join(path))?;
    }
    for (path, v) in [
        ("dm-0/dm/uuid", "LVM-123"),
        ("dm-0/dm/name", "vg-lv"),
        ("md0/md/level", "raid1"),
        ("md0/md/array_state", "active"),
        ("md0/md/raid_disks", "2"),
        ("md0/md/degraded", "1"),
        ("sda1/partition", "1"),
        ("sda1/start", "2048"),
    ] {
        fs::write(root.join(path), v)?;
    }
    let mut r = empty();
    hardware::block(&mut r, &root.to_string_lossy(), &udev.to_string_lossy());
    for (area, key, value) in [
        ("lvm", "backing_device", json!("md0")),
        ("raid", "backing_device", json!("sda1")),
        ("raid", "level", json!("raid1")),
        ("block", "size_bytes", json!(4096)),
        ("block", "start_sector", json!(2048)),
        ("block_filesystems", "filesystem", json!("xfs")),
    ] {
        assert!(r
            .section(area)
            .records
            .iter()
            .any(|x| x.value.get(key) == Some(&value)));
    }
    Ok(())
}
#[test]
fn account_cron_and_boot_secrets_are_excluded() -> io::Result<()> {
    let user = operating_system::account("alice:SECRET:7:8:SECRET:/SECRET:/bin/sh", true)?;
    let group = operating_system::account("staff:SECRET:8:SECRET", false)?;
    let job = services::job("*/5 * * * * alice curl -H SECRET", true)?;
    assert_eq!(job, Some(json!({"user":"alice","schedule":"*/5 * * * *"})));
    assert!(services::job("TOKEN = SECRET", true)?.is_none());
    let boot = operating_system::boot_arguments(
        "ro root=UUID=abc123 loglevel=3 rd.key=\"SECRET private\" -- SECRET",
    )?;
    assert_eq!(boot.len(), 4);
    assert_eq!(
        boot.last().and_then(|a| a.get("redacted")),
        Some(&json!(true))
    );
    assert!(!json!([user, group, job, boot])
        .to_string()
        .contains("SECRET"));
    Ok(())
}
#[test]
fn firewall_summaries_report_counts_without_rule_bodies() -> io::Result<()> {
    let nft = services::nft(include_str!("../tests/fixtures/rules.json"))?;
    assert_eq!(nft.len(), 2);
    let chain = nft
        .last()
        .ok_or_else(|| io::Error::other("missing chain"))?;
    assert_eq!(chain.get("rule_count"), Some(&json!(2)));
    assert_eq!(chain.pointer("/verdicts/accept"), Some(&json!(1)));
    assert!(!json!(nft).to_string().contains("SECRET"));
    let zone = services::zone(include_str!("../tests/fixtures/zone.xml"))?;
    assert_eq!(zone.get("rule"), Some(&1));
    assert_eq!(zone.get("port"), Some(&1));
    assert!(!zone.contains_key("source"));
    Ok(())
}
#[test]
fn truncated_and_malformed_records_do_not_panic() {
    for sample in [
        "",
        "\u{0}",
        " ' 7 9999",
        "foo=bar",
        "☁",
        "</zone>",
        "<zone>",
        "{",
        "x:y:z",
        "12 1 8:0 / /bad\\777 ro - ext4 /dev/root ro",
    ] {
        let _ = services::job(sample, false);
        let _ = services::unit(sample);
        let _ = services::zone(sample);
        let _ = services::nft(sample);
        let _ = hardware::mount(sample);
        let _ = operating_system::account(sample, true);
        let _ = operating_system::boot_arguments(sample);
    }
    for data in [
        include_str!("../tests/fixtures/rules.json"),
        include_str!("../tests/fixtures/zone.xml"),
    ] {
        for (n, _) in data.char_indices() {
            if let Some(prefix) = data.get(..n) {
                let _ = services::nft(prefix);
                let _ = services::zone(prefix);
            }
        }
    }
}
#[test]
fn listeners_join_on_process_lifetime_and_keep_all_owners() -> Result<(), Box<dyn std::error::Error>>
{
    let mut r = empty();
    let old = ProcessId {
        pid: 10,
        start_time_ticks: 1,
    };
    let same = ProcessId {
        pid: 10,
        start_time_ticks: 2,
    };
    let socket = |owners, host_published| -> Result<_, std::net::AddrParseError> {
        Ok(InternetListener {
            local: "[::]:443".parse()?,
            proto: Protocol::Tcp6,
            uid: Some(0),
            netns_inode: 123,
            inode: 456,
            owners,
            host_published,
        })
    };
    attach(
        &mut r,
        ProcObservation {
            captured_at_unix_ms: 999,
            coverage: Coverage::Full,
            gaps: vec![],
            processes: vec![ProcessIdentity {
                id: same,
                comm: "app".into(),
                systemd_unit: Some("app.service".into()),
                container_id: None,
            }],
            listeners: vec![
                socket(vec![old, same], None)?,
                socket(vec![], Some(vec![]))?,
            ],
        },
    );
    let s = r.section("listeners");
    assert_eq!(s.records.len(), 3);
    let field = |i: usize, key: &str| s.records.get(i).and_then(|r| r.value.get(key));
    assert_eq!(
        field(0, "published_endpoints"),
        Some(&serde_json::Value::Null)
    );
    assert!(field(0, "publication_gap").is_some_and(serde_json::Value::is_string));
    assert_eq!(field(2, "published_endpoints"), Some(&json!([])));
    assert_eq!(s.coverage, Coverage::Partial);
    assert_eq!(
        s.records
            .iter()
            .filter(|x| x.value.get("comm") == Some(&json!("app")))
            .count(),
        1
    );
    assert!(s.records.iter().all(|x| x.captured_at_unix_ms == 999));
    Ok(())
}
#[test]
fn unknown_runtime_names_and_versions() {
    for n in ["python3.11", "pip3", "nodejs", "a.jar"] {
        assert!(runtime::runtime_kind(n).is_some());
    }
    for n in [
        "pip.conf",
        "python3-config",
        "node_modules",
        "python..1",
        "pip.",
        "log.jar.txt",
    ] {
        assert!(runtime::runtime_kind(n).is_none());
    }
}

#[test]
fn firewalld_runtime_keeps_allowed_ports_and_counts_private_rules() -> io::Result<()> {
    let summary = firewalld::summary(&json!({
        "ports":{"type":"a(ss)","data":[["443","tcp"]]},
        "rich_rules":{"type":"as","data":["SECRET"]},"sources":{"type":"as","data":["SECRET"]},
        "description":{"type":"s","data":"SECRET"}
    }))?;
    assert_eq!(summary.get("ports"), Some(&json!([["443", "tcp"]])));
    assert_eq!(summary.get("rich_rules"), Some(&json!(1)));
    assert!(!json!(summary).to_string().contains("SECRET"));
    Ok(())
}

#[test]
#[ignore = "live DMI and nftables oracles require read access"]
fn privileged_oracles() -> Result<(), Box<dyn std::error::Error>> {
    let mut s = Section::default();
    hardware::dmi(&mut s);
    for (attr, key) in [
        ("manufacturer", "system-manufacturer"),
        ("model", "system-product-name"),
        ("serial", "system-serial-number"),
    ] {
        let expected = source::command("dmidecode", &["-s", key])?;
        let value = s
            .records
            .iter()
            .find(|x| x.value.get("attribute") == Some(&json!(attr)))
            .and_then(|x| x.value.get("value"))
            .and_then(Value::as_str);
        assert!(
            value == Some(expected.trim()),
            "DMI attribute differs: {attr}"
        );
    }
    let mut s = Section::default();
    services::nftables(&mut s);
    assert_eq!(s.coverage, Coverage::Full);
    let doc: Value = serde_json::from_str(&source::command("nft", &["-j", "list", "ruleset"])?)?;
    let items = doc
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| io::Error::other("missing ruleset"))?;
    let mut totals = Vec::new();
    for kind in ["table", "chain", "rule"] {
        let count = items.iter().filter(|v| v.get(kind).is_some()).count() as u64;
        let collected = if kind == "rule" {
            s.records
                .iter()
                .filter_map(|r| r.value.get("rule_count")?.as_u64())
                .sum()
        } else {
            s.records
                .iter()
                .filter(|r| r.value.get("kind") == Some(&json!(kind)))
                .count() as u64
        };
        assert_eq!(collected, count);
        totals.push(count);
    }
    println!("DMI 3/3, nft tables/chains/rules: {totals:?}");
    Ok(())
}
