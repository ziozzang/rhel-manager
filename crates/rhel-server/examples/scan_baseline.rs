//! Offline Linux benchmark. Run inside a disposable EL target (see RESULT.md).
use anyhow::{anyhow, ensure, Context, Result};
use rhel_control::control::{SqliteStore, Window};
use rhel_core::{json as wire, model::HostScan, sha256::sha256_hex};
use rhel_crypto::{KeyPolicy, Role, SigningKey, Validity};
use rhel_secdb::Matcher;
use serde_json::json;
use std::{
    collections::BTreeSet,
    env, fs,
    io::Read,
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Output},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const HOST: &str = "scan-baseline";
const ADMIN: &str = "baseline@example.invalid";

fn key() -> Result<SigningKey> {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn checked(cmd: &mut Command) -> Result<Output> {
    let output = cmd.output()?;
    ensure!(
        output.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output)
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn provision(dir: &Path, scanner: &Path, server: &Path) -> Result<(SqliteStore, Server)> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let ms = i64::try_from(now * 1000)?;
    let control = dir.join("control.db");
    let mut store = SqliteStore::open(&control, ADMIN, ms)?;
    store.register_group(ADMIN, "lab", ADMIN, Window::ALWAYS, ms)?;
    let token = store.register_host(ADMIN, HOST, "lab", Window::ALWAYS, ms + 60_000, ms)?;

    let root = key()?;
    let policy = KeyPolicy {
        generation: 1,
        validity: Validity {
            created_at: now - 1,
            expires_at: now + 3600,
        },
        active: [(rhel_crypto::key_id(&key()?), Role::Plan)].into(),
        revoked: Default::default(),
    }
    .sign(&root)?;
    fs::write(
        dir.join("root.pub"),
        serde_json::to_value(rhel_crypto::key_id(&root))?
            .as_str()
            .context("public key")?,
    )?;
    fs::write(dir.join("policy.json"), rhel_crypto::encode(&policy)?)?;
    for name in ["root.pub", "policy.json"] {
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o600))?;
    }
    let (ca, private) = rhel_nodelink::Authority::generate("scan baseline", ms - 1000, 7200)?;
    fs::write(dir.join("ca.der"), ca.der())?;
    for (file, bytes) in [
        ("ca.key", private.as_slice()),
        ("pepper", &key()?.to_bytes()),
        ("control-token", token.expose().as_bytes()),
    ] {
        let path = dir.join(file);
        fs::write(&path, bytes)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    let a = TcpListener::bind("127.0.0.1:0")?;
    let b = TcpListener::bind("127.0.0.1:0")?;
    let boot = a.local_addr()?;
    let node = b.local_addr()?;
    let cfg = dir.join("server.json");
    fs::write(
        &cfg,
        serde_json::to_vec(&json!({
            "bootstrap_address":boot, "node_address":node, "dns":"localhost",
            "trust_dir":dir,"registry":dir.join("registry.db"),"control_db":control,
            "administrator":ADMIN,"ca_der":dir.join("ca.der"),"ca_key":dir.join("ca.key"),
            "pepper":dir.join("pepper"),"certificate_seconds":3600
        }))?,
    )?;
    let client = dir.join("client");
    fs::create_dir(&client)?;
    fs::set_permissions(&client, fs::Permissions::from_mode(0o700))?;
    let node_cfg = dir.join("node.json");
    fs::write(
        &node_cfg,
        serde_json::to_vec(&json!({
            "host":HOST,"dns":"localhost","bootstrap_address":boot,"node_address":node,
            "ca":dir.join("ca.der"),"pin":ca.pin(),"state_dir":client,"executor_socket":dir.join("unused.sock")
        }))?,
    )?;
    checked(Command::new(server).arg(&cfg).arg("activate-ca"))?;
    let invitation = dir.join("invitation");
    checked(
        Command::new(server)
            .arg(&cfg)
            .args(["invite", HOST])
            .arg(&invitation),
    )?;
    drop((a, b));
    let child = Server(Command::new(server).arg(&cfg).spawn()?);
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(boot).is_err() {
        ensure!(Instant::now() < deadline, "listener did not start");
        thread::sleep(Duration::from_millis(10));
    }
    checked(
        Command::new(scanner)
            .args(["node", "enroll"])
            .arg(node_cfg)
            .arg(invitation)
            .arg(dir.join("control-token")),
    )?;
    Ok((store, child))
}

fn high_water_kib(pid: u32) -> Result<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let field = status
        .lines()
        .find_map(|s| s.strip_prefix("VmHWM:"))
        .context("VmHWM")?;
    Ok(field.split_whitespace().next().context("RSS")?.parse()?)
}

// The other fields, including every package, finding and their ordering, must match.
fn stable_digest(mut document: serde_json::Value) -> Result<String> {
    let fields = document.as_object_mut().context("expected a JSON object")?;
    for field in ["scan_id", "scanned_at"] {
        fields.remove(field).context("missing run identity")?;
    }
    Ok(sha256_hex(&serde_json::to_vec(&document)?))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [scanner, server, rpmdb, secdb, timer] = args.as_slice() else {
        anyhow::bail!("usage: scan_baseline SCANNER NODE_SERVER RPMDB SECDB GNU_TIME");
    };
    let image = env::var("BASELINE_IMAGE").unwrap_or_default();
    let tmp = tempfile::tempdir()?;
    let d = tmp.path();
    fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    let (store, server) = provision(d, Path::new(scanner), Path::new(server))?;
    let matcher = Matcher::load_from_file(secdb).map_err(|e| anyhow!(e))?;
    let scan_file = d.join("scan.json");
    let rss_file = d.join("rss");
    let timed_scanner = || {
        let mut cmd = Command::new(timer);
        cmd.arg("-o")
            .arg(&rss_file)
            .args(["-f", "%M", "--"])
            .arg(scanner);
        cmd
    };
    let mut digests = BTreeSet::new();
    for sample in 0..8 {
        // The scanner's ID and timestamp have one-second resolution. Measure a new upload each time.
        if sample > 0 {
            thread::sleep(Duration::from_millis(1050));
        }
        let start = Instant::now();
        checked(
            timed_scanner()
                .args(["--hostname", HOST, "--rpmdb"])
                .arg(rpmdb)
                .arg("--out")
                .arg(&scan_file),
        )?;
        let collected = Instant::now();
        let collect_rss: u64 = fs::read_to_string(&rss_file)?.trim().parse()?;
        let tx_start = Instant::now();
        let ack = checked(
            timed_scanner()
                .args(["node", "inventory"])
                .arg(d.join("node.json"))
                .arg(&scan_file),
        )?;
        let uploaded = Instant::now();
        let digest = std::str::from_utf8(&ack.stdout)?.trim();
        let stored = store.read_inventory(ADMIN, HOST, digest)?;
        let scan = HostScan::from_json(
            &wire::parse(std::str::from_utf8(&stored)?).map_err(|e| anyhow!(e))?,
        )
        .map_err(|e| anyhow!(e))?;
        let parsed = Instant::now();
        let summary = matcher.analyze(&scan);
        let end = Instant::now();
        let upload_rss: u64 = fs::read_to_string(&rss_file)?.trim().parse()?;
        ensure!(
            sha256_hex(&stored) == digest
                && stored == fs::read(&scan_file)?
                && digests.insert(digest.to_owned()),
            "stored bytes or fresh digest mismatch"
        );
        ensure!(
            scan.meta.rpmdb_bad_blobs == Some(0) && !scan.packages.is_empty(),
            "incomplete inventory"
        );
        let cves: BTreeSet<_> = summary
            .findings
            .iter()
            .flat_map(|f| f.cves.iter().map(|c| &c.id))
            .collect();
        let container_peak = fs::read_to_string("/sys/fs/cgroup/memory.peak")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let ms = |from: Instant, to: Instant| (to - from).as_secs_f64() * 1000.;
        let mut result = json!({
            "image":image, "sample":sample, "collect_ms":ms(start,collected), "upload_ms":ms(tx_start,uploaded),
            "through_ack_ms":ms(start,uploaded), "read_parse_ms":ms(uploaded,parsed),
            "match_ms":ms(parsed,end), "through_match_ms":ms(start,end),
            "collect_kib":collect_rss,"upload_kib":upload_rss,
            "node_hwm_kib":high_water_kib(server.0.id())?,"driver_hwm_kib":high_water_kib(std::process::id())?,
            "cgroup_peak_bytes":container_peak,"bytes":stored.len(),"rows":scan.packages.len(),"matched_input":summary.total_packages,
            "vulnerable_packages":summary.vulnerable_packages,"findings":summary.total_findings,"cves":cves
        });
        // Check the full documents after the last timing and memory observations.
        if sample == 7 {
            result["inventory_sha256"] = stable_digest(serde_json::from_slice(&stored)?)?.into();
            let assessment = summary.to_json(true).to_json_string();
            result["assessment_sha256"] = stable_digest(serde_json::from_str(&assessment)?)?.into();
        }
        println!("{result}");
    }
    Ok(())
}
