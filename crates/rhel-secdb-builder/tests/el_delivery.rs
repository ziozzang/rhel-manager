//! Run in an isolated EL container with the signed fixture repository mounted at /fixture.
use anyhow::{ensure, Context, Result};

use rhel_control::{control as ctl, rollout::Policy};
use rhel_crypto as crypto;
use rhel_crypto::Document;
use rhel_secdb_core::{db, vendor};
use rhel_trust_store::LocalPolicy;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn fresh() -> Result<crypto::SigningKey> {
    let mut key = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    Ok(crypto::SigningKey::from_bytes(&key))
}
fn pkg(version: &str) -> ctl::Nevra {
    ctl::Nevra {
        name: "rhm-exec-probe".into(),
        version: version.into(),
        epoch: 0,
        arch: "noarch".into(),
        release: "1".into(),
    }
}
fn transitions(new: ctl::ChangeKind, old: ctl::ChangeKind) -> BTreeSet<ctl::PkgTransition> {
    [
        ctl::PkgTransition {
            kind: new,
            package: pkg("2"),
        },
        ctl::PkgTransition {
            kind: old,
            package: pkg("1"),
        },
    ]
    .into()
}
#[test]
#[ignore = "needs isolated EL with the signed fixture v1 installed and /fixture and RHM_SCANNER"]
fn enrolled_host_previews_only_the_assessed_signed_upgrade() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let ms = i64::try_from(now)? * 1000;
    let valid = crypto::Validity {
        created_at: now - 1,
        expires_at: now + 1800,
    };
    let root = fresh()?;
    let plan_key = fresh()?;
    let data_key = fresh()?;
    let policy = crypto::KeyPolicy {
        generation: 1,
        validity: valid,
        active: [
            (crypto::key_id(&plan_key), crypto::Role::Plan),
            (crypto::key_id(&data_key), crypto::Role::Bundle),
        ]
        .into(),
        revoked: Default::default(),
    }
    .sign(&root)?;
    let root_hex: String = serde_json::from_value(serde_json::to_value(crypto::key_id(&root))?)?;
    fs::write(dir.path().join("root.pub"), root_hex)?;
    fs::write(dir.path().join("policy.json"), crypto::encode(&policy)?)?;
    let trust = || LocalPolicy::open(dir.path());
    let admin = "admin@example.invalid";
    let reviewer = "review@example.invalid";
    let host = "fixture-node";
    let mut control =
        ctl::SqliteStore::open(dir.path().join("control.db"), admin, ms)?.with_plan_trust(trust()?);
    control.grant(admin, reviewer, ctl::Role::Approver, ms)?;
    control.register_group(admin, "lab", admin, ctl::Window::ALWAYS, ms)?;
    let invitation =
        control.register_host(admin, host, "lab", ctl::Window::ALWAYS, ms + 60000, ms)?;
    use std::net::TcpListener;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;
    let d = dir.path();
    fs::DirBuilder::new().mode(0o700).create(d.join("client"))?;
    let a = TcpListener::bind("127.0.0.1:0")?;
    let b = TcpListener::bind("127.0.0.1:0")?;
    let boot = a.local_addr()?;
    let mutual = b.local_addr()?;
    let (ca, key) = rhel_nodelink::Authority::generate("integration", ms - 1000, 7200)?;
    fs::write(d.join("ca.der"), ca.der())?;
    fs::write(d.join("ca.key"), key)?;
    fs::write(d.join("pepper"), fresh()?.to_bytes())?;
    fs::write(d.join("control-token"), invitation.expose())?;
    use std::os::unix::fs::PermissionsExt;
    for key in ["ca.key", "pepper"] {
        fs::set_permissions(d.join(key), fs::Permissions::from_mode(0o600))?;
    }
    let server_cfg = d.join("server.json");
    fs::write(
        &server_cfg,
        serde_json::to_vec(
            &json!({"bootstrap_address":boot,"node_address":mutual,"dns":"localhost","trust_dir":d,"registry":d.join("registry.db"),"control_db":d.join("control.db"),"administrator":admin,"ca_der":d.join("ca.der"),"ca_key":d.join("ca.key"),"pepper":d.join("pepper"),"certificate_seconds":3600,"server_certificate_seconds":4}),
        )?,
    )?;
    let node_cfg = d.join("node.json");
    fs::write(
        &node_cfg,
        serde_json::to_vec(
            &json!({"host":host,"dns":"localhost","bootstrap_address":boot,"node_address":mutual,"ca":d.join("ca.der"),"pin":ca.pin(),"state_dir":d.join("client"),"executor_socket":d.join("exec.sock")}),
        )?,
    )?;
    let server_path = std::env::var_os("RHM_NODE_SERVER").context("RHM_NODE_SERVER")?;
    let server = || {
        let mut c = Command::new(&server_path);
        c.arg(&server_cfg);
        c
    };
    ensure!(server().arg("activate-ca").status()?.success());
    ensure!(server()
        .args(["invite", host])
        .arg(d.join("invitation"))
        .status()?
        .success());
    drop((a, b));
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _server = Running(server().spawn()?);
    for _ in 0..100 {
        if std::net::TcpStream::connect(boot).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let node = |verb: &str| -> Result<Command> {
        let mut cmd = Command::new(std::env::var_os("RHM_SCANNER").context("RHM_SCANNER")?);
        cmd.args(["node", verb]).arg(&node_cfg);
        Ok(cmd)
    };
    ensure!(
        node("enroll")?
            .arg(d.join("invitation"))
            .arg(d.join("control-token"))
            .status()?
            .success(),
        "node enrollment failed"
    );
    ensure!(control.enroll(invitation.expose(), ms).is_err());
    let dbpath = [
        "/var/lib/rpm/rpmdb.sqlite",
        "/usr/lib/sysimage/rpm/rpmdb.sqlite",
        "/var/lib/rpm/Packages",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .context("no live rpmdb")?;
    let snapshot = Command::new(std::env::var_os("RHM_SCANNER").context("RHM_SCANNER")?)
        .args(["inventory", "host", "--rpmdb", dbpath])
        .output()?;
    ensure!(
        snapshot.status.success(),
        "scanner: {}",
        String::from_utf8_lossy(&snapshot.stderr)
    );
    let inv: Value = serde_json::from_slice(&snapshot.stdout)?;
    let p = inv["rpm"]["packages"]
        .as_array()
        .context("inventory")?
        .iter()
        .find(|p| p["name"] == "rhm-exec-probe")
        .context("setup RPM missing")?;
    ensure!(p["version"] == "1" && p["arch"] == "noarch");
    let installed = format!(
        "{}-{}-{}.{}",
        p["name"].as_str().unwrap(),
        p["version"].as_str().unwrap(),
        p["release"].as_str().unwrap(),
        p["arch"].as_str().unwrap()
    );
    fs::write(d.join("inventory.json"), &snapshot.stdout)?;
    // Use the same running server after its original TLS leaf has expired.
    std::thread::sleep(Duration::from_secs(5));
    let published = node("inventory")?.arg(d.join("inventory.json")).output()?;
    ensure!(
        published.status.success(),
        "inventory: {}",
        String::from_utf8_lossy(&published.stderr)
    );
    let inventory_digest = String::from_utf8(published.stdout)?.trim().to_owned();
    ensure!(control.read_inventory(admin, host, &inventory_digest)? == snapshot.stdout);
    let cpe = "cpe:/o:example:el:fixture";
    let issue = "CVE-2099-10002";
    let removed = "CVE-2099-10001";
    let header = json!({"schema_version":1,"schema":"rhel-manager/source-revisions/v1","publisher":"CSAF","collected_us":ms*1000,"count":1});
    let product = json!({"package":"rhm-exec-probe","cpe":cpe,"module_stream":"","arch":"noarch","status":"fixed","fixed_nevra":"rhm-exec-probe-0:2-1.noarch","action":"vendor_fix","erratum":"fixture"});
    let row = json!({"source":"CSAF","publisher":"CSAF","advisory":"fixture","modified_us":ms*1000-2,"withdrawn":false,"raw":"synthetic signed test advisory","facts":[{"vulnerabilities":[issue,removed],"products":[product],"ranges":[],"metrics":[]}]});
    let raw = format!("{header}\n{row}\n");
    let path = dir.path().join("source.jsonl");
    fs::write(&path, &raw)?;
    let sign_data = |data: &str, sequence_number| -> Result<Vec<u8>> {
        Ok(crypto::encode(
            &crypto::BundleManifest {
                snapshot_id: "source-revisions-CSAF".into(),
                sequence_number,
                validity: valid,
                blobs: [(crypto::sha256(data.as_bytes()), data.len() as u64)].into(),
            }
            .sign(&data_key, policy.clone())?,
        )?)
    };
    let signed = sign_data(&raw, 1)?;
    let mut db = db::open_in_memory()?;
    let ingest = |db: &mut rusqlite::Connection, wire: &[u8]| {
        rhel_secdb_builder::import::revisions(db, &path, wire, &trust()?)
    };
    ensure!(ingest(&mut db, &signed)? == 1);
    ensure!(ingest(&mut db, &signed).is_err());
    for id in [issue, removed] {
        db.execute("INSERT INTO cves(cve_id) VALUES (?)", [id])?;
        db.execute("INSERT INTO vuln_status(cve_id,cpe,pkg_name,status,fixed_nevra) VALUES (?,?,'rhm-exec-probe','fixed','rhm-exec-probe-0:2-1.noarch')",[id,cpe])?;
    }
    let get = |id: &str| vendor::assess(&db, &installed, id, cpe, "");
    let finding = get(issue)?;
    ensure!(
        finding.verdict.to_string() == "VULNERABLE"
            && get(removed)?.verdict.to_string() == "VULNERABLE"
    );
    ensure!(finding.compared_fix.as_deref() == Some("rhm-exec-probe-0:2-1.noarch"));
    let changes = transitions(ctl::ChangeKind::Upgrade, ctl::ChangeKind::Upgraded);
    let expected = ctl::preflight_hash(&changes);
    let target = ctl::Target {
        inventory_digest,
        action: ctl::HostPatchAction {
            host_id: host.into(),
            dnf_preflight_hash: expected.clone(),
            operation: ctl::RpmOperation::Upgrade([pkg("2")].into()),
            changes,
            restart: ctl::RestartPolicy::ReportOnly,
            services: Default::default(),
            dry_run: true,
        },
        undo_changes: transitions(ctl::ChangeKind::Downgraded, ctl::ChangeKind::Downgrade),
    };
    let campaign = "fixture";
    control.create_plan(
        admin,
        ctl::Draft {
            campaign,
            snapshot_id: "fixture",
            targets: vec![target],
            policy: Policy {
                max_per_group: 1,
                failure_percent: 25,
                bake_ms: 0,
                timeout_ms: 300000,
                manual_rings: false,
                two_person: true,
            },
            expires_ms: ms + 600000,
        },
        ms,
    )?;
    control.approve(reviewer, campaign, ms)?;
    use std::os::unix::fs::OpenOptionsExt;
    let signing_path = d.join("plan.key");
    let mut signing_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&signing_path)?;
    std::io::Write::write_all(&mut signing_file, &plan_key.to_bytes())?;
    drop(signing_file);
    ensure!(
        server()
            .args(["sign-approved", campaign])
            .arg(signing_path)
            .status()?
            .success(),
        "campaign signing failed"
    );
    let repo = Path::new("/verified-repo");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir.path().join("exec"))?;
    let exec = rhel_agent_exec::Executor {
        verifier: rhel_agent_exec::LocalPlanVerifier {
            policy: trust()?,
            host: host.into(),
            snapshot: "fixture".into(),
        },
        host_id: host.into(),
        snapshot_id: "fixture".into(),
        repo: repo.into(),
        repomd_sha256: rhel_core::sha256::sha256_hex(&fs::read(repo.join("repodata/repomd.xml"))?),
        state_dir: dir.path().join("exec"),
        timeout: Duration::from_secs(120),
        protected_packages: Default::default(),
    };
    fs::write(
        d.join("executor.json"),
        serde_json::to_vec(&json!({
            "host_id":host, "snapshot_id":"fixture", "repo":repo, "repomd_sha256":exec.repomd_sha256
        }))?,
    )?;
    let executor_bin = std::env::var_os("RHM_EXECUTOR").context("missing RHM_EXECUTOR")?;
    let listener = UnixListener::bind(d.join("exec.sock"))?;
    listener.set_nonblocking(true)?;
    let mut poll = node("poll")?.spawn()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok((socket, _)) = listener.accept() {
            let fd: std::os::fd::OwnedFd = socket.into();
            let status = Command::new(&executor_bin)
                .env("CONFIGURATION_DIRECTORY", d)
                .env("STATE_DIRECTORY", &exec.state_dir)
                .stdin(std::process::Stdio::from(fd))
                .status()?;
            ensure!(status.success(), "activated executor failed");
            break;
        }
        if let Some(status) = poll.try_wait()? {
            anyhow::bail!("node poll exited before calling executor: {status}");
        }
        if std::time::Instant::now() >= deadline {
            let _ = poll.kill();
            let _ = poll.wait();
            anyhow::bail!("executor socket timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    ensure!(poll.wait()?.success(), "node status publication failed");
    ensure!(node("poll")?.status()?.success(), "repeat poll failed");
    let report = exec
        .status("fixture-0")?
        .context("missing durable result")?;
    ensure!(
        report.status == rhel_agent_exec::Status::Previewed,
        "{report:?}"
    );
    ensure!(report.observed_hash.as_ref() == Some(&expected) && report.transaction_id.is_none());
    ensure!(fs::read_to_string("/usr/share/rhm-exec-probe/version")?.trim() == "1");
    let state = control.host_state(admin, campaign, host)?;
    ensure!(
        state.received.is_some()
            && state
                .result
                .is_some_and(|o| o.verified && o.exit_code == 0 && o.dnf_history_id.is_none())
    );
    let mut replacement = row.clone();
    replacement["raw"] = json!("synthetic replacement");
    replacement["modified_us"] = json!(ms * 1000 - 1);
    replacement["facts"][0]["vulnerabilities"] = json!([issue]);
    let next = format!("{header}\n{replacement}\n");
    fs::write(&path, &next)?;
    ensure!(ingest(&mut db, &signed).is_err());
    ensure!(ingest(&mut db, &sign_data(&next, 2)?)? == 1);
    ensure!(
        vendor::assess(&db, &installed, removed, cpe, "")?
            .verdict
            .to_string()
            == "UNKNOWN"
    );
    ensure!(
        vendor::assess(&db, &installed, issue, cpe, "")?
            .verdict
            .to_string()
            == "VULNERABLE"
    );
    let retired = rhel_secdb_core::evidence::current(&db, removed)?;
    ensure!(retired.iter().any(|r| r.withdrawn && !r.conflicting));
    let mut withdrawn = replacement;
    withdrawn["modified_us"] = json!(ms * 1000);
    withdrawn["withdrawn"] = json!(true);
    withdrawn["facts"] = json!([]);
    withdrawn["raw"] = json!("synthetic withdrawal");
    let next = format!("{header}\n{withdrawn}\n");
    fs::write(&path, &next)?;
    ensure!(ingest(&mut db, &sign_data(&next, 3)?)? == 1);
    ensure!(
        vendor::assess(&db, &installed, issue, cpe, "")?
            .verdict
            .to_string()
            == "UNKNOWN"
    );
    ensure!(rhel_secdb_core::evidence::current(&db, issue)?
        .iter()
        .any(|citation| citation.withdrawn));
    for id in [issue, removed] {
        let rows = rhel_secdb_core::query::check_package_cve(
            &db,
            "rhm-exec-probe-1-1.noarch",
            Some(id),
            Some(cpe),
            Some(""),
        )?;
        ensure!(
            rows.iter()
                .all(|row| row.verdict.to_string() != "VULNERABLE"),
            "withdrawn legacy match"
        );
    }
    let mut late = row;
    late["modified_us"] = json!(ms * 1000 - 3);
    late["facts"][0]["vulnerabilities"] = json!(["CVE-2099-10003"]);
    let next = format!("{header}\n{late}\n");
    fs::write(&path, &next)?;
    ensure!(ingest(&mut db, &sign_data(&next, 4)?)? == 1);
    let evidence = rhel_secdb_core::evidence::current(&db, "CVE-2099-10003")?;
    ensure!(evidence
        .iter()
        .any(|r| r.withdrawn && r.modified_us == ms * 1000));
    eprintln!("enrolled {host}, scanned {} packages, {issue} {}, signed DNF preview {expected}, fixture v1 retained", inv["rpm"]["packages"].as_array().unwrap().len(), finding.verdict);
    Ok(())
}

#[test]
fn authenticated_batch_keeps_valid_evidence_and_persists_policy_generation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let dir = directory.path();
    let root = fresh()?;
    let key = fresh()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let validity = crypto::Validity {
        created_at: now - 1,
        expires_at: now + 600,
    };
    let sign_policy = |generation| {
        crypto::KeyPolicy {
            generation,
            validity,
            active: [(crypto::key_id(&key), crypto::Role::Bundle)].into(),
            revoked: Default::default(),
        }
        .sign(&root)
    };
    let original = sign_policy(1)?;
    fs::write(
        dir.join("root.pub"),
        serde_json::from_value::<String>(serde_json::to_value(crypto::key_id(&root))?)?,
    )?;
    fs::write(dir.join("policy.json"), crypto::encode(&original)?)?;
    let data = dir.join("feed");
    let metric = |score: &str| json!({"kind":"CVSS","issuer":"NVD","version":"3.1","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","value":score});
    let header = json!({"schema_version":1,"schema":"rhel-manager/source-revisions/v1","publisher":"NVD","collected_us":now*1_000_000,"count":1});
    let row = json!({"source":"NVD","publisher":"NVD","advisory":"NVD-1","modified_us":1,"withdrawn":false,"raw":"public test advisory","facts":[{"vulnerabilities":["CVE-2099-1"],"products":[],"ranges":[],"metrics":[metric("1"),metric("9.8")]}]});
    let raw = format!("{header}\n{row}\n");
    fs::write(&data, &raw)?;
    let bundle = crypto::BundleManifest {
        snapshot_id: "source-revisions-NVD".into(),
        sequence_number: 1,
        validity,
        blobs: [(crypto::sha256(raw.as_bytes()), raw.len() as u64)].into(),
    }
    .sign(&key, original.clone())?;
    let wire = crypto::encode(&bundle)?;
    let invalid_manifest = dir.join("invalid-manifest");
    fs::write(&invalid_manifest, b"invalid")?;
    let output_db = dir.join("unauthenticated.sqlite");
    let denial = Command::new(env!("CARGO_BIN_EXE_rhel-secdb"))
        .arg("import-revisions")
        .arg("--db")
        .arg(&output_db)
        .arg("--manifest")
        .arg(&invalid_manifest)
        .arg("--revisions")
        .arg(&data)
        .arg("--trust-dir")
        .arg(dir)
        .output()?;
    ensure!(!denial.status.success() && !output_db.exists());
    let mut db = db::open_in_memory()?;
    let trust = LocalPolicy::open(dir)?;
    ensure!(rhel_secdb_builder::import::revisions(&mut db, &data, &wire, &trust)? == 1);
    for table in ["source_metric", "rejected_metric"] {
        let count: i64 =
            db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
        ensure!(count == 1);
    }
    ensure!(rhel_secdb_builder::import::revisions(&mut db, &data, &wire, &trust).is_err());
    fs::write(dir.join("policy.json"), crypto::encode(&sign_policy(2)?)?)?;
    trust.current(now)?;
    drop(trust);
    fs::write(dir.join("policy.json"), crypto::encode(&original)?)?;
    ensure!(LocalPolicy::open(dir)?.current(now).is_err());
    Ok(())
}

#[test]
fn csaf_document_and_alias_withdrawals_are_independent_of_order() -> Result<()> {
    use rhel_secdb_core::evidence;
    let dir = tempfile::tempdir()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let validity = crypto::Validity {
        created_at: now - 1,
        expires_at: now + 600,
    };
    let root = fresh()?;
    let key = fresh()?;
    let policy = crypto::KeyPolicy {
        generation: 1,
        validity,
        active: [(crypto::key_id(&key), crypto::Role::Bundle)].into(),
        revoked: Default::default(),
    }
    .sign(&root)?;
    fs::write(
        dir.path().join("root.pub"),
        serde_json::from_value::<String>(serde_json::to_value(crypto::key_id(&root))?)?,
    )?;
    fs::write(dir.path().join("policy.json"), crypto::encode(&policy)?)?;
    let trust = LocalPolicy::open(dir.path())?;
    let removed = "CVE-2023-1111";
    let kept = "CVE-2024-2222";
    let cpe = "cpe:/o:example:el:fixture";
    let product = json!({"package":"probe","cpe":cpe,"module_stream":"","arch":"noarch","status":"fixed","fixed_nevra":"probe-0:2-1.noarch","action":"vendor_fix","erratum":"fixture"});
    let notice = |advisory: &str, time: u64, ids: &[&str]| {
        let facts = if ids.is_empty() {
            vec![]
        } else {
            vec![json!({"vulnerabilities":ids,"products":[product],"ranges":[],"metrics":[]})]
        };
        json!({"source":"CSAF","publisher":"CSAF","advisory":advisory,"modified_us":time,"withdrawn":ids.is_empty(),"raw":format!("{advisory} revision {time}"),"facts":facts})
    };
    let old = notice("partial", 1, &[removed, kept]);
    let new = notice("partial", 2, &[kept]);
    for rows in [[&old, &new], [&new, &old]] {
        let late = "CVE-2023-3333";
        let rows = [
            rows[0],
            rows[1],
            &notice("retired", 2, &[]),
            &notice("retired", 1, &[late]),
        ];
        let header = json!({"schema_version":1,"schema":"rhel-manager/source-revisions/v1","publisher":"CSAF","collected_us":now*1_000_000,"count":rows.len()});
        let mut raw = format!("{header}\n");
        for row in rows {
            raw.push_str(&format!("{row}\n"));
        }
        let feed = dir.path().join("feed");
        fs::write(&feed, &raw)?;
        let signed = crypto::BundleManifest {
            snapshot_id: "source-revisions-CSAF".into(),
            sequence_number: 1,
            validity,
            blobs: [(crypto::sha256(raw.as_bytes()), raw.len() as u64)].into(),
        }
        .sign(&key, policy.clone())?;
        let mut db = db::open_in_memory()?;
        assert_eq!(
            rhel_secdb_builder::import::revisions(
                &mut db,
                &feed,
                &crypto::encode(&signed)?,
                &trust
            )?,
            4
        );
        for (id, withdrawn, verdict) in [
            (kept, false, "VULNERABLE"),
            (removed, true, "UNKNOWN"),
            (late, true, "UNKNOWN"),
        ] {
            let current = evidence::current(&db, id)?;
            assert!(
                matches!(current.as_slice(), [c] if c.modified_us == 2 && !c.conflicting && c.withdrawn == withdrawn),
                "{id}: {current:?}"
            );
            assert_eq!(
                vendor::assess(&db, "probe-1-1.noarch", id, cpe, "")?
                    .verdict
                    .to_string(),
                verdict,
                "{id}"
            );
        }
    }
    Ok(())
}
