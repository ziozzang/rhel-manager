use super::*;
use base64::Engine;
use flate2::write::GzEncoder;
use flate2::Compression;
use rhel_secdb::load_threat_intel;
use rhel_secdb_core::db::init_schema;
use ring::signature::{UnparsedPublicKey, ED25519};
use rusqlite::Connection;
use std::net::{Shutdown, TcpListener};

const ADMIN: &str = "Authorization: Bearer fixture-admin\r\n";

fn exchange_raw(state: &Arc<AppState>, wire: &[u8]) -> (u16, String, Vec<u8>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let st = Arc::clone(state);
    let worker = thread::spawn(move || handle_client(listener.accept().unwrap().0, st));
    let mut client = TcpStream::connect(addr).unwrap();
    client.write_all(wire).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).unwrap();
    worker.join().unwrap();

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP separator");
    let head = String::from_utf8_lossy(&raw[..sep]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = raw[sep + 4..].to_vec();
    (status, head, body)
}

fn http_req(
    state: &Arc<AppState>,
    method: &str,
    path: &str,
    headers: &str,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut wire = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    exchange_raw(state, &wire)
}

fn put_pool_blob(mirror_root: &Path, data: &[u8]) -> String {
    let sha = sha256_hex(data);
    let bucket = mirror_root.join("pool/sha256").join(&sha[..2]);
    fs::create_dir_all(&bucket).unwrap();
    fs::write(bucket.join(format!("{sha}.rpm")), data).unwrap();
    sha
}

fn write_synthetic_mirror_repo(mirror_root: &Path, repo_id: &str, packages_xml: &str) {
    let repodata = mirror_root.join("repos").join(repo_id).join("repodata");
    fs::create_dir_all(&repodata).unwrap();
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n\
         {packages_xml}\n</metadata>\n"
    );
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(xml.as_bytes()).unwrap();
    let gz_bytes = gz.finish().unwrap();
    let gz_sha = sha256_hex(&gz_bytes);
    let primary_name = format!("{gz_sha}-primary.xml.gz");
    fs::write(repodata.join(&primary_name), &gz_bytes).unwrap();
    let repomd = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <repomd xmlns=\"http://linux.duke.edu/metadata/repo\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n\
           <revision>1</revision>\n\
           <data type=\"primary\">\n\
             <checksum type=\"sha256\">{gz_sha}</checksum>\n\
             <location href=\"repodata/{primary_name}\"/>\n\
           </data>\n\
         </repomd>\n"
    );
    fs::write(repodata.join("repomd.xml"), repomd).unwrap();
}

fn write_published_state(mirror_root: &Path, repo_id: &str, revision: &str) {
    let state_dir = mirror_root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        state_dir.join(format!("{repo_id}.published.json")),
        serde_json::json!({
            "upstream_repomd_sha256": revision,
            "selection": "all",
            "arches": ["x86_64", "noarch"]
        })
        .to_string(),
    )
    .unwrap();
}

/// Builds a real RPM header blob (with file lists) matching `rhel-rpmdb` format.
fn build_rpm_header_with_files(
    name: &str,
    version: &str,
    release: &str,
    arch: &str,
    dir: &str,
    basename: &str,
) -> Vec<u8> {
    let name_z = format!("{name}\0");
    let ver_z = format!("{version}\0");
    let rel_z = format!("{release}\0");
    let arch_z = format!("{arch}\0");
    let dir_z = format!("{dir}\0");
    let base_z = format!("{basename}\0");

    let fields: &[(u32, u32, u32, &[u8])] = &[
        (1000, 6, 1, name_z.as_bytes()),
        (1001, 6, 1, ver_z.as_bytes()),
        (1002, 6, 1, rel_z.as_bytes()),
        (1022, 6, 1, arch_z.as_bytes()),
        (1116, 4, 1, &[0u8; 4]),
        (1117, 8, 1, base_z.as_bytes()),
        (1118, 8, 1, dir_z.as_bytes()),
        (1029, 1, 1, &[0u8]),
    ];

    let mut index = Vec::new();
    let mut store = Vec::new();
    for &(tag, kind, count, bytes) in fields {
        if kind == 4 {
            store.resize(store.len().next_multiple_of(4), 0);
        }
        for n in [tag, kind, store.len() as u32, count] {
            index.extend_from_slice(&n.to_be_bytes());
        }
        store.extend_from_slice(bytes);
    }

    let mut blob = Vec::new();
    blob.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    blob.extend_from_slice(&(store.len() as u32).to_be_bytes());
    blob.extend_from_slice(&index);
    blob.extend_from_slice(&store);
    blob
}

fn build_gzipped_rpmdb_with_curl_lib(tmp_dir: &Path) -> (Vec<u8>, String) {
    let db_path = tmp_dir.join("synthetic-rpmdb.sqlite");
    let _ = fs::remove_file(&db_path);
    let conn = Connection::open(&db_path).unwrap();
    conn.execute(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)",
        [],
    )
    .unwrap();
    let blob = build_rpm_header_with_files(
        "curl-minimal",
        "7.76.1",
        "23.el9_2.4",
        "x86_64",
        "/usr/lib64/",
        "libcurl.so.4",
    );
    conn.execute("INSERT INTO Packages (hnum, blob) VALUES (1, ?1)", [blob])
        .unwrap();
    drop(conn);

    let raw = fs::read(&db_path).unwrap();
    let raw_sha = sha256_hex(&raw);
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&raw).unwrap();
    (gz.finish().unwrap(), raw_sha)
}

fn setup_planner_state(dir: &Path) -> Arc<AppState> {
    let mut state = make_test_state(dir);
    state.maintenance = Credentials::new("fixture-reload", "fixture-admin", "release-manager");
    if state.admins.find_active_admin("release-manager").is_none() {
        state
            .admins
            .create_admin("release-manager", "", "", "super_admin")
            .unwrap();
    }
    state.scans.write().unwrap().clear();

    let db_path = dir.join("planner-vuln.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        init_schema(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO cves (cve_id, cvss_v3_score, severity) VALUES
                ('CVE-2024-2398', 8.6, 'Important'),
                ('CVE-2024-5555', 7.8, 'Important');
             INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id) VALUES
                ('CVE-2024-2398', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'curl-minimal', '', 'fixed', 'curl-minimal-0:7.76.1-29.el9_4.1', 'RHSA-2024:5529'),
                ('CVE-2024-5555', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'kernel-core', '', 'fixed', 'kernel-core-0:5.14.0-427.13.1.el9_4', 'RHSA-2024:3001');",
        )
        .unwrap();
    }
    let mut matcher = Matcher::load_from_file(&db_path).unwrap();
    matcher.set_threat_intel(load_threat_intel(None, None));
    *state.matcher.write().unwrap() = matcher;
    *state.secdb_sha256.write().unwrap() = "planner-secdb-sha".to_string();

    let mirror = dir.join("mirror");
    let curl_data = b"fake-curl-minimal-fixed-rpm";
    let curl_sha = put_pool_blob(&mirror, curl_data);
    let kern_data = b"fake-kernel-core-fixed-rpm";
    let kern_sha = put_pool_blob(&mirror, kern_data);
    let old_kmod_sha = put_pool_blob(&mirror, b"old-kmod-284");

    write_synthetic_mirror_repo(
        &mirror,
        "rhel-9.4-eus-baseos-x86_64",
        &format!(
            "<package type=\"rpm\">\
               <name>curl-minimal</name><arch>x86_64</arch>\
               <version epoch=\"0\" ver=\"7.76.1\" rel=\"29.el9_4.3\"/>\
               <checksum type=\"sha256\">{curl_sha}</checksum>\
               <size package=\"{}\"/>\
               <location href=\"Packages/curl-minimal-7.76.1-29.el9_4.3.x86_64.rpm\"/>\
             </package>\
             <package type=\"rpm\">\
               <name>kernel-core</name><arch>x86_64</arch>\
               <version epoch=\"0\" ver=\"5.14.0\" rel=\"427.13.1.el9_4\"/>\
               <checksum type=\"sha256\">{kern_sha}</checksum>\
               <size package=\"{}\"/>\
               <location href=\"Packages/kernel-core-5.14.0-427.13.1.el9_4.x86_64.rpm\"/>\
             </package>",
            curl_data.len(),
            kern_data.len()
        ),
    );
    // Include an older-kernel kmod in cuda-rhel9-x86_64 (should NOT falsely match 5.14.0-427.13.1!)
    write_synthetic_mirror_repo(
        &mirror,
        "cuda-rhel9-x86_64",
        &format!(
            "<package type=\"rpm\">\
               <name>kmod-nvidia-550.54.15-5.14.0-284.11.1</name><arch>x86_64</arch>\
               <version epoch=\"0\" ver=\"550.54.15\" rel=\"1.el9\"/>\
               <checksum type=\"sha256\">{old_kmod_sha}</checksum>\
               <size package=\"12\"/>\
               <location href=\"Packages/kmod-nvidia-550.54.15-5.14.0-284.11.1.x86_64.rpm\"/>\
             </package>"
        ),
    );
    write_published_state(&mirror, "rhel-9.4-eus-baseos-x86_64", "rev-1");
    write_published_state(&mirror, "cuda-rhel9-x86_64", "rev-cuda-1");

    Arc::new(state)
}

fn enroll_agent(state: &Arc<AppState>, hostname: &str) -> (String, String) {
    let (tok, _) = state
        .auth
        .create_enrollment_token_ext("planner-test", 3600, 10, "release-manager", "qa", vec![])
        .unwrap();
    let req = serde_json::json!({
        "enrollment_token": tok,
        "hostname": hostname,
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "root_capable": true,
    });
    let (code, _, body) = http_req(
        state,
        "POST",
        "/api/v1/agents/enroll",
        "",
        req.to_string().as_bytes(),
    );
    assert_eq!(code, 201);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (
        v["agent"]["agent_id"].as_str().unwrap().to_string(),
        v["agent_token"].as_str().unwrap().to_string(),
    )
}

#[test]
fn low_risk_auto_dispatch_respects_policy_and_lean4_stale_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let state = setup_planner_state(tmp.path());

    // Auth boundaries on planner routes
    assert_eq!(
        http_req(&state, "GET", "/api/v1/planner/policies", "", b"").0,
        401
    );
    assert_eq!(
        http_req(&state, "GET", "/api/v1/planner/proposals", "", b"").0,
        401
    );
    assert_eq!(
        http_req(&state, "POST", "/api/v1/planner/evaluate", "", b"{}").0,
        401
    );

    let (fresh_id, fresh_tok) = enroll_agent(&state, "fresh-low-node");
    let (stale_id, stale_tok) = enroll_agent(&state, "stale-low-node");

    let now = unix_now();
    // 1. Fresh low-risk host (curl-minimal, no mapped_libs/services)
    let snap_fresh = serde_json::json!({
        "snapshot_id": "snap-fresh-1",
        "hostname": "fresh-low-node",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "kernel": "5.14.0-284.11.1.el9_2.x86_64",
        "scanned_at": now,
        "packages": [
            {"name": "curl-minimal", "epoch": "0", "version": "7.76.1", "release": "23.el9_2.4", "arch": "x86_64"}
        ]
    });
    assert_eq!(
        http_req(
            &state,
            "POST",
            &format!("/api/v1/agents/{fresh_id}/snapshot"),
            &format!("Authorization: Bearer {fresh_tok}\r\n"),
            snap_fresh.to_string().as_bytes(),
        )
        .0,
        201
    );

    // 2. Stale low-risk host (same low-risk package, scanned 48h ago > 24h max_scan_freshness_secs)
    let snap_stale = serde_json::json!({
        "snapshot_id": "snap-stale-1",
        "hostname": "stale-low-node",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "kernel": "5.14.0-284.11.1.el9_2.x86_64",
        "scanned_at": now.saturating_sub(172_800),
        "packages": [
            {"name": "curl-minimal", "epoch": "0", "version": "7.76.1", "release": "23.el9_2.4", "arch": "x86_64"}
        ]
    });
    assert_eq!(
        http_req(
            &state,
            "POST",
            &format!("/api/v1/agents/{stale_id}/snapshot"),
            &format!("Authorization: Bearer {stale_tok}\r\n"),
            snap_stale.to_string().as_bytes(),
        )
        .0,
        201
    );

    // Global default has auto_patch_enabled = false -> fresh host becomes auto_eligible (NOT dispatched!)
    let (code, _, body) = http_req(&state, "POST", "/api/v1/planner/evaluate", ADMIN, b"{}");
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let ev1: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ev1["proposals_created"], 2);
    assert_eq!(ev1["auto_dispatched_count"], 0);
    assert_eq!(ev1["auto_eligible_count"], 1);
    assert_eq!(ev1["pending_approval_count"], 1);
    assert!(state.node_ops.list_jobs(None).unwrap().is_empty());

    // Enable auto_patch_enabled = true globally
    let (code, _, pol_body) = http_req(
        &state,
        "PUT",
        "/api/v1/planner/policies/global",
        ADMIN,
        br#"{"auto_patch_enabled": true, "max_scan_freshness_secs": 86400}"#,
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&pol_body));
    let pol_v: serde_json::Value = serde_json::from_slice(&pol_body).unwrap();
    assert_eq!(pol_v["auto_patch_enabled"], true);

    // Re-evaluate:
    // - Fresh low-risk host auto-dispatches (`auto_dispatched`, signed njob-*)
    // - Stale scan host MUST remain `high_approval_required` (`pending_approval`, `stale_scan`, NO njob!)
    let (code, _, body2) = http_req(&state, "POST", "/api/v1/planner/evaluate", ADMIN, b"{}");
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body2));
    let ev2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!(ev2["auto_dispatched_count"], 1);
    assert_eq!(ev2["pending_approval_count"], 1);

    let props = ev2["proposals"].as_array().unwrap();
    let fresh_prop = props.iter().find(|p| p["agent_id"] == fresh_id).unwrap();
    assert_eq!(fresh_prop["risk_tier"], "low_auto");
    assert_eq!(fresh_prop["status"], "auto_dispatched");
    let job_id = fresh_prop["dispatched_job_id"].as_str().unwrap();
    assert!(job_id.starts_with("njob-"));

    let stale_prop = props.iter().find(|p| p["agent_id"] == stale_id).unwrap();
    assert_eq!(stale_prop["risk_tier"], "high_approval_required");
    assert_eq!(stale_prop["status"], "pending_approval");
    assert_eq!(stale_prop["dispatched_job_id"], "");
    assert!(stale_prop["risk_reasons"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("stale_scan")));
    assert!(state
        .node_ops
        .list_jobs(Some(&stale_id))
        .unwrap()
        .is_empty());

    // Verify audit chain intact
    let (valid, _) = state.audit.verify_chain();
    assert!(valid);
}

#[test]
fn gpu_kernel_incompatible_blocked_and_mirror_watcher_reevaluates() {
    let tmp = tempfile::tempdir().unwrap();
    let state = setup_planner_state(tmp.path());
    let mirror = tmp.path().join("mirror");

    // Enable auto_patch_enabled globally to verify GPU + kernel is STILL blocked from auto-dispatch
    assert_eq!(
        http_req(
            &state,
            "PUT",
            "/api/v1/planner/policies/global",
            ADMIN,
            br#"{"auto_patch_enabled": true}"#,
        )
        .0,
        200
    );

    let (gpu_id, gpu_tok) = enroll_agent(&state, "gpu-node-01");
    let snap_gpu = serde_json::json!({
        "snapshot_id": "snap-gpu-1",
        "hostname": "gpu-node-01",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "kernel": "5.14.0-284.11.1.el9_2.x86_64",
        "scanned_at": unix_now(),
        "packages": [
            {"name": "kernel-core", "epoch": "0", "version": "5.14.0", "release": "284.11.1.el9_2", "arch": "x86_64"},
            {"name": "nvidia-driver", "epoch": "0", "version": "550.54.15", "release": "1.el9", "arch": "x86_64"},
            {"name": "kmod-nvidia-550.54.15-5.14.0-284.11.1", "epoch": "0", "version": "550.54.15", "release": "1.el9", "arch": "x86_64"}
        ]
    });
    assert_eq!(
        http_req(
            &state,
            "POST",
            &format!("/api/v1/agents/{gpu_id}/snapshot"),
            &format!("Authorization: Bearer {gpu_tok}\r\n"),
            snap_gpu.to_string().as_bytes(),
        )
        .0,
        201
    );

    let mut last_sig = crate::patch_planner::compute_mirror_signature(&mirror);
    assert!(!last_sig.is_empty());

    // Evaluate -> missing compatible kmod-nvidia for 5.14.0-427.13.1 -> incompatible_blocked + high_approval_required
    let (code, _, body) = http_req(&state, "POST", "/api/v1/planner/evaluate", ADMIN, b"{}");
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let ev: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ev["auto_dispatched_count"], 0);
    let prop1 = &ev["proposals"][0];
    let prop1_id = prop1["proposal_id"].as_str().unwrap().to_string();
    assert_eq!(prop1["gpu_compat_status"], "incompatible_blocked");
    assert_eq!(prop1["risk_tier"], "high_approval_required");
    assert_eq!(prop1["status"], "pending_approval");
    assert_eq!(prop1["reboot_required"], true);
    let reasons = prop1["risk_reasons"].as_array().unwrap();
    assert!(reasons.contains(&serde_json::json!("gpu_driver_check")));
    assert!(reasons.contains(&serde_json::json!("kernel_change")));
    assert!(reasons.contains(&serde_json::json!("reboot_required")));

    // Now NAS mirror publishes compatible kmod-nvidia-open-dkms + kernel-devel for 5.14.0-427.13.1.el9_4!
    let dkms_sha = put_pool_blob(&mirror, b"dkms-pkg");
    let devel_sha = put_pool_blob(&mirror, b"kernel-devel-pkg");
    write_synthetic_mirror_repo(
        &mirror,
        "cuda-rhel9-x86_64",
        &format!(
            "<package type=\"rpm\">\
               <name>kmod-nvidia-open-dkms</name><arch>x86_64</arch>\
               <version epoch=\"3\" ver=\"555.42.06\" rel=\"1\"/>\
               <checksum type=\"sha256\">{dkms_sha}</checksum>\
               <size package=\"8\"/>\
               <location href=\"Packages/kmod-nvidia-open-dkms-555.42.06-1.x86_64.rpm\"/>\
             </package>\
             <package type=\"rpm\">\
               <name>kernel-devel</name><arch>x86_64</arch>\
               <version epoch=\"0\" ver=\"5.14.0\" rel=\"427.13.1.el9_4\"/>\
               <checksum type=\"sha256\">{devel_sha}</checksum>\
               <size package=\"16\"/>\
               <location href=\"Packages/kernel-devel-5.14.0-427.13.1.el9_4.x86_64.rpm\"/>\
             </package>"
        ),
    );
    write_published_state(&mirror, "cuda-rhel9-x86_64", "rev-cuda-2-dkms");

    // Mirror watcher detects change and automatically re-evaluates!
    let watcher_summary = crate::patch_planner::mirror_watcher_step(&state, &mut last_sig)
        .expect("mirror change detected");
    assert_eq!(watcher_summary.proposals_created, 1);
    assert_eq!(watcher_summary.superseded_count, 1);
    assert_eq!(watcher_summary.auto_dispatched_count, 0);

    let prop1_after = state.patch_policy.get_proposal(&prop1_id).unwrap().unwrap();
    assert_eq!(prop1_after.status, "superseded");

    let prop2 = &watcher_summary.proposals[0];
    assert_eq!(prop2.gpu_compat_status, "compatible");
    // Still requires explicit operator approval (Lean 4 invariant: kernel_change + reboot_required)!
    assert_eq!(prop2.risk_tier, "high_approval_required");
    assert_eq!(prop2.status, "pending_approval");
}

#[test]
fn rpmdb_mapped_libs_intersection_flags_running_service_and_explicit_approve_dispatches_signed_job()
{
    let tmp = tempfile::tempdir().unwrap();
    let state = setup_planner_state(tmp.path());

    // Enable auto_patch_enabled globally to verify mapped_libs restart STILL blocks auto-dispatch
    assert_eq!(
        http_req(
            &state,
            "PUT",
            "/api/v1/planner/policies/global",
            ADMIN,
            br#"{"auto_patch_enabled": true}"#,
        )
        .0,
        200
    );

    let (agent_id, agent_tok) = enroll_agent(&state, "api-gw-01");
    let (gz_rpmdb, raw_sha) = build_gzipped_rpmdb_with_curl_lib(tmp.path());
    let b64_rpmdb = base64::engine::general_purpose::STANDARD.encode(&gz_rpmdb);

    let snap = serde_json::json!({
        "snapshot_id": "snap-rpmdb-1",
        "hostname": "api-gw-01",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "kernel": "5.14.0-284.11.1.el9_2.x86_64",
        "scanned_at": unix_now(),
        "raw_rpmdb": {
            "compression": "gzip",
            "sha256": raw_sha,
            "data_b64": b64_rpmdb
        },
        "proc": {
            "processes": [
                {
                    "pid": 2048,
                    "comm": "api-gw",
                    "unit": "api-gateway.service",
                    "mapped_libs": ["/usr/lib64/libcurl.so.4"]
                }
            ],
            "mapped_libs": ["/usr/lib64/libcurl.so.4"]
        }
    });
    let (code, _, snap_resp) = http_req(
        &state,
        "POST",
        &format!("/api/v1/agents/{agent_id}/snapshot"),
        &format!("Authorization: Bearer {agent_tok}\r\n"),
        snap.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&snap_resp));

    // Evaluate -> exact rpmdb file /usr/lib64/libcurl.so.4 ∩ mapped_libs flags api-gateway.service!
    let (code, _, body) = http_req(&state, "POST", "/api/v1/planner/evaluate", ADMIN, b"{}");
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let ev: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ev["auto_dispatched_count"], 0);
    assert_eq!(ev["pending_approval_count"], 1);

    let prop = &ev["proposals"][0];
    let prop_id = prop["proposal_id"].as_str().unwrap().to_string();
    assert_eq!(prop["risk_tier"], "high_approval_required");
    assert_eq!(prop["status"], "pending_approval");
    assert_eq!(
        prop["affected_services"],
        serde_json::json!(["api-gateway.service"])
    );
    assert!(prop["risk_reasons"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("service_restart_required")));
    assert!(state
        .node_ops
        .list_jobs(Some(&agent_id))
        .unwrap()
        .is_empty());

    // Filter GET /api/v1/planner/proposals?status=pending_approval&risk_tier=high_approval_required
    let (code, _, list_body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/planner/proposals?status=pending_approval&risk_tier=high_approval_required&agent_id={agent_id}"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200);
    let list_v: serde_json::Value = serde_json::from_slice(&list_body).unwrap();
    assert_eq!(list_v["count"], 1);
    assert_eq!(list_v["proposals"][0]["proposal_id"], prop_id);

    // Explicit POST /api/v1/planner/proposals/:id/approve dispatches a signed njob-*!
    let (code, _, app_body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/planner/proposals/{prop_id}/approve"),
        ADMIN,
        br#"{"reason":"maintenance window approved"}"#,
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&app_body));
    let app_v: serde_json::Value = serde_json::from_slice(&app_body).unwrap();
    assert_eq!(app_v["ok"], true);
    assert_eq!(app_v["proposal"]["status"], "approved");
    let job_id = app_v["job_id"].as_str().unwrap().to_string();
    assert!(job_id.starts_with("njob-"));
    assert_eq!(app_v["proposal"]["dispatched_job_id"], job_id);

    // Verify signed Ed25519 envelope delivered to agent on /next
    let (code, _, next_body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agent_id}/next"),
        &format!("Authorization: Bearer {agent_tok}\r\n"),
        b"",
    );
    assert_eq!(code, 200);
    let next_v: serde_json::Value = serde_json::from_slice(&next_body).unwrap();
    assert_eq!(next_v["job"]["job_id"], job_id);
    let env_v = &next_v["job"]["signed_envelope"];
    let plan_json = env_v["plan_json"].as_str().unwrap();
    let pk_bytes = hex::decode(state.node_ops_signer.pubkey_hex()).unwrap();
    let sig_bytes = hex::decode(env_v["signature_hex"].as_str().unwrap()).unwrap();
    assert!(UnparsedPublicKey::new(&ED25519, &pk_bytes)
        .verify(plan_json.as_bytes(), &sig_bytes)
        .is_ok());

    // Re-approving an already approved proposal must fail with 409 Conflict.
    assert_eq!(
        http_req(
            &state,
            "POST",
            &format!("/api/v1/planner/proposals/{prop_id}/approve"),
            ADMIN,
            b"{}",
        )
        .0,
        409
    );

    // Verify audit chain intact via /api/v1/health
    let (code, _, health_body) = http_req(&state, "GET", "/api/v1/health", "", b"");
    assert_eq!(code, 200);
    let health_v: serde_json::Value = serde_json::from_slice(&health_body).unwrap();
    assert_eq!(health_v["audit_chain_valid"], true);
}

#[test]
fn reject_proposal_transitions_status_and_records_audit() {
    let tmp = tempfile::tempdir().unwrap();
    let state = setup_planner_state(tmp.path());
    let (agent_id, agent_tok) = enroll_agent(&state, "reject-node");

    let snap = serde_json::json!({
        "snapshot_id": "snap-rej-1",
        "hostname": "reject-node",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "kernel": "5.14.0-284.11.1.el9_2.x86_64",
        "scanned_at": unix_now(),
        "packages": [
            {"name": "curl-minimal", "epoch": "0", "version": "7.76.1", "release": "23.el9_2.4", "arch": "x86_64"}
        ]
    });
    assert_eq!(
        http_req(
            &state,
            "POST",
            &format!("/api/v1/agents/{agent_id}/snapshot"),
            &format!("Authorization: Bearer {agent_tok}\r\n"),
            snap.to_string().as_bytes(),
        )
        .0,
        201
    );

    let (code, _, body) = http_req(&state, "POST", "/api/v1/planner/evaluate", ADMIN, b"{}");
    assert_eq!(code, 200);
    let ev: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let prop_id = ev["proposals"][0]["proposal_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (code, _, rej_body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/planner/proposals/{prop_id}/reject"),
        ADMIN,
        br#"{"reason":"defer until next sprint"}"#,
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&rej_body));
    let rej_v: serde_json::Value = serde_json::from_slice(&rej_body).unwrap();
    assert_eq!(rej_v["proposal"]["status"], "rejected");
    assert_eq!(
        rej_v["proposal"]["rejection_reason"],
        "defer until next sprint"
    );

    let (valid, _) = state.audit.verify_chain();
    assert!(valid);
}
