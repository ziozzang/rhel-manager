use super::*;
use flate2::write::GzEncoder;
use flate2::Compression;
use rhel_secdb::load_threat_intel;
use rhel_secdb_core::db::init_schema;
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

fn build_sqlite_secdb_state(dir: &Path) -> Arc<AppState> {
    let mut state = make_test_state(dir);
    state.maintenance = Credentials::new("fixture-reload", "fixture-admin", "release-manager");
    if state.admins.find_active_admin("release-manager").is_none() {
        state
            .admins
            .create_admin("release-manager", "", "", "super_admin")
            .unwrap();
    }
    state.scans.write().unwrap().clear();

    let db_path = dir.join("vuln-test.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        init_schema(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO cves (cve_id, cvss_v3_score, severity) VALUES
                ('CVE-2024-2398', 8.6, 'Important'),
                ('CVE-2024-9001', 5.3, 'Moderate');
             INSERT INTO vuln_status (cve_id, cpe, pkg_name, module_stream, status, fixed_nevra, rhsa_id) VALUES
                ('CVE-2024-2398', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'curl-minimal', '', 'fixed', 'curl-minimal-0:7.76.1-29.el9_4.1', 'RHSA-2024:5529'),
                ('CVE-2024-9001', 'cpe:/o:redhat:enterprise_linux:9::baseos', 'zlib', '', 'known_affected', '', '');",
        )
        .unwrap();
    }

    let kev_path = dir.join("kev.json");
    fs::write(
        &kev_path,
        r#"{"vulnerabilities":[{"cveID":"CVE-2024-2398","dateAdded":"2026-02-01","shortDescription":"Test KEV"}]}"#,
    )
    .unwrap();
    let epss_path = dir.join("epss.csv.gz");
    {
        let f = fs::File::create(&epss_path).unwrap();
        let mut enc = GzEncoder::new(f, Compression::fast());
        enc.write_all(
            b"#model_version:v2026\ncve,epss,percentile\nCVE-2024-2398,0.42100,0.95\nCVE-2024-9001,0.03100,0.50\n",
        )
        .unwrap();
        enc.finish().unwrap();
    }

    let mut matcher = Matcher::load_from_file(&db_path).unwrap();
    matcher.set_threat_intel(load_threat_intel(Some(&kev_path), Some(&epss_path)));
    *state.matcher.write().unwrap() = matcher;
    *state.secdb_sha256.write().unwrap() = "test-secdb-sha".to_string();

    // Create mirror repo containing fixed curl-minimal RPM blob.
    let mirror = dir.join("mirror");
    let rpm_sha = put_pool_blob(&mirror, b"fake-curl-minimal-rpm");
    write_synthetic_mirror_repo(
        &mirror,
        "rhel-9.4-eus-baseos-x86_64",
        &format!(
            "<package type=\"rpm\">\
               <name>curl-minimal</name><arch>x86_64</arch>\
               <version epoch=\"0\" ver=\"7.76.1\" rel=\"29.el9_4.3\"/>\
               <checksum type=\"sha256\">{rpm_sha}</checksum>\
               <size package=\"21\"/>\
               <location href=\"Packages/curl-minimal-7.76.1-29.el9_4.3.x86_64.rpm\"/>\
             </package>"
        ),
    );
    Arc::new(state)
}

#[test]
fn fleet_cve_review_exceptions_auto_expiry_and_closed_loop_remediate() {
    let tmp = tempfile::tempdir().unwrap();
    let state = build_sqlite_secdb_state(tmp.path());

    // 1. Auth boundary
    let (code, _, _) = http_req(&state, "GET", "/api/v1/vulns/fleet", "", b"");
    assert_eq!(code, 401);

    // 2. Enroll agent & upload initial vulnerable snapshot
    let (tok, _) = state
        .auth
        .create_enrollment_token_ext("vuln-e2e", 3600, 5, "release-manager", "qa", vec![])
        .unwrap();
    let enroll_req = serde_json::json!({
        "enrollment_token": tok,
        "hostname": "fleet-node-01",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "root_capable": true,
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/agents/enroll",
        "",
        enroll_req.to_string().as_bytes(),
    );
    assert_eq!(code, 201);
    let enroll_v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let agent_id = enroll_v["agent"]["agent_id"].as_str().unwrap().to_string();
    let agent_tok = enroll_v["agent_token"].as_str().unwrap().to_string();
    let agent_auth = format!("Authorization: Bearer {agent_tok}\r\n");

    let snap1 = serde_json::json!({
        "snapshot_id": "snap-0001",
        "hostname": "fleet-node-01",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "kernel": "5.14.0-284.11.1.el9_2.x86_64",
        "packages": [
            {"name": "curl-minimal", "epoch": "0", "version": "7.76.1", "release": "23.el9_2.4", "arch": "x86_64", "provides": ["libcurl.so.4()(64bit)"]},
            {"name": "zlib", "epoch": "0", "version": "1.2.11", "release": "39.el9", "arch": "x86_64"}
        ],
        "proc": {
            "processes": [{"pid": 100, "comm": "curl", "mapped_libs": ["/usr/lib64/libcurl.so.4"]}],
            "mapped_libs": ["/usr/lib64/libcurl.so.4"]
        }
    });
    let (code, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/agents/{agent_id}/snapshot"),
        &agent_auth,
        snap1.to_string().as_bytes(),
    );
    assert_eq!(code, 201);

    // 3. Query GET /api/v1/vulns/fleet & test filters + threat intel + runtime exposure
    let (code, _, body) = http_req(&state, "GET", "/api/v1/vulns/fleet", ADMIN, b"");
    assert_eq!(code, 200);
    let fleet: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(fleet["total_cves"], 2);
    assert_eq!(fleet["active_cves"], 2);
    assert_eq!(fleet["excepted_cves"], 0);
    assert_eq!(fleet["kev_cves"], 1);
    assert_eq!(fleet["track_a_cves"], 1);
    assert_eq!(fleet["track_b_cves"], 1);
    assert_eq!(fleet["intel_kev_count"], 1);
    assert_eq!(fleet["intel_epss_count"], 2);
    let items = fleet["items"].as_array().unwrap();
    assert_eq!(items[0]["cve_id"], "CVE-2024-2398");
    assert_eq!(items[0]["has_kev"], true);
    assert_eq!(items[0]["track"], "A");
    assert_eq!(items[0]["in_memory_loaded"], true);
    assert!(items[0]["max_epss"].as_f64().unwrap() > 0.4);
    assert_eq!(items[1]["cve_id"], "CVE-2024-9001");
    assert_eq!(items[1]["track"], "B");

    // Verify incremental cache works even after clearing in-memory cache (reads SQLite web_agent_vuln_cache)
    state.fleet_summary_cache.write().unwrap().clear();
    let (code, _, body_cached) =
        http_req(&state, "GET", "/api/v1/vulns/fleet?kev_only=1", ADMIN, b"");
    assert_eq!(code, 200);
    let kev_only: serde_json::Value = serde_json::from_slice(&body_cached).unwrap();
    assert_eq!(kev_only["items"].as_array().unwrap().len(), 1);
    assert_eq!(kev_only["items"][0]["cve_id"], "CVE-2024-2398");

    // 4. Exception validation & suppression + revoke re-exposure
    let (bad_code, _, _) = http_req(
        &state,
        "POST",
        "/api/v1/vulns/exceptions",
        ADMIN,
        br#"{"cve_id":"CVE-2024-9001","decision":"accept_risk","reason":"   ","ttl_secs":3600}"#,
    );
    assert_eq!(bad_code, 400);

    let (bad_exp_code, _, _) = http_req(
        &state,
        "POST",
        "/api/v1/vulns/exceptions",
        ADMIN,
        br#"{"cve_id":"CVE-2024-9001","decision":"accept_risk","reason":"expired","expires_at":100}"#,
    );
    assert_eq!(bad_exp_code, 400);

    let (code, _, exc_body) = http_req(
        &state,
        "POST",
        "/api/v1/vulns/exceptions",
        ADMIN,
        br#"{"cve_id":"CVE-2024-9001","decision":"accept_risk","reason":"compensating control","ttl_secs":3600}"#,
    );
    assert_eq!(code, 201);
    let exc_val: serde_json::Value = serde_json::from_slice(&exc_body).unwrap();
    let exc_id = exc_val["exception_id"].as_str().unwrap().to_string();

    let (code, _, body) = http_req(&state, "GET", "/api/v1/vulns/fleet", ADMIN, b"");
    assert_eq!(code, 200);
    let fleet_after_exc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(fleet_after_exc["active_cves"], 1);
    assert_eq!(fleet_after_exc["excepted_cves"], 1);
    assert_eq!(fleet_after_exc["items"].as_array().unwrap().len(), 1);

    let (code, _, body) = http_req(
        &state,
        "GET",
        "/api/v1/vulns/fleet?include_excepted=1",
        ADMIN,
        b"",
    );
    assert_eq!(code, 200);
    let fleet_incl: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(fleet_incl["items"].as_array().unwrap().len(), 2);

    // Revoke exception -> immediately re-exposed!
    let (code, _, _) = http_req(
        &state,
        "DELETE",
        &format!("/api/v1/vulns/exceptions/{exc_id}"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200);
    let (code, _, body) = http_req(&state, "GET", "/api/v1/vulns/fleet", ADMIN, b"");
    assert_eq!(code, 200);
    let fleet_reexposed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(fleet_reexposed["active_cves"], 2);
    assert_eq!(fleet_reexposed["excepted_cves"], 0);

    // Expired exception (`expires_at <= now`) MUST NOT suppress active findings over HTTP!
    let past_now = unix_now().saturating_sub(120);
    let expired_exc = state
        .vuln_review
        .create_exception_at(
            &state.audit,
            rhel_control::vuln_review::CreateVulnExceptionRequest {
                cve_id: "CVE-2024-9001".to_string(),
                advisory_id: String::new(),
                agent_id: String::new(),
                package_name: String::new(),
                decision: "deferred".to_string(),
                reason: "already expired window".to_string(),
                approver: "admin:test".to_string(),
                expires_at: Some(past_now + 10),
                ttl_secs: None,
            },
            past_now,
        )
        .unwrap();
    assert!(!expired_exc.is_active(unix_now()));
    let (code, _, body) = http_req(&state, "GET", "/api/v1/vulns/fleet", ADMIN, b"");
    assert_eq!(code, 200);
    let fleet_after_expiry: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(fleet_after_expiry["active_cves"], 2);
    assert_eq!(fleet_after_expiry["excepted_cves"], 0);

    // 5. Closed-loop POST /api/v1/vulns/remediate (without explicit repos -> auto-selects rhel-9.4-eus-baseos-x86_64!)
    let rem_req = serde_json::json!({
        "agent_id": agent_id,
        "cve_id": "CVE-2024-2398",
    });
    let (code, _, rem_body) = http_req(
        &state,
        "POST",
        "/api/v1/vulns/remediate",
        ADMIN,
        rem_req.to_string().as_bytes(),
    );
    assert_eq!(
        code,
        201,
        "remediate failed: {}",
        String::from_utf8_lossy(&rem_body)
    );
    let rem_val: serde_json::Value = serde_json::from_slice(&rem_body).unwrap();
    let job_id = rem_val["job_id"].as_str().unwrap().to_string();
    assert_eq!(rem_val["packages"], serde_json::json!(["curl-minimal"]));
    assert_eq!(
        rem_val["repos"],
        serde_json::json!(["rhel-9.4-eus-baseos-x86_64"])
    );

    // Agent claims & completes job, then uploads post-patch snapshot
    let (code, _, next_body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agent_id}/next"),
        &agent_auth,
        b"",
    );
    assert_eq!(code, 200);
    let next_v: serde_json::Value = serde_json::from_slice(&next_body).unwrap();
    assert_eq!(next_v["job"]["job_id"], job_id);

    let (code, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs/{job_id}/status"),
        &agent_auth,
        br#"{"status":"completed","tx_id":"tx-1","bytes_streamed":21}"#,
    );
    assert_eq!(code, 200);

    let snap2 = serde_json::json!({
        "snapshot_id": "snap-0002",
        "hostname": "fleet-node-01",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "kernel": "5.14.0-284.11.1.el9_2.x86_64",
        "packages": [
            {"name": "curl-minimal", "epoch": "0", "version": "7.76.1", "release": "29.el9_4.3", "arch": "x86_64"},
            {"name": "zlib", "epoch": "0", "version": "1.2.11", "release": "39.el9", "arch": "x86_64"}
        ]
    });
    let (code, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/agents/{agent_id}/snapshot"),
        &agent_auth,
        snap2.to_string().as_bytes(),
    );
    assert_eq!(code, 201);

    // CVE-2024-2398 must now be GONE from fleet active findings!
    let (code, _, body) = http_req(&state, "GET", "/api/v1/vulns/fleet", ADMIN, b"");
    assert_eq!(code, 200);
    let fleet_converged: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(fleet_converged["active_cves"], 1);
    assert_eq!(fleet_converged["kev_cves"], 0);
    assert_eq!(fleet_converged["track_a_cves"], 0);
    assert_eq!(fleet_converged["items"][0]["cve_id"], "CVE-2024-9001");

    // 6. Audit chain intact!
    let (code, _, health_body) = http_req(&state, "GET", "/api/v1/health", "", b"");
    assert_eq!(code, 200);
    let health: serde_json::Value = serde_json::from_slice(&health_body).unwrap();
    assert_eq!(health["audit_chain_valid"], true);
}
