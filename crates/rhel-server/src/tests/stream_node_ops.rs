use super::*;
use base64::Engine;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use ring::signature::{UnparsedPublicKey, ED25519};
use std::io::Cursor;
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

fn configured_with_mirror(dir: &Path) -> AppState {
    let mut state = make_test_state(dir);
    state.maintenance = Credentials::new("fixture-reload", "fixture-admin", "release-manager");
    if state.admins.find_active_admin("release-manager").is_none() {
        state
            .admins
            .create_admin("release-manager", "", "", "super_admin")
            .unwrap();
    }
    state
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

fn enroll_test_agent(state: &Arc<AppState>, hostname: &str) -> (String, String, String) {
    let (tok, _) = state
        .auth
        .create_enrollment_token_ext("test", 3600, 5, "release-manager", "qa", vec![])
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
        v["signing_pubkey_hex"].as_str().unwrap().to_string(),
    )
}

#[test]
fn pubkey_signing_verification_and_auth_boundaries() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured_with_mirror(tmp.path()));

    let (code, _, body) = http_req(&state, "GET", "/api/v1/node-ops/pubkey", "", b"");
    assert_eq!(code, 200);
    let pk_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let pubkey_hex = pk_json["signing_pubkey_hex"].as_str().unwrap().to_string();
    assert_eq!(pubkey_hex.len(), 64);

    let (agent_id, agent_tok, enroll_pk) = enroll_test_agent(&state, "node-a");
    assert_eq!(enroll_pk, pubkey_hex);

    // Unauthenticated admin routes reject with 401.
    let (code, _, _) = http_req(&state, "GET", "/api/v1/node-ops/jobs", "", b"");
    assert_eq!(code, 401);
    let (code, _, _) = http_req(&state, "GET", "/api/v1/node-ops/cache/stats", "", b"");
    assert_eq!(code, 401);

    // Protected package guard rejects glibc removal with HTTP 400 protected_package.
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs"),
        ADMIN,
        br#"{"action_kind":"pkg_remove","packages":["glibc"]}"#,
    );
    assert_eq!(code, 400);
    assert!(String::from_utf8_lossy(&body).contains("protected_package"));

    // Valid config_apply job signs plan cleanly and verifies with ring Ed25519.
    let content_b64 = base64::engine::general_purpose::STANDARD.encode(br#"{"ok":true}"#);
    let cfg_req = serde_json::json!({
        "action_kind": "config_apply",
        "reason": "test config",
        "config_files": [{
            "path": "/etc/rhel-manager/managed.d/app.json",
            "content_b64": content_b64,
            "mode": "0644",
            "validator": "json"
        }]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs"),
        ADMIN,
        cfg_req.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let job_id = created["job_id"].as_str().unwrap().to_string();

    // Agent auth required on /next; another agent gets 403.
    let (code, _, _) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agent_id}/next"),
        "",
        b"",
    );
    assert_eq!(code, 401);
    let (_agent2, agent2_tok, _) = enroll_test_agent(&state, "node-b");
    let (code, _, _) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agent_id}/next"),
        &format!("Authorization: Bearer {agent2_tok}\r\n"),
        b"",
    );
    assert_eq!(code, 403);

    // Legit agent claims job & verifies Ed25519 signature over canonical plan_json.
    let agt_hdr = format!("Authorization: Bearer {agent_tok}\r\n");
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agent_id}/next"),
        &agt_hdr,
        b"",
    );
    assert_eq!(code, 200);
    let next_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let env_val = &next_val["job"]["signed_envelope"];
    let plan_json = env_val["plan_json"].as_str().unwrap();
    let sig_hex = env_val["signature_hex"].as_str().unwrap();
    let pk_bytes = hex::decode(&pubkey_hex).unwrap();
    let sig_bytes = hex::decode(sig_hex).unwrap();
    assert!(UnparsedPublicKey::new(&ED25519, &pk_bytes)
        .verify(plan_json.as_bytes(), &sig_bytes)
        .is_ok());

    // Tampered plan_json fails verification.
    let tampered = format!("{plan_json} ");
    assert!(UnparsedPublicKey::new(&ED25519, &pk_bytes)
        .verify(tampered.as_bytes(), &sig_bytes)
        .is_err());

    // Agent reports rolled_back status with logs and preserves audit chain.
    let status_req = serde_json::json!({
        "status": "rolled_back",
        "error_reason": "json parse error",
        "logs": [{"phase": "config", "seq": 1, "stream": "stderr", "message": "invalid json"}]
    });
    let (code, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs/{job_id}/status"),
        &agt_hdr,
        status_req.to_string().as_bytes(),
    );
    assert_eq!(code, 200);
    let (valid, _) = state.audit.verify_chain();
    assert!(valid);
}

#[test]
fn range_206_tar_batch_nvme_cache_lru_eviction_and_sha_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let blob_a = vec![b'A'; 120];
    let blob_b = vec![b'B'; 120];
    let blob_c = vec![b'C'; 120];
    let sha_a = put_pool_blob(&mirror, &blob_a);
    let sha_b = put_pool_blob(&mirror, &blob_b);
    let sha_c = put_pool_blob(&mirror, &blob_c);

    // Corrupt a separate pool blob to verify SHA-256 mismatch rejection.
    let bad_sha = sha256_hex(b"expected-contents");
    let bad_bucket = mirror.join("pool/sha256").join(&bad_sha[..2]);
    fs::create_dir_all(&bad_bucket).unwrap();
    fs::write(bad_bucket.join(format!("{bad_sha}.rpm")), b"corrupted!").unwrap();

    // 1. Test LRU cache eviction (max_bytes = 250 holds 2 x 120-byte blobs, evicts 1).
    let gw =
        stream_delivery::StreamGateway::new(mirror.clone(), tmp.path().join("lru-cache"), 250, 0)
            .unwrap();
    assert!(!gw.resolve_blob(&sha_a).unwrap().cache_hit);
    assert!(!gw.resolve_blob(&sha_b).unwrap().cache_hit);
    // Re-access A so B becomes LRU oldest.
    assert!(gw.resolve_blob(&sha_a).unwrap().cache_hit);
    assert!(!gw.resolve_blob(&sha_c).unwrap().cache_hit);
    let stats = gw.cache_stats();
    assert_eq!(stats.cache_entries, 2);
    assert!(stats.cache_bytes <= 250);
    assert_eq!(stats.evictions, 1);
    assert!(stats.cache_hits >= 1);
    // A must still be a cache hit, B must have been evicted (miss).
    assert!(gw.resolve_blob(&sha_a).unwrap().cache_hit);
    assert!(!gw.resolve_blob(&sha_b).unwrap().cache_hit);
    // Corrupted pool blob must fail SHA-256 check.
    assert!(gw.resolve_blob(&bad_sha).is_err());

    // 2. Test HTTP Range 206, 416, and TAR batch streaming over HTTP handlers.
    let state = Arc::new(configured_with_mirror(tmp.path()));
    let (_agent_id, agent_tok, _) = enroll_test_agent(&state, "stream-host");
    let agt_hdr = format!("Authorization: Bearer {agent_tok}\r\n");

    // Unauthenticated blob GET returns 401.
    let (code, _, _) = http_req(
        &state,
        "GET",
        &format!("/api/v1/blobs/sha256/{sha_a}"),
        "",
        b"",
    );
    assert_eq!(code, 401);

    // Full GET -> 200 (cache miss), Range GET -> 206 (cache hit).
    let (code, head, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/blobs/sha256/{sha_a}"),
        &agt_hdr,
        b"",
    );
    assert_eq!(code, 200);
    assert!(head.contains("Accept-Ranges: bytes"));
    assert!(head.contains("Content-Encoding: identity"));
    assert_eq!(body, blob_a);

    let (code, head, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/blobs/sha256/{sha_a}"),
        &format!("{agt_hdr}Range: bytes=10-29\r\n"),
        b"",
    );
    assert_eq!(code, 206);
    assert!(head.contains("Content-Range: bytes 10-29/120"));
    assert_eq!(body.len(), 20);

    let (code, _, _) = http_req(
        &state,
        "GET",
        &format!("/api/v1/blobs/sha256/{sha_a}"),
        &format!("{agt_hdr}Range: bytes=999-\r\n"),
        b"",
    );
    assert_eq!(code, 416);

    // TAR batch streaming of two blobs.
    let batch_req = serde_json::json!({
        "blobs": [
            {"sha256": sha_a, "filename": "a-1.0-1.x86_64.rpm"},
            {"sha256": sha_b, "filename": "b-1.0-1.x86_64.rpm"}
        ]
    });
    let (code, head, body) = http_req(
        &state,
        "POST",
        "/api/v1/stream/batch",
        &agt_hdr,
        batch_req.to_string().as_bytes(),
    );
    assert_eq!(code, 200);
    assert!(head.contains("Content-Type: application/x-tar"));
    assert!(head.contains("Content-Encoding: identity"));

    let mut archive = tar::Archive::new(Cursor::new(body));
    let mut extracted = BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let name = e.path().unwrap().to_string_lossy().into_owned();
        let mut buf = Vec::new();
        e.read_to_end(&mut buf).unwrap();
        extracted.insert(name, buf);
    }
    assert_eq!(extracted.get("a-1.0-1.x86_64.rpm"), Some(&blob_a));
    assert_eq!(extracted.get("b-1.0-1.x86_64.rpm"), Some(&blob_b));

    let (code, _, stats_body) = http_req(&state, "GET", "/api/v1/node-ops/cache/stats", ADMIN, b"");
    assert_eq!(code, 200);
    let stats_val: serde_json::Value = serde_json::from_slice(&stats_body).unwrap();
    assert!(stats_val["cache_hits"].as_u64().unwrap() >= 2);
    assert!(stats_val["cache_entries"].as_u64().unwrap() >= 2);
}

#[test]
fn minimal_repo_resolution_skips_satisfied_deps_and_rewrites_locations() {
    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let jq_bytes = b"fake-jq-rpm";
    let onig_bytes = b"fake-onig-rpm";
    let base_bytes = b"fake-glibc-rpm";
    let jq_sha = put_pool_blob(&mirror, jq_bytes);
    let onig_sha = put_pool_blob(&mirror, onig_bytes);
    let base_sha = put_pool_blob(&mirror, base_bytes);

    let xml = format!(
        r#"
  <package type="rpm">
    <name>jq</name><arch>x86_64</arch><version epoch="0" ver="1.6" rel="14.el9"/>
    <checksum type="sha256" pkgid="YES">{jq_sha}</checksum>
    <summary>JSON &amp; text tool</summary>
    <size package="{jq_len}"/>
    <location href="Packages/j/jq-1.6-14.el9.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="jq" flags="EQ" epoch="0" ver="1.6" rel="14.el9"/></rpm:provides>
    <rpm:requires><rpm:entry name="libonig.so.5()(64bit)"/><rpm:entry name="libc.so.6()(64bit)"/></rpm:requires></format>
  </package>
  <package type="rpm">
    <name>oniguruma</name><arch>x86_64</arch><version epoch="0" ver="6.9.6" rel="1.el9.5"/>
    <checksum type="sha256" pkgid="YES">{onig_sha}</checksum>
    <summary>Regex lib</summary>
    <size package="{onig_len}"/>
    <location href="Packages/o/oniguruma-6.9.6-1.el9.5.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="libonig.so.5()(64bit)"/></rpm:provides></format>
  </package>
  <package type="rpm">
    <name>glibc</name><arch>x86_64</arch><version epoch="0" ver="2.34" rel="60.el9_2.7"/>
    <checksum type="sha256" pkgid="YES">{base_sha}</checksum>
    <summary>C library</summary>
    <size package="{base_len}"/>
    <location href="Packages/g/glibc-2.34-60.el9_2.7.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="libc.so.6()(64bit)"/></rpm:provides></format>
  </package>"#,
        jq_len = jq_bytes.len(),
        onig_len = onig_bytes.len(),
        base_len = base_bytes.len(),
    );
    write_synthetic_mirror_repo(&mirror, "rhel-9.2-eus-appstream-x86_64", &xml);

    let state = Arc::new(configured_with_mirror(tmp.path()));
    let (agent_id, agent_tok, _) = enroll_test_agent(&state, "resolver-host");
    let agt_hdr = format!("Authorization: Bearer {agent_tok}\r\n");

    // Upload snapshot showing glibc is already installed, oniguruma is NOT installed.
    let snap = serde_json::json!({
        "hostname": "resolver-host",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.2",
        "arch": "x86_64",
        "packages": [{
            "name": "glibc", "epoch": "0", "version": "2.34", "release": "60.el9_2.7", "arch": "x86_64",
            "provides": ["libc.so.6()(64bit)"], "requires": []
        }]
    });
    let (code, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/agents/{agent_id}/snapshot"),
        &agt_hdr,
        snap.to_string().as_bytes(),
    );
    assert_eq!(code, 201);

    let job_req = serde_json::json!({
        "action_kind": "pkg_install",
        "repos": ["rhel-9.2-eus-appstream-x86_64"],
        "packages": ["jq"]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs"),
        ADMIN,
        job_req.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let job: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let plan_str = job["signed_envelope_json"]["plan_json"].as_str().unwrap();
    let plan: serde_json::Value = serde_json::from_str(plan_str).unwrap();
    let blobs = plan["blobs"].as_array().unwrap();
    // Should include jq + oniguruma, and NOT glibc (already installed).
    assert_eq!(blobs.len(), 2);

    let gz_b64 = plan["repodata"]["primary_xml_gz_b64"].as_str().unwrap();
    let gz_bytes = base64::engine::general_purpose::STANDARD
        .decode(gz_b64)
        .unwrap();
    let mut dec = GzDecoder::new(Cursor::new(gz_bytes));
    let mut primary_xml = String::new();
    dec.read_to_string(&mut primary_xml).unwrap();
    assert!(primary_xml.contains("Packages/jq-1.6-14.el9.x86_64.rpm"));
    assert!(primary_xml.contains("Packages/oniguruma-6.9.6-1.el9.5.x86_64.rpm"));
    assert!(!primary_xml.contains("<name>glibc</name>"));
    assert!(primary_xml.contains("JSON &amp; text tool"));
}

#[test]
fn mirror_repos_endpoint_lists_and_categorizes_published_repos() {
    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    for repo_id in [
        "epel-9-x86_64",
        "cuda-rhel9-x86_64-cuda13-latest",
        "rhel-9.4-baseos-x86_64",
        "rhel-9.4-eus-baseos-x86_64",
        "rhel-9-baseos-x86_64",
    ] {
        let repodata = mirror.join("repos").join(repo_id).join("repodata");
        std::fs::create_dir_all(&repodata).unwrap();
        std::fs::write(repodata.join("repomd.xml"), b"<repomd/>").unwrap();
    }
    // Directory without repomd.xml should be ignored.
    std::fs::create_dir_all(mirror.join("repos").join("incomplete-repo")).unwrap();
    // Optional report.json supplies package_count & bytes.
    std::fs::create_dir_all(mirror.join("state")).unwrap();
    std::fs::write(
        mirror
            .join("state")
            .join("rhel-9.4-eus-baseos-x86_64.report.json"),
        br#"{"selected_packages": 1272, "selected_bytes": 3971397451, "published": true, "finished_at": "2026-12-15T04:28:31Z"}"#,
    )
    .unwrap();

    let mut state = configured_with_mirror(tmp.path());
    state.stream_gateway = stream_delivery::StreamGateway::new(
        mirror.clone(),
        tmp.path().join("cache"),
        1024 * 1024,
        0,
    )
    .unwrap();
    let state = Arc::new(state);
    let (code, _, body) = http_req(&state, "GET", "/api/v1/node-ops/mirror-repos", ADMIN, b"");
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let repos = val["repos"].as_array().unwrap();
    let mirror_ids: Vec<&str> = repos
        .iter()
        .filter(|r| r["source_kind"] == "nas_mirror")
        .filter_map(|r| r["id"].as_str())
        .collect();
    assert_eq!(
        mirror_ids,
        vec![
            "rhel-9.4-eus-baseos-x86_64",
            "rhel-9.4-baseos-x86_64",
            "rhel-9-baseos-x86_64",
            "cuda-rhel9-x86_64-cuda13-latest",
            "epel-9-x86_64",
        ]
    );
    let r94 = repos
        .iter()
        .find(|r| r["id"] == "rhel-9.4-eus-baseos-x86_64")
        .unwrap();
    assert_eq!(r94["group"], "RHEL 9.4 (EUS)");
    assert_eq!(r94["is_eus"], true);
    assert_eq!(r94["package_count"], 1272);

    // Create a custom local file RPM repo outside the NAS mirror directory.
    let local_custom_dir = tmp.path().join("custom-local-repo");
    let rpm_bytes = b"custom-local-rpm-payload";
    let rpm_sha = sha256_hex(rpm_bytes);
    fs::create_dir_all(local_custom_dir.join("Packages")).unwrap();
    fs::write(
        local_custom_dir.join("Packages/hello-1.0-1.el9.x86_64.rpm"),
        rpm_bytes,
    )
    .unwrap();
    let primary_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <package type="rpm">
    <name>hello</name><arch>x86_64</arch>
    <version epoch="0" ver="1.0" rel="1.el9"/>
    <checksum type="sha256" pkgid="YES">{rpm_sha}</checksum>
    <size package="{}" installed="1" archive="1"/>
    <location href="Packages/hello-1.0-1.el9.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="hello" flags="EQ" epoch="0" ver="1.0" rel="1.el9"/></rpm:provides><rpm:requires/></format>
  </package>
</metadata>"#,
        rpm_bytes.len()
    );
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(primary_xml.as_bytes()).unwrap();
    let gz = enc.finish().unwrap();
    let gz_sha = sha256_hex(&gz);
    fs::create_dir_all(local_custom_dir.join("repodata")).unwrap();
    fs::write(local_custom_dir.join("repodata/primary.xml.gz"), &gz).unwrap();
    fs::write(
        local_custom_dir.join("repodata/repomd.xml"),
        format!(
            r#"<repomd><data type="primary"><checksum type="sha256">{gz_sha}</checksum><location href="repodata/primary.xml.gz"/></data></repomd>"#
        ),
    )
    .unwrap();

    // Register local file custom repo and remote HTTP custom repo via API.
    let add_local = serde_json::json!({
        "repo_id": "corp-local-el9",
        "source_url": format!("file://{}", local_custom_dir.display())
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/node-ops/custom-repos",
        ADMIN,
        add_local.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(created["repo"]["source_kind"], "local_file");

    let add_remote = serde_json::json!({
        "repo_id": "corp-remote-el9",
        "source_url": "https://repo.example.invalid/custom/el9"
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/node-ops/custom-repos",
        ADMIN,
        add_remote.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let created_remote: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(created_remote["repo"]["source_kind"], "remote_http");

    // Path traversal in custom repo URL must be rejected.
    let bad_req = serde_json::json!({
        "repo_id": "bad-local",
        "source_url": "/tmp/../etc"
    });
    let (code, _, _) = http_req(
        &state,
        "POST",
        "/api/v1/node-ops/custom-repos",
        ADMIN,
        bad_req.to_string().as_bytes(),
    );
    assert_eq!(code, 400);

    // Unified mirror-repos list now includes nas_mirror + local_file + remote_http.
    let (code, _, body) = http_req(&state, "GET", "/api/v1/node-ops/mirror-repos", ADMIN, b"");
    assert_eq!(code, 200);
    let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let repos = val["repos"].as_array().unwrap();
    assert!(repos
        .iter()
        .any(|r| r["id"] == "corp-local-el9" && r["source_kind"] == "local_file"));
    assert!(repos
        .iter()
        .any(|r| r["id"] == "corp-remote-el9" && r["source_kind"] == "remote_http"));

    // Search packages directly from the registered local file custom repo.
    let (code, _, body) = http_req(
        &state,
        "GET",
        "/api/v1/node-ops/repo-packages?q=hel&repos=corp-local-el9",
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let search_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(search_val["count"], 1);
    assert_eq!(search_val["packages"][0]["name"], "hello");
    assert_eq!(search_val["packages"][0]["repo_name"], "corp-local-el9");

    // End-to-end: resolve pkg_install from the registered local file custom repo and stream its blob!
    let (agent_id, _, _) = enroll_test_agent(&state, "custom-repo-node");
    let job_req = serde_json::json!({
        "action_kind": "pkg_install",
        "repos": ["corp-local-el9"],
        "packages": ["hello"]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs"),
        ADMIN,
        job_req.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let resolved = state.stream_gateway.resolve_blob(&rpm_sha).unwrap();
    assert_eq!(resolved.size, rpm_bytes.len() as u64);

    // Also verify XZ-compressed primary.xml.xz (e.g. EPEL 9) decodes & resolves cleanly.
    let xz_repo_dir = mirror.join("repos").join("epel-xz-test");
    let xz_rpm = b"epel-xz-htop-rpm";
    let xz_rpm_sha = put_pool_blob(&mirror, xz_rpm);
    let xz_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <package type="rpm">
    <name>htop</name><arch>x86_64</arch>
    <version epoch="0" ver="3.3.0" rel="1.el9"/>
    <checksum type="sha256" pkgid="YES">{xz_rpm_sha}</checksum>
    <size package="{}" installed="1" archive="1"/>
    <location href="Packages/h/htop-3.3.0-1.el9.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="htop" flags="EQ" epoch="0" ver="3.3.0" rel="1.el9"/></rpm:provides><rpm:requires/></format>
  </package>
</metadata>"#,
        xz_rpm.len()
    );
    let mut xz_enc = liblzma::write::XzEncoder::new(Vec::new(), 6);
    xz_enc.write_all(xz_xml.as_bytes()).unwrap();
    let xz_bytes = xz_enc.finish().unwrap();
    let xz_sha = sha256_hex(&xz_bytes);
    fs::create_dir_all(xz_repo_dir.join("repodata")).unwrap();
    fs::write(xz_repo_dir.join("repodata/primary.xml.xz"), &xz_bytes).unwrap();
    fs::write(
        xz_repo_dir.join("repodata/repomd.xml"),
        format!(
            r#"<repomd><data type="primary"><checksum type="sha256">{xz_sha}</checksum><location href="repodata/primary.xml.xz"/></data></repomd>"#
        ),
    )
    .unwrap();
    let (code, _, body) = http_req(
        &state,
        "GET",
        "/api/v1/node-ops/repo-packages?q=htop&repos=epel-xz-test",
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let xz_search: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(xz_search["count"], 1);
    assert_eq!(xz_search["packages"][0]["name"], "htop");
    fs::create_dir_all(mirror.join("keys")).unwrap();
    fs::write(
        mirror.join("keys").join("epel-xz-test.gpg"),
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTESTKEYDATA\n-----END PGP PUBLIC KEY BLOCK-----\n",
    )
    .unwrap();
    let xz_job = serde_json::json!({
        "action_kind": "pkg_install",
        "repos": ["epel-xz-test"],
        "packages": ["htop"]
    });
    // Fail-closed: unpinned GPG key on disk must be rejected before sync/approval!
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs"),
        ADMIN,
        xz_job.to_string().as_bytes(),
    );
    assert_eq!(
        code,
        400,
        "unpinned GPG key must fail closed: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(String::from_utf8_lossy(&body).contains("gpg_key_unapproved"));

    // Pin & approve mirror GPG keys under Root Ed25519 signature via trust API.
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/trust/gpg-keys/sync-mirror",
        ADMIN,
        br#"{"auto_approve":true}"#,
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));

    // Now creating the job succeeds and embeds both the pinned GPG key and Root-signed trust policy!
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs"),
        ADMIN,
        xz_job.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let job_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        job_val["signed_envelope_json"]["trust_policy"]["root_signature_hex"]
            .as_str()
            .is_some_and(|s| s.len() == 128)
    );
    let plan_str = job_val["signed_envelope_json"]["plan_json"]
        .as_str()
        .unwrap();
    let plan_val: serde_json::Value = serde_json::from_str(plan_str).unwrap();
    let keys = plan_val["gpg_keys_pem"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].as_str().unwrap().contains("TESTKEYDATA"));

    // Tampering disk GPG key after pinning must fail closed!
    fs::write(
        mirror.join("keys").join("epel-xz-test.gpg"),
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nEVILKEY\n-----END PGP PUBLIC KEY BLOCK-----\n",
    )
    .unwrap();
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/jobs"),
        ADMIN,
        xz_job.to_string().as_bytes(),
    );
    assert_eq!(code, 400);
    assert!(String::from_utf8_lossy(&body).contains("gpg_key_tampered"));

    // Rotate server signing key via HTTP API and verify monotonic generation bump.
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/trust/signing-keys/rotate",
        ADMIN,
        br#"{"label":"q4-rotate","valid_days":90}"#,
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let rot: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rot["policy"]["generation"], 2);
}

#[test]
fn repo_packages_and_installed_vulns_match_cve_and_resolution() {
    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let old_curl = b"fake-curl-vuln";
    let new_curl = b"fake-curl-fixed";
    let old_sha = put_pool_blob(&mirror, old_curl);
    let new_sha = put_pool_blob(&mirror, new_curl);

    let xml = format!(
        r#"
  <package type="rpm">
    <name>curl</name><arch>x86_64</arch><version epoch="0" ver="7.76.1" rel="25.el9"/>
    <checksum type="sha256" pkgid="YES">{old_sha}</checksum>
    <size package="{old_len}"/>
    <location href="Packages/c/curl-7.76.1-25.el9.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="curl"/></rpm:provides><rpm:requires/></format>
  </package>
  <package type="rpm">
    <name>curl</name><arch>x86_64</arch><version epoch="0" ver="7.76.1" rel="29.el9_4"/>
    <checksum type="sha256" pkgid="YES">{new_sha}</checksum>
    <size package="{new_len}"/>
    <location href="Packages/c/curl-7.76.1-29.el9_4.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="curl"/></rpm:provides><rpm:requires/></format>
  </package>"#,
        old_len = old_curl.len(),
        new_len = new_curl.len(),
    );
    write_synthetic_mirror_repo(&mirror, "cve-test-repo", &xml);

    let state = Arc::new(configured_with_mirror(tmp.path()));
    let (agent_id, agent_tok, _) = enroll_test_agent(&state, "cve-check-host");
    let agt_hdr = format!("Authorization: Bearer {agent_tok}\r\n");

    let snap = serde_json::json!({
        "hostname": "cve-check-host",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.4",
        "arch": "x86_64",
        "packages": [
            { "name": "curl", "epoch": "0", "version": "7.76.1", "release": "20.el9", "arch": "x86_64" },
            { "name": "jq", "epoch": "0", "version": "1.6", "release": "14.el9", "arch": "x86_64" }
        ]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/agents/{agent_id}/snapshot"),
        &agt_hdr,
        snap.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));

    // 1. Installed package CVE & repo update availability endpoint flags curl with CVE-2023-38545 (KEV) + available update, and leaves jq clean.
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agent_id}/installed-vulns?repos=cve-test-repo"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let inst_v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(inst_v["vulnerable_packages"], 1);
    assert_eq!(inst_v["updatable_packages"], 1);
    assert_eq!(inst_v["by_package"]["curl"]["cve_count"], 1);
    assert_eq!(inst_v["by_package"]["curl"]["has_kev"], true);
    assert_eq!(inst_v["by_package"]["curl"]["update_available"], true);
    assert_eq!(
        inst_v["by_package"]["curl"]["available_evr"],
        "0:7.76.1-29.el9_4"
    );
    assert_eq!(
        inst_v["by_package"]["curl"]["cves"][0]["cve_id"],
        "CVE-2023-38545"
    );
    assert!(inst_v["by_package"]["jq"].is_null());

    // 2. Repo package search matches each candidate version against Sec-DB AND computes CVE resolution vs installed.
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/repo-packages?q=curl&repos=cve-test-repo&agent_id={agent_id}"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let search_v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let pkgs = search_v["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 2);

    let vuln_cand = pkgs
        .iter()
        .find(|p| p["release"] == "25.el9")
        .expect("vulnerable candidate");
    assert_eq!(vuln_cand["cve_count"], 1);
    assert_eq!(vuln_cand["has_kev"], true);
    assert_eq!(vuln_cand["cves"][0]["cve_id"], "CVE-2023-38545");
    assert_eq!(vuln_cand["resolves_cve_count"], 0);

    let fixed_cand = pkgs
        .iter()
        .find(|p| p["release"] == "29.el9_4")
        .expect("patched candidate");
    assert_eq!(fixed_cand["cve_count"], 0);
    assert_eq!(fixed_cand["resolves_cve_count"], 1);
    assert_eq!(fixed_cand["resolves_cves"][0], "CVE-2023-38545");
}

#[test]
fn plan_preview_resolves_batch_dependencies_cve_and_protected_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let docker_ce = b"fake-docker-ce-rpm-bytes";
    let docker_cli = b"fake-docker-cli-rpm-bytes";
    let containerd = b"fake-containerd-rpm-bytes";
    let fixed_curl = b"fake-curl-fixed-rpm-bytes";
    let sha_ce = put_pool_blob(&mirror, docker_ce);
    let sha_cli = put_pool_blob(&mirror, docker_cli);
    let sha_ctd = put_pool_blob(&mirror, containerd);
    let sha_curl = put_pool_blob(&mirror, fixed_curl);

    let xml = format!(
        r#"
  <package type="rpm">
    <name>docker-ce</name><arch>x86_64</arch><version epoch="3" ver="27.3.1" rel="1.el9"/>
    <checksum type="sha256" pkgid="YES">{sha_ce}</checksum>
    <size package="{len_ce}"/>
    <location href="Packages/docker-ce-27.3.1-1.el9.x86_64.rpm"/>
    <format>
      <rpm:provides><rpm:entry name="docker-ce" flags="EQ" epoch="3" ver="27.3.1" rel="1.el9"/></rpm:provides>
      <rpm:requires><rpm:entry name="containerd.io"/><rpm:entry name="docker-ce-cli"/></rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>docker-ce-cli</name><arch>x86_64</arch><version epoch="1" ver="27.3.1" rel="1.el9"/>
    <checksum type="sha256" pkgid="YES">{sha_cli}</checksum>
    <size package="{len_cli}"/>
    <location href="Packages/docker-ce-cli-27.3.1-1.el9.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="docker-ce-cli"/></rpm:provides><rpm:requires/></format>
  </package>
  <package type="rpm">
    <name>containerd.io</name><arch>x86_64</arch><version epoch="0" ver="1.7.22" rel="3.1.el9"/>
    <checksum type="sha256" pkgid="YES">{sha_ctd}</checksum>
    <size package="{len_ctd}"/>
    <location href="Packages/containerd.io-1.7.22-3.1.el9.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="containerd.io"/></rpm:provides><rpm:requires/></format>
  </package>
  <package type="rpm">
    <name>curl</name><arch>x86_64</arch><version epoch="0" ver="7.76.1" rel="29.el9_4"/>
    <checksum type="sha256" pkgid="YES">{sha_curl}</checksum>
    <size package="{len_curl}"/>
    <location href="Packages/curl-7.76.1-29.el9_4.x86_64.rpm"/>
    <format><rpm:provides><rpm:entry name="curl"/></rpm:provides><rpm:requires/></format>
  </package>"#,
        len_ce = docker_ce.len(),
        len_cli = docker_cli.len(),
        len_ctd = containerd.len(),
        len_curl = fixed_curl.len(),
    );
    write_synthetic_mirror_repo(&mirror, "docker-batch-test", &xml);

    let state = Arc::new(configured_with_mirror(tmp.path()));
    let (agent_id, agent_tok, _) = enroll_test_agent(&state, "basket-host");
    let agt_hdr = format!("Authorization: Bearer {agent_tok}\r\n");

    let snap = serde_json::json!({
        "hostname": "basket-host",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.4",
        "arch": "x86_64",
        "packages": [
            { "name": "curl", "epoch": "0", "version": "7.76.1", "release": "20.el9", "arch": "x86_64" }
        ]
    });
    let (code, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/agents/{agent_id}/snapshot"),
        &agt_hdr,
        snap.to_string().as_bytes(),
    );
    assert_eq!(code, 201);

    // 1. Batch install preview resolves docker-ce + docker-ce-cli + curl AND automatically pulls containerd.io + CVE fix!
    let req = serde_json::json!({
        "action_kind": "pkg_install",
        "repos": ["docker-batch-test"],
        "packages": ["docker-ce", "docker-ce-cli", "curl"]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/plan-preview"),
        ADMIN,
        req.to_string().as_bytes(),
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let pv: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(pv["ready"], true);
    assert_eq!(pv["requested_count"], 3);
    assert_eq!(pv["dependency_count"], 1);
    assert_eq!(pv["total_packages"], 4);
    assert!(pv["total_bytes"].as_u64().unwrap() > 0);
    assert_eq!(pv["total_resolves_cves"][0], "CVE-2023-38545");
    let items = pv["items"].as_array().unwrap();
    let dep = items
        .iter()
        .find(|i| i["name"] == "containerd.io")
        .expect("auto dependency containerd.io");
    assert_eq!(dep["requested"], false);
    assert_eq!(dep["change"], "install");

    // 2. Remove preview flags protected packages cleanly without creating a job.
    let rm_req = serde_json::json!({
        "action_kind": "pkg_remove",
        "packages": ["glibc", "curl"]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent_id}/plan-preview"),
        ADMIN,
        rm_req.to_string().as_bytes(),
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let rm_pv: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rm_pv["ready"], false);
    assert_eq!(rm_pv["blocked_protected"][0], "glibc");

    // 3. Batch multi-server dispatch auto-adapts RHEL minor EUS repos per host OS while keeping shared repos.
    let (agent2_id, _, _) = enroll_test_agent(&state, "basket-host-2");
    // Enroll helper uses 9.2; test auto_match_os_repos replacing 9.4 baseos with 9.2 baseos while keeping docker-batch-test!
    let baseos_rpm = b"fake-92-baseos";
    let baseos_sha = put_pool_blob(&mirror, baseos_rpm);
    let baseos_xml = format!(
        r#"<package type="rpm"><name>dummy-base</name><arch>x86_64</arch><version epoch="0" ver="1.0" rel="1.el9_2"/><checksum type="sha256" pkgid="YES">{baseos_sha}</checksum><size package="{}"/><location href="Packages/dummy.rpm"/><format><rpm:provides><rpm:entry name="dummy-base"/></rpm:provides><rpm:requires/></format></package>"#,
        baseos_rpm.len()
    );
    write_synthetic_mirror_repo(&mirror, "rhel-9.2-eus-baseos-x86_64", &baseos_xml);
    write_synthetic_mirror_repo(&mirror, "rhel-9.2-eus-appstream-x86_64", &baseos_xml);
    write_synthetic_mirror_repo(&mirror, "rhel-9.4-eus-baseos-x86_64", &baseos_xml);
    write_synthetic_mirror_repo(&mirror, "rhel-9.4-eus-appstream-x86_64", &baseos_xml);

    let batch_req = serde_json::json!({
        "batch_reason": "multi-server docker batch",
        "auto_match_os_repos": true,
        "targets": [
            {
                "agent_id": agent_id,
                "action_kind": "pkg_install",
                "repos": ["rhel-9.2-eus-baseos-x86_64", "docker-batch-test"],
                "packages": ["docker-ce", "docker-ce-cli"]
            },
            {
                "agent_id": agent2_id,
                "action_kind": "pkg_install",
                "repos": ["rhel-9.4-eus-baseos-x86_64", "docker-batch-test"],
                "packages": ["docker-ce", "docker-ce-cli"]
            }
        ]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/node-ops/batch-jobs",
        ADMIN,
        batch_req.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let bv: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(bv["batch_id"].as_str().unwrap().starts_with("nbatch-"));
    assert_eq!(bv["total"], 2);
    assert_eq!(bv["succeeded"], 2);
    assert_eq!(bv["failed"], 0);
    // agent_id (9.4 snapshot) auto-matched 9.4 repos + docker-batch-test; agent2_id (9.2) auto-matched 9.2 repos + docker-batch-test!
    let repos0 = bv["results"][0]["repos"].as_array().unwrap();
    assert!(repos0.iter().any(|r| r == "rhel-9.4-eus-baseos-x86_64"));
    assert!(repos0.iter().any(|r| r == "docker-batch-test"));
    let repos1 = bv["results"][1]["repos"].as_array().unwrap();
    assert!(repos1.iter().any(|r| r == "rhel-9.2-eus-baseos-x86_64"));
    assert!(repos1.iter().any(|r| r == "docker-batch-test"));

    // 4. Pinned host repos persist automatically from executed jobs & are exposed on /api/v1/agents + /repos.
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agent2_id}/repos"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let pinned_v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let pinned_arr = pinned_v["pinned_repos"].as_array().unwrap();
    assert!(pinned_arr.iter().any(|r| r == "rhel-9.2-eus-baseos-x86_64"));
    assert!(pinned_arr.iter().any(|r| r == "docker-batch-test"));

    // Subsequent plan-preview with empty repos automatically inherits the host's pinned repos!
    let empty_repo_pv = serde_json::json!({
        "action_kind": "pkg_install",
        "repos": [],
        "packages": ["docker-ce"]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agent2_id}/plan-preview"),
        ADMIN,
        empty_repo_pv.to_string().as_bytes(),
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let epv: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(epv["repos"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "docker-batch-test"));
}

#[test]
fn reverse_dep_and_srpm_sibling_co_upgrade_prevents_openssl_libs_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let py3 = b"fake-python3-98";
    let py3_libs = b"fake-python3-libs-98";
    let ossl_libs = b"fake-openssl-libs-98";
    let ossl = b"fake-openssl-98";
    let sha_py3 = put_pool_blob(&mirror, py3);
    let sha_py3_libs = put_pool_blob(&mirror, py3_libs);
    let sha_ossl_libs = put_pool_blob(&mirror, ossl_libs);
    let sha_ossl = put_pool_blob(&mirror, ossl);

    let xml = format!(
        r#"
  <package type="rpm">
    <name>python3</name><arch>x86_64</arch><version epoch="0" ver="3.9.25" rel="7.el9_8.6"/>
    <checksum type="sha256" pkgid="YES">{sha_py3}</checksum>
    <size package="{l1}"/>
    <location href="Packages/python3-3.9.25-7.el9_8.6.x86_64.rpm"/>
    <format>
      <rpm:provides><rpm:entry name="python3" flags="EQ" epoch="0" ver="3.9.25" rel="7.el9_8.6"/></rpm:provides>
      <rpm:requires><rpm:entry name="python3-libs(x86-64)" flags="EQ" epoch="0" ver="3.9.25" rel="7.el9_8.6"/></rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>python3-libs</name><arch>x86_64</arch><version epoch="0" ver="3.9.25" rel="7.el9_8.6"/>
    <checksum type="sha256" pkgid="YES">{sha_py3_libs}</checksum>
    <size package="{l2}"/>
    <location href="Packages/python3-libs-3.9.25-7.el9_8.6.x86_64.rpm"/>
    <format>
      <rpm:provides>
        <rpm:entry name="python3-libs" flags="EQ" epoch="0" ver="3.9.25" rel="7.el9_8.6"/>
        <rpm:entry name="python3-libs(x86-64)" flags="EQ" epoch="0" ver="3.9.25" rel="7.el9_8.6"/>
      </rpm:provides>
      <rpm:requires><rpm:entry name="libcrypto.so.3(OPENSSL_3.3.0)(64bit)"/></rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>openssl-libs</name><arch>x86_64</arch><version epoch="1" ver="3.5.9" rel="1.el9_8.1"/>
    <checksum type="sha256" pkgid="YES">{sha_ossl_libs}</checksum>
    <size package="{l3}"/>
    <location href="Packages/openssl-libs-3.5.9-1.el9_8.1.x86_64.rpm"/>
    <format>
      <rpm:provides>
        <rpm:entry name="openssl-libs" flags="EQ" epoch="1" ver="3.5.9" rel="1.el9_8.1"/>
        <rpm:entry name="openssl-libs(x86-64)" flags="EQ" epoch="1" ver="3.5.9" rel="1.el9_8.1"/>
        <rpm:entry name="libcrypto.so.3(OPENSSL_3.3.0)(64bit)"/>
      </rpm:provides>
      <rpm:requires/>
    </format>
  </package>
  <package type="rpm">
    <name>openssl</name><arch>x86_64</arch><version epoch="1" ver="3.5.9" rel="1.el9_8.1"/>
    <checksum type="sha256" pkgid="YES">{sha_ossl}</checksum>
    <size package="{l4}"/>
    <location href="Packages/openssl-3.5.9-1.el9_8.1.x86_64.rpm"/>
    <format>
      <rpm:provides><rpm:entry name="openssl" flags="EQ" epoch="1" ver="3.5.9" rel="1.el9_8.1"/></rpm:provides>
      <rpm:requires><rpm:entry name="openssl-libs(x86-64)" flags="EQ" epoch="1" ver="3.5.9" rel="1.el9_8.1"/></rpm:requires>
    </format>
  </package>"#,
        l1 = py3.len(),
        l2 = py3_libs.len(),
        l3 = ossl_libs.len(),
        l4 = ossl.len(),
    );
    write_synthetic_mirror_repo(&mirror, "rhel-9.8-test", &xml);

    let gw = stream_delivery::StreamGateway::new(mirror, tmp.path().join("cache"), 1_000_000, 0)
        .unwrap();
    let installed = vec![
        rhel_core::model::InstalledPackage {
            source_rpm: Some("python3.9-3.9.21-2.el9_6.2.src.rpm".into()),
            name: "python3".into(),
            epoch: "0".into(),
            version: "3.9.21".into(),
            release: "2.el9_6.2".into(),
            arch: "x86_64".into(),
            install_time: String::new(),
            provides: vec!["python3 = 3.9.21-2.el9_6.2".into()],
            requires: vec!["python3-libs(x86-64) = 3.9.21-2.el9_6.2".into()],
        },
        rhel_core::model::InstalledPackage {
            source_rpm: Some("python3.9-3.9.21-2.el9_6.2.src.rpm".into()),
            name: "python3-libs".into(),
            epoch: "0".into(),
            version: "3.9.21".into(),
            release: "2.el9_6.2".into(),
            arch: "x86_64".into(),
            install_time: String::new(),
            provides: vec!["python3-libs(x86-64) = 3.9.21-2.el9_6.2".into()],
            requires: vec![],
        },
        rhel_core::model::InstalledPackage {
            source_rpm: Some("openssl-3.2.2-6.el9_5.1.src.rpm".into()),
            name: "openssl-libs".into(),
            epoch: "1".into(),
            version: "3.2.2".into(),
            release: "6.el9_5.1".into(),
            arch: "x86_64".into(),
            install_time: String::new(),
            provides: vec!["openssl-libs(x86-64) = 1:3.2.2-6.el9_5.1".into()],
            requires: vec![],
        },
        rhel_core::model::InstalledPackage {
            source_rpm: Some("openssl-3.2.2-6.el9_5.1.src.rpm".into()),
            name: "openssl".into(),
            epoch: "1".into(),
            version: "3.2.2".into(),
            release: "6.el9_5.1".into(),
            arch: "x86_64".into(),
            install_time: String::new(),
            provides: vec!["openssl = 1:3.2.2-6.el9_5.1".into()],
            requires: vec!["openssl-libs(x86-64) = 1:3.2.2-6.el9_5.1".into()],
        },
    ];

    let plan = stream_delivery::resolve_package_action(
        &gw,
        &["rhel-9.8-test".to_string()],
        &["python3-libs".to_string()],
        "pkg_upgrade",
        "x86_64",
        &installed,
    )
    .unwrap();

    // Upgrading python3-libs MUST pull python3 (reverse dep + SRPM sibling),
    // openssl-libs (forward dep OPENSSL_3.3.0), AND openssl (reverse dep + SRPM sibling)!
    assert!(
        plan.selected_nevras
            .iter()
            .any(|n| n.starts_with("python3-libs-0:3.9.25")),
        "{:?}",
        plan.selected_nevras
    );
    assert!(
        plan.selected_nevras
            .iter()
            .any(|n| n.starts_with("python3-0:3.9.25")),
        "{:?}",
        plan.selected_nevras
    );
    assert!(
        plan.selected_nevras
            .iter()
            .any(|n| n.starts_with("openssl-libs-1:3.5.9")),
        "{:?}",
        plan.selected_nevras
    );
    assert!(
        plan.selected_nevras
            .iter()
            .any(|n| n.starts_with("openssl-1:3.5.9")),
        "openssl must be co-upgraded with openssl-libs! got: {:?}",
        plan.selected_nevras
    );
}

#[test]
fn agent_binary_auto_update_policy_and_canary_deploy() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_bin = b"\x7fELF\x02\x01\x01\x00fake-scanner-v0.5.0-payload";
    let bin_path = bin_dir.join("rhel-sec-scanner-linux-x86_64");
    fs::write(&bin_path, fake_bin).unwrap();
    let expected_sha = sha256_hex(fake_bin);
    fs::write(
        bin_dir.join("SHA256SUMS"),
        format!("{expected_sha}  rhel-sec-scanner-linux-x86_64\n"),
    )
    .unwrap();

    let mut st = configured_with_mirror(dir.path());
    st.agent_bin_dir = Some(bin_dir);
    let state = Arc::new(st);

    let (agt1, tok1, _pk) = enroll_test_agent(&state, "auto-node-1");
    let (agt2, _tok2, _) = enroll_test_agent(&state, "auto-node-2");

    // 1. Default status has auto_update_enabled=true and exposes the staged x86_64 artifact.
    let (code, _, body) = http_req(
        &state,
        "GET",
        "/api/v1/node-ops/agent-binary/status",
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let st_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st_json["policy"]["auto_update_enabled"], true);
    assert_eq!(st_json["artifacts"][0]["sha256"], expected_sha);

    // 2. Agent1 polls /next with an older binary SHA-256 -> server automatically signs and dispatches agent_self_update!
    let old_sha = "1".repeat(64);
    let hdrs1 = format!(
        "Authorization: Bearer {tok1}\r\nX-Agent-Version: 0.4.0\r\nX-Agent-Binary-Sha256: {old_sha}\r\n"
    );
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agt1}/next"),
        &hdrs1,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let poll1: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(poll1["job"]["action_kind"], "agent_self_update");
    let env_plan: serde_json::Value = serde_json::from_str(
        poll1["job"]["signed_envelope"]["plan_json"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(env_plan["agent_update"]["sha256"], expected_sha);
    assert_eq!(
        env_plan["agent_update"]["download_path"],
        "/downloads/rhel-sec-scanner-linux-x86_64"
    );

    // 3. Immediate second poll with old_sha respects cooldown/active job (no infinite loop!).
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agt1}/next"),
        &hdrs1,
        b"",
    );
    assert_eq!(code, 200);
    let poll2: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(poll2["job"].is_null());

    // 4. Mark job completed & poll with matching SHA -> agent reports up_to_date in /api/v1/agents!
    let job_id = poll1["job"]["job_id"].as_str().unwrap();
    let (code, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agt1}/jobs/{job_id}/status"),
        &format!("Authorization: Bearer {tok1}\r\n"),
        br#"{"status":"completed"}"#,
    );
    assert_eq!(code, 200);
    let hdrs_new = format!(
        "Authorization: Bearer {tok1}\r\nX-Agent-Version: 0.5.0-agent-self-update\r\nX-Agent-Binary-Sha256: {expected_sha}\r\n"
    );
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/agents/{agt1}/next"),
        &hdrs_new,
        b"",
    );
    assert_eq!(code, 200);
    assert!(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["job"].is_null());

    let (code, _, body) = http_req(&state, "GET", "/api/v1/agents", ADMIN, b"");
    assert_eq!(code, 200);
    let agents: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    let a1 = agents.iter().find(|a| a["agent_id"] == agt1).unwrap();
    assert_eq!(a1["agent_binary_state"], "up_to_date");
    assert_eq!(a1["agent_update_available"], false);

    // 5. Toggle auto_update_enabled=false via PUT policy and dispatch canary deploy for agt1+agt2.
    let (code, _, body) = http_req(
        &state,
        "PUT",
        "/api/v1/node-ops/agent-binary/policy",
        ADMIN,
        br#"{"auto_update_enabled":false,"cooldown_secs":600}"#,
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let pol: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(pol["policy"]["auto_update_enabled"], false);
    assert_eq!(pol["policy"]["cooldown_secs"], 600);

    let deploy_req = serde_json::json!({
        "agent_ids": [agt1, agt2],
        "mode": "canary"
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/node-ops/agent-binary/deploy",
        ADMIN,
        deploy_req.to_string().as_bytes(),
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let dep: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(dep["mode"], "canary");
    assert_eq!(dep["dispatched"], 1);
    assert_eq!(dep["remaining_agent_ids"].as_array().unwrap().len(), 1);
}

#[test]
fn batch_persistence_split_retry_and_audit_evidence_json_csv() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(configured_with_mirror(dir.path()));
    let mirror = state.stream_gateway.mirror_root().to_path_buf();

    let rpm_bytes = b"fake-curl-upgrade-rpm";
    let sha = put_pool_blob(&mirror, rpm_bytes);
    let xml = format!(
        r#"<package type="rpm"><name>curl-minimal</name><arch>x86_64</arch><version epoch="0" ver="7.76.1" rel="29.el9_4"/><checksum type="sha256" pkgid="YES">{sha}</checksum><size package="{}"/><location href="Packages/curl-minimal.rpm"/><format><rpm:provides><rpm:entry name="curl-minimal" flags="EQ" epoch="0" ver="7.76.1" rel="29.el9_4"/></rpm:provides><rpm:requires/></format></package>"#,
        rpm_bytes.len()
    );
    write_synthetic_mirror_repo(&mirror, "rhel-9.2-eus-baseos-x86_64", &xml);
    write_synthetic_mirror_repo(&mirror, "rhel-9.2-eus-appstream-x86_64", &xml);

    let (agt1, tok1, _) = enroll_test_agent(&state, "batch-srv-1");
    let (agt2, tok2, _) = enroll_test_agent(&state, "batch-srv-2");

    // 1. Create a 2-server batch via /api/v1/node-ops/batch-jobs.
    let req = serde_json::json!({
        "batch_title": "12월 curl 보안 일괄 패치",
        "batch_reason": "CVE-2024-2398 대응",
        "scenario": "fleet_cve",
        "rollout_mode": "parallel",
        "auto_match_os_repos": true,
        "targets": [
            { "agent_id": agt1, "action_kind": "pkg_upgrade", "repos": ["rhel-9.2-eus-baseos-x86_64"], "packages": ["curl-minimal"] },
            { "agent_id": agt2, "action_kind": "pkg_upgrade", "repos": ["rhel-9.2-eus-baseos-x86_64"], "packages": ["curl-minimal"] }
        ]
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/node-ops/batch-jobs",
        ADMIN,
        req.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let batch_id = created["batch_id"].as_str().unwrap().to_string();
    assert!(batch_id.starts_with("nbatch-"), "{batch_id}");
    let job1 = created["results"][0]["job_id"].as_str().unwrap();
    let job2 = created["results"][1]["job_id"].as_str().unwrap();

    // Mark job1 completed and job2 failed to test partial status + retry-failed!
    let (c1, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agt1}/jobs/{job1}/status"),
        &format!("Authorization: Bearer {tok1}\r\n"),
        br#"{"status":"completed","tx_id":"12","bytes_streamed":21}"#,
    );
    assert_eq!(c1, 200);
    let (c2, _, _) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/agents/{agt2}/jobs/{job2}/status"),
        &format!("Authorization: Bearer {tok2}\r\n"),
        br#"{"status":"failed","error_reason":"transient dnf lock"}"#,
    );
    assert_eq!(c2, 200);

    // 2. GET /api/v1/node-ops/batches shows aggregated partial batch (1 completed, 1 failed).
    let (code, _, body) = http_req(&state, "GET", "/api/v1/node-ops/batches", ADMIN, b"");
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let batches: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let b = batches["batches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["batch_id"] == batch_id)
        .unwrap();
    assert_eq!(b["status"], "partial");
    assert_eq!(b["completed"], 1);
    assert_eq!(b["failed"], 1);
    assert_eq!(b["title"], "12월 curl 보안 일괄 패치");

    // 3. Batch audit evidence JSON & CSV both work and include audit_chain_valid=true.
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/batches/{batch_id}/evidence"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let ev: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ev["evidence_schema"], "rhel-manager-audit-evidence/v1");
    assert_eq!(ev["audit_chain_valid"], true);
    assert_eq!(ev["jobs"].as_array().unwrap().len(), 2);

    let (code, head, csv_body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/node-ops/batches/{batch_id}/evidence?format=csv"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200);
    assert!(head.contains("text/csv"));
    let csv_str = String::from_utf8_lossy(&csv_body);
    assert!(csv_str.contains(&batch_id));
    assert!(csv_str.contains("curl-minimal"));

    // 4. Retry failed targets creates a new linked batch with ONLY agt2 (1 job).
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/node-ops/batches/{batch_id}/retry-failed"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let ret: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ret["retried"], 1);
    assert_eq!(ret["jobs"][0]["agent_id"], agt2);
}
