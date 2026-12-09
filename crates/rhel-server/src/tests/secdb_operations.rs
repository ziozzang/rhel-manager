use super::maintenance_http::{configured, response};
use super::*;
use rhel_crypto::{self as crypto, Document};
use rhel_secdb_core::delivery;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;

const RELOAD: &str = "Authorization: Bearer fixture-reload\r\n";

fn signing_key() -> crypto::SigningKey {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    crypto::SigningKey::from_bytes(&seed)
}

#[test]
fn signed_packages_refresh_from_disk_and_switch_live_scan_verdicts() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut state = configured(dir);
    let trust = dir.join("trust");
    fs::create_dir(&trust).unwrap();
    fs::set_permissions(&trust, fs::Permissions::from_mode(0o700)).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let validity = crypto::Validity {
        created_at: now - 1,
        expires_at: now + 600,
    };
    let root = signing_key();
    let signer = signing_key();
    let policy = crypto::KeyPolicy {
        generation: 1,
        validity,
        active: [(crypto::key_id(&signer), crypto::Role::Bundle)].into(),
        revoked: Default::default(),
    }
    .sign(&root)
    .unwrap();
    for (name, bytes) in [
        (
            "root.pub",
            serde_json::to_value(crypto::key_id(&root))
                .unwrap()
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
        ),
        ("policy.json", crypto::encode(&policy).unwrap()),
    ] {
        let path = trust.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    state.secdb_verifier = Some(Box::new(
        rhel_trust_store::LocalPolicy::open(&trust).unwrap(),
    ));
    let package = |db: &[u8], sequence, key: &crypto::SigningKey| {
        let signed = crypto::BundleManifest {
            snapshot_id: "secdb".into(),
            sequence_number: sequence,
            validity,
            blobs: [(crypto::sha256(db), db.len() as u64)].into(),
        }
        .sign(key, policy.clone())
        .unwrap();
        let mut file = Vec::new();
        delivery::write(&mut file, &crypto::encode(&signed).unwrap(), db).unwrap();
        file
    };
    let original = fs::read(&state.secdb_source).unwrap();
    let original_id = sha256_hex(&original);
    let empty = br#"{"version":"no advisory","advisories":[]}"#;
    let original_package = package(&original, 1, &signer);
    let newer = package(empty, 2, &signer);
    let state = Arc::new(state);
    let call = |method, path: &str, headers, bytes: &[u8]| {
        let (code, text) = response(&state, method, path, headers, bytes);
        (code, serde_json::from_str::<Value>(&text).unwrap())
    };
    let post =
        |action, bytes: &[u8]| call("POST", &format!("/api/v1/secdb/{action}"), RELOAD, bytes).0;
    let catalog = || call("GET", "/api/v1/secdb/catalog", "", b"").1;
    let verdict = || {
        let (code, data) = call(
            "GET",
            "/api/v1/scans/rhel9-prod-web01-sample/summary",
            "Authorization: Bearer fixture-admin\r\n",
            b"",
        );
        assert_eq!(code, 200);
        data["vulnerable_packages"].as_u64().unwrap()
    };
    for action in ["import", "refresh", "switch"] {
        assert_eq!(
            call("POST", &format!("/api/v1/secdb/{action}"), "", b"").0,
            401
        );
    }
    assert_eq!(post("import", &original_package), 200);
    assert_eq!(
        response(&state, "GET", "/api/v1/secdb/export", "", b"").0,
        401
    );
    let (code, exported) = response(&state, "GET", "/api/v1/secdb/export", RELOAD, b"");
    assert_eq!(code, 200);
    assert_eq!(exported.as_bytes(), original_package);
    let findings = verdict();
    assert!(findings > 0);
    let initial = catalog();
    let mut damaged = newer.clone();
    damaged.push(b' '); // Valid JSON, wrong signed length/digest.
    assert_eq!(post("import", &damaged), 400);
    let mut same_length = newer.clone();
    *same_length.iter_mut().rfind(|b| **b == b'y').unwrap() = b'x';
    assert_eq!(post("import", &same_length), 400);
    assert_eq!(post("import", &package(empty, 2, &signing_key())), 400);
    let mut bad_signature = newer.clone();
    let prefix = b"\"signature\":\"";
    let i = bad_signature
        .windows(prefix.len())
        .rposition(|s| s == prefix)
        .unwrap()
        + prefix.len();
    bad_signature[i] = if bad_signature[i] == b'a' { b'b' } else { b'a' };
    assert_eq!(post("import", &bad_signature), 400);
    assert_eq!(catalog(), initial);
    assert_eq!(verdict(), findings);

    let source = dir.join("current.secdb");
    fs::write(&source, &original_package).unwrap();
    let refresh = |force| {
        post(
            "refresh",
            &serde_json::to_vec(&json!({"file":"current.secdb","force":force})).unwrap(),
        )
    };
    let saved = PathBuf::from(state.secdb_path.read().unwrap().clone());
    fs::write(&saved, b"damaged cached copy").unwrap();
    assert_eq!(refresh(false), 200);
    assert_ne!(fs::read(&saved).unwrap(), original);
    assert_eq!(refresh(true), 200);
    assert_eq!(fs::read(&saved).unwrap(), original);
    fs::write(&source, &newer).unwrap();
    assert_eq!(refresh(true), 200);
    assert_eq!(verdict(), 0);
    assert_eq!(catalog()["active"], sha256_hex(empty));
    assert_eq!(catalog()["editions"].as_array().unwrap().len(), 2);
    let switch = |id: &str| {
        post(
            "switch",
            &serde_json::to_vec(&json!({"sha256":id})).unwrap(),
        )
    };
    assert_eq!(switch(&original_id), 200);
    assert_eq!(verdict(), findings);
    assert_eq!(catalog()["active"], original_id);
    assert_eq!(
        secdb_import::restore(&state.scan_dir, &state.secdb_source)
            .unwrap()
            .1,
        original_id
    );
    assert_eq!(post("import", &newer), 400); // Switching did not lower the admission cursor.
    assert_eq!(switch("unknown"), 400);
    assert_eq!(
        post("refresh", br#"{"file":"../current.secdb","force":true}"#),
        400
    );
    fs::write(source, &damaged).unwrap();
    assert_eq!(refresh(true), 400);
    fs::write(
        state
            .scan_dir
            .join("secdb")
            .join(format!("secdb-{}.json", sha256_hex(empty))),
        b"changed",
    )
    .unwrap();
    assert_eq!(switch(&sha256_hex(empty)), 400);
    assert_eq!(verdict(), findings);
}

#[test]
fn secdb_job_publish_signs_verifies_and_activates_artifact() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let mut state = configured(dir);

    // Replace fixture builder with one that writes valid JSON Sec-DB output.
    let builder = dir.join("publish-builder.sh");
    fs::write(
        &builder,
        "#!/bin/sh\nset -e\nout=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = '--output' ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\nif [ -n \"$out\" ]; then\n  printf '%s' '{\"version\":\"built-2026.12\",\"advisories\":[]}' > \"$out\"\nfi\n",
    )
    .unwrap();
    fs::set_permissions(&builder, fs::Permissions::from_mode(0o755)).unwrap();
    state.secdb_jobs = SecDbJobRunner::new(builder, dir.join("secdb-jobs"));

    // Trust store + delegated signing key.
    let trust = dir.join("trust");
    fs::create_dir(&trust).unwrap();
    fs::set_permissions(&trust, fs::Permissions::from_mode(0o700)).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let validity = crypto::Validity {
        created_at: now - 1,
        expires_at: now + 600,
    };
    let root = signing_key();
    let mut signer_seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut signer_seed)
        .unwrap();
    let signer = crypto::SigningKey::from_bytes(&signer_seed);
    let policy = crypto::KeyPolicy {
        generation: 1,
        validity,
        active: [(crypto::key_id(&signer), crypto::Role::Bundle)].into(),
        revoked: Default::default(),
    }
    .sign(&root)
    .unwrap();
    for (name, bytes) in [
        (
            "root.pub",
            serde_json::to_value(crypto::key_id(&root))
                .unwrap()
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
        ),
        ("policy.json", crypto::encode(&policy).unwrap()),
    ] {
        let path = trust.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let key_path = dir.join("signing.seed");
    fs::write(&key_path, signer_seed).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    state.trust_dir = Some(trust.clone());
    state.secdb_verifier = Some(Box::new(
        rhel_trust_store::LocalPolicy::open(&trust).unwrap(),
    ));
    let state_no_key = Arc::new(state);

    // 1) go-vuln-db feed is accepted by validation.
    let (code, _) = response(
        &state_no_key,
        "POST",
        "/api/v1/secdb/jobs",
        RELOAD,
        br#"{"kind":"collect","feed":"go-vuln-db"}"#,
    );
    assert_eq!(code, 201);

    // 2) Enqueue a build_all job and wait for completion.
    let (code, body) = response(
        &state_no_key,
        "POST",
        "/api/v1/secdb/jobs",
        RELOAD,
        br#"{"kind":"build_all","rhel_versions":["9"]}"#,
    );
    assert_eq!(code, 201);
    let created: Value = serde_json::from_str(&body).unwrap();
    let job_id = created["job_id"].as_str().unwrap().to_string();
    for _ in 0..100 {
        let (_, j) = response(
            &state_no_key,
            "GET",
            &format!("/api/v1/secdb/jobs/{job_id}"),
            RELOAD,
            b"",
        );
        let parsed: Value = serde_json::from_str(&j).unwrap();
        if parsed["status"] == "succeeded" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    // 3) Without signing key configured, publish must fail closed with 503.
    let (code, _) = response(
        &state_no_key,
        "POST",
        &format!("/api/v1/secdb/jobs/{job_id}/publish"),
        RELOAD,
        b"{}",
    );
    assert_eq!(code, 503);

    // 4) With signing key configured, publish signs, verifies, activates, and records .secdb artifact.
    let mut state_with_key = configured(dir);
    state_with_key.trust_dir = Some(trust.clone());
    state_with_key.secdb_signing_key = Some(key_path);
    state_with_key.secdb_verifier = Some(Box::new(
        rhel_trust_store::LocalPolicy::open(&trust).unwrap(),
    ));
    state_with_key.secdb_jobs =
        SecDbJobRunner::new(dir.join("publish-builder.sh"), dir.join("secdb-jobs"));
    let state_with_key = Arc::new(state_with_key);

    let (code, status_body) = response(
        &state_with_key,
        "GET",
        "/api/v1/secdb/import-status",
        RELOAD,
        b"",
    );
    assert_eq!(code, 200);
    let status_json: Value = serde_json::from_str(&status_body).unwrap();
    assert_eq!(status_json["signing_available"], true);
    assert_eq!(status_json["next_sequence"], 1);

    let (code, pub_body) = response(
        &state_with_key,
        "POST",
        &format!("/api/v1/secdb/jobs/{job_id}/publish"),
        RELOAD,
        b"{}",
    );
    assert_eq!(code, 200, "{pub_body}");
    let published: Value = serde_json::from_str(&pub_body).unwrap();
    assert_eq!(published["version"], "built-2026.12");
    assert_eq!(published["sequence_number"], 1);
    let pkg_name = published["package_artifact"].as_str().unwrap();
    assert!(pkg_name.ends_with(".secdb"));

    // The signed .secdb artifact is downloadable from the job endpoint.
    let (code, pkg_bytes) = response(
        &state_with_key,
        "GET",
        &format!("/api/v1/secdb/jobs/{job_id}/artifacts/{pkg_name}"),
        RELOAD,
        b"",
    );
    assert_eq!(code, 200);
    assert!(delivery::split(pkg_bytes.as_bytes()).is_ok());

    // Next sequence incremented to 2 and audit chain remains valid.
    let (_, status_after) = response(
        &state_with_key,
        "GET",
        "/api/v1/secdb/import-status",
        RELOAD,
        b"",
    );
    let status_after: Value = serde_json::from_str(&status_after).unwrap();
    assert_eq!(status_after["next_sequence"], 2);

    // 5) New build_all job with signing key automatically produces a single signed .secdb file and auto-activates when requested.
    let (code, auto_body) = response(
        &state_with_key,
        "POST",
        "/api/v1/secdb/jobs",
        RELOAD,
        br#"{"kind":"build_all","rhel_versions":["9"],"auto_activate":true}"#,
    );
    assert_eq!(code, 201);
    let auto_id = serde_json::from_str::<Value>(&auto_body).unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut auto_job = Value::Null;
    for _ in 0..100 {
        let (_, j) = response(
            &state_with_key,
            "GET",
            &format!("/api/v1/secdb/jobs/{auto_id}"),
            RELOAD,
            b"",
        );
        auto_job = serde_json::from_str(&j).unwrap();
        if auto_job["status"] == "succeeded" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(auto_job["status"], "succeeded");
    let auto_artifacts = auto_job["artifacts"].as_array().unwrap();
    assert!(
        auto_artifacts
            .iter()
            .any(|a| a["name"].as_str().unwrap_or("").ends_with(".secdb")),
        "expected single signed .secdb artifact: {auto_artifacts:?}"
    );
    let (_, status_final) = response(
        &state_with_key,
        "GET",
        "/api/v1/secdb/import-status",
        RELOAD,
        b"",
    );
    assert_eq!(
        serde_json::from_str::<Value>(&status_final).unwrap()["next_sequence"],
        3
    );
    let (valid, _) = state_with_key.audit.verify_chain();
    assert!(valid);
}

#[test]
fn secdb_job_cancel_terminates_running_job_and_allows_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let stub = tmp.path().join("slow-secdb");
    fs::write(&stub, "#!/bin/sh\nexec sleep 30\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut state = configured(tmp.path());
    state.secdb_jobs = SecDbJobRunner::new(stub, tmp.path().join("secdb-jobs"));
    let state = Arc::new(state);

    let (code, body) = response(
        &state,
        "POST",
        "/api/v1/secdb/jobs",
        RELOAD,
        br#"{"kind":"build_all","rhel_versions":["9"]}"#,
    );
    assert_eq!(code, 201, "{body}");
    let job_id = serde_json::from_str::<Value>(&body).unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Wait briefly until the job is running.
    for _ in 0..50 {
        let (_, j) = response(
            &state,
            "GET",
            &format!("/api/v1/secdb/jobs/{job_id}"),
            RELOAD,
            b"",
        );
        let v: Value = serde_json::from_str(&j).unwrap();
        if v["status"] == "running" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let (cancel_code, cancel_body) = response(
        &state,
        "POST",
        &format!("/api/v1/secdb/jobs/{job_id}/cancel"),
        RELOAD,
        b"{}",
    );
    assert_eq!(cancel_code, 200, "{cancel_body}");

    let mut final_job = Value::Null;
    for _ in 0..50 {
        let (_, j) = response(
            &state,
            "GET",
            &format!("/api/v1/secdb/jobs/{job_id}"),
            RELOAD,
            b"",
        );
        final_job = serde_json::from_str(&j).unwrap();
        if final_job["status"] == "cancelled" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(40));
    }
    assert_eq!(final_job["status"], "cancelled", "{final_job}");

    // Cancelled job can be cleanly deleted afterwards.
    let (del_code, del_body) = response(
        &state,
        "DELETE",
        &format!("/api/v1/secdb/jobs/{job_id}"),
        RELOAD,
        b"",
    );
    assert_eq!(del_code, 200, "{del_body}");
}
