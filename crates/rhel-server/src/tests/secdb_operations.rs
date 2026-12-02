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
