use super::*;
use std::net::{Shutdown, TcpListener};

const RELOAD: &str = "Authorization: Bearer fixture-reload\r\n";
const ADMIN: &str = "Authorization: Bearer fixture-admin\r\n";

fn request(state: &Arc<AppState>, method: &str, path: &str, headers: &str, body: &[u8]) -> u16 {
    let response = request_response(state, method, path, headers, body);
    response.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn request_response(
    state: &Arc<AppState>,
    method: &str,
    path: &str,
    headers: &str,
    body: &[u8],
) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::clone(state);
    let worker = thread::spawn(move || handle_client(listener.accept().unwrap().0, state));
    let mut client = TcpStream::connect(addr).unwrap();
    let mut wire = format!("{method} /api/v1/{path} HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    wire.extend_from_slice(body);
    client.write_all(&wire).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    worker.join().unwrap();
    response
}

fn configured(dir: &Path) -> AppState {
    let mut state = make_test_state(dir);
    state.maintenance = Credentials::new("fixture-reload", "fixture-admin", "release-manager");
    state
        .admins
        .create_admin("release-manager", "", "", "super_admin")
        .unwrap();
    state
}

#[test]
fn protected_routes_reject_anonymous_requests_and_identity_hints() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    for (method, path) in [
        ("POST", "secdb/reload"),
        ("POST", "secdb/upload"),
        ("POST", "repos/reload"),
        ("POST", "repocache/sync"),
        ("POST", "repocache/config"),
        ("POST", "repocache/probe"),
        ("POST", "repocache/sources/ubi9-baseos/toggle"),
        ("POST", "repocache/sources/ubi9-baseos/remove"),
        ("DELETE", "repocache/sources/ubi9-baseos"),
        ("POST", "system/update/config"),
        ("POST", "system/update/check"),
        ("POST", "system/update/apply"),
        ("POST", "system/update/rollback"),
    ] {
        for headers in [
            "",
            "X-Admin-User: super_admin\r\n",
            "Authorization: Bearer wrong\r\n",
        ] {
            assert_eq!(
                request(&state, method, path, headers, b""),
                401,
                "{method} {path}"
            );
        }
    }
    let events = state.audit.list(100);
    assert_eq!(events.len(), 39);
    assert!(events
        .iter()
        .all(|e| e.status == "denied" && e.actor == "unverified"));
}

#[test]
fn unset_whitespace_duplicate_and_shared_credentials_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    for blank in ["", "  "] {
        let mut state = make_test_state(tmp.path());
        state.maintenance = Credentials::new(blank, blank, "release-manager");
        let state = Arc::new(state);
        for path in [
            "secdb/upload",
            "secdb/reload",
            "repos/reload",
            "repocache/sync",
            "system/update/apply",
            "system/update/rollback",
        ] {
            assert_eq!(request(&state, "POST", path, "", b""), 401, "{path}");
        }
    }
    let mut state = configured(tmp.path());
    state.maintenance = Credentials::new("fixture-reload", "fixture-reload", "release-manager");
    let state = Arc::new(state);
    assert_eq!(
        request(&state, "POST", "system/update/apply", RELOAD, b""),
        403
    );
    let headers = format!("{RELOAD}aUtHoRiZaTiOn: Bearer unknown\r\n");
    assert_eq!(request(&state, "POST", "repos/reload", &headers, b""), 401);
}

#[test]
fn updater_requires_super_admin_and_audits_disabled_operations() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    for op in ["apply", "rollback"] {
        let path = format!("system/update/{op}");
        assert_eq!(request(&state, "POST", &path, RELOAD, b""), 403);
        assert_eq!(
            request(
                &state,
                "POST",
                &path,
                ADMIN,
                br#"{"force":true,"restart_daemon":true}"#
            ),
            503
        );
        let entry = &state.audit.list(1)[0];
        assert_eq!(entry.action, format!("system.update.{op}"));
        assert_eq!(entry.actor, "admin:release-manager");
        assert_eq!(entry.status, "denied");
    }
    let config = br#"{"mode":"disabled","auto_apply_on_startup":true}"#;
    assert_eq!(
        request(&state, "POST", "system/update/config", RELOAD, config),
        403
    );
    assert_eq!(
        request(&state, "POST", "system/update/config", ADMIN, config),
        200
    );
    assert!(
        !UpdaterConfig::load_or_init(&state.updater_config_path)
            .unwrap()
            .auto_apply_on_startup
    );
    assert_eq!(request(&state, "POST", "repos/reload", ADMIN, b"{}"), 403);
    let audit = AuditLog::open(tmp.path().join("audit.jsonl"));
    assert!(audit.verify_chain().0);
    for action in ["system.update.apply", "system.update.rollback"] {
        assert!(audit.list(100).iter().any(|e| e.action == action
            && e.actor == "admin:release-manager"
            && e.status == "denied"));
    }
    let log = fs::read_to_string(tmp.path().join("audit.jsonl")).unwrap();
    assert!(!log.contains("fixture-admin") && !log.contains("fixture-reload"));
    state.admins.deactivate_admin("release-manager").unwrap();
    assert_eq!(
        request(&state, "POST", "system/update/apply", ADMIN, b""),
        401
    );
}

#[test]
fn deployment_token_must_belong_to_an_active_super_admin() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    state
        .admins
        .create_admin("reader", "", "", "auditor")
        .unwrap();
    for account in ["", "unknown-admin", "reader"] {
        state.maintenance = Credentials::new("fixture-reload", "fixture-admin", account);
        let shared = Arc::new(state);
        assert_eq!(
            request(&shared, "POST", "system/update/apply", ADMIN, b""),
            401
        );
        state = Arc::into_inner(shared).unwrap();
    }
}

#[test]
fn shipped_external_sources_stay_disabled_until_authenticated_change() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    fs::write(
        &state.repo_config_path,
        include_bytes!("../../../../data/config/repos.json"),
    )
    .unwrap();
    let cfg = RepoServerConfig::load_or_init(&state.repo_config_path, None).unwrap();
    let defaults = RepoServerConfig::default_with_local_and_presets(None);
    let external = |cfg: &RepoServerConfig| -> BTreeMap<String, bool> {
        cfg.repositories
            .iter()
            .filter(|r| r.repo_id.starts_with("ubi9-"))
            .map(|r| (r.repo_id.clone(), r.enabled))
            .collect()
    };
    let expected = external(&defaults);
    assert_eq!(expected.len(), 3);
    assert!(expected.values().all(|enabled| !enabled));
    assert_eq!(external(&cfg), expected);
    state.repo_config = RwLock::new(cfg);
    let state = Arc::new(state);
    let toggle = "repocache/sources/ubi9-baseos/toggle";
    assert_eq!(
        request(&state, "POST", toggle, "", br#"{"enabled":true}"#),
        401
    );
    assert_eq!(external(&state.repo_config.read().unwrap()), expected);
    assert_eq!(
        request(&state, "POST", toggle, RELOAD, br#"{"enabled":true}"#),
        200
    );
    assert!(external(&state.repo_config.read().unwrap())["ubi9-baseos"]);
}

#[test]
fn upload_and_path_reload_require_verification_before_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    let original = state.secdb_path.read().unwrap().clone();
    let bytes = fs::read(&original).unwrap();
    let digest = sha256_hex(&bytes);
    let signed = format!("{RELOAD}X-SecDB-Manifest: fixture\r\nX-SHA256: {digest}\r\n");
    let mut shared = Arc::new(state);
    assert_eq!(
        request(&shared, "POST", "secdb/upload", &signed, &bytes),
        503
    );
    assert_eq!(
        request(&shared, "POST", "secdb/reload", &signed, b"{}"),
        503
    );
    state = Arc::into_inner(shared).unwrap();
    state.secdb_verifier = Some(Box::new(FixtureVerifier(digest.clone())));
    shared = Arc::new(state);
    let hash_only = format!("{RELOAD}X-SHA256: {digest}\r\n");
    let forged = format!("{hash_only}X-SecDB-Manifest: untrusted\r\n");
    let before = fs::read_dir(tmp.path()).unwrap().count();
    assert_eq!(
        request(&shared, "POST", "secdb/upload", &hash_only, &bytes),
        400
    );
    assert_eq!(
        request(&shared, "POST", "secdb/upload", &forged, &bytes),
        400
    );
    assert_eq!(
        request(&shared, "POST", "secdb/upload", &signed, b"changed"),
        400
    );
    assert_eq!(
        request(&shared, "POST", "secdb/reload", &forged, b"{}"),
        400
    );
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), before);
    assert_eq!(*shared.secdb_path.read().unwrap(), original);
    assert!(shared.secdb_sha256.read().unwrap().is_empty());
    assert_eq!(
        request(&shared, "POST", "secdb/upload", &signed, &bytes),
        200
    );
    assert_eq!(
        request(&shared, "POST", "secdb/reload", &signed, b"{}"),
        200
    );
    assert_eq!(
        fs::read(shared.secdb_path.read().unwrap().as_str()).unwrap(),
        bytes
    );
    assert_eq!(*shared.secdb_sha256.read().unwrap(), digest);
}

#[test]
fn rpmdb_upload_retains_partial_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    let database = include_bytes!("../../../rhel-rpmdb/tests/fixtures/partial.sqlite");
    let response = request_response(
        &state,
        "POST",
        "scans/rpmdb",
        "X-Hostname: partial-host\r\n",
        database,
    );
    assert!(response.starts_with("HTTP/1.1 201"));
    let body = json::parse(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let meta = body.get("meta").unwrap();
    assert_eq!(meta.get_str("rpmdb_coverage"), "partial");
    assert_eq!(meta.get_f64("rpmdb_bad_blobs"), 1.0);
    let mut scans = BTreeMap::new();
    load_scans_from_dir(&state.scan_dir.to_string_lossy(), &mut scans);
    let scan = scans
        .values()
        .find(|s| s.hostname == "partial-host")
        .unwrap();
    assert_eq!(scan.packages.len(), 1);
    assert_eq!(scan.meta.rpmdb_bad_blobs, Some(1));
    let summary = state.matcher.read().unwrap().analyze(scan).to_json(true);
    assert_eq!(
        summary.get("meta").unwrap().get_str("rpmdb_coverage"),
        "partial"
    );
    assert_eq!(state.audit.list(1)[0].status, "partial");
}
