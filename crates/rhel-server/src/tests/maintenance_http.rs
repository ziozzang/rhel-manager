use super::*;
use std::net::{Shutdown, TcpListener};

const RELOAD: &str = "Authorization: Bearer fixture-reload\r\n";
const ADMIN: &str = "Authorization: Bearer fixture-admin\r\n";

fn request(state: &Arc<AppState>, method: &str, path: &str, headers: &str, body: &[u8]) -> u16 {
    let full_path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/api/v1/{path}")
    };
    response(state, method, &full_path, headers, body).0
}

pub(super) fn response(
    state: &Arc<AppState>,
    method: &str,
    path: &str,
    headers: &str,
    body: &[u8],
) -> (u16, String) {
    let mut wire = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    exchange(state, &wire)
}

fn exchange(state: &Arc<AppState>, wire: &[u8]) -> (u16, String) {
    let response = exchange_wire(state, wire);
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    (
        head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        body.to_owned(),
    )
}

fn exchange_wire(state: &Arc<AppState>, wire: &[u8]) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::clone(state);
    let worker = thread::spawn(move || handle_client(listener.accept().unwrap().0, state));
    let mut client = TcpStream::connect(addr).unwrap();
    client.write_all(wire).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    worker.join().unwrap();
    response
}

pub(super) fn configured(dir: &Path) -> AppState {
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

#[test]
fn protected_routes_reject_anonymous_requests_and_identity_hints() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    for (method, path) in [
        ("POST", "secdb/reload"),
        ("POST", "secdb/upload"),
        ("POST", "secdb/jobs"),
        ("GET", "secdb/jobs"),
        ("GET", "secdb/import-status"),
        ("GET", "secdb/jobs/sj-000001/log"),
        ("DELETE", "secdb/jobs/sj-000001"),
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
    assert_eq!(events.len(), 54);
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
            for header in ["", "Authorization: Bearer   \r\n", RELOAD] {
                assert_eq!(request(&state, "POST", path, header, b""), 401, "{path}");
            }
        }
    }
    let mut state = configured(tmp.path());
    state.maintenance = Credentials::new("fixture-reload\n", " fixture-reload ", "release-manager");
    let shared = Arc::new(state);
    for path in ["repos/reload", "system/update/apply"] {
        assert_eq!(request(&shared, "POST", path, RELOAD, b""), 401);
    }
    let mut state = Arc::into_inner(shared).unwrap();
    state.maintenance = Credentials::new(
        " fixture-reload\n",
        "\tfixture-admin ",
        " release-manager\n",
    );
    let state = Arc::new(state);
    assert_eq!(request(&state, "POST", "secdb/upload", RELOAD, b""), 503);
    assert_eq!(
        request(&state, "POST", "system/update/apply", ADMIN, b""),
        503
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
    for account in ["", "  \n", "unknown-admin", "reader"] {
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
    assert_eq!(shared.audit.list(1)[0].status, "failed");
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
    let (status, response_body) = response(
        &state,
        "POST",
        "/api/v1/scans/rpmdb",
        &format!("{ADMIN}X-Hostname: partial-host\r\n"),
        database,
    );
    assert_eq!(status, 201);
    let body = json::parse(&response_body).unwrap();
    let meta = body.get("meta").unwrap();
    assert_eq!(meta.get_str("rpmdb_coverage"), "partial");
    assert_eq!(meta.get_f64("rpmdb_bad_blobs"), 1.0);
    let mut scans = BTreeMap::new();
    state.records.load(&mut scans);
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

#[test]
fn authenticated_rejections_preserve_actor_and_signature_failure_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    let bytes = fs::read(state.secdb_path.read().unwrap().as_str()).unwrap();
    state.secdb_verifier = Some(Box::new(FixtureVerifier(sha256_hex(&bytes))));
    let state = Arc::new(state);
    for endpoint in ["reload", "upload"] {
        let path = format!("secdb/{endpoint}");
        assert_eq!(request(&state, "POST", &path, ADMIN, b""), 403);
        for (header, reason) in [
            ("X-SHA256: fixture\r\n", "signed manifest required"),
            (
                "X-SecDB-Manifest: a\r\nx-secdb-manifest: b\r\n",
                "duplicate signed manifest",
            ),
            ("X-SecDB-Manifest: forged\r\n", "invalid artifact signature"),
        ] {
            let headers = format!("{RELOAD}{header}");
            assert_eq!(request(&state, "POST", &path, &headers, b"{}"), 400);
            let entry = &AuditLog::open(tmp.path().join("audit.jsonl")).list(1)[0];
            assert_eq!(entry.action, format!("secdb.{endpoint}"));
            assert_eq!(entry.actor, "service:reload");
            assert_eq!(entry.status, "denied");
            assert_eq!(entry.detail, reason);
        }
    }
    assert_eq!(
        request(
            &state,
            "POST",
            "secdb/upload",
            &format!("{RELOAD}X-SecDB-Manifest: fixture\r\n"),
            b"changed"
        ),
        400
    );
    assert_eq!(state.audit.list(1)[0].detail, "invalid artifact signature");
    assert_eq!(
        request(&state, "POST", "system/update/check", RELOAD, b""),
        403
    );
    for path in [
        "/api/v1/secdb/reload/",
        "//api/v1/secdb/reload",
        "/api/v1/SECDB/reload",
    ] {
        assert_eq!(request(&state, "POST", path, "", b""), 404);
    }
}

#[test]
fn account_changes_require_verified_super_admin_and_settings_hide_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    let create = br#"{"username":"new-reader","role":"auditor"}"#;
    for (path, body) in [
        ("admins", create.as_slice()),
        ("admins/release-manager/deactivate", b""),
    ] {
        assert_eq!(
            request(
                &state,
                "POST",
                path,
                "X-Admin-User: release-manager\r\n",
                body
            ),
            401
        );
        assert_eq!(state.audit.list(1)[0].actor, "unverified");
        assert_eq!(
            request(
                &state,
                "POST",
                path,
                &format!("{RELOAD}X-Admin-User: release-manager\r\n"),
                body
            ),
            403
        );
        let event = &state.audit.list(1)[0];
        assert_eq!(
            (&*event.actor, &*event.status),
            ("service:reload", "denied")
        );
    }
    assert_eq!(
        request(
            &state,
            "POST",
            "admins",
            &format!("{ADMIN}X-Admin-User: impersonator\r\n"),
            create
        ),
        201
    );
    assert_eq!(state.audit.list(1)[0].actor, "admin:release-manager");
    let cfg = br#"{"github_token":"private-token","proxy_url":"http://user:private-proxy@proxy.invalid"}"#;
    assert_eq!(
        request(&state, "POST", "system/update/config", ADMIN, cfg),
        200
    );
    for path in ["/api/v1/system/update/config", "/api/v1/system/status"] {
        assert_eq!(request(&state, "GET", path, "", b""), 401);
        assert_eq!(request(&state, "GET", path, RELOAD, b""), 403);
        let (status, body) = response(&state, "GET", path, ADMIN, b"");
        assert_eq!(status, 200);
        assert!(body.contains("********"));
        assert!(!body.contains("private-token") && !body.contains("private-proxy"));
    }
    assert_eq!(
        request(
            &state,
            "POST",
            "system/update/config",
            ADMIN,
            br#"{"proxy_url":"********"}"#
        ),
        200
    );
    assert!(UpdaterConfig::load_or_init(&state.updater_config_path)
        .unwrap()
        .proxy_url
        .contains("private-proxy"));
    assert_eq!(
        request(
            &state,
            "POST",
            "admins/release-manager/deactivate",
            &format!("{ADMIN}X-Admin-User: impersonator\r\n"),
            b""
        ),
        200
    );
    let event = &state.audit.list(1)[0];
    assert_eq!(
        (&*event.actor, &*event.action, &*event.status),
        ("admin:release-manager", "admin.deactivate", "ok")
    );
    assert_eq!(
        request(&state, "POST", "system/update/check", ADMIN, b""),
        401
    );
}

#[test]
fn reload_limits_sources_and_preserves_optional_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    let current = state.secdb_path.read().unwrap().clone();
    let bytes = fs::read(&current).unwrap();
    state.secdb_verifier = Some(Box::new(FixtureVerifier(sha256_hex(&bytes))));
    let state = Arc::new(state);
    let signed = format!("{RELOAD}X-SecDB-Manifest: fixture\r\n");
    let outside = tempfile::tempdir().unwrap();
    let external = outside.path().join("external.json");
    fs::write(&external, &bytes).unwrap();
    std::os::unix::fs::symlink(&external, tmp.path().join("link")).unwrap();
    fs::File::create(tmp.path().join("large"))
        .unwrap()
        .set_len(MAX_SECDB_BYTES + 1)
        .unwrap();
    for name in [
        external.to_str().unwrap(),
        "link",
        "large",
        "../external.json",
        "scans",
    ] {
        let body = obj(vec![("db_path", JsonValue::String(name.into()))]).to_json_pretty();
        let (code, error) = response(
            &state,
            "POST",
            "/api/v1/secdb/reload",
            &signed,
            body.as_bytes(),
        );
        assert_eq!(code, 400);
        assert!(error.contains("invalid Sec-DB source"));
        assert_eq!(*state.secdb_path.read().unwrap(), current);
    }
    for name in [format!("  {current}  "), "   ".into()] {
        let payload = obj(vec![
            ("db_path", JsonValue::String(name)),
            ("sha256", JsonValue::String("  ".into())),
        ])
        .to_json_pretty();
        assert_eq!(
            request(&state, "POST", "secdb/reload", &signed, payload.as_bytes()),
            200
        );
    }
    for current in [
        tmp.path().join("missing/nested/db.json"),
        PathBuf::from("bare.json"),
    ] {
        *state.secdb_path.write().unwrap() = current.clone().to_string_lossy().into_owned();
        assert_eq!(
            request(&state, "POST", "secdb/upload?sha256=", &signed, &bytes),
            200
        );
        let dest = PathBuf::from(state.secdb_path.read().unwrap().clone());
        assert_eq!(dest.parent(), Some(state.scan_dir.join("secdb").as_path()));
        assert_eq!(fs::read(dest).unwrap(), bytes);
    }
}

#[test]
fn repository_controls_return_the_authorization_error_to_the_ui() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    for (method, path) in [
        ("POST", "/api/v1/repocache/sources/ubi9-baseos/toggle"),
        ("DELETE", "/api/v1/repocache/sources/ubi9-baseos"),
    ] {
        for (headers, code, reason) in [
            ("", 401, "maintenance access denied"),
            (ADMIN, 403, "maintenance role required"),
        ] {
            let (status, body) = response(&state, method, path, headers, b"");
            assert_eq!(status, code);
            assert_eq!(json::parse(&body).unwrap().get_str("error"), reason);
        }
    }
}

#[test]
fn secdb_size_limits_are_enforced_before_receiving_the_body() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    state.secdb_verifier = Some(Box::new(FixtureVerifier(String::new())));
    let state = Arc::new(state);
    for (route, limit) in [
        ("secdb/upload", MAX_SECDB_BYTES),
        ("secdb/reload", 16 * 1024),
    ] {
        let wire = format!("POST /api/v1/{route} HTTP/1.1\r\nHost: localhost\r\n{RELOAD}X-SecDB-Manifest: fixture\r\nContent-Length: {}\r\n\r\n", limit + 1);
        assert_eq!(exchange(&state, wire.as_bytes()).0, 413);
        assert!(state.audit.list(1).is_empty()); // rejected before authentication
    }
}

#[test]
fn maintenance_namespaces_require_a_role_before_dispatch() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    for (method, path, right) in [
        ("GET", "admins", ADMIN),
        ("DELETE", "admins", ADMIN),
        ("PUT", "admins/x", ADMIN),
        ("POST", "repocache/sources", RELOAD),
        ("PUT", "repocache/sources/x", RELOAD),
        ("POST", "secdb/%72eload", RELOAD),
    ] {
        assert_eq!(request(&state, method, path, "", b""), 401);
        let code = request(&state, method, path, right, b"");
        assert_eq!(code, if method == "GET" { 200 } else { 404 }, "{path}");
    }
    for (method, path) in [
        ("POST", "%61dmins"),
        ("POST", "./secdb/reload"),
        ("post", "secdb/reload"),
    ] {
        assert_eq!(request(&state, method, path, RELOAD, b""), 404);
    }
    for length in [
        "Content-Length: 0\r\nContent-Length: 999999999",
        "Content-Length: 999999999\r\nContent-Length: 0",
        "Content-Length: invalid",
    ] {
        let wire = format!("POST /api/v1/secdb/upload HTTP/1.1\r\n{RELOAD}{length}\r\n\r\n");
        assert_eq!(exchange(&state, wire.as_bytes()).0, 400);
    }
}

#[test]
fn proxy_round_trips_through_protected_settings() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    for (url, display) in [
        ("http://proxy.corp:8080", "http://proxy.corp:8080"),
        (
            "http://user:secret@proxy.corp:8080",
            "http://********@proxy.corp:8080/",
        ),
    ] {
        let save = |body: &str| {
            assert_eq!(
                request(
                    &state,
                    "POST",
                    "system/update/config",
                    ADMIN,
                    body.as_bytes()
                ),
                200
            )
        };
        save(&format!(r#"{{"proxy_url":"{url}"}}"#));
        let (code, body) = response(&state, "GET", "/api/v1/system/update/config", ADMIN, b"");
        assert_eq!(code, 200);
        assert_eq!(
            json::parse(&body)
                .unwrap()
                .get("config")
                .unwrap()
                .get_str("proxy_url"),
            display
        );
        for form in [
            "{}".into(),
            r#"{"proxy_url":null}"#.into(),
            format!(r#"{{"proxy_url":"{display}"}}"#),
        ] {
            save(&form);
            assert_eq!(
                UpdaterConfig::load_or_init(&state.updater_config_path)
                    .unwrap()
                    .proxy_url,
                url
            );
        }
        save(r#"{"clear_proxy_url":true}"#);
        assert!(state.updater_config.read().unwrap().proxy_url.is_empty());
    }
}

#[test]
fn signed_import_distinguishes_storage_format_and_signature_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    let bytes = fs::read(&state.secdb_source).unwrap();
    state.secdb_verifier = Some(Box::new(FixtureVerifier(sha256_hex(&bytes))));
    let state = Arc::new(state);
    let original = state.secdb_path.read().unwrap().clone();
    for endpoint in ["upload", "reload"] {
        let path = format!("/api/v1/secdb/{endpoint}");
        let body: &[u8] = if endpoint == "upload" { &bytes } else { b"{}" };
        for (manifest, reason) in [
            ("expired", "signed manifest expired"),
            ("unknown", "unknown signing key"),
            ("malformed", "malformed signed manifest"),
        ] {
            let (code, message) = response(
                &state,
                "POST",
                &path,
                &format!("{RELOAD}X-SecDB-Manifest: {manifest}\r\n"),
                body,
            );
            assert_eq!(code, 400);
            assert!(message.contains("signature verification rejected"));
            let event = &state.audit.list(1)[0];
            assert_eq!((&*event.status, &*event.detail), ("denied", reason));
        }
        let blocked = state.scan_dir.join("secdb");
        fs::write(&blocked, b"").unwrap();
        let (code, response) = response(
            &state,
            "POST",
            &path,
            &format!("{RELOAD}X-SecDB-Manifest: fixture\r\n"),
            body,
        );
        assert_eq!(code, 500);
        assert!(response.contains("Sec-DB staging unavailable"));
        let event = &state.audit.list(1)[0];
        assert_eq!(
            (&*event.actor, &*event.status, &*event.detail),
            ("service:reload", "failed", "Sec-DB staging unavailable")
        );
        fs::remove_file(blocked).unwrap();
    }
    assert_eq!(*state.secdb_path.read().unwrap(), original);
    let state = Arc::into_inner(state).unwrap();
    let headers = format!("{RELOAD}X-SecDB-Manifest: fixture\r\n");
    let publication = state
        .scan_dir
        .join("secdb")
        .join(format!("secdb-{}.json", sha256_hex(&bytes)));
    fs::create_dir_all(&publication).unwrap();
    let state = Arc::new(state);
    for (route, body) in [("secdb/upload", bytes.as_slice()), ("secdb/reload", b"{}")] {
        assert_eq!(request(&state, "POST", route, &headers, body), 500);
        let event = &state.audit.list(1)[0];
        assert_eq!(
            (&*event.status, &*event.detail),
            ("failed", "Sec-DB publication failed")
        );
    }
    fs::remove_dir(publication).unwrap();
    let mut state = Arc::into_inner(state).unwrap();
    if let Some(volume) = std::env::var_os("RHEL_TEST_FULL_VOLUME") {
        let original_dir = std::mem::replace(&mut state.scan_dir, PathBuf::from(volume));
        let shared = Arc::new(state);
        for (route, body) in [("secdb/upload", bytes.as_slice()), ("secdb/reload", b"{}")] {
            assert_eq!(request(&shared, "POST", route, &headers, body), 500);
            let event = &shared.audit.list(1)[0];
            assert_eq!(
                (&*event.status, &*event.detail),
                ("failed", "Sec-DB staging write failed")
            );
        }
        state = Arc::into_inner(shared).unwrap();
        state.scan_dir = original_dir;
    }
    let bad = b"invalid json";
    state.secdb_verifier = Some(Box::new(FixtureVerifier(sha256_hex(bad))));
    fs::write(&state.secdb_source, bad).unwrap();
    let state = Arc::new(state);
    let headers = format!("{RELOAD}X-SecDB-Manifest: fixture\r\n");
    for (path, body) in [("secdb/upload", bad.as_slice()), ("secdb/reload", b"{}")] {
        assert_eq!(request(&state, "POST", path, &headers, body), 500);
        assert_eq!(state.audit.list(1)[0].detail, "invalid Sec-DB format");
        assert_eq!(state.audit.list(1)[0].status, "failed");
    }
    assert!(state.secdb_sha256.read().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn deployment_links_and_read_only_import_directories_reload_over_http() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    let scratch = tempfile::tempdir().unwrap();
    let local = scratch.path().join("input.json");
    fs::copy(&state.secdb_source, &local).unwrap();
    fs::set_permissions(&local, fs::Permissions::from_mode(0o444)).unwrap();
    let source = std::env::var_os("RHEL_TEST_ROOT_OWNED_SECDB")
        .map(PathBuf::from)
        .unwrap_or(local);
    if std::env::var_os("RHEL_TEST_ROOT_OWNED_SECDB").is_some() {
        assert_eq!(source.metadata().unwrap().uid(), 0);
        assert!(current_privilege_status(false).is_non_root);
        assert_eq!(
            fs::read_to_string("/proc/sys/fs/protected_hardlinks")
                .unwrap()
                .trim(),
            "1"
        );
        assert!(fs::OpenOptions::new().write(true).open(&source).is_err());
    }
    let alias = tmp.path().join("input");
    symlink(source.parent().unwrap(), &alias).unwrap();
    let current = tmp.path().join("current");
    symlink(&source, &current).unwrap();
    state.secdb_source = current.clone();
    state.secdb_import_dir = source.parent().unwrap().into();
    *state.secdb_path.write().unwrap() = current.to_string_lossy().into();
    let digest = sha256_hex(&fs::read(&source).unwrap());
    state.secdb_verifier = Some(Box::new(FixtureVerifier(digest.clone())));
    let state = Arc::new(state);
    let headers = format!("{RELOAD}X-SecDB-Manifest: fixture\r\n");
    assert_eq!(
        request(&state, "POST", "secdb/reload", &headers, b"{}"),
        200
    );
    let replacement = tmp.path().join("next-link");
    symlink(tmp.path().join("missing-target"), &replacement).unwrap();
    fs::rename(&replacement, &current).unwrap();
    assert_eq!(
        request(&state, "POST", "secdb/reload", &headers, b"{}"),
        500
    );
    assert_eq!(state.audit.list(1)[0].status, "failed");
    assert_eq!(*state.secdb_sha256.read().unwrap(), digest);
    symlink(&source, &replacement).unwrap();
    fs::rename(&replacement, &current).unwrap();
    let alternate = alias.join(source.file_name().unwrap());
    for body in [
        "{}".into(),
        obj(vec![(
            "db_path",
            JsonValue::String(alternate.to_string_lossy().into()),
        )])
        .to_json_pretty(),
    ] {
        assert_eq!(
            request(&state, "POST", "secdb/reload", &headers, body.as_bytes()),
            200
        );
        assert_eq!(*state.secdb_sha256.read().unwrap(), digest);
    }
    assert_eq!(
        Path::new(&*state.secdb_path.read().unwrap()).parent(),
        Some(state.scan_dir.join("secdb").as_path())
    );
}

#[cfg(unix)]
#[test]
fn bare_deployment_uses_working_directory_for_input_only() {
    // Use a child so changing cwd cannot interfere with parallel server tests.
    if std::env::var_os("RHEL_TEST_BARE_CWD").is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().join("crates/server");
        fs::create_dir_all(&cwd).unwrap();
        std::os::unix::fs::symlink(
            fs::canonicalize("../../data").unwrap(),
            tmp.path().join("data"),
        )
        .unwrap();
        fs::copy("../../data/sec-db/rhel9-sec-db.json", cwd.join("bare.json")).unwrap();
        fs::copy(cwd.join("bare.json"), cwd.join("alternate.json")).unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .current_dir(cwd)
            .env("RHEL_TEST_BARE_CWD", "1")
            .args([
                "--exact",
                "tests::maintenance_http::bare_deployment_uses_working_directory_for_input_only",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    state.secdb_source = PathBuf::from("bare.json");
    state.secdb_import_dir = secdb_import::parent_dir(&state.secdb_source).into();
    *state.secdb_path.write().unwrap() = "bare.json".into();
    state.secdb_verifier = Some(Box::new(FixtureVerifier(sha256_hex(
        &fs::read("bare.json").unwrap(),
    ))));
    let state = Arc::new(state);
    for body in [b"{}".as_slice(), br#"{"db_path":"alternate.json"}"#] {
        assert_eq!(
            request(
                &state,
                "POST",
                "secdb/reload",
                &format!("{RELOAD}X-SecDB-Manifest: fixture\r\n"),
                body
            ),
            200
        );
    }
    assert!(Path::new(&*state.secdb_path.read().unwrap()).starts_with(state.scan_dir.join("secdb")));
}

#[test]
fn signed_database_survives_restart_and_rejects_replay_or_changed_bytes() {
    use rhel_crypto::{self as crypto, Document};
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let mut state = configured(dir);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let validity = crypto::Validity {
        created_at: now - 1,
        expires_at: now + 600,
    };
    let fresh = || {
        let mut buf = [0; 32];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut buf)
            .unwrap();
        crypto::SigningKey::from_bytes(&buf)
    };
    let root = fresh();
    let release = fresh();
    let policy = crypto::KeyPolicy {
        generation: 1,
        validity,
        active: [(crypto::key_id(&release), crypto::Role::Bundle)].into(),
        revoked: Default::default(),
    }
    .sign(&root)
    .unwrap();
    let trust = trust_fixture::trust_directory(crypto::key_id(&root), &policy).unwrap();
    let bytes = fs::read(&state.secdb_source).unwrap();
    let manifest = crypto::BundleManifest {
        snapshot_id: "secdb".into(),
        sequence_number: 3,
        validity,
        blobs: [(crypto::sha256(&bytes), bytes.len() as u64)].into(),
    }
    .sign(&release, policy)
    .unwrap();
    let wire = String::from_utf8(crypto::encode(&manifest).unwrap()).unwrap();
    state.secdb_verifier = Some(Box::new(
        rhel_trust_store::LocalPolicy::open(trust.path()).unwrap(),
    ));
    state.upload_and_reload_secdb(&bytes, None, &wire).unwrap();
    let scans = state.scan_dir.clone();
    let source = state.secdb_source.clone();
    drop(state);
    let (published, digest) = secdb_import::restore(&scans, &source).unwrap();
    assert_ne!(published, source);
    assert_eq!(digest, sha256_hex(&bytes));
    let mut restarted = make_test_state(dir);
    restarted.secdb_verifier = Some(Box::new(
        rhel_trust_store::LocalPolicy::open(trust.path()).unwrap(),
    ));
    assert!(matches!(
        restarted.upload_and_reload_secdb(&bytes, None, &wire),
        Err(secdb_import::ImportError::Signature(_))
    ));
    fs::write(published, b"changed after publication").unwrap();
    assert!(secdb_import::restore(&scans, &source).is_err());
}

#[test]
fn identity_headers_cannot_read_inventory_or_issue_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    for (method, path) in [
        ("GET", "audit"),
        ("GET", "scans"),
        ("POST", "scans/rpmdb"),
        ("POST", "tokens/enrollment"),
        ("POST", "hosts/register"),
        ("POST", "campaigns"),
        ("DELETE", "agents/id"),
    ] {
        assert_eq!(
            request(&state, method, path, "X-Admin-User: ziozzang\r\n", b"{}"),
            401
        );
    }
    assert_eq!(request(&state, "GET", "audit", ADMIN, b""), 200);
}

#[test]
fn console_serves_only_external_scripts_and_uses_inert_action_arguments() {
    let html = INDEX_HTML;
    assert!(html.contains("<script src=\"/console.js\"></script>"));
    let js = include_str!("../../web/console.js");
    for page in [html, js] {
        for handler in [
            "onclick=",
            "onchange=",
            "oninput=",
            "onkeydown=",
            "eval(",
            "new Function(",
        ] {
            assert!(!page.contains(handler));
        }
    }
    assert!(js.contains("escapeHtml(job.result_log"));
    assert!(js.contains("escapeHtml(e.detail"));
}

#[test]
fn console_response_restricts_script_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    for path in ["/", "/console.js"] {
        let response = exchange_wire(
            &state,
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
        );
        let (headers, _) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 "));
        let policy = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Security-Policy: "))
            .unwrap();
        let directives: Vec<_> = policy.split(';').map(str::trim).collect();
        assert!(directives.contains(&"script-src 'self'"));
        assert!(directives.contains(&"default-src 'none'"));
        assert!(headers
            .lines()
            .any(|line| line == "X-Content-Type-Options: nosniff"));
    }
}

#[test]
fn secdb_job_queue_rejects_wrong_role_and_bad_input() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    // 최고 관리자 토큰으로는 저장소 관리(reload) 역할이 필요한 작업 큐를 쓸 수 없다.
    assert_eq!(
        request(
            &state,
            "POST",
            "secdb/jobs",
            ADMIN,
            br#"{"kind":"build_all"}"#
        ),
        403
    );
    // 올바르지 않은 요청 값은 한국어 오류로 안내한다.
    for (body, fragment) in [
        (r#"{"kind":"explode"}"#, "알 수 없는 작업 종류"),
        (
            r#"{"kind":"build_all","rhel_versions":["99"]}"#,
            "7 이상 30 이하",
        ),
        (r#"{"kind":"build_all","arch":"riscv"}"#, "아키텍처"),
        (
            r#"{"kind":"collect","feed":"unknown"}"#,
            "알 수 없는 수집 대상",
        ),
        (
            r#"{"kind":"collect","feed":"csaf-vex-changes"}"#,
            "기준 시각(feed_since",
        ),
        (
            r#"{"kind":"collect","feed":"csaf-vex","feed_cve":"BAD-1"}"#,
            "CVE 번호 형식",
        ),
        (
            r#"{"kind":"collect","feed":"nvd","feed_since":"2026-01-01T00:00:00Z"}"#,
            "함께 지정하거나 함께 비워야",
        ),
        (r#"{"kind":"sync"}"#, ".sqlite 또는 .sqlite.zst 형식"),
        ("not json", "invalid json"),
    ] {
        let (code, response) = response(
            &state,
            "POST",
            "/api/v1/secdb/jobs",
            RELOAD,
            body.as_bytes(),
        );
        assert_eq!(code, 400, "{body}");
        assert!(response.contains(fragment), "{body} -> {response}");
    }
    // 목록과 반입 준비 상태는 저장소 관리 토큰으로만 읽을 수 있다.
    let (code, body) = response(&state, "GET", "/api/v1/secdb/import-status", RELOAD, b"");
    assert_eq!(code, 200);
    assert!(body.contains("\"verifier_available\":false"));
    let (code, _) = response(&state, "GET", "/api/v1/secdb/jobs", RELOAD, b"");
    assert_eq!(code, 200);
}

#[test]
fn secdb_job_queue_runs_builder_and_serves_artifacts() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    let (code, body) = response(
        &state,
        "POST",
        "/api/v1/secdb/jobs",
        RELOAD,
        br#"{"kind":"build_all","rhel_versions":["9"],"arch":"aarch64"}"#,
    );
    assert_eq!(code, 201);
    let job = json::parse(&body).unwrap();
    let job_id = job.get_str("job_id");
    assert!(job_id.starts_with("sj-"));
    assert_eq!(job.get_str("status"), "queued");
    assert_eq!(job.get_str("created_by"), "service:reload");
    assert!(job
        .get_string_vec("command")
        .iter()
        .any(|c| c.contains("build-all")));

    let command = job.get_string_vec("command");
    assert!(command
        .windows(2)
        .any(|pair| pair == ["--output", "rhel9-secdb.sqlite.zst"]));

    let finished = wait_for_terminal(&state, &job_id);
    assert_eq!(finished.get_str("status"), "succeeded");
    let artifacts = finished
        .get("artifacts")
        .and_then(|a| a.as_array())
        .unwrap();
    let names: Vec<String> = artifacts.iter().map(|a| a.get_str("name")).collect();
    assert!(names.contains(&"rhel9-secdb.sqlite.zst".to_string()));
    assert!(names.contains(&"rhel9-secdb.sqlite.zst.sha256".to_string()));

    // 산출물을 내려받고 로그를 확인할 수 있다.
    let (code, body) = response(
        &state,
        "GET",
        &format!("/api/v1/secdb/jobs/{job_id}/artifacts/rhel9-secdb.sqlite.zst"),
        RELOAD,
        b"",
    );
    assert_eq!(code, 200);
    assert_eq!(body, "fake-data");
    let (code, _) = response(
        &state,
        "GET",
        &format!("/api/v1/secdb/jobs/{job_id}/artifacts/..%2Frunner.log"),
        RELOAD,
        b"",
    );
    assert_eq!(code, 404);
    let (code, log) = response(
        &state,
        "GET",
        &format!("/api/v1/secdb/jobs/{job_id}/log"),
        RELOAD,
        b"",
    );
    assert_eq!(code, 200);
    assert!(log.contains("fake step"));

    // 끝난 작업은 지울 수 있고, 지운 뒤에는 조회되지 않는다.
    let (code, _) = response(
        &state,
        "DELETE",
        &format!("/api/v1/secdb/jobs/{job_id}"),
        RELOAD,
        b"",
    );
    assert_eq!(code, 200);
    let (code, _) = response(
        &state,
        "GET",
        &format!("/api/v1/secdb/jobs/{job_id}"),
        RELOAD,
        b"",
    );
    assert_eq!(code, 404);
    // 생성·완료·내려받기·삭제 기록이 감사 로그에 남는다.
    let events = state.audit.list(50);
    let actions: Vec<String> = events.iter().map(|e| e.action.clone()).collect();
    for expected in [
        "secdb.job.create",
        "secdb.job.finish",
        "secdb.job.artifact",
        "secdb.job.delete",
    ] {
        assert!(actions.contains(&expected.to_string()), "{actions:?}");
    }
    let (valid, _) = state.audit.verify_chain();
    assert!(valid);
}

#[test]
fn web_session_login_cookie_and_csrf_protection() {
    let tmp = tempfile::tempdir().unwrap();
    let disabled = Arc::new(configured(tmp.path()));
    assert_eq!(
        request(
            &disabled,
            "POST",
            "auth/login",
            "",
            br#"{"username":"admin","password":"secret"}"#
        ),
        503
    );

    let mut state = configured(tmp.path());
    state.web_auth = web_auth::WebAuth::new("admin", "session-pass-123");
    let state = Arc::new(state);

    // Wrong password rejected.
    assert_eq!(
        request(
            &state,
            "POST",
            "auth/login",
            "",
            br#"{"username":"admin","password":"wrong"}"#
        ),
        401
    );

    // Correct password issues HttpOnly SameSite=Strict cookie.
    let login_body = r#"{"username":"admin","password":"session-pass-123"}"#;
    let login_wire = format!(
        "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        login_body.len(),
        login_body
    );
    let login_raw = exchange_wire(&state, login_wire.as_bytes());
    let (headers, _) = login_raw.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 "));
    let set_cookie = headers
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .expect("Set-Cookie header");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap();
    let cookie_hdr = format!("Cookie: {cookie_pair}\r\n");

    // Cookie authenticates both reload and superadmin read endpoints without re-entering tokens.
    assert_eq!(
        request(&state, "GET", "repocache/config", &cookie_hdr, b""),
        200
    );
    assert_eq!(
        request(&state, "GET", "system/status", &cookie_hdr, b""),
        200
    );

    // Mutating request via cookie without CSRF header is rejected with 403.
    assert_eq!(
        request(&state, "POST", "repos/reload", &cookie_hdr, b"{}"),
        403
    );
    // With X-Requested-With: rhel-console, mutation succeeds.
    let csrf_hdr = format!("{cookie_hdr}X-Requested-With: rhel-console\r\n");
    assert_eq!(
        request(&state, "POST", "repos/reload", &csrf_hdr, b"{}"),
        200
    );

    // Logout revokes the cookie immediately.
    assert_eq!(request(&state, "POST", "auth/logout", &csrf_hdr, b""), 200);
    assert_eq!(
        request(&state, "GET", "system/status", &cookie_hdr, b""),
        401
    );
    let (valid, _) = state.audit.verify_chain();
    assert!(valid);
}

#[test]
fn spdx_scan_upload_and_standalone_package_analysis_work_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));

    let spdx = serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "/image.tar",
        "creationInfo": { "created": "2026-12-09T00:00:00Z" },
        "packages": [
            {
                "name": "openssl-libs",
                "SPDXID": "SPDXRef-Package-rpm-openssl-libs",
                "versionInfo": "1:3.0.7-24.el9",
                "sourceInfo": "acquired package info from RPM DB: /var/lib/rpm/rpmdb.sqlite",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rhel-9.4&epoch=1&upstream=openssl-3.0.7-24.el9.src.rpm"
                    }
                ]
            },
            {
                "name": "chardet",
                "SPDXID": "SPDXRef-Package-python-chardet",
                "versionInfo": "4.0.0",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/chardet@4.0.0"
                    }
                ]
            }
        ]
    });
    let spdx_bytes = spdx.to_string().into_bytes();
    let headers = format!("{ADMIN}X-Filename: rhel9-spdx-host.spdx.json\r\n");
    let (code, body) = response(&state, "POST", "/api/v1/scans", &headers, &spdx_bytes);
    assert_eq!(code, 201, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(created["hostname"], "rhel9-spdx-host");
    assert_eq!(created["os_version"], "9.4");
    assert_eq!(created["total_packages"], 1);
    assert!(created["vulnerable_packages"].as_u64().unwrap() >= 1);

    // Scan-independent package analysis works without any scan_id.
    let (code, analyze_body) = response(
        &state,
        "POST",
        "/api/v1/repocache/analyze",
        "",
        br#"{"packages":["openssl"],"os_version":"9.4","arch":"x86_64"}"#,
    );
    assert_eq!(code, 200, "{analyze_body}");
    let analyzed: serde_json::Value = serde_json::from_str(&analyze_body).unwrap();
    assert_eq!(analyzed["os_version"], "9.4");
    assert!(!analyzed["download_manifest"].as_array().unwrap().is_empty());
    assert!(!analyzed["build_srpms"].as_array().unwrap().is_empty());
    assert!(!analyzed["graph"]["nodes"].as_array().unwrap().is_empty());

    // Fuzzy subsequence & typo search return ranked candidates and suggestions.
    for query in ["ossl", "opensl"] {
        let (code, search_body) = response(
            &state,
            "GET",
            &format!("/api/v1/repocache/packages?q={query}&arch=x86_64&limit=10"),
            "",
            b"",
        );
        assert_eq!(code, 200, "{query}: {search_body}");
        let items: serde_json::Value = serde_json::from_str(&search_body).unwrap();
        assert!(
            items
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "openssl"),
            "expected fuzzy query {query} to match openssl: {items}"
        );
    }
    let (code, sug_body) = response(
        &state,
        "POST",
        "/api/v1/repocache/analyze",
        "",
        br#"{"packages":["ossl"],"os_version":"9.4","arch":"x86_64"}"#,
    );
    assert_eq!(code, 200, "{sug_body}");
    let sug: serde_json::Value = serde_json::from_str(&sug_body).unwrap();
    assert!(sug["suggestions"]["ossl"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "openssl"));
}

#[test]
fn secdb_job_failure_reports_reason_and_sync_copies_database() {
    let tmp = tempfile::tempdir().unwrap();
    let state = configured(tmp.path());
    // 서버가 쓰는 Sec-DB를 sqlite 계열로 바꿔 증분 갱신 대상을 만든다.
    let db_file = tmp.path().join("active.sqlite.zst");
    fs::write(&db_file, b"stub-sqlite-zst").unwrap();
    *state.secdb_path.write().unwrap() = db_file.to_string_lossy().into_owned();
    let state = Arc::new(state);

    // 실패 표지를 만들어 둔 뒤 작업을 걸면 실패 사유가 한국어로 남는다.
    fs::write(tmp.path().join("fail-next"), b"1").unwrap();
    let (code, body) = response(
        &state,
        "POST",
        "/api/v1/secdb/jobs",
        RELOAD,
        br#"{"kind":"sync","rhel_versions":[9]}"#,
    );
    assert_eq!(code, 201);
    let job_id = json::parse(&body).unwrap().get_str("job_id");
    let finished = wait_for_terminal(&state, &job_id);
    assert_eq!(finished.get_str("status"), "failed");
    assert_eq!(finished.get_f64("exit_code") as i32, 4);
    assert!(finished.get_str("error").contains("종료 코드 4"));

    // 표지가 없으면 증분 갱신이 성공하고 원본 복사본이 산출물로 남는다.
    let (code, body) = response(
        &state,
        "POST",
        "/api/v1/secdb/jobs",
        RELOAD,
        br#"{"kind":"sync","rhel_versions":[9]}"#,
    );
    assert_eq!(code, 201);
    let job_id = json::parse(&body).unwrap().get_str("job_id");
    let finished = wait_for_terminal(&state, &job_id);
    assert_eq!(finished.get_str("status"), "succeeded");
    let names: Vec<String> = finished
        .get("artifacts")
        .and_then(|a| a.as_array())
        .unwrap()
        .iter()
        .map(|a| a.get_str("name"))
        .collect();
    assert!(names.contains(&"secdb-input.sqlite.zst".to_string()));
    // 원본은 그대로 남아 있다.
    assert_eq!(fs::read(&db_file).unwrap(), b"stub-sqlite-zst");
    // 진행 중이 아닌 작업만 지울 수 있다는 확인은 생략한다(위 시험에서 삭제 경로 검증).
}

fn wait_for_terminal(state: &Arc<AppState>, job_id: &str) -> JsonValue {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let (code, body) = response(
            state,
            "GET",
            &format!("/api/v1/secdb/jobs/{job_id}"),
            RELOAD,
            b"",
        );
        assert_eq!(code, 200);
        let job = json::parse(&body).unwrap();
        let status = job.get_str("status");
        if status == "succeeded" || status == "failed" {
            return job;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "작업이 제한 시간 안에 끝나지 않았습니다: {status}"
        );
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
}

#[test]
fn request_limits_apply_before_authentication_and_body_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    state.limits.body_bytes = 4;
    state.limits.scan_bytes = 6;
    state.limits.header_bytes = 128;
    state.limits.header_count = 2;
    let state = Arc::new(state);
    for (path, length, status) in [
        ("repos/resolve-deps", 5, 413),
        ("absent", 5, 413),
        ("scans", 7, 413),
        ("scans", 6, 401),
        ("system/stop", 4, 401),
    ] {
        let head = format!("POST /api/v1/{path} HTTP/1.1\r\nContent-Length: {length}\r\n\r\n");
        assert_eq!(exchange(&state, head.as_bytes()).0, status);
    }
    for head in [
        format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(128)),
        format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(128)),
        "GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n".into(),
        "GET / HTTP/1.1\r\n".into(),
        "POST /api/v1/repos/resolve-deps HTTP/1.1\r\nContent-Length: 4\r\n\r\na".into(),
    ] {
        assert_eq!(exchange(&state, head.as_bytes()).0, 400);
    }
    assert_eq!(request(&state, "GET", "health", "", b""), 200);
}

#[test]
fn repository_endpoints_reject_invalid_names_before_changing_config() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    let before = fs::read(&state.repo_config_path).unwrap();
    for (method, path, body) in [
        ("DELETE", "repocache/sources/%2e%2e", ""),
        (
            "POST",
            "repocache/config",
            r#"{"replace_repositories":true,"repositories":[{"repo_id":"../sample","source_url":"local"}]}"#,
        ),
        (
            "POST",
            "repocache/sync",
            r#"{"sources":[{"repo_id":"../sample","source_url":"local"}]}"#,
        ),
    ] {
        assert_eq!(request(&state, method, path, RELOAD, body.as_bytes()), 400);
    }
    assert_eq!(fs::read(&state.repo_config_path).unwrap(), before);
}

#[test]
fn scan_uploads_check_names_owner_and_collisions_before_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(configured(tmp.path()));
    let header = |host| {
        let (_, secret) = state
            .auth
            .register_host_direct(host, "", "", "", Default::default(), "", false)
            .unwrap();
        format!("Authorization: Bearer {secret}\r\n")
    };
    let one = header("node-one");
    let two = header("node-two");
    let submit = |auth: &str, host: &str, id: &str| {
        let body = obj(vec![
            ("hostname", JsonValue::String(host.into())),
            ("scan_id", JsonValue::String(id.into())),
        ]);
        request(
            &state,
            "POST",
            "scans",
            auth,
            body.to_json_string().as_bytes(),
        )
    };
    let checkpoint = state.scan_dir.join("secdb").join("active.json");
    fs::create_dir(checkpoint.parent().unwrap()).unwrap();
    fs::write(&checkpoint, b"original").unwrap();
    assert_eq!(submit(&one, "node-one", "secdb/active"), 400);
    assert_eq!(submit(&one, "node-one", "../sample"), 400);
    assert_eq!(submit(&one, ".hidden", "sample"), 400);
    assert_eq!(submit(&one, "node-two", "sample"), 403);
    for (name, expected) in [("node-two", 403), ("../sample", 400)] {
        assert_eq!(
            request(
                &state,
                "POST",
                "scans/rpmdb",
                &format!("{one}X-Hostname: {name}\r\n"),
                b""
            ),
            expected
        );
    }
    assert_eq!(submit(&one, "node-one", "daily"), 201);
    let original = fs::read(
        state
            .scan_dir
            .join("records")
            .join(format!("{}.json", sha256_hex(b"daily"))),
    )
    .unwrap();
    assert_eq!(submit(&two, "node-two", "daily"), 409);
    assert_eq!(submit(&one, "node-one", "daily"), 409);
    assert_eq!(
        fs::read(
            state
                .scan_dir
                .join("records")
                .join(format!("{}.json", sha256_hex(b"daily")))
        )
        .unwrap(),
        original
    );
    let mut restored = BTreeMap::new();
    state.records.load(&mut restored);
    assert_eq!(restored["daily"].hostname, "node-one");
    assert_eq!(submit(&one, "node-one", ""), 201);
    assert_eq!(submit(&one, "node-one", ""), 201);
    let database = include_bytes!("../../../rhel-rpmdb/tests/fixtures/partial.sqlite");
    assert_eq!(request(&state, "POST", "scans/rpmdb", &one, database), 201);
    assert!(state
        .scans
        .read()
        .unwrap()
        .values()
        .any(|s| s.hostname == "node-one" && s.scan_id.contains("-rpmdb-")));

    let results = thread::scope(|scope| {
        let first = scope.spawn(|| submit(&one, "node-one", "shared"));
        let second = scope.spawn(|| submit(&two, "node-two", "shared"));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert!(matches!(results, [201, 409] | [409, 201]));
    assert_eq!(fs::read(checkpoint).unwrap(), b"original");
}

#[test]
fn migrated_scan_keeps_its_owner_and_linked_scan_files_are_rejected() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let mut state = configured(tmp.path());
    let legacy = state.scan_dir.join("daily.json");
    fs::write(&legacy, br#"{"scan_id":"daily","hostname":"original"}"#).unwrap();
    let legacy_raw = state.scan_dir.join("daily.rpmdb.sqlite");
    fs::write(&legacy_raw, b"original inventory").unwrap();
    state.records = scan_storage::ScanStorage::open(&state.scan_dir).unwrap();
    assert!(!legacy_raw.exists());
    let migrated_raw = state
        .scan_dir
        .join("records")
        .join(format!("{}.rpmdb.sqlite", sha256_hex(b"daily")));
    assert_eq!(fs::read(migrated_raw).unwrap(), b"original inventory");
    let mut restored = BTreeMap::new();
    state.records.load(&mut restored);
    state.scans = RwLock::new(restored);
    let state = Arc::new(state);
    assert_eq!(
        request(
            &state,
            "POST",
            "scans",
            ADMIN,
            br#"{"scan_id":"daily","hostname":"different"}"#
        ),
        409
    );
    assert!(!legacy.exists());
    let outside = tmp.path().join("untouched");
    fs::write(&outside, "before").unwrap();
    let file = state
        .scan_dir
        .join("records")
        .join(format!("{}.json", sha256_hex(b"new")));
    symlink(&outside, &file).unwrap();
    assert_eq!(
        request(
            &state,
            "POST",
            "scans",
            ADMIN,
            br#"{"scan_id":"new","hostname":"original"}"#
        ),
        500
    );
    assert_eq!(fs::read_to_string(outside).unwrap(), "before");
    assert!(!state.scans.read().unwrap().contains_key("new"));
}

#[test]
fn repocache_mirror_import_modules_advisories_and_profile_endpoints() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    use std::os::unix::fs::symlink;

    let gz = |raw: &[u8]| -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    };

    let tmp = tempfile::tempdir().unwrap();
    let mirror_root = tmp.path().join("nas-mirror");
    let repos_dir = mirror_root.join("repos");
    let state_dir = mirror_root.join("state");
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let write_repo =
        |repo_id: &str, primary: &str, modules: Option<&str>, updateinfo: Option<&str>| {
            let rd = repos_dir.join(repo_id).join("repodata");
            fs::create_dir_all(&rd).unwrap();
            let p_gz = gz(primary.as_bytes());
            fs::write(rd.join("primary.xml.gz"), &p_gz).unwrap();
            let mut xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <data type="primary">
    <checksum type="sha256">{}</checksum>
    <location href="repodata/primary.xml.gz"/>
    <size>{}</size>
    <open-size>{}</open-size>
  </data>"#,
                sha256_hex(&p_gz),
                p_gz.len(),
                primary.len()
            );
            if let Some(m) = modules {
                let m_gz = gz(m.as_bytes());
                fs::write(rd.join("modules.yaml.gz"), &m_gz).unwrap();
                xml.push_str(&format!(
                    r#"
  <data type="modules">
    <checksum type="sha256">{}</checksum>
    <location href="repodata/modules.yaml.gz"/>
    <size>{}</size>
    <open-size>{}</open-size>
  </data>"#,
                    sha256_hex(&m_gz),
                    m_gz.len(),
                    m.len()
                ));
            }
            if let Some(u) = updateinfo {
                let u_gz = gz(u.as_bytes());
                fs::write(rd.join("updateinfo.xml.gz"), &u_gz).unwrap();
                xml.push_str(&format!(
                    r#"
  <data type="updateinfo">
    <checksum type="sha256">{}</checksum>
    <location href="repodata/updateinfo.xml.gz"/>
    <size>{}</size>
    <open-size>{}</open-size>
  </data>"#,
                    sha256_hex(&u_gz),
                    u_gz.len(),
                    u.len()
                ));
            }
            xml.push_str("\n</repomd>\n");
            fs::write(rd.join("repomd.xml"), xml).unwrap();
        };

    let baseos_primary = r#"<?xml version="1.0"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="1">
  <package type="rpm">
    <name>openssl-libs</name><arch>x86_64</arch><version epoch="1" ver="3.0.7" rel="28.el9_4"/>
    <checksum type="sha256">1111aaaa</checksum>
    <time file="1710000010" build="1710000000"/>
    <size package="1000"/>
    <location href="Packages/openssl-libs.rpm"/>
    <format><rpm:provides><rpm:entry name="libssl.so.3()(64bit)"/></rpm:provides></format>
  </package>
</metadata>"#;
    let baseos_adv = r#"<?xml version="1.0"?>
<updates>
  <update type="bugfix">
    <id>RHBA-2024:1000</id>
    <issued date="2024-05-01"/>
    <title>openssl bugfix</title>
    <severity>None</severity>
  </update>
</updates>"#;
    write_repo(
        "rhel-9.4-baseos-x86_64",
        baseos_primary,
        None,
        Some(baseos_adv),
    );

    let app_primary = r#"<?xml version="1.0"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" packages="1">
  <package type="rpm">
    <name>ruby</name><arch>x86_64</arch><version epoch="0" ver="3.3.1" rel="2.el9_4"/>
    <checksum type="sha256">2222bbbb</checksum>
    <time file="1715000010" build="1715000000"/>
    <size package="2000"/>
    <location href="Packages/ruby.rpm"/>
    <format><rpm:requires><rpm:entry name="libssl.so.3()(64bit)"/></rpm:requires></format>
  </package>
</metadata>"#;
    let app_mods = "---\ndocument: modulemd\nversion: 2\ndata:\n  name: ruby\n  stream: \"3.3\"\n  version: 9040020240503183840\n  context: \"9\"\n  arch: x86_64\n  artifacts:\n    rpms:\n    - ruby-0:3.3.1-2.el9_4.x86_64\n---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  module: ruby\n  stream: \"3.3\"\n";
    let app_adv = r#"<?xml version="1.0"?>
<updates>
  <update type="security">
    <id>RHSA-2024:3100</id>
    <issued date="2024-05-15"/>
    <title>Important: ruby security update</title>
    <severity>Important</severity>
    <references><reference type="cve" id="CVE-2024-1234"/></references>
    <pkglist><collection><package name="ruby" epoch="0" version="3.3.1" release="2.el9_4" arch="x86_64"/></collection></pkglist>
  </update>
</updates>"#;
    write_repo(
        "rhel-9.4-appstream-x86_64",
        app_primary,
        Some(app_mods),
        Some(app_adv),
    );

    let epel_primary = r#"<?xml version="1.0"?><metadata xmlns="http://linux.duke.edu/metadata/common" packages="0"></metadata>"#;
    write_repo("epel-9-x86_64", epel_primary, None, None);

    // Unpublished mirror directory must be skipped by discovery.
    write_repo("unpublished-repo", epel_primary, None, None);
    fs::write(
        state_dir.join("unpublished-repo.report.json"),
        r#"{"published":false}"#,
    )
    .unwrap();

    let mut state = configured(tmp.path());
    state.allowed_mirror_roots = vec![mirror_root.clone()];
    state.web_auth = web_auth::WebAuth::new("admin", "mirror-pass-123");
    let state = Arc::new(state);

    let import_body = obj(vec![
        (
            "mirror_root",
            JsonValue::String(mirror_root.to_string_lossy().to_string()),
        ),
        ("enable", JsonValue::Bool(true)),
        ("sync", JsonValue::Bool(true)),
    ])
    .to_json_pretty();

    // Anonymous and wrong-role requests are rejected.
    for (method, path, body) in [
        ("POST", "repocache/mirror/import", import_body.as_bytes()),
        ("GET", "repocache/modules", b"".as_slice()),
        ("GET", "repocache/advisories", b"".as_slice()),
        ("GET", "repocache/profile?os_version=9.4", b"".as_slice()),
    ] {
        assert_eq!(
            request(&state, method, path, "", body),
            401,
            "{method} {path}"
        );
        assert_eq!(
            request(&state, method, path, ADMIN, body),
            403,
            "{method} {path}"
        );
    }

    // Cookie POST without CSRF header fails with 403.
    let login_body = r#"{"username":"admin","password":"mirror-pass-123"}"#;
    let wire = exchange_wire(
        &state,
        format!(
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        )
        .as_bytes(),
    );
    let (login_head, _) = wire.split_once("\r\n\r\n").unwrap();
    assert!(login_head.starts_with("HTTP/1.1 200 "), "{login_head}");
    let cookie = login_head
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let cookie_hdr = format!("Cookie: {cookie}\r\n");
    assert_eq!(
        request(
            &state,
            "POST",
            "repocache/mirror/import",
            &cookie_hdr,
            import_body.as_bytes()
        ),
        403
    );

    // Disallowed/traversal/symlinked mirror paths fail with 400.
    let outside = tmp.path().join("outside-mirror");
    fs::create_dir_all(outside.join("repos")).unwrap();
    let sym_mirror = tmp.path().join("sym-mirror");
    symlink(&mirror_root, &sym_mirror).unwrap();
    for bad_req in [
        r#"{"mirror_root":""}"#.to_string(),
        r#"{"mirror_root":"/tmp/../etc"}"#.to_string(),
        format!(r#"{{"mirror_root":"{}"}}"#, outside.display()),
        format!(r#"{{"mirror_root":"{}"}}"#, sym_mirror.display()),
        format!(
            r#"{{"mirror_root":"{}","only":["../bad"]}}"#,
            mirror_root.display()
        ),
    ] {
        assert_eq!(
            request(
                &state,
                "POST",
                "repocache/mirror/import",
                RELOAD,
                bad_req.as_bytes()
            ),
            400,
            "{bad_req}"
        );
    }

    // Authenticated mirror import + sync succeeds.
    let (code, body) = response(
        &state,
        "POST",
        "/api/v1/repocache/mirror/import",
        RELOAD,
        import_body.as_bytes(),
    );
    assert_eq!(code, 200, "{body}");
    let imp = json::parse(&body).unwrap();
    assert_eq!(imp.get_f64("discovered_count") as usize, 3);
    assert_eq!(imp.get_f64("imported_count") as usize, 3);
    assert!(imp.get_bool("synced"));
    let persisted = RepoServerConfig::load_or_init(&state.repo_config_path, None).unwrap();
    assert!(persisted
        .repositories
        .iter()
        .any(|r| r.repo_id == "rhel-9.4-baseos-x86_64" && r.priority == 10 && r.enabled));
    assert!(!persisted
        .repositories
        .iter()
        .any(|r| r.repo_id == "unpublished-repo"));

    // Query modules endpoint.
    let (code, mods_body) = response(
        &state,
        "GET",
        "/api/v1/repocache/modules?repo_id=rhel-9.4-appstream-x86_64",
        RELOAD,
        b"",
    );
    assert_eq!(code, 200, "{mods_body}");
    let mods_val = json::parse(&mods_body).unwrap();
    let mods_arr = mods_val.as_array().unwrap();
    assert_eq!(mods_arr.len(), 1);
    assert_eq!(mods_arr[0].get_str("module_name"), "ruby");
    assert!(mods_arr[0].get_bool("is_default"));
    assert_eq!(
        request(
            &state,
            "GET",
            "repocache/modules?repo_id=../bad",
            RELOAD,
            b""
        ),
        400
    );

    // Query advisories endpoint with CVE filter.
    let (code, adv_body) = response(
        &state,
        "GET",
        "/api/v1/repocache/advisories?cve=CVE-2024-1234&limit=10",
        RELOAD,
        b"",
    );
    assert_eq!(code, 200, "{adv_body}");
    let adv_val = json::parse(&adv_body).unwrap();
    let adv_arr = adv_val.as_array().unwrap();
    assert_eq!(adv_arr.len(), 1);
    assert_eq!(adv_arr[0].get_str("advisory_id"), "RHSA-2024:3100");

    // Query profile endpoint (EUS falls back to 9.4 non-EUS + epel).
    assert_eq!(
        request(&state, "GET", "repocache/profile", RELOAD, b""),
        400
    );
    let (code, prof_body) = response(
        &state,
        "GET",
        "/api/v1/repocache/profile?os_version=9.4&eus=true&tags=epel",
        RELOAD,
        b"",
    );
    assert_eq!(code, 200, "{prof_body}");
    let prof = json::parse(&prof_body).unwrap();
    assert!(prof.get_bool("fallback_used"));
    assert_eq!(
        prof.get_string_vec("repo_ids"),
        vec![
            "rhel-9.4-baseos-x86_64",
            "rhel-9.4-appstream-x86_64",
            "epel-9-x86_64"
        ]
    );

    // Health and package detail reflect rich metadata + build_time.
    let (code, health_body) = response(&state, "GET", "/api/v1/health", RELOAD, b"");
    assert_eq!(code, 200);
    let health = json::parse(&health_body).unwrap();
    assert_eq!(health.get_f64("repo_module_streams") as usize, 1);
    assert_eq!(health.get_f64("repo_advisories") as usize, 2);

    let (code, det_body) = response(
        &state,
        "GET",
        "/api/v1/repocache/package-detail?name=ruby&arch=x86_64&os_version=9.4",
        "",
        b"",
    );
    assert_eq!(code, 200, "{det_body}");
    let det = json::parse(&det_body).unwrap();
    assert_eq!(det.get_f64("build_time") as i64, 1715000000);
    assert_eq!(det.get_str("build_time_iso"), "2024-05-06T12:53:20Z");

    assert!(state
        .audit
        .list(20)
        .iter()
        .any(|e| e.action == "repocache.mirror.import" && e.status == "ok"));
}

#[test]
fn restart_persistence_retains_admins_tokens_agents_and_snapshots() {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    let tmp = tempfile::tempdir().unwrap();
    let rpmdb_raw = include_bytes!("../../../rhel-rpmdb/tests/fixtures/partial.sqlite");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(rpmdb_raw).unwrap();
    let rpmdb_gz = gz.finish().unwrap();
    let rpmdb_sha = sha256_hex(rpmdb_raw);

    let (ops_key, enroll_token, agent_id, agent_token, first_snapshot_id);
    {
        let state = Arc::new(configured(tmp.path()));

        // 1. Create a second admin via HTTP.
        let (code, body) = response(
            &state,
            "POST",
            "/api/v1/admins",
            ADMIN,
            br#"{"username":"ops-kim","display_name":"Kim Ops","email":"kim@internal","role":"operator"}"#,
        );
        assert_eq!(code, 201, "{body}");
        ops_key = json::parse(&body).unwrap().get_str("api_key");
        assert!(!ops_key.is_empty());

        // 2. Issue a multi-use bootstrap enrollment token with owner + tags.
        let (code, body) = response(
            &state,
            "POST",
            "/api/v1/tokens/enrollment",
            ADMIN,
            br#"{"label":"wave-persist","default_admin":"ops-kim","owner":"qa","tags":["prod","db"],"ttl_secs":3600,"max_uses":3}"#,
        );
        assert_eq!(code, 201, "{body}");
        enroll_token = json::parse(&body).unwrap().get_str("enrollment_token");
        assert!(!enroll_token.is_empty());

        // 3. Enroll host agent.
        let enroll_req = serde_json::json!({
            "enrollment_token": enroll_token,
            "hostname": "persisted-host",
            "os_name": "Rocky Linux",
            "os_version": "9.5",
            "arch": "x86_64",
            "kernel": "5.14.0-503.el9.x86_64",
            "root_capable": true,
            "service_mode": "daemon",
            "owner": "qa",
            "tags": ["container"],
            "meta": {
                "target_type": "host",
                "machine_id": "mid-12345"
            }
        });
        let (code, body) = response(
            &state,
            "POST",
            "/api/v1/agents/enroll",
            "",
            enroll_req.to_string().as_bytes(),
        );
        assert_eq!(code, 201, "{body}");
        let enr: serde_json::Value = serde_json::from_str(&body).unwrap();
        agent_id = enr["agent"]["agent_id"].as_str().unwrap().to_string();
        agent_token = enr["agent_token"].as_str().unwrap().to_string();

        // 4. Upload full snapshot with gzip raw rpmdb + /proc + /etc/dnf context.
        let snap_req = serde_json::json!({
            "hostname": "persisted-host",
            "os_name": "Rocky Linux",
            "os_version": "9.5",
            "arch": "x86_64",
            "kernel": "5.14.0-503.el9.x86_64",
            "service_mode": "daemon",
            "root_capable": true,
            "owner": "qa",
            "raw_rpmdb": {
                "compression": "gzip",
                "sha256": rpmdb_sha,
                "data_b64": BASE64.encode(&rpmdb_gz),
            },
            "os_release": { "id": "rocky", "version_id": "9.5" },
            "proc": {
                "available": true,
                "processes": [{"pid": 1, "comm": "systemd", "unit": "init.scope", "mapped_libs": ["/usr/lib64/libc.so.6"]}],
                "mapped_libs": ["/usr/lib64/libc.so.6"],
                "listeners": [],
                "services": [{"unit": "sshd.service", "state": "running"}]
            },
            "dnf": {
                "dnf_conf": {"installonly_limit": "3"},
                "modules": [{"name": "ruby", "stream": "3.3", "state": "enabled"}],
                "versionlock": ["openssl-1:3.0.7-27.el9_4.*"]
            }
        });
        let agt_auth = format!("Authorization: Bearer {agent_token}\r\n");
        let (code, body) = response(
            &state,
            "POST",
            &format!("/api/v1/agents/{agent_id}/snapshot"),
            &agt_auth,
            snap_req.to_string().as_bytes(),
        );
        assert_eq!(code, 201, "{body}");
        let snap_resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        first_snapshot_id = snap_resp["snapshot_id"].as_str().unwrap().to_string();
        assert_eq!(snap_resp["package_count"].as_u64().unwrap(), 1);
        assert_eq!(snap_resp["bad_blobs"].as_u64().unwrap(), 1);
        assert!(snap_resp["raw_rpmdb"]["present"].as_bool().unwrap());
        let blob_path = PathBuf::from(snap_resp["raw_rpmdb"]["path"].as_str().unwrap());
        assert!(blob_path.exists());
        assert!(blob_path
            .to_string_lossy()
            .contains(&format!("rpmdb/{agent_id}/")));
    }

    // 5. Reopen server state (simulating server restart).
    let state2 = Arc::new(configured(tmp.path()));
    assert!(state2.admins.verify_api_key(&ops_key).is_some());

    let (code, agents_body) = response(&state2, "GET", "/api/v1/agents", ADMIN, b"");
    assert_eq!(code, 200, "{agents_body}");
    let agents_list: serde_json::Value = serde_json::from_str(&agents_body).unwrap();
    let agt = agents_list
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["agent_id"] == agent_id)
        .expect("agent survives restart");
    assert_eq!(agt["hostname"], "persisted-host");
    assert_eq!(agt["os_version"], "9.5");
    assert_eq!(agt["kernel"], "5.14.0-503.el9.x86_64");
    assert_eq!(agt["owner"], "qa");
    assert_eq!(agt["service_mode"], "daemon");
    assert_eq!(agt["status"], "active");
    assert!(agt["last_seen_at"].as_u64().unwrap() > 0);
    assert!(agt["last_scan_at"].as_u64().unwrap() > 0);
    let tags = agt["tags"].as_array().unwrap();
    assert!(tags.iter().any(|t| t == "prod"));
    assert!(tags.iter().any(|t| t == "container"));

    let (code, snap_body) = response(
        &state2,
        "GET",
        &format!("/api/v1/agents/{agent_id}/snapshot"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{snap_body}");
    let snap: serde_json::Value = serde_json::from_str(&snap_body).unwrap();
    assert_eq!(snap["snapshot_id"], first_snapshot_id);
    assert_eq!(snap["package_count"], 1);
    assert_eq!(snap["mapped_libs_count"], 1);
    assert_eq!(snap["dnf"]["modules"][0]["name"], "ruby");
    assert!(snap["raw_rpmdb"]["present"].as_bool().unwrap());

    // 6. Persisted agent token & enrollment token continue working after restart.
    let agt_auth = format!("Authorization: Bearer {agent_token}\r\n");
    let (code, hb_body) = response(
        &state2,
        "POST",
        &format!("/api/v1/agents/{agent_id}/heartbeat"),
        &agt_auth,
        br#"{"state_hash":"other"}"#,
    );
    assert_eq!(code, 200, "{hb_body}");
    assert!(
        serde_json::from_str::<serde_json::Value>(&hb_body).unwrap()["upload_required"]
            .as_bool()
            .unwrap()
    );

    let enroll_req2 = serde_json::json!({
        "enrollment_token": enroll_token,
        "hostname": "persisted-host-2",
        "os_name": "Rocky Linux",
        "os_version": "9.5",
        "arch": "x86_64",
        "root_capable": false
    });
    let (code, body2) = response(
        &state2,
        "POST",
        "/api/v1/agents/enroll",
        "",
        enroll_req2.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{body2}");
}

#[test]
fn install_sh_and_downloads_validate_paths_and_serve_checksums() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let bin_dir = tmp.path().join("agent-bins");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_bin = b"#!/bin/sh\necho fake-scanner\n";
    let expected_sha = sha256_hex(fake_bin);
    fs::write(bin_dir.join("rhel-sec-scanner-linux-x86_64"), fake_bin).unwrap();
    symlink(
        tmp.path().join("outside"),
        bin_dir.join("rhel-sec-scanner-linux-aarch64"),
    )
    .unwrap();

    let mut state = configured(tmp.path());
    state.agent_bin_dir = Some(bin_dir);
    let state = Arc::new(state);

    // 1. `/install.sh` returns POSIX sh script with proper Content-Type.
    let wire = exchange_wire(
        &state,
        b"GET /install.sh HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
    );
    let (head, body) = wire.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert!(head.contains("Content-Type: text/x-shellscript; charset=utf-8"));
    assert!(body.starts_with("#!/bin/sh\n"));
    assert!(body.contains("RHEL_TOKEN"));
    assert!(body.contains("SHA256SUMS"));

    // 2. `/downloads/SHA256SUMS` and binary download succeed.
    let (code, sums) = response(&state, "GET", "/downloads/SHA256SUMS", "", b"");
    assert_eq!(code, 200, "{sums}");
    assert_eq!(
        sums.trim(),
        format!("{expected_sha}  rhel-sec-scanner-linux-x86_64")
    );

    let (code, bin_body) = response(
        &state,
        "GET",
        "/downloads/rhel-sec-scanner-linux-x86_64",
        "",
        b"",
    );
    assert_eq!(code, 200);
    assert_eq!(bin_body.as_bytes(), fake_bin);

    // 3. Symlinked artifact and traversal paths are rejected.
    assert_eq!(
        request(
            &state,
            "GET",
            "/downloads/rhel-sec-scanner-linux-aarch64",
            "",
            b""
        ),
        404
    );
    assert_eq!(
        request(&state, "GET", "/downloads/..%2Fetc%2Fpasswd", "", b""),
        400
    );
    assert_eq!(
        request(&state, "GET", "/downloads/unknown-file", "", b""),
        404
    );
}
