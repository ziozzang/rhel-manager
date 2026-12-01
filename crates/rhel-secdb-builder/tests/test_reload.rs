use rhel_secdb_builder::notify::{
    compute_file_sha256, notify_server_reload, write_sha256_sidecar, ReloadPayload,
};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

#[test]
fn test_sha256_sidecar_and_reload_payload() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_db = tmp.path().join("rhel9-secdb.sqlite.zst");
    std::fs::write(&fake_db, b"mock-zstd-sqlite-payload").unwrap();

    let (size, digest) = compute_file_sha256(&fake_db).unwrap();
    assert_eq!(size, 24);
    assert_eq!(digest.len(), 64);

    let sidecar = write_sha256_sidecar(&fake_db, &digest).unwrap();
    let sidecar_text = std::fs::read_to_string(&sidecar).unwrap();
    assert_eq!(sidecar_text, format!("{digest}  rhel9-secdb.sqlite.zst\n"));

    let payload = ReloadPayload {
        db_path: fake_db.display().to_string(),
        size_bytes: size,
        sha256: digest.clone(),
        rebuilt_at: "2026-11-30T06:00:00Z".to_string(),
    };
    let json = serde_json::to_string(&payload).unwrap();
    assert!(json.contains(&digest));
    assert!(json.contains("\"size_bytes\":24"));
}

#[test]
fn test_server_reload_http_trigger() {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            eprintln!("skipping loopback socket test in restricted sandbox: {e}");
            return;
        }
        Err(e) => panic!("unexpected bind error: {e}"),
    };

    let tmp = tempfile::tempdir().unwrap();
    let fake_db = tmp.path().join("rhel9-secdb.sqlite.zst");
    std::fs::write(&fake_db, b"mock-zstd-sqlite-payload").unwrap();
    let (size, digest) = compute_file_sha256(&fake_db).unwrap();

    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<String>();

    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(&stream);
            let mut headers = String::new();
            let mut content_length = None;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                headers.push_str(&line);
            }
            let mut body = vec![0; content_length.unwrap()];
            reader.read_exact(&mut body).unwrap();
            tx.send(format!("{headers}\r\n{}", String::from_utf8(body).unwrap()))
                .unwrap();
            let body = r#"{"reloaded": true}"#;
            let resp=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let client = reqwest::blocking::Client::new();
    let url = format!("http://{addr}/api/v1/secdb/reload");
    let resp_body = notify_server_reload(
        &client,
        &url,
        Some("secret-token-123"),
        &fake_db,
        size,
        &digest,
    )
    .unwrap();
    assert!(resp_body.contains("\"reloaded\": true"));

    let captured = rx.recv().unwrap();
    assert!(captured.starts_with("POST /api/v1/secdb/reload HTTP/1.1"));
    assert!(captured
        .to_ascii_lowercase()
        .contains("authorization: bearer secret-token-123"));
    assert!(captured.contains(&digest));
    assert!(captured.contains("\"size_bytes\":24"));

    handle.join().unwrap();
}
