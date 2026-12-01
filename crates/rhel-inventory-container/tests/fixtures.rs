use rhel_inventory_container::*;
use std::{fs, io, path::Path};

#[test]
fn kubelet_keeps_valid_static_pod_when_neighbor_is_corrupt() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("config.yaml");
    let manifests = dir.path().join("manifests");
    fs::create_dir(&manifests)?;
    fs::write(&config, include_bytes!("fixtures/kubelet.yaml"))?;
    fs::write(
        manifests.join("api.yaml"),
        include_bytes!("fixtures/pod.yaml"),
    )?;
    fs::write(manifests.join("broken.yaml"), b"\xff: [")?;
    let mut out = Inventory::default();
    collect_kubelet(&mut out, &config, Path::new("/unused"));
    let value = serde_json::to_string(&out)?;
    assert!(!value.contains("SENTINEL"));
    assert_eq!(out.records.len(), 2);
    assert!(out
        .records
        .iter()
        .all(|r| r.evidence.iter().all(|e| e.captured_at_unix_ms > 0)));
    assert!(out.records.iter().any(|r|matches!(&r.asset,Asset::Pod{name,containers,..} if name=="api" && containers.len()==2 && containers.iter().any(|c|c.container_id.as_deref()==Some("containerd://abc")))));
    assert!(out
        .coverage
        .iter()
        .any(|c| c.evidence.source.ends_with("broken.yaml")
            && matches!(c.coverage, Coverage::None { .. })));
    Ok(())
}
#[test]
fn broken_oci_metadata_retains_task_and_records_missing_pid() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let task = dir.path().join("k8s.io").join("a".repeat(64));
    fs::create_dir_all(&task)?;
    fs::write(task.join("config.json"), b"{")?;
    let mut out = Inventory::default();
    collect_containerd_tasks(&mut out, dir.path());
    assert_eq!(out.records.len(), 1);
    assert!(out
        .coverage
        .iter()
        .any(|c| c.area == "oci_metadata" && matches!(c.coverage, Coverage::None { .. })));
    assert!(out
        .coverage
        .iter()
        .any(|c| c.area == "init_pid" && matches!(c.coverage, Coverage::None { .. })));
    Ok(())
}
#[test]
fn unusable_kubeconfig_does_not_log_credentials() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("kubeconfig");
    let data = r#"{"current-context":"local","contexts":[{"name":"local","context":{"cluster":"c","user":"u"}}],"clusters":[{"name":"c","cluster":{"server":"https://host"}}],"users":[{"name":"u","user":{"exec":{"command":"SENTINEL_DO_NOT_REPORT"}}}]}"#;
    fs::write(&config, data)?;
    let mut out = Inventory::default();
    collect_kube_api(&mut out, &config);
    assert!(!serde_json::to_string(&out)?.contains("SENTINEL"));
    assert!(out
        .coverage
        .iter()
        .any(|c| matches!(c.coverage, Coverage::None { .. })));
    Ok(())
}

#[test]
fn cri_joins_sandbox_and_keeps_good_row_beside_corrupt_one() -> io::Result<()> {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("cri.sock");
    let _listener = UnixListener::bind(&socket)?;
    let program = dir.path().join("crictl");
    fs::write(&program, include_bytes!("fixtures/crictl.sh"))?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
    let mut out = Inventory::default();
    collect_cri(&mut out, "containerd", &socket, &program);
    assert_eq!(out.records.len(), 3);
    assert!(out.records.iter().any(|r|matches!(&r.asset,Asset::Container(c) if c.pod.as_deref()==Some("example") && c.namespace.as_deref()==Some("ns") && c.image_digest.as_deref()==Some("sha256:abc"))));
    assert!(out
        .coverage
        .iter()
        .any(|c| c.area == "ListContainers" && matches!(c.coverage, Coverage::Partial { .. })));
    assert!(!serde_json::to_string(&out)?.contains("SENTINEL"));
    Ok(())
}

#[test]
fn disappearing_container_keeps_summary_and_never_issues_a_write() -> io::Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
    };
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&socket)?;
    let id = "a".repeat(64);
    let inspect = format!("/containers/{id}/json");
    let list =
        serde_json::json!([{"Id":id,"Names":["/fixture"],"State":"running"},{"Id":"bad/id"}])
            .to_string();
    let server = std::thread::spawn(move || -> io::Result<()> {
        for _ in 0..6 {
            let (mut stream, _) = listener.accept()?;
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let mut request = line.split_whitespace();
            assert_eq!(request.next(), Some("GET"));
            let route = request.next().ok_or(io::ErrorKind::InvalidData)?;
            let (status, body) = match route {
                "/version" => ("200 OK", r#"{"Version":"fixture"}"#),
                "/images/json?all=1&digests=1" | "/networks" => ("200 OK", "[]"),
                "/containers/json?all=1" => ("200 OK", list.as_str()),
                "/volumes" => ("200 OK", r#"{"Volumes":[]}"#),
                p if p == inspect => ("404 Not Found", "SENTINEL_DO_NOT_REPORT"),
                _ => return Err(io::Error::other("unexpected route")),
            };
            let mut header = String::new();
            loop {
                header.clear();
                if reader.read_line(&mut header)? == 0 || header == "\r\n" {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )?;
        }
        Ok(())
    });
    let mut out = Inventory::default();
    collect_engine(&mut out, EngineKind::Docker, &socket);
    server
        .join()
        .map_err(|_| io::Error::other("fixture server failed"))??;
    assert!(out.records.iter().any(|r|matches!(&r.asset,Asset::Container(c) if c.name.as_deref()==Some("fixture") && c.privileged.is_none())));
    assert!(out
        .coverage
        .iter()
        .any(|c| c.area == "containers" && matches!(c.coverage, Coverage::Partial { .. })));
    assert!(out.coverage.iter().any(|c| c.area == "container_inspect"
        && matches!(&c.coverage,Coverage::None{reason} if reason=="HTTP 404")));
    assert!(!serde_json::to_string(&out)?.contains("SENTINEL"));
    Ok(())
}
