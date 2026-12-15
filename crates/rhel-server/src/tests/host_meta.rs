use super::*;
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

fn build_state(dir: &Path) -> Arc<AppState> {
    let mut state = make_test_state(dir);
    state.maintenance = Credentials::new("fixture-reload", "fixture-admin", "release-manager");
    if state.admins.find_active_admin("release-manager").is_none() {
        state
            .admins
            .create_admin("release-manager", "", "", "super_admin")
            .unwrap();
    }
    Arc::new(state)
}

#[test]
fn host_profile_metadata_separation_and_csv_bulk_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let state = build_state(tmp.path());

    // Unauthorized access to metadata endpoints must fail closed.
    let (unauth_code, _, _) = http_req(&state, "GET", "/api/v1/hosts/metadata/export.csv", "", b"");
    assert_eq!(unauth_code, 401);

    // 1. Create enrollment token & enroll a GPU/InfiniBand host with auto-facts.
    let (enroll_tok, _) = state
        .auth
        .create_enrollment_token_ext("gpu-lab", 3600, 4, "release-manager", "init-owner", vec![])
        .unwrap();

    let enroll_payload = serde_json::json!({
        "enrollment_token": enroll_tok,
        "hostname": "gpu-h100-01",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.4",
        "arch": "x86_64",
        "kernel": "5.14.0-427.13.1.el9_4.x86_64",
        "root_capable": true,
        "service_mode": "systemd-system",
        "hardware_facts": {
            "cpu": { "model_name": "AMD EPYC 9654", "logical_cores": 128, "physical_sockets": 2 },
            "memory": { "total_mib": 524288, "available_mib": 400000 },
            "disks": [{ "mountpoint": "/", "total_bytes": 100000000000u64, "free_bytes": 80000000000u64, "avail_bytes": 75000000000u64, "used_pct": 20.0 }],
            "network": [{ "name": "eth0", "operstate": "up", "ipv4": ["10.10.1.5"], "ipv6": [] }],
            "mac_mode": "off",
            "gpu": {
                "gpu_count": 4,
                "driver_version": "550.90.07",
                "pci_devices": [],
                "devices": [{ "name": "NVIDIA H100 80GB", "memory_total_mib": 81559, "driver_version": "550.90.07", "uuid": "GPU-A" }]
            },
            "infiniband": [{ "name": "mlx5_0", "ports": [{ "port": "1", "state": "4: ACTIVE", "link_rate": "400 Gb/sec" }] }]
        },
        "dnf_context": {
            "releasever": "9.4",
            "installonly_limit": "3",
            "running_kernel": "5.14.0-427.13.1.el9_4.x86_64",
            "active_modules": ["ruby:3.3"],
            "versionlock": ["openssl-1:3.0.7-27.el9_4.*"]
        }
    });
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/agents/enroll",
        "",
        enroll_payload.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));
    let enrolled: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let agent_id = enrolled["agent"]["agent_id"].as_str().unwrap().to_string();
    let agent_token = enrolled["agent_token"].as_str().unwrap().to_string();

    // 2. Operator edits metadata via PUT /api/v1/agents/:id/metadata.
    let meta_update = serde_json::json!({
        "owners": ["alice", "bob"],
        "description": "Primary AI training cluster node",
        "tags": { "env": "prod", "team": "ml" },
        "host_group": "ai-gpu",
        "criticality": "prod",
        "maintenance_window": "Sun 02:00-05:00",
        "location": "DC1-R04",
        "notes": "Requires drain before reboot"
    });
    let (code, _, body) = http_req(
        &state,
        "PUT",
        &format!("/api/v1/agents/{agent_id}/metadata"),
        ADMIN,
        meta_update.to_string().as_bytes(),
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let put_res: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(put_res["owners"], serde_json::json!(["alice", "bob"]));
    assert_eq!(put_res["criticality"], "prod");

    // 3. Agent uploads a fresh snapshot with updated HW/DNF facts & conflicting owner/tags.
    let snap_req = serde_json::json!({
        "hostname": "gpu-h100-01",
        "os_name": "Red Hat Enterprise Linux",
        "os_version": "9.4",
        "arch": "x86_64",
        "kernel": "5.14.0-503.el9.x86_64",
        "owner": "auto-daemon-should-not-overwrite",
        "tags": ["auto=tag"],
        "hardware_facts": {
            "cpu": { "model_name": "AMD EPYC 9654", "logical_cores": 192, "physical_sockets": 2 },
            "memory": { "total_mib": 1048576, "available_mib": 900000 },
            "disks": [{ "mountpoint": "/", "total_bytes": 200000000000u64, "free_bytes": 150000000000u64, "avail_bytes": 140000000000u64, "used_pct": 25.0 }],
            "network": [{ "name": "eth0", "operstate": "up", "ipv4": ["10.10.1.5"], "ipv6": [] }],
            "mac_mode": "off",
            "gpu": {
                "gpu_count": 8,
                "driver_version": "550.90.07",
                "pci_devices": [],
                "devices": [{ "name": "NVIDIA H100 80GB", "memory_total_mib": 81559, "driver_version": "550.90.07", "uuid": "GPU-B" }]
            },
            "infiniband": [
                { "name": "mlx5_0", "ports": [{ "port": "1", "state": "4: ACTIVE", "link_rate": "400 Gb/sec" }] },
                { "name": "mlx5_1", "ports": [{ "port": "1", "state": "4: ACTIVE", "link_rate": "400 Gb/sec" }] }
            ]
        },
        "dnf_context": {
            "releasever": "9.4",
            "installonly_limit": "5",
            "running_kernel": "5.14.0-503.el9.x86_64",
            "active_modules": ["ruby:3.3"],
            "versionlock": []
        },
        "packages": [],
        "services": []
    });
    let agt_auth = format!("Authorization: Bearer {agent_token}\r\n");
    let (code, _, body) = http_req(
        &state,
        "POST",
        &format!("/api/v1/agents/{agent_id}/snapshot"),
        &agt_auth,
        snap_req.to_string().as_bytes(),
    );
    assert_eq!(code, 201, "{}", String::from_utf8_lossy(&body));

    // 4. Verify GET /api/v1/agents/:id/profile returns updated HW/DNF facts AND preserved operator metadata.
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/agents/{agent_id}/profile"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let profile: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(profile["hardware_facts"]["cpu"]["logical_cores"], 192);
    assert_eq!(profile["hardware_facts"]["gpu"]["gpu_count"], 8);
    assert_eq!(profile["hardware_summary"]["ib_count"], 2);
    assert_eq!(profile["dnf_context"]["installonly_limit"], "5");
    assert_eq!(
        profile["operator_meta"]["owners"],
        serde_json::json!(["alice", "bob"])
    );
    assert_eq!(
        profile["operator_meta"]["description"],
        "Primary AI training cluster node"
    );
    assert_eq!(profile["operator_meta"]["tags"]["env"], "prod");
    assert_eq!(profile["operator_meta"]["host_group"], "ai-gpu");
    assert_eq!(profile["operator_meta"]["criticality"], "prod");
    assert_eq!(
        profile["operator_meta"]["maintenance_window"],
        "Sun 02:00-05:00"
    );

    // 5. Verify GET /api/v1/agents items are enriched with hardware_summary & operator_meta.
    let (code, _, body) = http_req(&state, "GET", "/api/v1/agents", ADMIN, b"");
    assert_eq!(code, 200);
    let agents: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    let listed = agents.iter().find(|a| a["agent_id"] == agent_id).unwrap();
    assert_eq!(listed["hardware_summary"]["cpu_cores"], 192);
    assert_eq!(listed["hardware_summary"]["mem_total_mib"], 1048576);
    assert_eq!(listed["hardware_summary"]["gpu_count"], 8);
    assert_eq!(listed["hardware_summary"]["ib_count"], 2);
    assert_eq!(listed["operator_meta"]["host_group"], "ai-gpu");

    // 6. Export CSV and bulk-import modified CSV via POST /api/v1/hosts/metadata/import.csv.
    let (code, head, csv_bytes) = http_req(
        &state,
        "GET",
        "/api/v1/hosts/metadata/export.csv",
        ADMIN,
        b"",
    );
    assert_eq!(code, 200);
    assert!(head.contains("text/csv"));
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    assert!(csv_text.contains("gpu-h100-01"));
    assert!(csv_text.contains("NVIDIA H100 80GB"));
    assert!(csv_text.contains("alice;bob"));

    let import_csv = format!(
        "agent_id,owners,description,tags,host_group,criticality,maintenance_window,location,notes\r\n\
         {agent_id},alice;carol,Updated via CSV,env=stage;rack=r5,ai-stage,stage,Sat 01:00-03:00,DC2,CSV bulk edit\r\n\
         unknown-host-99,dave,Ignored,env=dev,g,dev,Mon,DC3,none\r\n"
    );
    let (code, _, body) = http_req(
        &state,
        "POST",
        "/api/v1/hosts/metadata/import.csv",
        ADMIN,
        import_csv.as_bytes(),
    );
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
    let import_res: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(import_res["updated"], 1);
    assert_eq!(import_res["skipped"], 1);
    assert_eq!(import_res["errors"].as_array().unwrap().len(), 1);

    // Confirm updated operator metadata AND untouched hardware summary.
    let (code, _, body) = http_req(
        &state,
        "GET",
        &format!("/api/v1/agents/{agent_id}/profile"),
        ADMIN,
        b"",
    );
    assert_eq!(code, 200);
    let profile_after: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        profile_after["operator_meta"]["owners"],
        serde_json::json!(["alice", "carol"])
    );
    assert_eq!(profile_after["operator_meta"]["criticality"], "stage");
    assert_eq!(profile_after["hardware_summary"]["cpu_cores"], 192);
    assert_eq!(profile_after["hardware_summary"]["gpu_count"], 8);

    // 7. Verify audit log hash chain remained valid across all metadata writes & CSV imports.
    let (code, _, body) = http_req(&state, "GET", "/api/v1/audit", ADMIN, b"");
    assert_eq!(code, 200);
    let audit_resp: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(audit_resp["chain_valid"], true);
}
