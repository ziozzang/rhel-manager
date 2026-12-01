//! Opt-in probe for runtime/oracle comparisons. No network or engine access in
//! the default test suite. The caller chooses a new private output file.
use rhel_inventory_container::*;
use std::{env, fs::OpenOptions, io, os::unix::fs::OpenOptionsExt, path::Path};

#[test]
#[ignore = "requires an explicitly selected live fixture"]
fn live_snapshot() -> Result<(), Box<dyn std::error::Error>> {
    let mut inventory = Inventory::default();
    let input = env::var("INVENTORY_SOURCE").unwrap_or_default();
    let path = Path::new(&input);
    match env::var("INVENTORY_PROBE")?.as_str() {
        "host" => inventory = collect(),
        "docker" => collect_engine(&mut inventory, EngineKind::Docker, path),
        "podman" => collect_engine(&mut inventory, EngineKind::Podman, path),
        "cri" => collect_cri(
            &mut inventory,
            "containerd",
            path,
            Path::new(&env::var("INVENTORY_CRICTL")?),
        ),
        "kube" => collect_kube_api(&mut inventory, path),
        "kubelet" => collect_kubelet(&mut inventory, path, Path::new("/etc/kubernetes/manifests")),
        _ => return Err(io::Error::other("unknown test probe").into()),
    }
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(env::var("INVENTORY_OUTPUT")?)?;
    serde_json::to_writer(output, &inventory)?;
    Ok(())
}

/// Each line is a disposable container ID, in-container rpmdb path and size
/// measured by the test operator through an independent stat command.
#[test]
#[ignore = "requires host procfs and disposable containers"]
fn rootfs_handoff() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut inventory = Inventory::default();
    collect_engine(
        &mut inventory,
        EngineKind::Docker,
        Path::new("/run/docker.sock"),
    );
    let checks = std::fs::read_to_string(env::var("INVENTORY_DB_CHECKS")?)?;
    for line in checks.lines() {
        let mut parts = line.split_whitespace();
        let id = parts.next().ok_or("missing ID")?;
        let path = parts.next().ok_or("missing path")?;
        let size = parts.next().ok_or("missing size")?.parse::<u64>()?;
        let root = inventory
            .records
            .iter()
            .find_map(|r| match &r.asset {
                Asset::Container(c) if c.container_id == id => c.rootfs.as_ref(),
                _ => None,
            })
            .ok_or("fixture root not accessible")?;
        let mut f = root
            .root()
            .open_regular(Path::new(path), 128 * 1024 * 1024)?;
        assert_eq!(f.metadata()?.len(), size);
        let mut prefix = [0u8; 16];
        f.read_exact(&mut prefix)?;
        if path.ends_with(".sqlite") {
            assert_eq!(&prefix, b"SQLite format 3\0");
        }
        println!("{path} {size} bytes");
    }
    Ok(())
}
