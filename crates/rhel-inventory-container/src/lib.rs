//! Host-side, read-only Linux inventory. Each observation carries its source and
//! time. Always consume coverage together with the records, including empty lists.
#![cfg(target_os = "linux")]

mod cri;
mod engine;
mod kube;
mod model;
mod rootfs;
mod transport;

pub use cri::{collect_containerd_tasks, collect_cri};
pub use engine::{collect_engine, collect_podman_sockets, EngineKind};
pub use kube::{collect_kube_api, collect_kubeconfigs, collect_kubelet, collect_static_pods};
pub use model::*;
pub use rootfs::{EntryKind, RootLocator, Rootfs};

use serde_json::Value;
use std::{fs, io, path::Path};

const LIMIT: usize = 8 * 1024 * 1024;
type Result<T> = io::Result<T>;
fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn bounded(reader: impl io::Read, limit: usize) -> Result<Vec<u8>> {
    use io::Read;
    let mut buf = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(invalid("size limit exceeded"));
    }
    Ok(buf)
}
fn read_file(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(invalid("expected a regular file"));
    }
    bounded(f, LIMIT)
}
fn trusted_owner(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw()
}

// Only the standard EL directory links are accepted. Verify their literal
// targets and both sets of ancestors. The final file still requires NOFOLLOW.
fn trusted_directories(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for parent in dir.ancestors() {
        let m = fs::symlink_metadata(parent)?;
        if m.is_dir() && trusted_owner(&m) && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0) {
            continue;
        }
        if m.is_symlink() && m.uid() == 0 {
            let alias = match parent.to_str() {
                Some("/var/run") => Some(("../run", "/run")),
                Some("/bin") => Some(("usr/bin", "/usr/bin")),
                _ => None,
            };
            if let Some((relative, absolute)) = alias {
                let target = fs::read_link(parent)?;
                if target == Path::new(relative) || target == Path::new(absolute) {
                    trusted_directories(Path::new(absolute))?;
                    continue;
                }
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted credential directory",
        ));
    }
    Ok(())
}

/// Accept only paths controlled by the collector or root. A sticky directory
/// such as /tmp cannot be used to replace another owner's existing child.
fn trusted_path(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::MetadataExt;
    let path = std::path::absolute(path)?;
    if path
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(invalid("parent traversal in protected path"));
    }
    trusted_directories(path.parent().ok_or_else(|| invalid("missing file name"))?)?;
    let f = fs::File::from(rustix::fs::open(
        &path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    let m = f.metadata()?;
    if !m.is_file() || !trusted_owner(&m) || m.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted credential file",
        ));
    }
    Ok(f)
}
fn json(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid JSON"))
}
fn yaml(bytes: &[u8]) -> Result<Value> {
    serde_saphyr::from_slice(bytes).map_err(|_| invalid("invalid YAML"))
}
fn field<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or(&Value::Null)
}
fn string(v: &Value, k: &str) -> Option<String> {
    v.get(k)?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
fn required(v: &Value, k: &str) -> Result<String> {
    string(v, k).ok_or_else(|| invalid("missing or invalid required field"))
}
fn strings(v: &Value, k: &str) -> Result<Vec<String>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(val) => val
            .as_array()
            .ok_or_else(|| invalid("expected string list"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("invalid string list entry"))
            })
            .collect(),
    }
}
fn image_references(v: &Value, key: &str) -> Result<Vec<String>> {
    let refs = strings(v, key)?;
    if !refs.iter().all(|s| kube::safe_reference(s)) {
        return Err(invalid("invalid image reference"));
    }
    Ok(refs)
}
fn array(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().ok_or_else(|| invalid("expected list"))
}
fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Discover conventional host endpoints. For custom paths or several independent
/// contexts use the individual collectors; they append to the same inventory.
pub fn collect() -> Inventory {
    let mut out = Inventory::default();
    collect_engine(&mut out, EngineKind::Docker, Path::new("/run/docker.sock"));
    collect_podman_sockets(&mut out, Path::new("/run"));
    let crictl = ["/usr/local/bin/crictl", "/usr/bin/crictl", "/bin/crictl"]
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .unwrap_or(Path::new("/usr/bin/crictl"));
    for (runtime, sock) in [
        ("containerd", "/run/containerd/containerd.sock"),
        ("crio", "/run/crio/crio.sock"),
        ("containerd", "/run/k3s/containerd/containerd.sock"),
    ] {
        collect_cri(&mut out, runtime, Path::new(sock), crictl);
    }
    collect_containerd_tasks(
        &mut out,
        Path::new("/run/containerd/io.containerd.runtime.v2.task"),
    );
    collect_kubelet(
        &mut out,
        Path::new("/var/lib/kubelet/config.yaml"),
        Path::new("/etc/kubernetes/manifests"),
    );
    let configured = std::env::var_os("KUBECONFIG").filter(|s| !s.is_empty());
    if let Some(paths) = configured {
        let files: Vec<_> = std::env::split_paths(&paths)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        collect_kubeconfigs(
            &mut out,
            &files.iter().map(|p| p.as_path()).collect::<Vec<_>>(),
        );
    } else {
        // A deployment may provision a dedicated read-only kubeconfig here.
        collect_kube_api(&mut out, Path::new("/etc/rhel-manager/kube-reader.conf"));
    }
    out
}

#[cfg(test)]
mod corruption_tests {
    use super::*;
    #[test]
    fn truncated_documents_and_invalid_utf8_return_without_panicking() {
        for doc in [
            include_bytes!("../tests/fixtures/inspect.json").as_slice(),
            include_bytes!("../tests/fixtures/kubelet.yaml").as_slice(),
            include_bytes!("../tests/fixtures/pod.yaml").as_slice(),
        ] {
            for end in 0..=doc.len() {
                if let Some(prefix) = doc.get(..end) {
                    let _ = json(prefix);
                    let _ = yaml(prefix);
                    let mut damaged = prefix.to_vec();
                    damaged.push(0xff);
                    assert!(json(&damaged).is_err());
                    assert!(yaml(&damaged).is_err());
                }
            }
        }
    }
}

#[cfg(test)]
mod file_trust_tests {
    use super::*;
    #[test]
    fn standard_el_directory_aliases_accept_trusted_files_only() -> io::Result<()> {
        use std::os::unix::fs::symlink;
        trusted_path(Path::new("/bin/cat"))?;
        trusted_directories(Path::new("/var/run"))?;
        let dir = tempfile::tempdir()?;
        symlink("/usr/bin", dir.path().join("alias"))?;
        assert_eq!(
            trusted_path(&dir.path().join("alias/cat"))
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
        symlink("/usr/bin/cat", dir.path().join("file"))?;
        assert!(trusted_path(&dir.path().join("file")).is_err());
        Ok(())
    }

    #[test]
    fn world_writable_config_or_executable_is_refused() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir()?;
        let p = d.path().join("reader");
        fs::write(&p, b"fixture")?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o777))?;
        assert_eq!(
            trusted_path(&p).err().map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
        Ok(())
    }
}
