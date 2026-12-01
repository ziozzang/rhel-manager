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
pub use rootfs::{RootLocator, Rootfs};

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
fn json(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid JSON"))
}
fn yaml(bytes: &[u8]) -> Result<Value> {
    serde_yaml_ng::from_slice(bytes).map_err(|_| invalid("invalid YAML"))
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
        let mut files = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            files.push(std::path::PathBuf::from(home).join(".kube/config"));
        }
        files.extend(
            [
                "/etc/kubernetes/kubelet.conf",
                "/etc/rancher/k3s/k3s.yaml",
                "/etc/kubernetes/admin.conf",
            ]
            .map(Into::into),
        );
        for file in files {
            let missing =
                matches!(fs::metadata(&file), Err(e) if e.kind()==io::ErrorKind::NotFound);
            collect_kube_api(&mut out, &file);
            if !missing {
                break;
            }
        }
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
