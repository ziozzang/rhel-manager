//! CRI v1 has a gRPC (HTTP/2) transport. Use the node's crictl adapter for
//! these fixed read operations to keep an async runtime out of the static agent.
use crate::*;
use std::{
    collections::HashMap,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

struct Cri<'a> {
    socket: &'a Path,
    program: &'a Path,
}
impl Cri<'_> {
    fn source(&self, method: &str) -> Evidence {
        Evidence::new(format!("unix://{} CRI v1 {method}", self.socket.display()))
    }
    fn request(&self, args: &[&str]) -> Result<Value> {
        let endpoint = format!("unix://{}", self.socket.display());
        if !self.program.is_absolute() || !self.socket.is_absolute() {
            return Err(invalid("expected absolute CRI paths"));
        }
        let (verb, options) = args
            .split_first()
            .ok_or_else(|| invalid("missing CRI operation"))?;
        let program = trusted_path(self.program)?;
        // Pin the checked inode across exec. Keep descriptor available to script interpreters.
        use std::os::fd::AsRawFd;
        let checked = Path::new("/proc")
            .join(std::process::id().to_string())
            .join("fd")
            .join(program.as_raw_fd().to_string());
        let mut child = Command::new(checked)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .args([
                "--config",
                "/dev/null",
                "--runtime-endpoint",
                &endpoint,
                "--image-endpoint",
                &endpoint,
                "--timeout",
                "4s",
            ])
            .arg(verb)
            .args(["-o", "json"])
            .args(options)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let pipe = child
            .stdout
            .take()
            .ok_or_else(|| invalid("missing CRI pipe"))?;
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| bounded(pipe, LIMIT));
            let deadline = Instant::now() + Duration::from_secs(6);
            let result = loop {
                match child.try_wait() {
                    Ok(Some(status)) if status.success() => break Ok(()),
                    Ok(Some(status)) => {
                        break Err(io::Error::other(format!("crictl exited with {status}")))
                    }
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Ok(None) => break Err(io::ErrorKind::TimedOut.into()),
                    Err(e) => break Err(e),
                }
            };
            if result.is_err() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let bytes = reader.join().map_err(|_| invalid("CRI reader failed"))??;
            result?;
            json(&bytes)
        })
    }
    fn list(
        &self,
        out: &mut Inventory,
        method: &str,
        args: &[&str],
        key: &str,
        mut visit: impl FnMut(&mut Inventory, &Evidence, &Value) -> Result<()>,
    ) {
        let src = self.source(method);
        let res = self.request(args).and_then(|v| {
            out.rows(method, &src, array(field(&v, key))?, |o, row| {
                visit(o, &src, row)
            });
            Ok(())
        });
        if let Err(e) = res {
            out.failure(method, src.source, e);
        }
    }
}

pub fn collect_cri(out: &mut Inventory, runtime: &str, socket: &Path, crictl: &Path) {
    let cri = Cri {
        socket,
        program: crictl,
    };
    if let Err(e) = transport::connect(socket) {
        out.failure(
            "cri_pods_containers_images",
            cri.source("RuntimeService, ImageService").source,
            e,
        );
        return;
    }
    if let Err(e) = fs::metadata(crictl) {
        out.failure(
            "cri_pods_containers_images",
            format!(
                "{} via {}",
                cri.source("RuntimeService, ImageService").source,
                crictl.display()
            ),
            e,
        );
        return;
    }
    let mut pods = HashMap::new();
    cri.list(out, "ListPodSandbox", &["pods"], "items", |o, src, v| {
        let id = required(v, "id")?;
        let meta = &v["metadata"];
        let name = required(meta, "name")?;
        let namespace = string(meta, "namespace");
        pods.insert(id.clone(), (name.clone(), namespace.clone(), src.clone()));
        o.add(
            src,
            Asset::Pod {
                name,
                namespace,
                id: Some(id),
                node: None,
                state: string(v, "state"),
                containers: vec![],
            },
        );
        Ok(())
    });
    let mut images = HashMap::new();
    cri.list(out, "ListImages", &["images"], "images", |o, src, v| {
        let id = required(v, "id")?;
        let repo_digests = image_references(v, "repoDigests")?;
        images.insert(id.clone(), (repo_digests.clone(), src.clone()));
        o.add(
            src,
            Asset::Image {
                runtime: runtime.into(),
                id,
                tags: image_references(v, "repoTags")?,
                repo_digests,
                size_bytes: v
                    .get("size")
                    .and_then(|n| n.as_u64().or_else(|| n.as_str()?.parse().ok())),
            },
        );
        Ok(())
    });
    cri.list(
        out,
        "ListContainers",
        &["ps", "-a"],
        "containers",
        |o, src, v| {
            let id = required(v, "id")?;
            if !valid_id(&id) {
                return Err(invalid("invalid CRI container ID"));
            }
            let sandbox_id = string(v, "podSandboxId");
            let sandbox = sandbox_id.as_ref().and_then(|s| pods.get(s));
            let mut row = Container {
                container_id: id.clone(),
                runtime: runtime.into(),
                name: string(&v["metadata"], "name"),
                state: string(v, "state"),
                pod: sandbox.map(|p| p.0.clone()),
                namespace: sandbox.and_then(|p| p.1.clone()),
                sandbox_id,
                image_ref: kube::reference(&v["image"], "image")?,
                image_id: kube::reference(v, "imageId")?,
                image_digest: kube::reference(v, "imageRef")?
                    .as_deref()
                    .and_then(|s| s.split_once('@'))
                    .map(|(_, d)| d.into()),
                ..Default::default()
            };
            let mut evidence = vec![src.clone()];
            if let Some(image_key) = row.image_id.clone().or_else(|| string(v, "imageRef")) {
                if let Some((refs, source)) = images.get(&image_key) {
                    row.image_id = Some(image_key);
                    if row.image_digest.is_none() {
                        row.image_digest =
                            crate::engine::select_digest(row.image_ref.as_deref(), refs);
                    }
                    evidence.push(source.clone());
                }
            }
            if let Some(pod) = sandbox {
                evidence.push(pod.2.clone());
            }
            if row.state.as_deref() == Some("CONTAINER_RUNNING") {
                let detail = cri.source(&format!("ContainerStatus {id}"));
                match cri.request(&["inspect", &id]) {
                    Ok(info) if info.pointer("/status/id").and_then(Value::as_str) == Some(&id) => {
                        row.init_pid = info
                            .pointer("/info/pid")
                            .and_then(Value::as_u64)
                            .and_then(|p| u32::try_from(p).ok());
                        if let Some(security) = info
                            .pointer("/info/config/linux/security_context")
                            .or_else(|| info.pointer("/info/config/linux/securityContext"))
                            .and_then(Value::as_object)
                        {
                            row.privileged = security
                                .get("privileged")
                                .map_or(Some(false), Value::as_bool);
                            if let Some(ns) = security
                                .get("namespace_options")
                                .or_else(|| security.get("namespaceOptions"))
                                .and_then(Value::as_object)
                            {
                                let uses_host = |key| match ns.get(key) {
                                    None => Some(false),
                                    Some(v) => v
                                        .as_u64()
                                        .map(|n| n == 2)
                                        .or_else(|| v.as_str().map(|s| s == "NODE")),
                                };
                                row.host_network = uses_host("network");
                                row.host_pid = uses_host("pid");
                            }
                        }
                        o.check("ContainerStatus", &detail, Coverage::Full);
                        evidence.push(detail);
                    }
                    Ok(_) => o.failure(
                        "ContainerStatus",
                        detail.source,
                        invalid("CRI status identity mismatch"),
                    ),
                    Err(e) => o.failure("ContainerStatus", detail.source, e),
                }
            }
            o.container(evidence, row);
            Ok(())
        },
    );
}

fn dirs(out: &mut Inventory, path: &Path) -> Vec<std::path::PathBuf> {
    let src = Evidence::new(path.display().to_string());
    let mut result = vec![];
    let res = (|| -> Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                result.push(entry.path());
            }
        }
        Ok(())
    })();
    match res {
        Ok(()) => out.check("containerd_task_directories", &src, Coverage::Full),
        Err(e) => out.check(
            "containerd_task_directories",
            &src,
            if result.is_empty() {
                Coverage::None {
                    reason: e.to_string(),
                }
            } else {
                Coverage::Partial {
                    reason: e.to_string(),
                }
            },
        ),
    }
    result.sort();
    result
}
/// Running OCI bundles are an additional source on nodes without the CRI plugin.
/// A task directory still supplies identity when config.json or init.pid is lost.
pub fn collect_containerd_tasks(out: &mut Inventory, root: &Path) {
    for ns in dirs(out, root) {
        for task in dirs(out, &ns) {
            let Some(id) = task.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Containerd also allows non-digest task names (e.g. ctr run).
            let mut row = Container {
                container_id: id.into(),
                runtime: "containerd".into(),
                runtime_namespace: ns.file_name().and_then(|n| n.to_str()).map(str::to_owned),
                ..Default::default()
            };
            let mut evidence = vec![Evidence::new(task.display().to_string())];
            let path = task.join("config.json");
            let src = Evidence::new(path.display().to_string());
            match read_file(&path).and_then(|b| json(&b)) {
                Ok(v) if v.is_object() => {
                    let a = field(&v, "annotations");
                    row.pod = string(a, "io.kubernetes.cri.sandbox-name");
                    row.namespace = string(a, "io.kubernetes.cri.sandbox-namespace");
                    row.sandbox_id = string(a, "io.kubernetes.cri.sandbox-id");
                    row.name = string(a, "io.kubernetes.cri.container-name");
                    row.image_ref = string(a, "io.kubernetes.cri.image-name")
                        .filter(|s| kube::safe_reference(s));
                    out.check("oci_metadata", &src, Coverage::Full);
                    evidence.push(src);
                }
                Ok(_) => out.failure("oci_metadata", src.source, invalid("invalid OCI metadata")),
                Err(e) => out.failure("oci_metadata", src.source, e),
            }
            let path = task.join("init.pid");
            let src = Evidence::new(path.display().to_string());
            match read_file(&path).and_then(|b| {
                std::str::from_utf8(&b)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .filter(|p| *p > 0)
                    .ok_or_else(|| invalid("invalid init PID"))
            }) {
                Ok(pid) => {
                    row.init_pid = Some(pid);
                    evidence.push(src);
                }
                Err(e) => out.failure("init_pid", src.source, e),
            }
            // Merge corroboration only for the matching runtime identity. Docker
            // uses the moby namespace; Kubernetes CRI uses k8s.io.
            let owner = match ns.file_name().and_then(|s| s.to_str()) {
                Some("moby") => Some("docker"),
                Some("k8s.io") => Some("containerd"),
                _ => None,
            };
            let known=out.records.iter_mut().find(|r| {
                matches!(&r.asset,Asset::Container(c) if Some(c.runtime.as_str())==owner && c.container_id==id)
            });
            if let Some(record) = known {
                if let Asset::Container(c) = &mut record.asset {
                    if c.init_pid.zip(row.init_pid).is_some_and(|(a, b)| a != b) {
                        out.failure(
                            "oci_identity",
                            task.display().to_string(),
                            invalid("init PID changed between sources"),
                        );
                        continue;
                    }
                    c.runtime_namespace = row.runtime_namespace;
                    c.pod = c.pod.take().or(row.pod);
                    c.namespace = c.namespace.take().or(row.namespace);
                    c.sandbox_id = c.sandbox_id.take().or(row.sandbox_id);
                    c.image_ref = c.image_ref.take().or(row.image_ref);
                }
                record.evidence.extend(evidence);
            } else {
                out.container(evidence, row);
            }
        }
    }
}
