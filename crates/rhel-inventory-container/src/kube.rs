use crate::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{collections::HashSet, time::Duration};
use ureq::tls::{parse_pem, Certificate, ClientCert, PemItem, PrivateKey, RootCerts, TlsConfig};

fn object_file(path: &Path) -> Result<Value> {
    let v = yaml(&read_file(path)?)?;
    if !v.is_object() {
        return Err(invalid("expected YAML object"));
    }
    Ok(v)
}
fn optional_port(v: &Value, k: &str) -> Result<Option<u16>> {
    v.get(k)
        .map(|n| {
            n.as_u64()
                .and_then(|u| u16::try_from(u).ok())
                .ok_or_else(|| invalid("invalid kubelet port"))
        })
        .transpose()
}
pub fn collect_kubelet(out: &mut Inventory, config: &Path, default_manifests: &Path) {
    let src = Evidence::new(config.display().to_string());
    let mut manifests = default_manifests.to_path_buf();
    let result = object_file(config).and_then(|v| {
        if v.get("kind").and_then(Value::as_str) != Some("KubeletConfiguration") {
            return Err(invalid("unexpected kubelet configuration kind"));
        }
        let static_pod_path = string(&v, "staticPodPath");
        if let Some(s) = &static_pod_path {
            manifests = config.parent().unwrap_or(Path::new("/")).join(s);
        }
        out.add(
            &src,
            Asset::Kubelet {
                static_pod_path,
                cgroup_driver: string(&v, "cgroupDriver"),
                cluster_domain: string(&v, "clusterDomain"),
                cluster_dns: strings(&v, "clusterDNS")?,
                port: optional_port(&v, "port")?,
                read_only_port: optional_port(&v, "readOnlyPort")?,
            },
        );
        Ok(())
    });
    match result {
        Ok(()) => out.check("kubelet", &src, Coverage::Full),
        Err(e) => out.failure("kubelet", src.source, e),
    }
    collect_static_pods(out, &manifests);
}
pub fn collect_static_pods(out: &mut Inventory, path: &Path) {
    let src = Evidence::new(path.display().to_string());
    let read = |o: &mut Inventory, p: &Path| {
        let from = Evidence::new(p.display().to_string());
        match object_file(p).and_then(|v| pod(&v)) {
            Ok(asset) => {
                o.add(&from, asset);
                o.check("static_pod", &from, Coverage::Full);
            }
            Err(e) => o.failure("static_pod", from.source, e),
        }
    };
    let result = (|| -> Result<()> {
        if fs::metadata(path)?.is_file() {
            read(out, path);
            return Ok(());
        }
        let mut files = vec![];
        for entry in fs::read_dir(path)? {
            let e = entry?;
            if !e.file_name().as_encoded_bytes().starts_with(b".") && !e.file_type()?.is_dir() {
                files.push(e.path());
            }
        }
        files.sort();
        for file in files {
            read(out, &file);
        }
        Ok(())
    })();
    match result {
        Ok(()) => out.check("static_pod_paths", &src, Coverage::Full),
        Err(e) => out.failure("static_pod_paths", src.source, e),
    }
}

// API objects and local manifests can contain malformed image references.
// Reject URL userinfo, query strings and control characters before serialization.
pub(crate) fn safe_reference(value: &str) -> bool {
    let plain = value
        .split_once("://")
        .map_or(Some(value), |(scheme, rest)| {
            matches!(
                scheme,
                "docker" | "containerd" | "cri-o" | "docker-pullable"
            )
            .then_some(rest)
        });
    let Some(plain) = plain else {
        return false;
    };
    let (name, digest_ok) = plain.split_once('@').map_or((plain, true), |(n, d)| {
        (
            n,
            d.split_once(':').is_some_and(|(alg, hash)| {
                !alg.is_empty() && !hash.is_empty() && hash.bytes().all(|b| b.is_ascii_hexdigit())
            }),
        )
    });
    digest_ok
        && !(plain.contains('@') && !name.contains('/') && name.contains(':'))
        && !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:[]".contains(&b))
}
pub(crate) fn reference(v: &Value, k: &str) -> Result<Option<String>> {
    let value = string(v, k);
    if value.as_deref().is_some_and(|s| !safe_reference(s)) {
        return Err(invalid("invalid image or container reference"));
    }
    Ok(value)
}
fn pod(v: &Value) -> Result<Asset> {
    if v.get("kind").is_some_and(|k| k != "Pod") {
        return Err(invalid("unexpected manifest kind"));
    }
    let meta = &v["metadata"];
    let name = required(meta, "name")?;
    let mut containers = vec![];
    for (spec, status, role) in [
        ("containers", "containerStatuses", "app"),
        ("initContainers", "initContainerStatuses", "init"),
        (
            "ephemeralContainers",
            "ephemeralContainerStatuses",
            "ephemeral",
        ),
    ] {
        if let Some(items) = v["spec"].get(spec) {
            for item in array(items)? {
                let name = required(item, "name")?;
                let status = v
                    .get("status")
                    .and_then(|v| v.get(status))
                    .and_then(Value::as_array)
                    .and_then(|a| a.iter().find(|s| s["name"].as_str() == Some(&name)));
                containers.push(PodContainer {
                    name,
                    image_ref: reference(item, "image")?,
                    container_id: reference(status.unwrap_or(&Value::Null), "containerID")?,
                    image_id: reference(status.unwrap_or(&Value::Null), "imageID")?,
                    role,
                });
            }
        } else if role == "app" {
            return Err(invalid("missing pod containers"));
        }
    }
    Ok(Asset::Pod {
        name,
        namespace: string(meta, "namespace"),
        id: string(meta, "uid"),
        node: string(&v["spec"], "nodeName"),
        state: string(&v["status"], "phase"),
        containers,
    })
}

// Like client-go, the first file defining a named entry wins. Relative TLS
// paths belong to the file defining that entry, even in a merged context.
fn named<'a>(
    configs: &'a [(&Path, Value)],
    list: &str,
    key: &str,
    name: &str,
) -> Result<(&'a Value, &'a Path)> {
    for (file, cfg) in configs {
        let Some(rows) = cfg.get(list).filter(|v| !v.is_null()) else {
            continue;
        };
        if let Some(row) = array(rows)?
            .iter()
            .find(|v| v.get("name").and_then(Value::as_str) == Some(name))
        {
            return Ok((
                row.get(key)
                    .ok_or_else(|| invalid("invalid named kubeconfig entry"))?,
                file.parent().unwrap_or(Path::new(".")),
            ));
        }
    }
    Err(invalid("kubeconfig reference not found"))
}
fn material(v: &Value, field: &str, dir: &Path) -> Result<Option<Vec<u8>>> {
    if let Some(data) = string(v, &format!("{field}-data")) {
        return STANDARD
            .decode(data)
            .map(Some)
            .map_err(|_| invalid("invalid base64 in kubeconfig"));
    }
    string(v, field)
        .map(|p| bounded(trusted_path(&dir.join(p))?, LIMIT))
        .transpose()
}
fn certs(pem: &[u8]) -> Result<Vec<Certificate<'static>>> {
    let mut certs = vec![];
    for item in parse_pem(pem) {
        if let PemItem::Certificate(c) = item.map_err(|_| invalid("invalid certificate PEM"))? {
            certs.push(c);
        }
    }
    if certs.is_empty() {
        return Err(invalid("empty certificate chain"));
    }
    Ok(certs)
}

// Never derive Debug/Serialize for the connection or retain its kubeconfig in
// observations. No authentication plug-in, shell, redirect, or proxy is invoked.
struct Api {
    agent: ureq::Agent,
    url: ureq::http::Uri,
    token: Option<String>,
}
impl Api {
    fn from_configs(configs: &[(&Path, Value)]) -> Result<Self> {
        let current = configs
            .iter()
            .find_map(|(_, cfg)| string(cfg, "current-context"))
            .ok_or_else(|| invalid("no current kubeconfig context"))?;
        let (ctx, _) = named(configs, "contexts", "context", &current)?;
        let (cluster, cluster_dir) =
            named(configs, "clusters", "cluster", &required(ctx, "cluster")?)?;
        let (user, dir) = match string(ctx, "user") {
            Some(name) => named(configs, "users", "user", &name)?,
            None => (&Value::Null, Path::new(".")),
        };
        if cluster["insecure-skip-tls-verify"] == true
            || cluster.get("proxy-url").is_some()
            || cluster.get("tls-server-name").is_some()
        {
            return Err(invalid("unsupported cluster TLS or proxy setting"));
        }
        for key in [
            "exec",
            "auth-provider",
            "username",
            "password",
            "as",
            "as-groups",
            "as-user-extra",
            "as-uid",
        ] {
            if user.get(key).is_some() {
                return Err(invalid("unsupported kubeconfig authentication method"));
            }
        }
        let server = required(cluster, "server")?;
        let url: ureq::http::Uri = server.parse().map_err(|_| invalid("invalid cluster URL"))?;
        if url.scheme_str() != Some("https")
            || url.host().is_none()
            || server.contains(['?', '#', '\\'])
            || url.authority().is_some_and(|a| a.as_str().contains('@'))
        {
            return Err(invalid("expected plain HTTPS cluster endpoint"));
        }
        let mut tls = TlsConfig::builder();
        if let Some(ca) = material(cluster, "certificate-authority", cluster_dir)? {
            tls = tls.root_certs(RootCerts::Specific(certs(&ca)?.into()));
        }
        match (
            material(user, "client-certificate", dir)?,
            material(user, "client-key", dir)?,
        ) {
            (Some(chain), Some(key)) => {
                let key = PrivateKey::from_pem(&key).map_err(|_| invalid("invalid client key"))?;
                tls = tls.client_cert(Some(ClientCert::new_with_certs(&certs(&chain)?, key)));
            }
            (None, None) => (),
            _ => return Err(invalid("incomplete client certificate credentials")),
        }
        let token = if let Some(path) = string(user, "tokenFile") {
            Some(
                String::from_utf8(bounded(trusted_path(&dir.join(path))?, LIMIT)?)
                    .map_err(|_| invalid("invalid token file"))?
                    .trim()
                    .to_owned(),
            )
        } else {
            string(user, "token")
        };
        if token
            .as_ref()
            .is_some_and(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(invalid("invalid bearer token"));
        }
        let agent = ureq::Agent::config_builder()
            .tls_config(tls.build())
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(8)))
            .build()
            .new_agent();
        Ok(Self { agent, url, token })
    }
    fn page(&self, resource: &str, cursor: &str) -> Result<Value> {
        let target = format!(
            "{}/api/v1/{resource}",
            self.url.to_string().trim_end_matches('/')
        );
        let mut get = self.agent.get(target).query("limit", "100");
        if !cursor.is_empty() {
            get = get.query("continue", cursor);
        }
        if let Some(t) = &self.token {
            get = get.header("Authorization", format!("Bearer {t}"));
        }
        let mut res = get.call().map_err(|e| match e {
            ureq::Error::StatusCode(n) => io::Error::other(format!("Kubernetes HTTP {n}")),
            _ => io::Error::other("Kubernetes TLS, transport, or timeout failure"),
        })?;
        if res.status().as_u16() != 200 {
            return Err(io::Error::other(format!(
                "Kubernetes HTTP {}",
                res.status().as_u16()
            )));
        }
        let bytes = res
            .body_mut()
            .with_config()
            .limit(LIMIT as u64)
            .read_to_vec()
            .map_err(|_| invalid("incomplete or oversized Kubernetes response"))?;
        json(&bytes)
    }
}

fn k8s_row(out: &mut Inventory, src: &Evidence, resource: &str, row: &Value) -> Result<()> {
    let meta = &row["metadata"];
    let name = required(meta, "name")?;
    match resource {
        "nodes" => {
            out.add(
                src,
                Asset::Node {
                    name: name.clone(),
                    kubelet_version: string(
                        row.pointer("/status/nodeInfo").unwrap_or(&Value::Null),
                        "kubeletVersion",
                    ),
                },
            );
            if let Some(images) = row["status"].get("images") {
                for image in array(images)? {
                    let names = strings(image, "names")?;
                    if !names.iter().all(|s| safe_reference(s)) {
                        return Err(invalid("invalid node image reference"));
                    }
                    out.add(
                        src,
                        Asset::NodeImage {
                            node: name.clone(),
                            names,
                            size_bytes: image["sizeBytes"].as_u64(),
                        },
                    );
                }
            }
        }
        "pods" => out.add(src, pod(row)?),
        "services" => out.add(
            src,
            Asset::Service {
                name,
                namespace: string(meta, "namespace"),
                cluster_ip: string(&row["spec"], "clusterIP"),
                service_type: string(&row["spec"], "type"),
            },
        ),
        _ => return Err(invalid("unsupported resource")),
    }
    Ok(())
}
pub fn collect_kube_api(out: &mut Inventory, file: &Path) {
    collect_kubeconfigs(out, &[file]);
}

pub fn collect_kubeconfigs(out: &mut Inventory, files: &[&Path]) {
    let mut configs = vec![];
    for file in files {
        let src = Evidence::new(file.display().to_string());
        match trusted_path(file)
            .and_then(|f| bounded(f, LIMIT))
            .and_then(|b| yaml(&b))
        {
            Ok(v) => {
                configs.push((*file, v));
                out.check("kubeconfig_file", &src, Coverage::Full);
            }
            Err(e) => {
                let missing = e.kind() == io::ErrorKind::NotFound;
                out.failure("kubeconfig_file", src.source, e);
                if !missing {
                    return;
                }
            }
        }
    }
    if configs.is_empty() {
        return;
    }
    let paths = configs
        .iter()
        .map(|(p, _)| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let config_src = Evidence::new(paths.clone());
    let api = match Api::from_configs(&configs) {
        Ok(a) => a,
        Err(e) => {
            out.failure("kubeconfig", paths, e);
            return;
        }
    };
    drop(configs);
    out.check("kubeconfig", &config_src, Coverage::Full);
    for resource in ["nodes", "pods", "services"] {
        // Do not include URL paths from kubeconfig or pagination credentials in evidence.
        let authority = api.url.authority().map(|a| a.as_str()).unwrap_or_default();
        let source = format!("{paths} -> https://{authority} GET /api/v1/{resource}");
        let mut seen = HashSet::new();
        let mut cursor = String::new();
        let mut pages = 0;
        loop {
            let res = api.page(resource, &cursor).and_then(|v| {
                let src = Evidence::new(source.clone());
                out.rows(resource, &src, array(field(&v, "items"))?, |o, r| {
                    k8s_row(o, &src, resource, r)
                });
                Ok(string(field(&v, "metadata"), "continue").unwrap_or_default())
            });
            match res {
                Ok(next) if next.is_empty() => break,
                Ok(next) if seen.len() < 1023 && seen.insert(next.clone()) => {
                    cursor = next;
                    pages += 1;
                }
                Ok(_) => {
                    out.check(
                        resource,
                        &Evidence::new(source.clone()),
                        Coverage::Partial {
                            reason: "pagination bound or repeated cursor".into(),
                        },
                    );
                    break;
                }
                Err(e) => {
                    out.check(
                        resource,
                        &Evidence::new(source.clone()),
                        if pages == 0 {
                            Coverage::None {
                                reason: e.to_string(),
                            }
                        } else {
                            Coverage::Partial {
                                reason: e.to_string(),
                            }
                        },
                    );
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_in_malformed_references_stay_out_of_output() {
        for s in [
            "https://user:private@registry/image",
            "repo?token=private",
            "user:password@example/image",
            "docker://repo?secret",
            "user:pass@sha256:abc",
        ] {
            assert!(!safe_reference(s));
        }
        for s in [
            "registry:5000/team/app:v2",
            "registry/image@sha256:abc",
            "containerd://1234",
            "docker-pullable://demo@sha256:abc",
        ] {
            assert!(safe_reference(s));
        }
    }
    #[test]
    fn merged_context_uses_first_cluster_and_user_files_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("fixture-token"), "test-credential")?;
        let user_file = dir.path().join("second");
        let a = serde_json::json!({"current-context":"node","contexts":[{"name":"node","context":{"cluster":"a","user":"reader"}}],"clusters":[{"name":"a","cluster":{"server":"https://localhost:6443"}}]});
        let b = serde_json::json!({"clusters":[{"name":"a","cluster":{"server":"https://unused.invalid"}}],"users":[{"name":"reader","user":{"tokenFile":"fixture-token"}}]});
        let api = Api::from_configs(&[(Path::new("/first"), a), (&user_file, b)])?;
        assert_eq!(api.url.host(), Some("localhost"));
        assert!(api.token.as_deref() == Some("test-credential"));
        Ok(())
    }
}
