use crate::*;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug)]
pub enum EngineKind {
    Docker,
    Podman,
}
impl EngineKind {
    fn name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

pub fn collect_podman_sockets(out: &mut Inventory, run: &Path) {
    collect_engine(out, EngineKind::Podman, &run.join("podman/podman.sock"));
    let users = run.join("user");
    let src = Evidence::new(users.display().to_string());
    match fs::read_dir(&users) {
        Ok(entries) => {
            let mut ok = true;
            for entry in entries {
                match entry {
                    Ok(entry)
                        if entry
                            .file_name()
                            .to_str()
                            .and_then(|s| s.parse::<u32>().ok())
                            .is_some() =>
                    {
                        let uid = entry.file_name().to_str().and_then(|s| s.parse().ok());
                        collect_engine_for(
                            out,
                            EngineKind::Podman,
                            &entry.path().join("podman/podman.sock"),
                            uid,
                        )
                    }
                    Ok(_) => (),
                    Err(_) => ok = false,
                }
            }
            out.check(
                "rootless_socket_discovery",
                &src,
                if ok {
                    Coverage::Full
                } else {
                    Coverage::Partial {
                        reason: "unreadable user directory entry".into(),
                    }
                },
            );
        }
        Err(e) => out.failure("rootless_socket_discovery", src.source, e),
    }
}

type DigestMap = HashMap<String, (Vec<String>, Evidence)>;
struct Engine<'a> {
    socket: &'a Path,
    peer_uid: Option<u32>,
}
impl Engine<'_> {
    fn get(&self, route: &str) -> Result<(Evidence, Value)> {
        let value = transport::get(self.socket, route, self.peer_uid)?;
        Ok((self.source(route), value))
    }
    fn source(&self, route: &str) -> Evidence {
        Evidence::new(format!("unix://{} GET {route}", self.socket.display()))
    }
    fn list(
        &self,
        out: &mut Inventory,
        area: &str,
        route: &str,
        mut visit: impl FnMut(&mut Inventory, &Evidence, &Value) -> Result<()>,
    ) {
        let result = self.get(route).and_then(|(src, v)| {
            if area == "volumes" {
                if let Some(warnings) = v
                    .get("Warnings")
                    .and_then(Value::as_array)
                    .filter(|a| !a.is_empty())
                {
                    out.check(
                        "volume_driver_warnings",
                        &src,
                        Coverage::Partial {
                            reason: format!("{} engine warnings", warnings.len()),
                        },
                    );
                }
                let volume_list = v
                    .get("Volumes")
                    .ok_or_else(|| invalid("missing volume list"))?;
                if volume_list.is_null() {
                    out.check(area, &src, Coverage::Full);
                    return Ok(());
                }
                out.rows(area, &src, array(volume_list)?, |o, r| visit(o, &src, r));
            } else {
                out.rows(area, &src, array(&v)?, |o, r| visit(o, &src, r));
            }
            Ok(())
        });
        if let Err(e) = result {
            out.failure(area, self.source(route).source, e);
        }
    }
}

pub fn collect_engine(out: &mut Inventory, kind: EngineKind, socket: &Path) {
    collect_engine_for(out, kind, socket, None);
}
fn collect_engine_for(out: &mut Inventory, kind: EngineKind, socket: &Path, peer_uid: Option<u32>) {
    let runtime = kind.name();
    let engine = Engine { socket, peer_uid };
    let (network_route, id_key, name_key, driver_key) = match kind {
        EngineKind::Docker => ("/networks", "Id", "Name", "Driver"),
        // The compatibility API renames Podman's default network to "bridge".
        EngineKind::Podman => ("/v4.0.0/libpod/networks/json", "id", "name", "driver"),
    };
    let image_route = match kind {
        EngineKind::Docker => "/images/json?all=1&digests=1",
        EngineKind::Podman => "/images/json?all=1",
    };
    // Unversioned GETs use the local server's native schema, including Podman's
    // Docker compatibility layer. Only project fields shared by these schemas.
    match engine.get("/version") {
        Ok((src, v)) => match required(&v, "Version") {
            Ok(version) => {
                out.add(
                    &src,
                    Asset::Engine {
                        runtime: runtime.into(),
                        version,
                        api_version: string(&v, "ApiVersion"),
                    },
                );
                out.check("version", &src, Coverage::Full);
            }
            Err(e) => out.failure("version", src.source, e),
        },
        Err(e) => {
            let inaccessible = matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied
                    | io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
            );
            out.failure("version", engine.source("/version").source, e);
            if inaccessible {
                for (area, route) in [
                    ("containers", "/containers/json?all=1"),
                    ("images", image_route),
                    ("volumes", "/volumes"),
                    ("networks", network_route),
                ] {
                    out.failure(
                        area,
                        engine.source(route).source,
                        io::Error::other("runtime socket unavailable; see version check"),
                    );
                }
                return;
            }
        }
    }
    let mut digests = DigestMap::new();
    engine.list(out, "images", image_route, |o, src, v| {
        let id = required(v, "Id")?;
        let tags = image_references(v, "RepoTags")?;
        let repo_digests = image_references(v, "RepoDigests")?;
        digests.insert(
            normalize_id(&id).into(),
            (repo_digests.clone(), src.clone()),
        );
        o.add(
            src,
            Asset::Image {
                runtime: runtime.into(),
                id,
                tags,
                repo_digests,
                size_bytes: v.get("Size").and_then(Value::as_u64),
            },
        );
        Ok(())
    });
    engine.list(out, "containers", "/containers/json?all=1", |o, src, v| {
        let id = required(v, "Id")?;
        if !valid_id(&id) {
            return Err(invalid("invalid container ID"));
        }
        let route = format!("/containers/{id}/json");
        let mut row = Container {
            container_id: id.clone(),
            runtime: runtime.into(),
            name: strings(v, "Names")?
                .first()
                .map(|n| n.trim_start_matches('/').into()),
            state: string(v, "State"),
            image_ref: kube::reference(v, "Image")?,
            image_id: kube::reference(v, "ImageID")?,
            ..Default::default()
        };
        let mut evidence = vec![src.clone()];
        let inspected = engine.get(&route).and_then(|(from, info)| {
            inspect(&info, &mut row, o, &from)?;
            o.check("container_inspect", &from, Coverage::Full);
            evidence.push(from);
            Ok(())
        });
        if let Err(e) = inspected {
            o.failure("container_inspect", engine.source(&route).source, e);
        }
        row.image_digest = row
            .image_ref
            .as_deref()
            .and_then(|s| s.split_once('@'))
            .map(|(_, d)| d.to_owned());
        if let Some((refs, image_src)) = row
            .image_id
            .as_deref()
            .and_then(|i| digests.get(normalize_id(i)))
        {
            row.image_digest = select_digest(row.image_ref.as_deref(), refs);
            if row.image_digest.is_some() {
                evidence.push(image_src.clone());
            }
        }
        o.container(evidence, row);
        Ok(())
    });
    engine.list(out, "volumes", "/volumes", |o, src, v| {
        o.add(
            src,
            Asset::Volume {
                runtime: runtime.into(),
                name: required(v, "Name")?,
                driver: string(v, "Driver"),
                mountpoint: string(v, "Mountpoint"),
                scope: string(v, "Scope"),
            },
        );
        Ok(())
    });
    engine.list(out, "networks", network_route, |o, src, v| {
        o.add(
            src,
            Asset::Network {
                runtime: runtime.into(),
                id: required(v, id_key)?,
                name: required(v, name_key)?,
                driver: string(v, driver_key),
                internal: v
                    .get("Internal")
                    .or_else(|| v.get("internal"))
                    .and_then(Value::as_bool),
            },
        );
        Ok(())
    });
}
fn normalize_id(id: &str) -> &str {
    id.strip_prefix("sha256:").unwrap_or(id)
}
pub(crate) fn select_digest(image: Option<&str>, refs: &[String]) -> Option<String> {
    let image = image?;
    if let Some((_, digest)) = image.split_once('@') {
        return Some(digest.into());
    }
    let (dir, base) = image.rsplit_once('/').unwrap_or(("", image));
    let repo = base.split(':').next()?;
    let path = if dir.is_empty() {
        repo.into()
    } else {
        format!("{dir}/{repo}")
    };
    let mut digests = refs.iter().filter_map(|s| s.split_once('@'));
    let mut matching = digests.clone().filter(|(repo, _)| *repo == path);
    if let Some((_, first)) = matching.next() {
        return matching.all(|(_, d)| d == first).then(|| first.into());
    }
    let (_, first) = digests.next()?;
    digests.all(|(_, d)| d == first).then(|| first.into())
}
fn inspect(v: &Value, row: &mut Container, out: &mut Inventory, src: &Evidence) -> Result<()> {
    if string(v, "Id").as_deref() != Some(&row.container_id) {
        return Err(invalid("inspect identity mismatch"));
    }
    let state = v
        .get("State")
        .filter(|s| s.is_object())
        .ok_or_else(|| invalid("missing container state"))?;
    row.init_pid = state
        .get("Pid")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|p| *p > 0);
    row.state = string(state, "Status").or(row.state.take());
    let host = &v["HostConfig"];
    row.privileged = host.get("Privileged").and_then(Value::as_bool);
    row.host_network = string(host, "NetworkMode").map(|s| s == "host");
    row.host_pid = host
        .get("PidMode")
        .and_then(Value::as_str)
        .map(|s| s == "host");
    if row.privileged.is_none() || row.host_network.is_none() || row.host_pid.is_none() {
        out.check(
            "container_flags",
            src,
            Coverage::Partial {
                reason: "one or more inspect flags unavailable".into(),
            },
        );
    }
    row.image_ref = kube::reference(&v["Config"], "Image")?.or(row.image_ref.take());
    row.image_id = kube::reference(v, "Image")?.or(row.image_id.take());
    let labels = v.pointer("/Config/Labels").unwrap_or(&Value::Null);
    row.pod = string(labels, "io.kubernetes.pod.name");
    row.namespace = string(labels, "io.kubernetes.pod.namespace");
    match port_mappings(v.pointer("/NetworkSettings/Ports").unwrap_or(&Value::Null)) {
        Ok(p) => row.ports = Some(p),
        Err(e) => out.failure("port_mappings", src.source.clone(), e),
    }
    Ok(())
}
fn port_mappings(v: &Value) -> Result<Vec<PortMapping>> {
    let mut result = Vec::new();
    let map = v
        .as_object()
        .ok_or_else(|| invalid("published ports unavailable"))?;
    for (key, bindings) in map {
        let (port, proto) = key
            .split_once('/')
            .ok_or_else(|| invalid("invalid container port"))?;
        let destination_port = port
            .parse()
            .map_err(|_| invalid("invalid container port"))?;
        if bindings.is_null() {
            continue;
        }
        for bind in array(bindings)? {
            result.push(PortMapping {
                protocol: proto.into(),
                destination_port,
                host_ip: match bind["HostIp"].as_str() {
                    Some("") => "0.0.0.0",
                    Some(ip) => ip,
                    None => return Err(invalid("missing bind IP")),
                }
                .parse()
                .map_err(|_| invalid("invalid bind IP"))?,
                published_port: required(bind, "HostPort")?
                    .parse()
                    .map_err(|_| invalid("invalid published port"))?,
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_podman_bind_address_is_wildcard() -> Result<()> {
        let v = serde_json::json!({"80/tcp":[{"HostIp":"","HostPort":"8080"}]});
        let ports = port_mappings(&v)?;
        assert!(ports
            .first()
            .is_some_and(|p| p.host_ip.is_unspecified() && p.published_port == 8080));
        Ok(())
    }
    #[test]
    fn fixed_inspect_projects_only_inventory_fields() -> Result<()> {
        let v = json(include_bytes!("../tests/fixtures/inspect.json"))?;
        let mut out = Inventory::default();
        let mut c = Container {
            container_id: "a".repeat(64),
            ..Default::default()
        };
        let src = Evidence::new("fixture");
        inspect(&v, &mut c, &mut out, &src)?;
        assert_eq!(c.pod.as_deref(), Some("app"));
        assert_eq!(c.namespace.as_deref(), Some("test"));
        assert_eq!(
            (c.privileged, c.host_network, c.host_pid),
            (Some(false), Some(false), Some(false))
        );
        assert_eq!(c.ports.as_ref().map(Vec::len), Some(2));
        assert!(!serde_json::to_string(&c)?.contains("SENTINEL"));
        let refs = vec![
            "registry:5000/team/app@sha256:first".into(),
            "other/repo@sha256:second".into(),
        ];
        assert_eq!(
            select_digest(c.image_ref.as_deref(), &refs).as_deref(),
            Some("sha256:first")
        );
        assert!(select_digest(Some("unknown/repo:1"), &refs).is_none());
        Ok(())
    }
    #[test]
    fn socket_denial_is_visible_for_all_lists() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut out = Inventory::default();
        collect_engine(&mut out, EngineKind::Docker, &dir.path().join("absent"));
        assert_eq!(out.coverage.len(), 5);
        assert!(out
            .coverage
            .iter()
            .all(|c| matches!(c.coverage, Coverage::None { .. })));
        Ok(())
    }
}
