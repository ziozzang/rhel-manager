//! Deep inventory runs only on explicit request. The legacy fast scan stays lean.
use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use rhel_container::{scan_image_inventory, ArchiveFormat, Limits};
use rhel_inventory_container::{Asset, EngineKind, Inventory as Containers, Rootfs};
use rhel_inventory_host::Ownership;
use rhel_rpmdb::{ReadSeek, Snapshot};
use rhel_sbom::{
    encode_syft_spdx, rpm_syft_purl, Format, Inventory, Options, Rpm, Runtime, SyftOptions, Target,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read, Write},
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(name = "rhel-sec-scanner inventory")]
struct Cli {
    #[command(subcommand)]
    target: Mode,
}
#[derive(Subcommand)]
enum Mode {
    /// Collect host assets with RPM file ownership, or export a software bill of materials.
    Host {
        #[arg(long)]
        rpmdb: PathBuf,
        #[arg(long)]
        os_release: Option<PathBuf>,
        #[arg(long, value_enum)]
        sbom: Option<Format>,
        #[command(flatten)]
        options: Options,
    },
    /// Scan an unpacked container rootfs or /proc/<pid>/root directory safely using openat2.
    Rootfs {
        #[arg(long)]
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = Format::SyftSpdxJson)]
        sbom: Format,
        /// Also scan non-RPM language packages (Python, Node, Java) and ELF artifacts (Go, Rust).
        #[arg(long)]
        deep: bool,
        /// Include RPM-owned language packages with ownership-by-file-overlap edges (Syft style).
        #[arg(long)]
        include_rpm_owned: bool,
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        options: Options,
    },
    /// Collect container assets and installed packages through each running container's held root.
    Containers {
        #[arg(long, default_value = "/var/run/docker.sock")]
        docker_socket: PathBuf,
        /// Target a specific container ID prefix or name and emit a standalone SBOM when --sbom is set.
        #[arg(long)]
        container: Option<String>,
        #[arg(long, value_enum)]
        sbom: Option<Format>,
        /// Also scan non-RPM language packages and ELF artifacts inside the container rootfs.
        #[arg(long)]
        deep: bool,
        /// Include RPM-owned language packages with ownership-by-file-overlap edges (Syft style).
        #[arg(long)]
        include_rpm_owned: bool,
        #[command(flatten)]
        options: Options,
    },
    /// Read immutable OCI or Docker-save archives, grouping by verified digest.
    Images {
        /// Compare archive identities with running containers from this engine socket.
        #[arg(long)]
        docker_socket: Option<PathBuf>,
        /// Include a standards-format software bill of materials for each distinct image.
        #[arg(long, value_enum)]
        sbom: Option<Format>,
        /// Emit the standalone SBOM JSON directly (for single-archive CLI piping).
        #[arg(long)]
        raw_sbom: bool,
        #[command(flatten)]
        options: Options,
        #[arg(required = true)]
        archives: Vec<PathBuf>,
    },
}
const DIRS: [&str; 3] = ["var/lib/rpm", "usr/lib/sysimage/rpm", "usr/share/rpm"];

fn packages(snapshot: Snapshot) -> Value {
    let rows: Vec<_> = snapshot.packages.into_iter().map(|p| {
        let p = p.into_installed();
        json!({"name":p.name,"epoch":p.epoch,"version":p.version,"release":p.release,"arch":p.arch,"source_rpm":p.source_rpm})
    }).collect();
    json!({"packages":rows,"bad_headers":snapshot.bad_blobs})
}
fn select_db(
    mut modified: impl FnMut(&Path) -> io::Result<Option<std::time::SystemTime>>,
) -> io::Result<Option<(PathBuf, bool)>> {
    let newest = |found: &mut Option<(std::time::SystemTime, PathBuf)>, time, path| {
        if found.as_ref().is_none_or(|(old, _)| time > *old) {
            *found = Some((time, path));
        }
    };
    let (mut sqlite, mut bdb) = (None, None);
    for dir in DIRS {
        for (name, found) in [("rpmdb.sqlite", &mut sqlite), ("Packages", &mut bdb)] {
            let path = Path::new(dir).join(name);
            if let Some(time) = modified(&path)? {
                newest(found, time, path);
            }
        }
    }
    Ok(
        rhel_rpmdb::select_backend(sqlite.as_ref().map(|v| v.0), bdb.as_ref().map(|v| v.0))
            .and_then(|sel| {
                match sel.backend {
                    rhel_rpmdb::Backend::Sqlite => sqlite,
                    rhel_rpmdb::Backend::BerkeleyDb => bdb,
                }
                .map(|(_, path)| (path, sel.both_present))
            }),
    )
}
fn live(db: &Path, open: impl Fn(&Path) -> io::Result<File>) -> Result<Snapshot> {
    for _ in 0..2 {
        match rhel_rpmdb::read_live_with(db, &open) {
            Err(rhel_rpmdb::Error::SnapshotChanged) => std::thread::yield_now(),
            result => return Ok(result?),
        }
    }
    Ok(rhel_rpmdb::read_live_with(db, open)?)
}
fn running(root: &rhel_inventory_container::Rootfs) -> Result<Value> {
    let open = |p: &Path| root.open_regular(p, Limits::default().database_bytes);
    let (db, both) = select_db(|p| match open(p) {
        Ok(f) => Ok(Some(f.metadata()?.modified()?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    })?
    .context("no supported RPM database")?;
    let mut rows = packages(live(&db, open)?);
    rows["both_backends_present"] = json!(both);
    Ok(rows)
}
fn read_rootfs_os_release(root: &Rootfs) -> String {
    for rel in ["etc/os-release", "usr/lib/os-release"] {
        if let Ok(mut f) = root.open_regular(Path::new(rel), 64 * 1024) {
            let mut buf = String::new();
            if f.read_to_string(&mut buf).is_ok() && !buf.is_empty() {
                return buf;
            }
        }
    }
    String::new()
}

#[allow(clippy::too_many_arguments)]
fn scan_rootfs_sbom(
    root: &Rootfs,
    target: Target,
    doc_name: Option<String>,
    root_is_directory: bool,
    root_oci_purl: Option<String>,
    format: Format,
    deep_opts: crate::deep::DeepOptions,
    options: Options,
) -> Result<Vec<u8>> {
    let open = |p: &Path| root.open_regular(p, Limits::default().database_bytes);
    let selected = select_db(|p| match open(p) {
        Ok(f) => Ok(Some(f.metadata()?.modified()?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    })?;
    let mut gaps = BTreeMap::new();
    let (snapshot, rpmdb_rel) = match selected {
        Some((db, both)) => {
            if both {
                gaps.insert(
                    "rpmdb_backends".into(),
                    "both sqlite and bdb present".into(),
                );
            }
            (live(&db, open)?, Some(db))
        }
        None => {
            gaps.insert("rpmdb".into(), "no supported RPM database".into());
            (
                Snapshot {
                    backend: rhel_rpmdb::Backend::Sqlite,
                    packages: Vec::new(),
                    bad_blobs: 0,
                },
                None,
            )
        }
    };
    if snapshot.bad_blobs != 0 {
        gaps.insert(
            "rpmdb".into(),
            format!("{} damaged headers", snapshot.bad_blobs),
        );
    }

    let mut owners = BTreeMap::new();
    for (idx, p) in snapshot.packages.iter().enumerate() {
        for file in p.files.iter().filter(|f| f.is_installed()) {
            record_owner(
                &mut owners,
                PathBuf::from(std::ffi::OsString::from_vec(file.path())),
                idx,
            );
        }
    }

    let release = read_rootfs_os_release(root);
    if release.is_empty() {
        gaps.insert("os-release".into(), "absent from target".into());
    }
    let at = jiff::Timestamp::now();
    let inv = Inventory {
        target,
        distro: release_tag(&release, "ID="),
        distro_version: release_tag(&release, "VERSION_ID="),
        rpmdb_path: rpmdb_rel
            .as_ref()
            .map(|p| format!("/{}", p.display()))
            .unwrap_or_default(),
        packages: snapshot
            .packages
            .into_iter()
            .map(|p| bill_rpm(p, None))
            .collect(),
        artifacts: vec![],
        coverage_gaps: gaps,
        captured_at: at,
    };

    let rpm_purls: Vec<String> = if deep_opts.include_rpm_owned {
        inv.packages
            .iter()
            .map(|r| rpm_syft_purl(&inv, r).unwrap_or_default())
            .collect()
    } else {
        Vec::new()
    };
    let deep_res =
        crate::deep::scan_rootfs(root, &owners, &rpm_purls, rpmdb_rel.as_deref(), deep_opts);

    if format == Format::SyftSpdxJson {
        let syft_opts = SyftOptions {
            doc_name_override: doc_name,
            root_is_directory,
            root_oci_purl,
            ..SyftOptions::default()
        };
        Ok(encode_syft_spdx(
            &inv,
            &deep_res.extras,
            &deep_res.files,
            options,
            &syft_opts,
            at,
            uuid::Uuid::new_v4(),
        )?)
    } else {
        Ok(rhel_sbom::encode(
            &inv,
            format,
            options,
            at,
            uuid::Uuid::new_v4(),
        )?)
    }
}

fn rootfs_cmd(
    path: &Path,
    format: Format,
    deep_opts: crate::deep::DeepOptions,
    name: Option<String>,
    options: Options,
) -> Result<Vec<u8>> {
    let dir = File::open(path).with_context(|| format!("open rootfs {}", path.display()))?;
    let root = Rootfs::from_dir(dir);
    let label = name.unwrap_or_else(|| path.display().to_string());
    scan_rootfs_sbom(
        &root,
        Target::Host(label.clone()),
        Some(label),
        true,
        None,
        format,
        deep_opts,
        options,
    )
}

fn containers_cmd(
    socket: &Path,
    container_filter: Option<&str>,
    sbom: Option<Format>,
    deep_opts: crate::deep::DeepOptions,
    options: Options,
) -> Result<Vec<u8>> {
    if let Some(format) = sbom {
        let mut inv = Containers::default();
        rhel_inventory_container::collect_engine(&mut inv, EngineKind::Docker, socket);
        let mut matched = Vec::new();
        for row in &inv.records {
            let Asset::Container(c) = &row.asset else {
                continue;
            };
            let matches = match container_filter {
                Some(q) => c.container_id.starts_with(q) || c.name.as_deref() == Some(q),
                None => true,
            };
            if matches {
                matched.push(c);
            }
        }
        if let Some(q) = container_filter {
            let c = matched
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("container not found or not inspected: {q}"))?;
            let loc = c.rootfs.as_ref().ok_or_else(|| {
                anyhow!(
                    "container {} rootfs unavailable (check privileges/PID)",
                    c.container_id
                )
            })?;
            let target = c
                .image_digest
                .as_deref()
                .and_then(|d| d.rsplit('@').next())
                .filter(|d| d.starts_with("sha256:") && d.len() == 71)
                .map(|d| Target::ImageDigest(d.to_owned()))
                .unwrap_or_else(|| {
                    Target::Host(c.name.clone().unwrap_or_else(|| c.container_id.clone()))
                });
            let doc_name = c.image_ref.clone().or_else(|| c.name.clone());
            return scan_rootfs_sbom(
                loc.root(),
                target,
                doc_name,
                false,
                None,
                format,
                deep_opts,
                options,
            );
        }
        let mut rows = Vec::new();
        for c in matched {
            let entry = match c.rootfs.as_ref() {
                Some(loc) => {
                    let target =
                        Target::Host(c.name.clone().unwrap_or_else(|| c.container_id.clone()));
                    let bytes = scan_rootfs_sbom(
                        loc.root(),
                        target,
                        c.image_ref.clone().or_else(|| c.name.clone()),
                        false,
                        None,
                        format,
                        deep_opts,
                        options,
                    )?;
                    let val: Value = serde_json::from_slice(&bytes)?;
                    json!({"container_id": c.container_id, "name": c.name, "image_ref": c.image_ref, "sbom": val})
                }
                None => {
                    json!({"container_id": c.container_id, "name": c.name, "unavailable": "root handle unavailable"})
                }
            };
            rows.push(entry);
        }
        return Ok(serde_json::to_vec(&rows)?);
    }
    Ok(serde_json::to_vec(&containers(socket)?)?)
}

fn images(
    paths: Vec<PathBuf>,
    socket: Option<&Path>,
    format: Option<Format>,
    raw_sbom: bool,
    options: Options,
) -> Result<Value> {
    let live = if options.no_runtime {
        None
    } else {
        socket.map(containers).transpose()?
    };
    let mut images = BTreeMap::new();
    for path in paths {
        let (digest, config_id, mut files) = scan_image_inventory(
            &mut File::open(&path)?,
            ArchiveFormat::Auto,
            Limits::default(),
        )?;
        let entry = images
            .entry(digest.clone())
            .or_insert_with(|| (Vec::new(), Value::Null, config_id, Value::Null));
        entry.0.push(path);
        if !entry.1.is_null() {
            continue;
        }
        let selected = select_db(|p| files.get(p).map(|f| f.metadata()?.modified()).transpose())?;
        if let Some((path, both)) = selected {
            let name = path
                .file_name()
                .context("missing database filename")?
                .to_string_lossy();
            if let Some(db) = files.remove(&path) {
                let mut wal = files.remove(&path.with_file_name(format!("{name}-wal")));
                let snapshot =
                    rhel_rpmdb::read_snapshot(db, wal.as_mut().map(|f| f as &mut dyn ReadSeek))?;
                if let Some(format) = format {
                    let mut gaps = BTreeMap::from([("runtime".into(), "immutable image".into())]);
                    if snapshot.bad_blobs != 0 {
                        gaps.insert(
                            "rpmdb".into(),
                            format!("{} damaged headers", snapshot.bad_blobs),
                        );
                    }
                    let at = jiff::Timestamp::now();
                    let mut release = String::new();
                    if let Some(file) = files.get_mut(Path::new("etc/os-release")) {
                        std::io::Read::read_to_string(file, &mut release)?;
                    } else if let Some(file) = files.get_mut(Path::new("usr/lib/os-release")) {
                        std::io::Read::read_to_string(file, &mut release)?;
                    }
                    if release.is_empty() {
                        gaps.insert("os-release".into(), "absent from image".into());
                    }
                    let inv = Inventory {
                        target: Target::ImageDigest(digest.clone()),
                        distro: release_tag(&release, "ID="),
                        distro_version: release_tag(&release, "VERSION_ID="),
                        rpmdb_path: format!("/{}", path.display()),
                        packages: snapshot
                            .packages
                            .into_iter()
                            .map(|p| bill_rpm(p, None))
                            .collect(),
                        artifacts: vec![],
                        coverage_gaps: gaps,
                        captured_at: at,
                    };
                    entry.1 =
                        json!({"packages":inv.packages.len(),"bad_headers":snapshot.bad_blobs});
                    entry.3 = serde_json::from_slice(&rhel_sbom::encode(
                        &inv,
                        format,
                        options,
                        at,
                        uuid::Uuid::new_v4(),
                    )?)?;
                } else {
                    entry.1 = packages(snapshot);
                }
                entry.1["both_backends_present"] = json!(both);
            }
        }
        if entry.1.is_null() {
            entry.1 = json!({"unavailable":"RPM database absent"});
        }
    }
    let mut rows = Vec::new();
    for (digest, (archives, inventory, config_id, sbom)) in images {
        let running = live
            .as_ref()
            .and_then(|v| v["running_roots"].as_object())
            .map(|all| {
                all.iter()
                    .filter_map(|(id, v)| {
                        let matches = v["image_digest"]
                            .as_str()
                            .and_then(|s| s.rsplit('@').next())
                            == Some(digest.as_str())
                            || v["image_id"].as_str() == Some(config_id.as_str());
                        matches.then_some(id)
                    })
                    .collect::<Vec<_>>()
            });
        let mut row = json!({"digest":digest,"config_digest":config_id,"archives":archives,"inventory":inventory});
        if let Some(running) = running {
            row["running_instances"] = json!(running);
        }
        if !sbom.is_null() {
            row["sbom"] = sbom;
        }
        rows.push(row);
    }
    if raw_sbom {
        if let Some(first) = rows.into_iter().next() {
            if let Some(sbom) = first.get("sbom").cloned() {
                return Ok(sbom);
            }
        }
        return Err(anyhow!("no SBOM generated from archive"));
    }
    if let Some(live) = live {
        Ok(json!({"images":rows,"runtime":live}))
    } else {
        Ok(json!(rows))
    }
}
fn containers(socket: &Path) -> Result<Value> {
    let mut inventory = Containers::default();
    rhel_inventory_container::collect_engine(&mut inventory, EngineKind::Docker, socket);
    let proc = rhel_proc::collect(Path::new("/proc"), &Default::default());
    let mut roots = BTreeMap::new();
    for row in &inventory.records {
        let Asset::Container(c) = &row.asset else {
            continue;
        };
        let packages = c
            .rootfs
            .as_ref()
            .map(|loc| running(loc.root()).unwrap_or_else(|e| json!({"unavailable":e.to_string()})))
            .unwrap_or_else(|| json!({"unavailable":"root handle unavailable"}));
        let observed = proc.as_ref().map(|p| {
            let matched: Vec<_> = p.processes.iter().filter(|p| p.cgroup.container_id.as_ref() == Some(&c.container_id)).collect();
            let namespaces: BTreeSet<_> = matched.iter().filter_map(|p| p.network_namespace).collect();
            let listeners: Vec<_> = p.listeners.iter().filter(|s|namespaces.contains(&s.netns_inode)).filter_map(|s|match s.socket.endpoint {
                rhel_proc::Endpoint::Inet(address) => Some(json!({"address":address,"protocol":s.socket.protocol.name(),"network_namespace":s.netns_inode})),
                _ => None,
            }).collect();
            json!({"pids":matched.iter().map(|p| p.id.pid).collect::<Vec<_>>(),"namespace_listeners":listeners,"partial":p.coverage.partial() || namespaces.is_empty()})
        }).unwrap_or_else(|e|json!({"unavailable":e.to_string()}));
        roots.insert(
            &c.container_id,
            json!({"image_id":c.image_id,"image_digest":c.image_digest,"root":packages,"runtime":observed}),
        );
    }
    Ok(json!({"runtime":inventory,"running_roots":roots}))
}

fn bill_rpm(mut p: rhel_rpmdb::Package, observed: Option<Runtime>) -> Rpm {
    let explicit_epoch = p.epoch.is_some();
    let repo_id = p.repo_id.take();
    let license = p.license.take();
    let vendor = p.vendor.take();
    let installed = p.into_installed();
    let source_rpm = installed.source_rpm.clone();
    let mut rpm = Rpm::new(installed, explicit_epoch);
    rpm.runtime = observed;
    rpm.source_rpm = source_rpm;
    rpm.repo_id = repo_id;
    rpm.license = license;
    rpm.vendor = vendor;
    rpm
}
fn release_tag(release: &str, key: &str) -> String {
    release
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .unwrap_or("")
        .trim_matches('"')
        .to_owned()
}
// Multiple installed RPMs can own the same path, particularly on multilib hosts.
fn record_owner<T: Copy + Eq>(
    owners: &mut BTreeMap<PathBuf, Option<T>>,
    path: PathBuf,
    package_id: T,
) {
    let entry = owners.entry(path).or_insert(Some(package_id));
    if *entry != Some(package_id) {
        *entry = None;
    }
}
fn infer_os_release_for_rpmdb(db: &Path, explicit: Option<&Path>) -> Result<String> {
    if let Some(path) = explicit {
        return Ok(std::fs::read_to_string(path)?);
    }
    // If `--rpmdb` lives under `<rootfs>/var/lib/rpm/...` or `<rootfs>/usr/lib/sysimage/rpm/...`,
    // prefer the target rootfs's own os-release instead of reading the host's `/etc/os-release`.
    for ancestor in db.ancestors().skip(1) {
        if ancestor == Path::new("/") {
            break;
        }
        for rel in ["etc/os-release", "usr/lib/os-release"] {
            let cand = ancestor.join(rel);
            if cand.is_file() {
                if let Ok(s) = std::fs::read_to_string(&cand) {
                    if !s.is_empty() {
                        return Ok(s);
                    }
                }
            }
        }
    }
    Ok(std::fs::read_to_string("/etc/os-release")?)
}

fn host(
    db: &Path,
    os_release: Option<&Path>,
    format: Option<Format>,
    options: Options,
) -> Result<Vec<u8>> {
    let mut snapshot = live(db, rhel_rpmdb::open_regular)?;
    let mut gaps = BTreeMap::new();
    if format.is_some()
        && DIRS
            .iter()
            .any(|dir| db.parent() == Some(Path::new("/").join(dir).as_path()))
    {
        if let Err(e) =
            rhel_rpmdb::read_origins_file(&mut snapshot, Path::new("/var/lib/dnf/history.sqlite"))
        {
            gaps.insert("package-origins".into(), e.to_string());
        }
    }
    let ids: Vec<_> = (0..snapshot.packages.len())
        .map(|i| i.to_string())
        .collect();
    let mut owners = BTreeMap::new();
    for (p, id) in snapshot.packages.iter().zip(&ids) {
        for file in p.files.iter().filter(|f| f.is_installed()) {
            record_owner(
                &mut owners,
                PathBuf::from(std::ffi::OsString::from_vec(file.path())),
                id,
            );
        }
    }
    let Some(format) = format else {
        if options.no_runtime {
            return Ok(serde_json::to_vec(
                &json!({"host":null,"coverage_gap":"runtime disabled","rpm":packages(snapshot)}),
            )?);
        }
        let host = rhel_inventory_host::collect_with_ownership(|p| {
            if owners.contains_key(p) {
                Ownership::Rpm
            } else if snapshot.bad_blobs == 0 {
                Ownership::NonRpm
            } else {
                Ownership::Unknown
            }
        });
        return Ok(serde_json::to_vec(
            &json!({"host":host,"rpm":packages(snapshot)}),
        )?);
    };
    let mut runtime = BTreeMap::<String, Runtime>::new();
    if !options.no_runtime {
        match rhel_proc::collect(Path::new("/proc"), &Default::default()) {
            Ok(mut proc) => {
                let namespace = proc.init_mount_namespace;
                proc.attribute_packages(|p, path| {
                    if p.mount_namespace != namespace
                        || namespace.is_none()
                        || p.cgroup.container_id.is_some()
                    {
                        None
                    } else {
                        owners.get(path).copied().flatten().map(String::as_str)
                    }
                });
                if proc.coverage.partial() {
                    gaps.insert("processes".into(), "partial process visibility".into());
                }
                let mut by_pid = BTreeMap::new();
                for p in &proc.processes {
                    if let Some(owner) = &p.owner_pkg {
                        by_pid.insert(p.id, owner);
                        let entry = runtime.entry(owner.clone()).or_default();
                        entry.pids.insert(p.id.pid);
                        entry.running = Some(true);
                    }
                    for path in &p.mappings.deleted_libraries {
                        if let Some(owner) = p.library_owners.get(path) {
                            runtime
                                .entry(owner.clone())
                                .or_default()
                                .deleted_libraries
                                .insert(path.to_string_lossy().into_owned());
                        }
                    }
                }
                for s in &proc.listeners {
                    if let rhel_proc::Endpoint::Inet(address) = s.socket.endpoint {
                        for pid in &s.owners {
                            if let Some(owner) = by_pid.get(pid) {
                                runtime
                                    .entry((*owner).clone())
                                    .or_default()
                                    .listeners
                                    .insert(format!("{}/{}", address, s.socket.protocol.name()));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                gaps.insert("processes".into(), e.to_string());
            }
        }
    }
    if snapshot.bad_blobs != 0 {
        gaps.insert(
            "rpmdb".into(),
            format!("{} damaged headers", snapshot.bad_blobs),
        );
    }
    let packages = snapshot
        .packages
        .into_iter()
        .zip(ids)
        .map(|(p, id)| {
            let observed = runtime.remove(&id);
            bill_rpm(p, observed)
        })
        .collect();
    let release = infer_os_release_for_rpmdb(db, os_release)?;
    let at = jiff::Timestamp::now();
    let inventory = Inventory {
        target: Target::Host(super::resolve_hostname("")),
        distro: release_tag(&release, "ID="),
        distro_version: release_tag(&release, "VERSION_ID="),
        rpmdb_path: db.display().to_string(),
        packages,
        artifacts: vec![],
        coverage_gaps: gaps,
        captured_at: at,
    };
    Ok(rhel_sbom::encode(
        &inventory,
        format,
        options,
        at,
        uuid::Uuid::new_v4(),
    )?)
}
pub fn run() -> Result<()> {
    let args = Cli::parse_from(std::env::args_os().skip(1));
    let bytes = match args.target {
        Mode::Host {
            rpmdb,
            os_release,
            sbom,
            options,
        } => host(&rpmdb, os_release.as_deref(), sbom, options).context("host inventory")?,
        Mode::Rootfs {
            path,
            sbom,
            deep,
            include_rpm_owned,
            name,
            options,
        } => rootfs_cmd(
            &path,
            sbom,
            crate::deep::DeepOptions {
                deep,
                include_rpm_owned,
            },
            name,
            options,
        )
        .context("rootfs inventory")?,
        Mode::Containers {
            docker_socket,
            container,
            sbom,
            deep,
            include_rpm_owned,
            options,
        } => containers_cmd(
            &docker_socket,
            container.as_deref(),
            sbom,
            crate::deep::DeepOptions {
                deep,
                include_rpm_owned,
            },
            options,
        )
        .context("container inventory")?,
        Mode::Images {
            archives,
            docker_socket,
            sbom,
            raw_sbom,
            options,
        } => serde_json::to_vec(&images(
            archives,
            docker_socket.as_deref(),
            sbom,
            raw_sbom,
            options,
        )?)?,
    };
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    writeln!(&mut out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn newest_supported_database_wins_across_directories() {
        let epoch = std::time::UNIX_EPOCH;
        let winner = Path::new(DIRS[2]).join("Packages");
        let selected = select_db(|path| {
            Ok(if path == winner {
                Some(epoch + std::time::Duration::from_secs(1))
            } else if path.ends_with("rpmdb.sqlite") {
                Some(epoch)
            } else {
                None
            })
        })
        .unwrap();
        assert_eq!(selected, Some((winner, true)));
        assert_eq!(
            select_db(|path| Ok(path.ends_with("Packages.db").then_some(epoch))).unwrap(),
            None
        );
    }

    #[test]
    fn multilib_runtime_evidence_belongs_only_to_an_unambiguous_package() {
        let mut owners = BTreeMap::new();
        for (path, id) in [
            ("/same", "0"),
            ("/same", "1"),
            ("/same", "0"),
            ("/lib64/only", "0"),
            ("/lib/only", "1"),
        ] {
            record_owner(&mut owners, path.into(), id);
        }
        assert_eq!(owners.get(Path::new("/same")), Some(&None));
        assert_eq!(owners.get(Path::new("/lib/only")), Some(&Some("1")));
        assert_eq!(owners.get(Path::new("/lib64/only")), Some(&Some("0")));
    }
    #[test]
    fn shared_sbom_flags_reach_both_inventory_modes() {
        for args in [vec!["host", "--rpmdb", "db"], vec!["images", "image.tar"]] {
            let args = ["inventory"].into_iter().chain(args).chain([
                "--no-runtime",
                "--purl-style",
                "redhat",
            ]);
            match Cli::try_parse_from(args).unwrap().target {
                Mode::Images { options, .. } | Mode::Host { options, .. } => {
                    assert!(options.no_runtime);
                    assert!(matches!(options.purl_style, rhel_sbom::PurlStyle::Redhat));
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn host_rpmdb_prefers_target_rootfs_os_release() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("var/lib/rpm")).unwrap();
        std::fs::write(root.join("etc/os-release"), "ID=rhel\nVERSION_ID=\"9.9\"\n").unwrap();
        let db = root.join("var/lib/rpm/rpmdb.sqlite");
        std::fs::write(&db, b"").unwrap();
        let rel = infer_os_release_for_rpmdb(&db, None).unwrap();
        assert!(rel.contains("ID=rhel"));
        assert!(rel.contains("VERSION_ID=\"9.9\""));
    }

    #[test]
    fn rootfs_cli_defaults_to_dedup_and_supports_include_rpm_owned() {
        match Cli::try_parse_from(["inventory", "rootfs", "--path", "/tmp/x"])
            .unwrap()
            .target
        {
            Mode::Rootfs {
                deep,
                include_rpm_owned,
                sbom,
                ..
            } => {
                assert!(!deep);
                assert!(!include_rpm_owned);
                assert_eq!(sbom, Format::SyftSpdxJson);
            }
            _ => unreachable!(),
        }
        match Cli::try_parse_from([
            "inventory",
            "rootfs",
            "--path",
            "/tmp/x",
            "--deep",
            "--include-rpm-owned",
        ])
        .unwrap()
        .target
        {
            Mode::Rootfs {
                deep,
                include_rpm_owned,
                ..
            } => {
                assert!(deep);
                assert!(include_rpm_owned);
            }
            _ => unreachable!(),
        }
    }
}
