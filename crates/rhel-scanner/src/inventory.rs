//! Deep inventory runs only on explicit request. The legacy fast scan stays lean.
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rhel_container::{scan_identified_archive, ArchiveFormat, Limits};
use rhel_inventory_container::{Asset, EngineKind, Inventory as Containers};
use rhel_inventory_host::Ownership;
use rhel_rpmdb::{ReadSeek, Snapshot};
use rhel_sbom::{Format, Inventory, Options, Rpm, Runtime, Target};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Write},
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
        #[arg(long, value_enum)]
        sbom: Option<Format>,
    },
    /// Collect container assets and installed packages through each running container's held root.
    Containers {
        #[arg(long, default_value = "/var/run/docker.sock")]
        docker_socket: PathBuf,
    },
    /// Read immutable OCI or Docker-save archives, grouping by verified digest.
    Images {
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
fn running(root: &rhel_inventory_container::Rootfs) -> Result<Value> {
    for dir in DIRS {
        for name in ["rpmdb.sqlite", "Packages", "Packages.db"] {
            let path = Path::new(dir).join(name);
            match rhel_rpmdb::read_live_with(&path, |p| {
                root.open_regular(p, Limits::default().database_bytes)
            }) {
                Ok(s) => return Ok(packages(s)),
                Err(rhel_rpmdb::Error::Io {
                    path: missing,
                    source,
                }) if path == missing && source.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    anyhow::bail!("RPM database unavailable")
}
fn images(paths: Vec<PathBuf>) -> Result<Value> {
    let mut images = BTreeMap::new();
    for path in paths {
        let (digest, mut files) = scan_identified_archive(
            &mut File::open(&path)?,
            ArchiveFormat::Auto,
            Limits::default(),
        )?;
        let entry = images
            .entry(digest)
            .or_insert_with(|| (Vec::new(), Value::Null));
        entry.0.push(path);
        if !entry.1.is_null() {
            continue;
        }
        for dir in DIRS {
            for name in ["rpmdb.sqlite", "Packages", "Packages.db"] {
                let path = Path::new(dir).join(name);
                if let Some(db) = files.remove(&path) {
                    let mut wal = files.remove(&path.with_file_name(format!("{name}-wal")));
                    entry.1 = packages(rhel_rpmdb::read_snapshot(
                        db,
                        wal.as_mut().map(|f| f as &mut dyn ReadSeek),
                    )?);
                    break;
                }
            }
            if !entry.1.is_null() {
                break;
            }
        }
        if entry.1.is_null() {
            entry.1 = json!({"unavailable":"RPM database absent"});
        }
    }
    Ok(json!(images.into_iter().map(|(digest,(archives,inventory))|json!({"digest":digest,"archives":archives,"inventory":inventory})).collect::<Vec<_>>()))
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
        let Some(locator) = &c.rootfs else { continue };
        let packages =
            running(locator.root()).unwrap_or_else(|e| json!({"unavailable":e.to_string()}));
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
            json!({"image_digest":c.image_digest,"root":packages,"runtime":observed}),
        );
    }
    Ok(json!({"runtime":inventory,"running_roots":roots}))
}

fn host(db: &Path, format: Option<Format>) -> Result<Vec<u8>> {
    let snapshot = rhel_rpmdb::read_live_with(db, |path| {
        use rustix::fs::{open, Mode, OFlags};
        Ok(File::from(open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?))
    })?;
    let mut owners = BTreeMap::new();
    for p in &snapshot.packages {
        for file in p.files.iter().filter(|f| f.is_installed()) {
            owners.insert(
                PathBuf::from(std::ffi::OsString::from_vec(file.path())),
                p.name.as_str(),
            );
        }
    }
    let Some(format) = format else {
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
    let mut gaps = BTreeMap::new();
    let mut runtime = BTreeMap::<String, Runtime>::new();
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
                    owners.get(path).copied()
                }
            });
            if proc.coverage.partial() {
                gaps.insert("processes".into(), "partial process visibility".into());
            }
            let mut by_pid = BTreeMap::new();
            for p in &proc.processes {
                if let Some(owner) = &p.owner_pkg {
                    by_pid.insert(p.id.clone(), owner);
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
    if snapshot.bad_blobs != 0 {
        gaps.insert(
            "rpmdb".into(),
            format!("{} damaged headers", snapshot.bad_blobs),
        );
    }
    let packages = snapshot
        .packages
        .into_iter()
        .map(|mut p| {
            let explicit_epoch = p.epoch.is_some();
            let observed = runtime.get(&p.name).cloned();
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
        })
        .collect();
    let release = std::fs::read_to_string("/etc/os-release")?;
    let tag = |key: &str| {
        release
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or("")
            .trim_matches('"')
            .to_owned()
    };
    let at = jiff::Timestamp::now();
    let inventory = Inventory {
        target: Target::Host(super::resolve_hostname("")),
        distro: tag("ID="),
        distro_version: tag("VERSION_ID="),
        rpmdb_path: db.display().to_string(),
        packages,
        artifacts: vec![],
        coverage_gaps: gaps,
        captured_at: at,
    };
    Ok(rhel_sbom::encode(
        &inventory,
        format,
        Options::default(),
        at,
        uuid::Uuid::new_v4(),
    )?)
}
pub fn run() -> Result<()> {
    let args = Cli::parse_from(std::env::args_os().skip(1));
    let bytes = match args.target {
        Mode::Host { rpmdb, sbom } => host(&rpmdb, sbom).context("host inventory")?,
        Mode::Containers { docker_socket } => serde_json::to_vec(&containers(&docker_socket)?)?,
        Mode::Images { archives } => serde_json::to_vec(&images(archives)?)?,
    };
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    writeln!(&mut out)?;
    Ok(())
}
