//! Unprivileged, outbound-only, one-shot node client. Run periodically after enrollment.
use anyhow::{anyhow, ensure, Context, Result};
use rhel_agent_exec::{ExecutionReport, Status as ExecutionStatus};
use rhel_nodelink::*;
use rhel_trust_store::bounded_file;
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    host: HostId,
    dns: String,
    bootstrap_address: SocketAddr,
    node_address: SocketAddr,
    ca: PathBuf,
    pin: String,
    state_dir: PathBuf,
    executor_socket: PathBuf,
}
#[derive(Serialize, Deserialize)]
struct Saved {
    key: Vec<u8>,
    cert: Vec<u8>,
    credential: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Pending {
    receipt: Receipt,
    envelope: String,
    outcome: Option<NodeOutcome>,
}
fn save(dir: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut file, value)?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name))?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&bounded_file(path, MAX_TRANSFER)?)?)
}
fn clock() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|v| i64::try_from(v.as_millis()).ok())
        .unwrap_or(0)
}
fn exchange<T: serde::de::DeserializeOwned>(
    cfg: &Config,
    addr: SocketAddr,
    tls: ClientConfig,
    request: &impl Serialize,
) -> Result<T> {
    let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    // The length prefix and JSON body are separate writes in a one-shot exchange.
    sock.set_nodelay(true)?;
    sock.set_read_timeout(Some(Duration::from_secs(20)))?;
    sock.set_write_timeout(Some(Duration::from_secs(20)))?;
    let mut tls = StreamOwned::new(
        ClientConnection::new(Arc::new(tls), ServerName::try_from(cfg.dns.clone())?)?,
        sock,
    );
    write_frame(request, &mut tls)?;
    Ok(read_frame(&mut tls)?)
}
fn apply(cfg: &Config, job: &Pending) -> Result<NodeOutcome> {
    let mut sock = UnixStream::connect(&cfg.executor_socket)?;
    sock.set_read_timeout(Some(Duration::from_secs(1810)))?;
    sock.set_write_timeout(Some(Duration::from_secs(20)))?;
    let bytes = job.envelope.as_bytes();
    sock.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    sock.write_all(bytes)?;
    let mut len = [0; 4];
    sock.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!(len <= MAX_TRANSFER, "oversized executor response");
    let mut report = vec![0; len];
    sock.read_exact(&mut report)?;
    let report: ExecutionReport = serde_json::from_slice(&report)?;
    let ok = matches!(
        report.status,
        ExecutionStatus::Completed | ExecutionStatus::Previewed
    );
    if ok {
        ensure!(
            report.host_id == cfg.host.as_str()
                && report.plan_id.as_deref() == Some(job.receipt.plan_id.as_str())
                && report.envelope_sha256.as_deref()
                    == Some(rhel_core::sha256::sha256_hex(bytes).as_str()),
            "executor report identity"
        );
    }
    Ok(NodeOutcome {
        verified: ok,
        units_healthy: ok && report.pending_services.is_empty(),
        transaction_id: report.transaction_id,
        exit_code: if ok { 0 } else { 1 },
    })
}
pub fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(2);
    let cmd = args.next().context("expected enroll, inventory, or poll")?;
    let cfg: Config = load(Path::new(
        &args
            .next()
            .context("expected protected configuration file")?,
    ))?;
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        cfg.state_dir.is_absolute()
            && cfg.state_dir.canonicalize()? == cfg.state_dir
            && cfg.state_dir.metadata()?.permissions().mode() & 0o077 == 0,
        "provision a private node state directory"
    );
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(cfg.state_dir.join("client.lock"))?;
    lock.try_lock()?;
    let der = bounded_file(&cfg.ca, MAX_DER)?;
    let mut roots = PinnedRoots::new();
    roots.add(&cfg.pin, &der)?;
    let path = cfg.state_dir.join("identity.json");
    if cmd == "enroll" && !path.try_exists()? {
        let invite: Invitation =
            load(Path::new(&args.next().context("expected invitation file")?))?;
        ensure!(
            invite.host == cfg.host && invite.ca_pin == cfg.pin,
            "invitation identity"
        );
        let id = invite.register(&der, clock, |tls, req| {
            match exchange(&cfg, cfg.bootstrap_address, tls, &req).map_err(|_| Error::Enrollment)? {
                Response::Certificate(c) => Ok(c),
                _ => Err(Error::Enrollment),
            }
        })?;
        save(
            &cfg.state_dir,
            "identity.json",
            &Saved {
                key: id.key_der().to_owned(),
                cert: id.cert_der().to_owned(),
                credential: None,
            },
        )?;
    } else if cmd == "enroll" {
        args.next().context("expected invitation file")?;
    }
    let mut saved: Saved = load(&path)?;
    let mut id = Identity::restore(
        cfg.host.clone(),
        &saved.key,
        saved.cert.clone(),
        clock(),
        &roots,
    )?;
    let tls = roots.mutual(&id)?;
    id.maintain(
        clock(),
        &roots,
        |req| match exchange(&cfg, cfg.node_address, tls, &NodeCall::Protocol(req))
            .map_err(|_| Error::Unavailable)?
        {
            NodeReply::Protocol(r) => Ok(r),
            _ => Err(Error::Unauthorized),
        },
        |next| {
            saved.key = next.key_der().to_owned();
            saved.cert = next.cert_der().to_owned();
            save(&cfg.state_dir, "identity.json", &saved).map_err(|_| Error::Unavailable)
        },
    )?;
    let call =
        |req| -> Result<NodeReply> { exchange(&cfg, cfg.node_address, roots.mutual(&id)?, &req) };
    if cmd == "enroll" {
        if saved.credential.is_none() {
            let token = String::from_utf8(bounded_file(
                Path::new(&args.next().context("expected control token file")?),
                128,
            )?)?;
            let NodeReply::Credential(key) = call(NodeCall::Activate {
                token: token.trim().into(),
            })?
            else {
                return Err(anyhow!("control enrollment rejected"));
            };
            saved.credential = Some(key);
            save(&cfg.state_dir, "identity.json", &saved)?;
        }
        return Ok(());
    }
    let key = saved.credential.context("control enrollment incomplete")?;
    if cmd == "inventory" {
        let inventory = String::from_utf8(bounded_file(
            Path::new(&args.next().context("expected scanner output file")?),
            MAX_TRANSFER / 2,
        )?)?;
        let NodeReply::InventoryDigest(digest) = call(NodeCall::Inventory {
            credential: key,
            inventory,
        })?
        else {
            return Err(anyhow!("inventory rejected"));
        };
        println!("{digest}");
        return Ok(());
    }
    ensure!(cmd == "poll" && args.next().is_none(), "expected poll");
    let path = cfg.state_dir.join("pending.json");
    let prior: Option<Pending> = if path.try_exists()? {
        Some(load(&path)?)
    } else {
        None
    };
    let mut job = if prior.as_ref().is_some_and(|job| job.outcome.is_some()) {
        prior.context("missing completed result")?
    } else {
        let response = call(NodeCall::Poll {
            credential: key.clone(),
        })?;
        let assignment = match response {
            NodeReply::Idle => None,
            NodeReply::Assignment {
                state,
                receipt,
                envelope,
            } => {
                receipt.check(&cfg.host, &state, envelope.as_bytes())?;
                Some(Pending {
                    receipt,
                    envelope,
                    outcome: None,
                })
            }
            _ => return Err(anyhow!("assignment denied")),
        };
        if let Some(old) = prior {
            if !assignment.as_ref().is_some_and(|new| {
                new.receipt.generation == old.receipt.generation
                    && new.receipt.digest == old.receipt.digest
            }) {
                // Keep the receipt for reconciliation with the executor's durable journal.
                fs::rename(
                    &path,
                    cfg.state_dir
                        .join(format!("superseded-{}.json", old.receipt.generation)),
                )?;
                fs::File::open(&cfg.state_dir)?.sync_all()?;
            }
        }
        let Some(job) = assignment else {
            return Ok(());
        };
        save(&cfg.state_dir, "pending.json", &job)?;
        job
    };
    if job.outcome.is_none() {
        ensure!(
            matches!(
                call(NodeCall::Receipt {
                    credential: key.clone(),
                    assignment: job.receipt.clone()
                })?,
                NodeReply::Accepted
            ),
            "receipt denied"
        );
        job.outcome = Some(apply(&cfg, &job)?);
        save(&cfg.state_dir, "pending.json", &job)?;
    }
    ensure!(
        matches!(
            call(NodeCall::Result {
                credential: key,
                assignment: job.receipt,
                outcome: job.outcome.context("missing result")?
            })?,
            NodeReply::Accepted
        ),
        "report denied"
    );
    fs::remove_file(path)?;
    fs::File::open(cfg.state_dir)?.sync_all()?;
    Ok(())
}
