//! The node endpoint accepts one typed request per connection. The bootstrap listener can only enroll.
use anyhow::{anyhow, ensure, Context, Result};
use rhel_control::control::{Kind, Outcome, SqliteStore, Store};
use rhel_nodelink::*;
use rhel_trust_store::{bounded_file, LocalPolicy};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde::Deserialize;
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    bootstrap_address: SocketAddr,
    node_address: SocketAddr,
    dns: String,
    trust_dir: PathBuf,
    registry: PathBuf,
    control_db: PathBuf,
    administrator: String,
    ca_der: PathBuf,
    ca_key: PathBuf,
    pepper: PathBuf,
    certificate_seconds: u32,
    #[serde(default)]
    server_certificate_seconds: Option<u32>,
}
fn now() -> Result<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}
struct PeerSlot<'a> {
    counts: &'a Mutex<BTreeMap<IpAddr, usize>>,
    ip: IpAddr,
}
impl<'a> PeerSlot<'a> {
    fn acquire(counts: &'a Mutex<BTreeMap<IpAddr, usize>>, ip: IpAddr) -> Option<Self> {
        let mut peers = counts.lock().unwrap();
        let count = peers.entry(ip).or_default();
        if *count >= 3 {
            return None;
        }
        *count += 1;
        Some(Self { counts, ip })
    }
}
impl Drop for PeerSlot<'_> {
    fn drop(&mut self) {
        let mut peers = self.counts.lock().unwrap();
        if let Some(count) = peers.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                peers.remove(&self.ip);
            }
        }
    }
}

struct Service {
    nodes: Server,
    registry: Arc<Registry>,
    control: Mutex<SqliteStore>,
}

impl Service {
    fn call(&self, peer: &Peer, request: NodeCall) -> Result<NodeReply> {
        let mut control = self
            .control
            .lock()
            .map_err(|_| anyhow!("store unavailable"))?;
        let at = now()?;
        let host = self.nodes.identify(peer, at)?;
        match request {
            NodeCall::Activate { token } => Ok(NodeReply::Credential(
                control
                    .enroll_peer(&token, host.as_str(), at)?
                    .expose()
                    .to_owned(),
            )),
            NodeCall::Protocol(Request::Status(_)) => Ok(NodeReply::Denied),
            NodeCall::Protocol(req) => Ok(NodeReply::Protocol(self.nodes.handle(peer, req, at)?)),
            NodeCall::Inventory {
                credential,
                inventory,
            } => {
                control.authorize_peer(&credential, host.as_str())?;
                Ok(NodeReply::InventoryDigest(control.inventory(
                    &credential,
                    inventory.as_bytes(),
                    at,
                )?))
            }
            NodeCall::Poll { credential } => {
                control.authorize_peer(&credential, host.as_str())?;
                let job = match control.resume_job(&credential, at)? {
                    Some(job) => Some(job),
                    None => control.poll(&credential, at)?,
                };
                let Some(job) = job else {
                    return Ok(NodeReply::Idle);
                };
                let digest = rhel_crypto::sha256(&job.envelope).0;
                let state = self.registry.set_desired(
                    &host,
                    Desired {
                        plan_sha256: Some(digest),
                    },
                )?;
                let receipt = Receipt {
                    generation: state.generation,
                    digest,
                    plan_id: job.plan_id,
                    undo: job.kind == Kind::Undo,
                };
                Ok(NodeReply::Assignment {
                    state,
                    receipt,
                    envelope: String::from_utf8(job.envelope)?,
                })
            }
            NodeCall::Receipt {
                credential,
                assignment,
            } => self.record(&mut control, peer, &credential, assignment, None, at),
            NodeCall::Result {
                credential,
                assignment,
                outcome,
            } => self.record(
                &mut control,
                peer,
                &credential,
                assignment,
                Some(outcome),
                at,
            ),
        }
    }
    fn record(
        &self,
        control: &mut SqliteStore,
        peer: &Peer,
        key: &str,
        r: Receipt,
        outcome: Option<NodeOutcome>,
        at: i64,
    ) -> Result<NodeReply> {
        let host = self.nodes.identify(peer, at)?;
        control.authorize_peer(key, host.as_str())?;
        let Response::State(current) = self.nodes.handle(peer, Request::List, at)? else {
            return Ok(NodeReply::Denied);
        };
        let current_assignment =
            current.generation == r.generation && current.desired.plan_sha256 == Some(r.digest);
        // A delayed result may complete its original rollout after a newer assignment.
        // The control store validates the original target and rejects changed or unissued results.
        ensure!(
            current_assignment
                || (outcome.is_some() && r.generation > 0 && r.generation < current.generation),
            "stale assignment"
        );
        let kind = if r.undo { Kind::Undo } else { Kind::Apply };
        control.assignment_matches(key, &r.plan_id, kind, &r.digest)?;
        let phase = if let Some(o) = outcome {
            control.report(
                key,
                &r.plan_id,
                kind,
                &Outcome {
                    verified: o.verified,
                    units_healthy: o.units_healthy,
                    dnf_history_id: o.transaction_id,
                    exit_code: o.exit_code,
                },
                at,
            )?;
            if !current_assignment {
                return Ok(NodeReply::Accepted);
            }
            if o.verified && o.exit_code == 0 && o.units_healthy {
                if o.transaction_id.is_some() {
                    Phase::Applied
                } else {
                    Phase::Verified
                }
            } else {
                Phase::Rejected
            }
        } else {
            control.acknowledge(key, &r.plan_id, kind, at)?;
            if matches!(
                current.status.phase,
                Phase::Applied | Phase::Verified | Phase::Rejected
            ) && current.status.observed_generation == r.generation
            {
                return Ok(NodeReply::Accepted);
            }
            Phase::Received
        };
        self.nodes.handle(
            peer,
            Request::Status(Status {
                observed_generation: r.generation,
                phase,
            }),
            at,
        )?;
        Ok(NodeReply::Accepted)
    }
}

// A read timeout alone resets on every byte. Recompute the remaining time for
// every transport operation, including the unauthenticated TLS handshake.
struct TimedSocket(TcpStream, std::time::Instant);
impl TimedSocket {
    fn remaining(&self) -> std::io::Result<Duration> {
        self.1
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "session deadline"))
    }
}
impl std::io::Read for TimedSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.set_read_timeout(Some(self.remaining()?))?;
        self.0.read(buf)
    }
}
impl std::io::Write for TimedSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.set_write_timeout(Some(self.remaining()?))?;
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
struct Listeners {
    refresh_at: i64,
    bootstrap: Arc<ServerConfig>,
    mutual: Arc<ServerConfig>,
}
impl Listeners {
    fn issue(nodes: &Server, dns: &str, at: i64, lifetime: u32) -> Result<Self> {
        let leaf = nodes.listener_identity(dns, at, lifetime)?;
        Ok(Self {
            refresh_at: at + i64::from(lifetime) * 1000 / 2,
            bootstrap: Arc::new(nodes.bootstrap_listener(&leaf)?),
            mutual: Arc::new(nodes.node_listener(&leaf)?),
        })
    }
}
fn session(
    sock: TcpStream,
    tls: Arc<ServerConfig>,
    service: &Service,
    bootstrap: bool,
) -> Result<()> {
    let sock = TimedSocket(sock, std::time::Instant::now() + Duration::from_secs(15));
    let mut wire = StreamOwned::new(ServerConnection::new(tls)?, sock);
    while wire.conn.is_handshaking() {
        wire.conn.complete_io(&mut wire.sock)?;
    }
    if bootstrap {
        let req: Enrollment = read_frame(&mut wire)?;
        let cert = service.nodes.enroll(&wire.conn, &req, now()?)?;
        write_frame(&Response::Certificate(cert), &mut wire)?;
    } else {
        let peer = Peer::from_tls(&wire.conn)?;
        let request = read_frame(&mut wire)?;
        write_frame(
            &service.call(&peer, request).unwrap_or_else(|_| {
                eprintln!("authenticated node request denied");
                NodeReply::Denied
            }),
            &mut wire,
        )?;
    }
    Ok(())
}
struct DelegatedSigner {
    key: rhel_crypto::SigningKey,
    policy: rhel_crypto::SignedPolicy,
}

impl rhel_control::control::Signer for DelegatedSigner {
    fn sign(
        &self,
        plan: &rhel_control::control::PatchPlan,
    ) -> rhel_control::control::Result<Vec<u8>> {
        use rhel_crypto::Document;
        let payload: rhel_crypto::PatchPlan = serde_json::from_value(serde_json::to_value(plan)?)?;
        let envelope = payload
            .sign(&self.key, self.policy.clone())
            .map_err(|_| rhel_control::control::Error::Signing)?;
        rhel_crypto::encode(&envelope).map_err(|_| rhel_control::control::Error::Signing)
    }
}

fn sign_approved(cfg: &Config, campaign: &str, key_path: &Path, at: i64) -> Result<()> {
    use rustix::fs::{open, Mode, OFlags};
    use std::{io::Read, os::unix::fs::PermissionsExt};
    let mut key_file = fs::File::from(open(
        key_path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        Mode::empty(),
    )?);
    let meta = key_file.metadata()?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o077 == 0 && meta.len() == 32,
        "expected a private 32-byte plan signing key"
    );
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    key_file.read_exact(&mut *bytes)?;
    let policy = rhel_crypto::decode_policy(&bounded_file(
        &cfg.trust_dir.join("policy.json"),
        rhel_crypto::MAX_WIRE_BYTES,
    )?)?;
    let signer = DelegatedSigner {
        key: rhel_crypto::SigningKey::from_bytes(&bytes),
        policy,
    };
    let mut control = SqliteStore::open(&cfg.control_db, &cfg.administrator, at)?
        .with_plan_trust(LocalPolicy::open(&cfg.trust_dir)?);
    control.sign(&cfg.administrator, campaign, &signer, at)?;
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let config = args
        .next()
        .context("usage: rhel-node-server CONFIG [activate-ca | invite HOST OUTPUT | sign-approved CAMPAIGN KEYFILE]")?;
    let cfg: Config = serde_json::from_slice(&bounded_file(Path::new(&config), 65536)?)?;
    let command = args.next();
    if command.as_deref() == Some(std::ffi::OsStr::new("sign-approved")) {
        let campaign = args
            .next()
            .and_then(|arg| arg.into_string().ok())
            .context("expected campaign ID")?;
        let key = args.next().context("expected plan signing key path")?;
        ensure!(args.next().is_none(), "unexpected arguments");
        return sign_approved(&cfg, &campaign, Path::new(&key), now()?);
    }
    let pepper: [u8; 32] = rhel_trust_store::protected_file(&cfg.pepper, 32, true)?
        .try_into()
        .map_err(|_| anyhow!("expected 32-byte pepper"))?;
    let registry = Registry::new(rusqlite::Connection::open(cfg.registry)?, &pepper)?;
    let ca = Authority::restore(
        bounded_file(&cfg.ca_der, 8192)?,
        &rhel_trust_store::protected_file(&cfg.ca_key, 8192, true)?,
    )?;
    let at = now()?;

    // CA activation/rotation is an explicit provisioning step. Restart never restores a retired signer.
    if let Some(cmd) = command {
        if cmd == "activate-ca" && args.next().is_none() {
            registry.activate_ca(&ca, at)?;
            return Ok(());
        }
        ensure!(cmd == "invite", "unknown command");
        let host = args
            .next()
            .and_then(|v| v.into_string().ok())
            .context("expected host")?
            .try_into()?;
        let path = args.next().context("expected new invitation file")?;
        ensure!(args.next().is_none(), "unexpected arguments");
        let mut output = fs::OpenOptions::new()
            .mode(0o600)
            .write(true)
            .create_new(true)
            .open(path)?;
        let nodes = Server::new(registry, ca, cfg.certificate_seconds)?;
        serde_json::to_writer(&mut output, &nodes.invite(host, at, None)?)?;
        output.sync_all()?;
        return Ok(());
    }
    let nodes = Server::new(registry.clone(), ca, cfg.certificate_seconds)?;
    let lifetime = cfg
        .server_certificate_seconds
        .unwrap_or(cfg.certificate_seconds);
    let listeners = Mutex::new(Listeners::issue(&nodes, &cfg.dns, at, lifetime)?);
    let control = SqliteStore::open(cfg.control_db, &cfg.administrator, at)?
        .with_plan_trust(LocalPolicy::open(&cfg.trust_dir)?);
    let service = Arc::new(Service {
        nodes,
        registry,
        control: Mutex::new(control),
    });
    let sockets = [
        (TcpListener::bind(cfg.bootstrap_address)?, true),
        (TcpListener::bind(cfg.node_address)?, false),
    ];
    // Fixed independent pools bound open connections and isolate registration from the work endpoint.
    thread::scope(|scope| {
        for (listener, bootstrap) in &sockets {
            let active = Arc::new(Mutex::new(BTreeMap::new()));
            for _ in 0..8 {
                let service = service.clone();
                let listeners = &listeners;
                let dns = &cfg.dns;
                let active = active.clone();
                scope.spawn(move || {
                    for sock in listener.incoming().flatten() {
                        let Ok(peer) = sock.peer_addr() else { continue };
                        let ip = peer.ip();
                        let Some(_slot) = PeerSlot::acquire(&active, ip) else {
                            continue;
                        };
                        let result = (|| -> Result<()> {
                            let tls = {
                                let at = now()?;
                                let mut configs = listeners
                                    .lock()
                                    .map_err(|_| anyhow!("TLS configuration unavailable"))?;
                                if at >= configs.refresh_at {
                                    *configs = Listeners::issue(&service.nodes, dns, at, lifetime)?;
                                }
                                if *bootstrap {
                                    configs.bootstrap.clone()
                                } else {
                                    configs.mutual.clone()
                                }
                            };
                            session(sock, tls, &service, *bootstrap)
                        })();
                        if result.is_err() {
                            eprintln!("node TLS session from {ip} failed");
                        }
                    }
                });
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peer_slot_is_released_when_session_unwinds() {
        let counts = Mutex::new(BTreeMap::new());
        let ip = IpAddr::from([127, 0, 0, 1]);
        let one = PeerSlot::acquire(&counts, ip).unwrap();
        let two = PeerSlot::acquire(&counts, ip).unwrap();
        let three = PeerSlot::acquire(&counts, ip).unwrap();
        assert!(PeerSlot::acquire(&counts, ip).is_none());
        let result = std::panic::catch_unwind(move || {
            let _slot = three;
            panic!("session failed");
        });
        assert!(result.is_err());
        let three = PeerSlot::acquire(&counts, ip).unwrap();
        drop((one, two, three));
        assert!(counts.lock().unwrap().is_empty());
    }

    #[test]
    fn delegated_signer_delivers_a_target_bound_plan_to_local_verifier() -> Result<()> {
        use rhel_agent_exec::{LocalPlanVerifier, PlanVerifier};
        use rhel_control::control::{PatchPlan, Signer};
        use rhel_crypto::{key_id, KeyPolicy, Role, SigningKey, Validity};
        let dir = tempfile::tempdir()?;
        let root = SigningKey::from_bytes(&[1; 32]);
        let key = SigningKey::from_bytes(&[2; 32]);
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let validity = Validity {
            created_at: now - 1,
            expires_at: now + 600,
        };
        let policy = KeyPolicy {
            generation: 1,
            validity,
            active: [(key_id(&key), Role::Plan)].into(),
            revoked: Default::default(),
        }
        .sign(&root)?;
        fs::write(
            dir.path().join("root.pub"),
            serde_json::from_value::<String>(serde_json::to_value(key_id(&root))?)?,
        )?;
        fs::write(
            dir.path().join("policy.json"),
            rhel_crypto::encode(&policy)?,
        )?;
        let vector: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../rhel-control/tests/fixtures/signed-plan-v1.json"
        ))?;
        let mut plan: PatchPlan = serde_json::from_value(vector["payload"].clone())?;
        plan.validity.created_at = validity.created_at;
        plan.validity.expires_at = validity.expires_at;
        let envelope = DelegatedSigner { key, policy }.sign(&plan)?;
        let mut verifier = LocalPlanVerifier {
            policy: LocalPolicy::open(dir.path())?,
            host: plan.action.host_id.clone(),
            snapshot: plan.snapshot_id.clone(),
        };
        let verified = verifier.verify(&envelope).map_err(anyhow::Error::msg)?;
        assert_eq!(verified.plan_id, plan.plan_id);
        assert_eq!(verified.snapshot_id, plan.snapshot_id);
        assert_eq!(verified.expires_at, plan.validity.expires_at);
        assert_eq!(
            serde_json::to_value(verified.action)?,
            serde_json::to_value(&plan.action)?
        );
        verifier.host.push_str("-other");
        assert!(verifier.verify(&envelope).is_err());
        Ok(())
    }

    #[test]
    fn readable_peer_does_not_extend_session_past_deadline() -> std::io::Result<()> {
        use std::io::{Read, Write};
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut peer = TcpStream::connect(listener.local_addr()?)?;
        let (sock, _) = listener.accept()?;
        peer.write_all(b"x")?;
        let mut socket = TimedSocket(sock, std::time::Instant::now());
        assert_eq!(
            socket.read(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        Ok(())
    }
}
