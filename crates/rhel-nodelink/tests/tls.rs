#![cfg(feature = "server")]
use rhel_nodelink::*;
use rusqlite::Connection;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
fn now() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap()
}
fn host() -> HostId {
    "node-a".to_owned().try_into().unwrap()
}

#[derive(Serialize, Deserialize)]
struct Fixture {
    bootstrap: String,
    mutual: String,
    ca: Vec<u8>,

    next_ca: Vec<u8>,
    next_pin: String,
    invitation: Invitation,
    locked: Invitation,
    expired: Invitation,
}
fn socket(stream: &TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    stream.set_write_timeout(Some(Duration::from_secs(4)))?;
    stream.set_nodelay(true)
}
fn write_msg(w: &mut impl Write, msg: &impl Serialize) -> TestResult {
    let bytes = encode(msg)?;
    w.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}
fn read_msg<R: serde::de::DeserializeOwned>(r: &mut impl Read) -> TestResult<R> {
    let mut size = [0; 4];
    r.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_MESSAGE {
        return Err(Error::TooLarge.into());
    }
    let mut bytes = vec![0; size];
    r.read_exact(&mut bytes)?;
    Ok(decode(&bytes)?)
}
type Wire = StreamOwned<ClientConnection, TcpStream>;
fn connect(addr: &str, cfg: ClientConfig) -> TestResult<Wire> {
    let stream = TcpStream::connect(addr)?;
    socket(&stream)?;
    Ok(StreamOwned::new(
        ClientConnection::new(Arc::new(cfg), "localhost".try_into()?)?,
        stream,
    ))
}
fn exchange(
    f: &Fixture,
    roots: &PinnedRoots,
    identity: &Identity,
    request: Request,
) -> TestResult<Response> {
    let mut wire = connect(&f.mutual, roots.mutual(identity)?)?;
    write_msg(&mut wire, &request)?;
    read_msg(&mut wire)
}
fn run_node(f: Fixture) -> TestResult {
    let mut roots = PinnedRoots::new();
    assert!(matches!(
        roots.add(&f.invitation.ca_pin, &f.next_ca),
        Err(Error::Pin)
    ));
    assert!(roots.bootstrap().is_err());
    let mut unrelated = PinnedRoots::new();
    unrelated.add(&f.next_pin, &f.next_ca)?;
    let mut impostor = connect(&f.bootstrap, unrelated.bootstrap()?)?;
    // No invitation is sent during discovery.
    assert!(impostor.conn.complete_io(&mut impostor.sock).is_err());
    roots.add(&f.invitation.ca_pin, &f.ca)?;
    assert!(matches!(
        f.invitation.register(&f.next_ca, now, |_, _| panic!(
            "pin must be checked before sending"
        )),
        Err(Error::Pin)
    ));
    let csr = PendingKey::generate(host())?.csr()?;
    for (invite, token) in std::iter::repeat_n((&f.locked, "00000000"), MAX_FAILURES as usize)
        .chain([
            (&f.locked, f.locked.token.as_str()),
            (&f.expired, f.expired.token.as_str()),
        ])
    {
        let mut denied = connect(&f.bootstrap, roots.bootstrap()?)?;
        write_msg(
            &mut denied,
            &Enrollment {
                host: invite.host.clone(),
                token: token.into(),
                csr: csr.clone(),
            },
        )?;
        assert!(read_msg::<Response>(&mut denied).is_err());
    }
    let mut registration = None;
    let mut id = f.invitation.register(&f.ca, now, |config, request| {
        let mut wire = connect(&f.bootstrap, config).map_err(|_| Error::Unavailable)?;
        write_msg(&mut wire, &request).map_err(|_| Error::Unavailable)?;
        registration = Some(request);
        match read_msg(&mut wire).map_err(|_| Error::Unavailable)? {
            Response::Certificate(cert) => Ok(cert),
            _ => Err(Error::Enrollment),
        }
    })?;
    let mut replay = connect(&f.bootstrap, roots.bootstrap()?)?;
    write_msg(&mut replay, &registration.unwrap())?;
    assert!(read_msg::<Response>(&mut replay).is_err());
    let mut anonymous = connect(&f.mutual, roots.bootstrap()?)?;
    let _ = write_msg(&mut anonymous, &Request::List);
    assert!(read_msg::<Response>(&mut anonymous).is_err());
    let mut cursor = WatchCursor::default();
    let first = exchange(&f, &roots, &id, cursor.next_request())?;
    cursor.receive(&host(), first, |s| {
        assert_eq!(s.resource_version, 1);
        Ok(())
    })?;
    // Server publishes two changes only after the first watch has arrived.
    let event = exchange(&f, &roots, &id, cursor.next_request())?;
    cursor.receive(&host(), event, |s| {
        assert_eq!(s.desired.plan_sha256, Some([1; 32]));
        Ok(())
    })?;
    let mut resumed = WatchCursor::resume(cursor.version().unwrap());
    let event = exchange(&f, &roots, &id, resumed.next_request())?;
    resumed.receive(&host(), event, |s| {
        assert_eq!(s.desired.plan_sha256, Some([2; 32]));
        Ok(())
    })?;
    let future = exchange(
        &f,
        &roots,
        &id,
        Request::Watch {
            resource_version: u64::MAX,
        },
    )?;
    assert!(matches!(future, Response::Gone));
    resumed.receive(&host(), future, |_| panic!())?;
    let list = exchange(&f, &roots, &id, resumed.next_request())?;
    resumed.receive(&host(), list, |s| {
        assert_eq!(s.generation, 2);
        Ok(())
    })?;
    let status = Status {
        observed_generation: 2,
        phase: Phase::Verified,
    };
    let Response::State(s) = exchange(&f, &roots, &id, Request::Status(status.clone()))? else {
        return Err("status".into());
    };
    assert_eq!(s.status, status);
    roots.add(&f.next_pin, &f.next_ca)?;
    assert!(matches!(
        exchange(&f, &roots, &id, Request::Lease)?,
        Response::Accepted
    ));
    let old = Identity::restore(host(), id.key_der(), id.cert_der().to_vec(), now(), &roots)?;
    let mut persisted = false;
    let config = roots.mutual(&id)?;
    assert!(id.maintain(
        now(),
        &roots,
        |req| {
            let mut wire = connect(&f.mutual, config).map_err(|_| Error::Unavailable)?;
            write_msg(&mut wire, &req).map_err(|_| Error::Unavailable)?;
            read_msg(&mut wire).map_err(|_| Error::Unavailable)
        },
        |next| {
            assert_ne!(next.key_der(), old.key_der());
            persisted = true;
            Ok(())
        }
    )?);
    assert!(persisted);
    let mut next_only = PinnedRoots::new();
    next_only.add(&f.next_pin, &f.next_ca)?;
    assert!(matches!(
        exchange(&f, &next_only, &id, Request::Lease)?,
        Response::Accepted
    ));
    assert!(exchange(&f, &next_only, &old, Request::List).is_err());
    // Active connection receives a first response, then the server revokes this leaf.
    let mut wire = connect(&f.mutual, next_only.mutual(&id)?)?;
    write_msg(&mut wire, &Request::List)?;
    assert!(matches!(
        read_msg::<Response>(&mut wire)?,
        Response::State(_)
    ));
    write_msg(&mut wire, &Request::List)?;
    assert!(read_msg::<Response>(&mut wire).is_err());
    assert!(exchange(&f, &next_only, &id, Request::List).is_err());
    Ok(())
}

struct Endpoint {
    server: Arc<Server>,
    id: ServerIdentity,
}
struct Harness {
    registry: Arc<Registry>,
    current: Endpoint,
    next: Option<(Authority, ServerIdentity)>,
    first_pin: String,
    watches: u8,
    leases: u8,
    tls_denials: usize,
    enrollment_denials: usize,
    live_denials: usize,
}
impl Harness {
    fn serve(&mut self, sock: TcpStream, enroll: bool) -> TestResult {
        socket(&sock)?;
        let config: ServerConfig = if enroll {
            self.current.server.bootstrap_listener(&self.current.id)?
        } else {
            self.current.server.node_listener(&self.current.id)?
        };
        let mut wire = StreamOwned::new(ServerConnection::new(Arc::new(config))?, sock);
        let handshake = wire.conn.complete_io(&mut wire.sock);
        if handshake.is_err() {
            self.tls_denials += 1;
            return Ok(());
        }
        if enroll {
            let request = read_msg::<Enrollment>(&mut wire)?;
            // Issue a valid certificate already in its renewal window, without sleeps.
            match self
                .current
                .server
                .enroll(&wire.conn, &request, now() - 1250000)
            {
                Ok(cert) => write_msg(&mut wire, &Response::Certificate(cert))?,
                Err(Error::Enrollment) => self.enrollment_denials += 1,
                Err(e) => return Err(e.into()),
            }
            return Ok(());
        }
        let peer = Peer::from_tls(&wire.conn)?;
        let request = read_msg::<Request>(&mut wire)?;
        let is_lease = matches!(request, Request::Lease);
        let revoke = self.leases == 2 && matches!(request, Request::List);
        let response = if let Request::Watch { resource_version } = request {
            if self.watches == 0 {
                let registry = self.registry.clone();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(60));
                    for byte in [1, 2] {
                        registry
                            .set_desired(
                                &host(),
                                Desired {
                                    plan_sha256: Some([byte; 32]),
                                },
                            )
                            .unwrap();
                    }
                });
            }
            self.watches += 1;
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()?
                .block_on(self.current.server.watch(
                    &peer,
                    resource_version,
                    Duration::from_secs(2),
                    now,
                ))?
        } else {
            self.current.server.handle(&peer, request, now())?
        };
        if is_lease {
            self.leases += 1;
            if let Some((ca, id)) = self.next.take() {
                self.registry.activate_ca(&ca, now())?;
                self.current = Endpoint {
                    server: Arc::new(Server::new(self.registry.clone(), ca, 1800)?),
                    id,
                };
            } else {
                self.registry.retire_ca(&self.first_pin, now())?;
            }
        }
        if revoke {
            let cert = wire.conn.peer_certificates().unwrap().first().unwrap();
            self.registry.revoke_certificate(cert, now())?;
            write_msg(&mut wire, &response)?;
            let again = read_msg::<Request>(&mut wire)?;
            assert!(matches!(
                self.current.server.handle(&peer, again, now()),
                Err(Error::Unauthorized)
            ));
            self.live_denials += 1;
        } else {
            write_msg(&mut wire, &response)?;
        }
        Ok(())
    }
}
#[test]
fn tls_process_lifecycle() -> TestResult {
    if let Some(path) = env::var_os("RHEL_NODELINK_TEST_FIXTURE") {
        return run_node(serde_json::from_slice(&fs::read(path)?)?);
    }
    let a = TcpListener::bind("127.0.0.1:0")?;
    let b = TcpListener::bind("127.0.0.1:0")?;
    a.set_nonblocking(true)?;
    b.set_nonblocking(true)?;
    let dir = tempfile::tempdir()?;
    let reg = Registry::new(Connection::open(dir.path().join("node.db"))?, &[8; 32])?;
    let (ca, _) = Authority::generate("first", now() - 2000000, 31_536_000)?;
    let (next, _) = Authority::generate("next", now() - 2000000, 31_536_000)?;
    reg.activate_ca(&ca, now())?;
    let first_pin = ca.pin().to_owned();
    let id = ca.server_identity("localhost", now() - 10000, 86400)?;
    let next_id = next.server_identity("localhost", now() - 10000, 86400)?;
    let der = ca.der().to_vec();
    let server = Server::new(reg.clone(), ca, 1800)?;
    let invite = server
        .issue_bootstrap(BootstrapOptions::default(), now() - 1250000)?
        .invitation_for(host());
    let fixture = Fixture {
        bootstrap: a.local_addr()?.to_string(),
        mutual: b.local_addr()?.to_string(),
        ca: der,

        next_ca: next.der().to_vec(),
        next_pin: next.pin().into(),
        invitation: invite,
        locked: server.invite("locked".to_owned().try_into()?, now() - 1300000, None)?,
        expired: server.invite("expired".to_owned().try_into()?, now() - 1400000, Some(10))?,
    };
    let path = dir.path().join("join.json");
    fs::write(&path, serde_json::to_vec(&fixture)?)?;
    let mut harness = Harness {
        registry: reg,
        current: Endpoint {
            server: Arc::new(server),
            id,
        },
        next: Some((next, next_id)),
        first_pin,
        watches: 0,
        leases: 0,
        tls_denials: 0,
        enrollment_denials: 0,
        live_denials: 0,
    };
    let mut child = Command::new(env::current_exe()?)
        .args(["--exact", "tls_process_lifecycle", "--nocapture"])
        .env("RHEL_NODELINK_TEST_FIXTURE", path)
        .spawn()?;
    let limit = Instant::now() + Duration::from_secs(40);
    loop {
        for (listener, enroll) in [(&a, true), (&b, false)] {
            match listener.accept() {
                Ok((sock, _)) => harness.serve(sock, enroll)?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(exit) = child.try_wait()? {
            assert!(exit.success());
            break;
        }
        if Instant::now() > limit {
            child.kill()?;
            child.wait()?;
            return Err("node process timed out".into());
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        (
            harness.enrollment_denials,
            harness.leases,
            harness.live_denials
        ),
        (MAX_FAILURES as usize + 3, 2, 1)
    );
    assert!(harness.tls_denials >= 4);
    Ok(())
}
