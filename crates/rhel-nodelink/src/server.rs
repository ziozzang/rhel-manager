use crate::*;
use ring::hmac;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::watch;
mod bootstrap;
pub use bootstrap::*;
mod tls;

pub const TOKEN_TTL: u32 = 86400;
pub const MAX_FAILURES: u32 = 5;
const FLEET_FAILURES_PER_MINUTE: u32 = 128;
pub const HISTORY: u32 = 64;
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub struct Registry {
    db: Mutex<Connection>,
    pepper: hmac::Key, // keyed hashes protect short tokens in a DB-only disclosure
    signals: [watch::Sender<()>; 256],
}

#[derive(Clone)]
pub struct Peer {
    fingerprint: [u8; 32],
}
impl Peer {
    /// Call after the rustls handshake on the node listener. Peer identity cannot be supplied in JSON.
    pub fn from_tls(conn: &rustls::ServerConnection) -> Result<Self> {
        if conn.is_handshaking() {
            return Err(Error::Unauthorized);
        }
        let cert = conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or(Error::Unauthorized)?;
        Ok(Self {
            fingerprint: digest(cert),
        })
    }
}
struct Credential {
    host: HostId,
    issued: i64,
    expires: i64,
}
pub struct Server {
    registry: Arc<Registry>,
    ca: Authority,
    lifetime: u32,
    allow_nonexpiring: bool,
}

impl Registry {
    /// Supply a persistent database and the same deployment-specific random pepper at restart.
    pub fn new(db: Connection, pepper: &[u8; 32]) -> Result<Arc<Self>> {
        db.busy_timeout(Duration::from_secs(3))?;
        db.execute_batch(include_str!("schema.sql"))?;
        Ok(Arc::new(Self {
            db: Mutex::new(db),
            pepper: hmac::Key::new(hmac::HMAC_SHA256, pepper),
            signals: std::array::from_fn(|_| watch::channel(()).0),
        }))
    }
    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.db.lock().map_err(|_| Error::Unavailable)
    }
    fn write<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut db = self.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = f(&tx)?;
        tx.commit()?;
        Ok(value)
    }
    fn signal(&self, host: &HostId) -> &watch::Sender<()> {
        // Fixed number of shards also bounds memory for idle connections.
        let [shard, ..] = digest(host.as_str().as_bytes());
        #[allow(clippy::indexing_slicing)] // all u8 values index the 256-element array
        &self.signals[usize::from(shard)]
    }
    /// Operator operation: install the new signer; previous roots remain valid during overlap.
    pub fn activate_ca(&self, ca: &Authority, now: i64) -> Result<()> {
        self.write(|tx| {
            tx.execute("UPDATE node_ca SET signing=0 WHERE signing=1",[])?;
            tx.execute("INSERT INTO node_ca(pin,der,signing) VALUES(?,?,1) ON CONFLICT(pin) DO UPDATE SET signing=1,der=excluded.der",params![ca.pin(),ca.der()])?;
            audit(tx,now,None,"ca_activated")
        })
    }
    pub fn retire_ca(&self, pin: &str, now: i64) -> Result<()> {
        self.write(|tx| {
            if tx.execute("DELETE FROM node_ca WHERE pin=? AND signing=0", [pin])? != 1 {
                return Err(Error::Conflict);
            }
            // Preserve revocation if the same CA is ever explicitly reintroduced.
            tx.execute("UPDATE node_cert SET revoked=1 WHERE issuer=?", [pin])?;
            audit(tx, now, None, "ca_retired")
        })?;
        for signal in &self.signals {
            signal.send_replace(());
        }
        Ok(())
    }
    pub fn revoke_certificate(&self, der: &[u8], now: i64) -> Result<()> {
        let host = self.write(|tx| {
            let fp = digest(der);
            let host: String = tx
                .query_row(
                    "SELECT host FROM node_cert WHERE fingerprint=?",
                    [fp.as_slice()],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::Unauthorized)?;
            tx.execute(
                "UPDATE node_cert SET revoked=1 WHERE fingerprint=?",
                [fp.as_slice()],
            )?;
            audit(tx, now, Some(&host), "certificate_revoked")?;
            host.try_into()
        })?;
        self.signal(&host).send_replace(());
        Ok(())
    }
    pub fn revoke_host(&self, host: &HostId, now: i64) -> Result<()> {
        self.write(|tx| {
            tx.execute(
                "UPDATE node_cert SET revoked=1 WHERE host=?",
                [host.as_str()],
            )?;
            tx.execute("DELETE FROM invitation WHERE host=?", [host.as_str()])?;
            tx.execute(
                "UPDATE node SET last_lease=NULL WHERE host=?",
                [host.as_str()],
            )?;
            audit(tx, now, Some(host.as_str()), "host_revoked")
        })?;
        self.signal(host).send_replace(());
        Ok(())
    }
    pub fn last_lease(&self, host: &HostId) -> Result<Option<i64>> {
        Ok(self
            .lock()?
            .query_row(
                "SELECT last_lease FROM node WHERE host=?",
                [host.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }
    pub fn set_desired(&self, host: &HostId, desired: Desired) -> Result<NodeState> {
        let state = self.write(|tx| {
            let mut state = load(tx, host)?;
            if state.desired != desired {
                state.desired = desired;
                state.generation = state.generation.checked_add(1).ok_or(Error::Conflict)?;
                record(tx, &mut state)?;
            }
            Ok(state)
        })?;
        self.signal(host).send_replace(());
        Ok(state)
    }
}

fn audit(tx: &Connection, now: i64, host: Option<&str>, reason: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO node_audit(at,host,outcome) VALUES(?,?,?)",
        params![now, host, reason],
    )?;
    Ok(())
}
fn load(db: &Connection, host: &HostId) -> Result<NodeState> {
    let raw: Vec<u8> = db
        .query_row(
            "SELECT state FROM node WHERE host=?",
            [host.as_str()],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::Conflict)?;
    decode(&raw)
}
fn record(tx: &Transaction<'_>, s: &mut NodeState) -> Result<()> {
    s.resource_version = s.resource_version.checked_add(1).ok_or(Error::Conflict)?;
    let version = i64::try_from(s.resource_version).map_err(|_| Error::Conflict)?;
    let raw = encode(s)?;
    tx.execute(
        "UPDATE node SET state=? WHERE host=?",
        params![raw, s.host.as_str()],
    )?;
    tx.execute(
        "INSERT INTO node_event(host,rv,state) VALUES(?,?,?)",
        params![s.host.as_str(), version, raw],
    )?;
    tx.execute(
        "DELETE FROM node_event WHERE host=? AND rv<=?",
        params![s.host.as_str(), version - i64::from(HISTORY)],
    )?;
    Ok(())
}
fn authenticate(db: &Connection, fp: &[u8; 32], now: i64) -> Result<Credential> {
    let (host, issued, expires): (String, i64, i64) = db
        .query_row(
            "SELECT c.host, c.issued, c.expires FROM node_cert c
         JOIN node_ca ca ON ca.pin = c.issuer
         WHERE fingerprint = ? AND revoked = 0 AND issued <= ? AND expires > ?",
            params![fp.as_slice(), now, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(Error::Unauthorized)?;
    db.execute("UPDATE node_cert SET revoked=1 WHERE fingerprint=(SELECT parent FROM renewal WHERE child=?) AND revoked=0", [fp.as_slice()])?;
    Ok(Credential {
        host: host.try_into()?,
        issued,
        expires,
    })
}

impl Server {
    pub fn listener_identity(&self, dns: &str, now: i64, lifetime: u32) -> Result<ServerIdentity> {
        self.ca.server_identity(dns, now, lifetime)
    }

    pub fn new(registry: Arc<Registry>, ca: Authority, certificate_seconds: u32) -> Result<Self> {
        if certificate_seconds < 3 {
            return Err(Error::Invalid("node certificate lifetime"));
        }
        Ok(Self {
            registry,
            ca,
            lifetime: certificate_seconds,
            allow_nonexpiring: false,
        })
    }
    fn signer(&self, tx: &Connection) -> Result<()> {
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM node_ca WHERE pin=? AND signing=1)",
            [self.ca.pin()],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    /// Reissuing a pending invitation invalidates its earlier token. An active host
    /// must be revoked explicitly before enrolling again.
    pub fn invite(&self, host: HostId, now: i64, ttl: Option<u32>) -> Result<Invitation> {
        let ttl = ttl.unwrap_or(TOKEN_TTL);
        if ttl == 0 {
            return Err(Error::Invalid("invitation TTL"));
        }
        let expires = now
            .checked_add(i64::from(ttl) * 1000)
            .ok_or(Error::Invalid("invitation expiry"))?;
        let mut token = String::with_capacity(8);
        for byte in random::<8>()? {
            let ch = ALPHABET.get(usize::from(byte & 31)).ok_or(Error::Random)?;
            token.push(char::from(*ch));
        }
        self.registry.write(|tx| {
            self.signer(tx)?;
            let active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM node_cert WHERE host=? AND revoked=0 AND expires>?)",
                params![host.as_str(), now],
                |r| r.get(0),
            )?;
            if active {
                return Err(Error::Conflict);
            }
            let mac = hmac::sign(&self.registry.pepper, &token_input(&host, &token));
            tx.execute(
                "INSERT OR REPLACE INTO invitation(host,mac,issued,expires) VALUES(?,?,?,?)",
                params![host.as_str(), mac.as_ref(), now, expires],
            )?;
            if ttl > TOKEN_TTL {
                audit(
                    tx,
                    now,
                    Some(host.as_str()),
                    "warning_long_lived_invitation",
                )?;
            }
            audit(tx, now, Some(host.as_str()), "invited")
        })?;
        Ok(Invitation {
            host,
            token,
            ca_pin: self.ca.pin.clone(),
            expires,
        })
    }

    /// Registration-only TLS listener. Keep this route separate from node requests.
    pub fn enroll(
        &self,
        conn: &rustls::ServerConnection,
        req: &Enrollment,
        now: i64,
    ) -> Result<Vec<u8>> {
        if conn.is_handshaking() {
            return Err(Error::Unauthorized);
        }
        self.enroll_verified_tls(req, now)
    }
    fn enroll_verified_tls(&self, req: &Enrollment, now: i64) -> Result<Vec<u8>> {
        self.registry.write(|tx| {
            self.signer(tx)?;
            let window: Option<(i64, u32)> = tx
                .query_row(
                    "SELECT since,failures FROM enrollment_budget WHERE id=1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let same_window = window.is_some_and(|(start, _)| now < start.saturating_add(60_000));
            let host = req.host.as_str();
            let result = if let Some((id, _)) = req.token.split_once('.') {
                self.redeem_bootstrap(tx, req, id, now)?
            } else {
                self.redeem_invitation(tx, req, now)?
            };
            let outcome = match result {
                Ok(cert) => return Ok(Ok(cert)),
                Err(reason) => reason,
            };
            if same_window && window.is_some_and(|(_, n)| n >= FLEET_FAILURES_PER_MINUTE) {
                return Ok(Err(Error::Enrollment));
            }
            let (start, count) = window.filter(|_| same_window).unwrap_or((now, 0));
            tx.execute(
                "INSERT OR REPLACE INTO enrollment_budget VALUES(1,?,?)",
                params![start, count + 1],
            )?;
            audit(tx, now, Some(host), outcome)?;
            if count + 1 == FLEET_FAILURES_PER_MINUTE {
                audit(tx, now, None, "enrollment_rate_limited")?;
            }
            Ok(Err(Error::Enrollment))
        })?
    }
    fn redeem_invitation(
        &self,
        tx: &Transaction<'_>,
        req: &Enrollment,
        now: i64,
    ) -> Result<std::result::Result<Vec<u8>, &'static str>> {
        let host = req.host.as_str();
        let invitation = InvitationRecord::read(tx, host)?;
        let outcome = match invitation {
            None => Err("unknown_invitation"),
            Some(record) => record.verify(&self.registry.pepper, req, now),
        };
        let mut outcome = match outcome {
            Ok(key) => {
                let cert = self.ca.issue(&req.host, &key, now, self.lifetime)?;
                initialize_node(tx, &req.host)?;
                self.register_cert(tx, &req.host, &cert, now)?;
                tx.execute("UPDATE invitation SET used=1 WHERE host=?", [host])?;
                audit(tx, now, Some(host), "enrolled")?;
                return Ok(Ok(cert));
            }
            Err(reason) => reason,
        };
        if matches!(outcome, "incorrect_token" | "invalid_csr") {
            tx.execute(
                "UPDATE invitation SET failures=failures+1 WHERE host=?",
                [host],
            )?;
            let n: u32 = tx.query_row(
                "SELECT failures FROM invitation WHERE host=?",
                [host],
                |r| r.get(0),
            )?;
            if n == MAX_FAILURES {
                outcome = "invitation_locked";
            }
        }
        Ok(Err(outcome))
    }
    fn register_cert(&self, tx: &Connection, host: &HostId, cert: &[u8], now: i64) -> Result<()> {
        let start = now
            .checked_sub(now.rem_euclid(1000))
            .ok_or(Error::Invalid("certificate start"))?;
        tx.execute(
            "INSERT INTO node_cert(fingerprint,host,issuer,issued,expires) VALUES(?,?,?,?,?)",
            params![
                digest(cert).as_slice(),
                host.as_str(),
                self.ca.pin(),
                start,
                start
                    .checked_add(i64::from(self.lifetime) * 1000)
                    .ok_or(Error::Invalid("certificate expiry"))?
            ],
        )?;
        Ok(())
    }
    pub fn identify(&self, peer: &Peer, now: i64) -> Result<HostId> {
        let db = self.registry.lock()?;
        Ok(authenticate(&db, &peer.fingerprint, now)?.host)
    }
    fn snapshot(&self, peer: &Peer, version: Option<u64>, now: i64) -> Result<Response> {
        let mut db = self.registry.lock()?;
        let tx = db.transaction()?;
        let cred = authenticate(&tx, &peer.fingerprint, now)?;
        let current = load(&tx, &cred.host)?;
        let Some(version) = version else {
            return Ok(Response::State(current));
        };
        if version == current.resource_version {
            return Ok(Response::Timeout);
        }
        if version > current.resource_version
            || current.resource_version - version > u64::from(HISTORY)
        {
            return Ok(Response::Gone);
        }
        let raw: Vec<u8> = tx.query_row(
            "SELECT state FROM node_event WHERE host=? AND rv=?",
            params![
                cred.host.as_str(),
                i64::try_from(version + 1).map_err(|_| Error::Conflict)?
            ],
            |r| r.get(0),
        )?;
        Ok(Response::State(decode(&raw)?))
    }
    /// Nonblocking poll. HTTP adapters map Gone to 410. The long-poll helper
    /// also rechecks authorization when awakened or timed out.
    pub fn handle(&self, peer: &Peer, req: Request, now: i64) -> Result<Response> {
        match req {
            Request::List => self.snapshot(peer, None, now),
            Request::Watch { resource_version } => self.snapshot(peer, Some(resource_version), now),
            Request::Lease => {
                self.registry.write(|tx| {
                    let cred = authenticate(tx, &peer.fingerprint, now)?;
                    tx.execute("UPDATE node SET last_lease=max(coalesce(last_lease,?),?) WHERE host=?",
                        params![now, now, cred.host.as_str()])?;
                    Ok(Response::Accepted)
                })
            }
            Request::Status(status) => {
                let state = self.registry.write(|tx| {
                    let cred = authenticate(tx, &peer.fingerprint, now)?;
                    let mut state = load(tx, &cred.host)?;
                    if status.observed_generation != state.generation { return Err(Error::Conflict); }
                    if state.status != status {
                        state.status = status;
                        record(tx, &mut state)?;
                    }
                    Ok(state)
                })?;
                self.registry.signal(&state.host).send_replace(());
                Ok(Response::State(state))
            }
            Request::Renew { csr } => self.registry.write(|tx| {
                let cred = authenticate(tx, &peer.fingerprint, now)?;
                self.signer(tx)?;
                if now < cred.expires - (cred.expires - cred.issued) / 3 { return Err(Error::Conflict); }
                let changed = tx.execute(
                    "UPDATE node_cert SET last_renew=? WHERE fingerprint=? AND (last_renew IS NULL OR last_renew<=?)",
                    params![now, peer.fingerprint.as_slice(), now.saturating_sub(1000)])?;
                if changed != 1 { return Err(Error::Conflict); }
                let key = verify_csr(&csr)?;
                let cert = self.ca.issue(&cred.host, &key, now, self.lifetime)?;
                self.register_cert(tx, &cred.host, &cert, now)?;
                tx.execute("UPDATE node_cert SET revoked=1 WHERE fingerprint=(SELECT child FROM renewal WHERE parent=?)", [peer.fingerprint.as_slice()])?;
                tx.execute("INSERT OR REPLACE INTO renewal(parent,child) VALUES(?,?)", params![peer.fingerprint.as_slice(), digest(&cert).as_slice()])?;
                audit(tx, now, Some(cred.host.as_str()), "renewed")?;
                Ok(Response::Certificate(cert))
            })
        }
    }
    pub async fn watch(
        self: &Arc<Self>,
        peer: &Peer,
        version: u64,
        wait: Duration,
        clock: impl Fn() -> i64,
    ) -> Result<Response> {
        let service = Arc::clone(self);
        let client = peer.clone();
        let at = clock();
        let host = tokio::task::spawn_blocking(move || service.identify(&client, at))
            .await
            .map_err(|_| Error::Unavailable)??;
        let mut signal = self.registry.signal(&host).subscribe();
        let deadline = tokio::time::Instant::now() + wait.min(Duration::from_secs(WATCH_SECONDS));
        loop {
            let service = Arc::clone(self);
            let client = peer.clone();
            let at = clock();
            let state =
                tokio::task::spawn_blocking(move || service.snapshot(&client, Some(version), at))
                    .await
                    .map_err(|_| Error::Unavailable)??;
            if !matches!(state, Response::Timeout) || tokio::time::Instant::now() >= deadline {
                return Ok(state);
            }
            if tokio::time::timeout_at(deadline, signal.changed())
                .await
                .is_ok_and(|v| v.is_err())
            {
                return Err(Error::Unavailable);
            }
        }
    }
}
struct InvitationRecord {
    mac: Vec<u8>,
    issued: i64,
    expires: i64,
    failures: u32,
    used: bool,
}
impl InvitationRecord {
    fn read(tx: &Connection, host: &str) -> Result<Option<Self>> {
        Ok(tx
            .query_row(
                "SELECT mac,issued,expires,failures,used FROM invitation WHERE host=?",
                [host],
                |r| {
                    Ok(Self {
                        mac: r.get(0)?,
                        issued: r.get(1)?,
                        expires: r.get(2)?,
                        failures: r.get(3)?,
                        used: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }
    fn verify(
        &self,
        pepper: &hmac::Key,
        req: &Enrollment,
        now: i64,
    ) -> std::result::Result<rcgen::PublicKey, &'static str> {
        if self.used {
            return Err("used_invitation");
        }
        if now < self.issued || now >= self.expires {
            return Err("expired_invitation");
        }
        if self.failures >= MAX_FAILURES {
            return Err("locked_invitation");
        }
        if req.token.len() != 8
            || hmac::verify(pepper, &token_input(&req.host, &req.token), &self.mac).is_err()
        {
            return Err("incorrect_token");
        }
        verify_csr(&req.csr).map_err(|_| "invalid_csr")
    }
}
fn initialize_node(tx: &Transaction<'_>, host: &HostId) -> Result<()> {
    // Re-enrollment retains the host's version sequence and desired state.
    if tx.execute(
        "INSERT OR IGNORE INTO node(host,state) VALUES(?,'')",
        [host.as_str()],
    )? == 1
    {
        let mut state = NodeState {
            host: host.clone(),
            resource_version: 0,
            generation: 0,
            desired: Desired { plan_sha256: None },
            status: Status::default(),
        };
        record(tx, &mut state)?;
    }
    Ok(())
}
fn token_input(host: &HostId, token: &str) -> Vec<u8> {
    let mut input = host.as_str().as_bytes().to_vec();
    input.push(0);
    input.extend_from_slice(token.as_bytes());
    input
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests;
