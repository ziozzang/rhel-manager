//! Transactional control service. User emails must come from the trusted auth
//! middleware. All time arguments are trusted server UTC Unix milliseconds.
mod audit;
mod blobs;
mod campaigns;
mod dispatch;
mod types;
pub use audit::{Anchor, Request};
pub use campaigns::{Draft, OperatorEvent, Review};
pub use dispatch::Store;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};
pub use types::*;

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("inventory storage failure")]
    Io(#[from] std::io::Error),
    #[error("storage failure")]
    Db(#[from] rusqlite::Error),
    #[error("encoding failure")]
    Json(#[from] serde_json::Error),
    #[error("permission denied")]
    Forbidden,
    #[error("invalid credential")]
    Unauthorized,
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("conflicting state")]
    Conflict,
    #[error("unsupported schema version {0}")]
    Version(i64),
    #[error("entropy unavailable")]
    Entropy,
    #[error("signer unavailable or invalid response")]
    Signing,
    #[error("audit chain mismatch at sequence {0}")]
    Audit(i64),
}
pub struct SqliteStore {
    db: Connection,
    origin: Option<(std::net::IpAddr, String)>,
}
fn email(input: &str) -> Result<String> {
    let s = input.trim().to_ascii_lowercase();
    let Some((l, r)) = s.split_once('@') else {
        return Err(Error::Invalid("email"));
    };
    if s.len() > 254
        || l.is_empty()
        || r.is_empty()
        || r.contains('@')
        || !s.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Error::Invalid("email"));
    }
    Ok(s)
}
fn hash(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}
fn changed(n: usize) -> Result<()> {
    if n == 1 {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}
fn role(db: &Connection, user: &str) -> Result<String> {
    db.query_row("SELECT role FROM accounts WHERE email=? AND role IN ('super_admin','approver','operator','viewer')", [user], |r| {
        r.get(0)
    })
    .optional()?
    .ok_or(Error::Forbidden)
}
fn allow(db: &Connection, user: &str, roles: &[Role]) -> Result<()> {
    let actual = role(db, user)?;
    if actual == "super_admin" || roles.iter().any(|r| r.label() == actual) {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}
fn host_scope(db: &Connection, user: &str, host: &str) -> Result<()> {
    allow(db, user, &[Role::Operator])?;
    if role(db, user)? == "super_admin"
        || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM hosts h JOIN groups_ g
                ON h.grp=g.id WHERE h.id=?1 AND (h.owner=?2
                OR g.owner=?2))",
            params![host, user],
            |r| r.get::<_, bool>(0),
        )?
    {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}
fn agent(db: &Connection, key: &str) -> Result<String> {
    if !digest(key) {
        return Err(Error::Unauthorized);
    }
    db.query_row(
        "SELECT id FROM hosts WHERE credential=?",
        [hash(key.as_bytes())],
        |r| r.get(0),
    )
    .optional()?
    .ok_or(Error::Unauthorized)
}
impl SqliteStore {
    /// Bootstrap is applied only during initial schema creation. Opening a
    /// populated store with another configured email cannot create an admin.
    pub fn open(path: impl AsRef<Path>, bootstrap: &str, now: i64) -> Result<Self> {
        Self::from_connection(Connection::open(path)?, bootstrap, now)
    }
    pub fn from_connection(mut db: Connection, bootstrap: &str, now: i64) -> Result<Self> {
        let user = email(bootstrap)?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             CREATE TEMP TABLE audit_context(origin TEXT NOT NULL, request TEXT NOT NULL);
             INSERT INTO audit_context VALUES('local',lower(hex(randomblob(16))));",
        )?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match tx.query_row("PRAGMA user_version", [], |r| r.get(0))? {
            0 => {
                tx.execute_batch(include_str!("schema.sql"))?;
                tx.execute("INSERT INTO accounts VALUES(?,'super_admin')", [&user])?;
                audit::append(&tx, now, &user, "bootstrap", &user, "super_admin")?;
            }
            1 => {}
            n => return Err(Error::Version(n)),
        }
        tx.commit()?;
        Ok(Self { db, origin: None })
    }
    fn write<T>(
        &mut self,
        now: i64,
        actor: &str,
        event: &str,
        target: &str,
        f: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        if now < 0 {
            return Err(Error::Invalid("server time"));
        }
        let (ip, request) = match &self.origin {
            Some((ip, id)) => (ip.to_string(), Some(id.as_str())),
            None => ("local".into(), None),
        };
        self.db.execute(
            "UPDATE temp.audit_context SET origin=?,request=coalesce(?,lower(hex(randomblob(16))))",
            params![ip, request],
        )?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        match f(&tx) {
            Ok(value) => {
                tx.commit()?;
                Ok(value)
            }
            Err(e @ (Error::Forbidden | Error::Unauthorized)) => {
                tx.rollback()?;
                let log = self
                    .db
                    .transaction_with_behavior(TransactionBehavior::Immediate)?;
                audit::denied(&log, now, actor, event, target)?;
                log.commit()?;
                Err(e)
            }
            Err(e) => Err(e),
        }
    }
    /// Register an identity supplied by trusted proxy middleware. Unknown users
    /// have no permissions until the bootstrap administrator assigns a role.
    pub fn identify(&mut self, authenticated_email: &str, now: i64) -> Result<String> {
        let user = email(authenticated_email)?;
        self.write(now, &user, "identify", &user, |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO accounts VALUES(?,'pending')",
                [&user],
            )?;
            let role: String =
                tx.query_row("SELECT role FROM accounts WHERE email=?", [&user], |r| {
                    r.get(0)
                })?;
            audit::append(tx, now, &user, "identify", &user, &role)?;
            Ok(role)
        })
    }
    pub fn revoke_host(&mut self, user: &str, host: &str, now: i64) -> Result<()> {
        let user = email(user)?;
        self.write(now, &user, "revoke_host", host, |tx| {
            allow(tx, &user, &[])?;
            changed(tx.execute(
                "UPDATE hosts SET credential=NULL,enroll=NULL WHERE id=?",
                [host],
            )?)?;
            audit::append(
                tx,
                now,
                &user,
                "revoke_host",
                host,
                "enrollment and credential revoked",
            )
        })
    }
    pub fn require_two_people(&mut self, user: &str, required: bool, now: i64) -> Result<()> {
        let user = email(user)?;
        self.write(now, &user, "approval_policy", "fleet", |tx| {
            allow(tx, &user, &[])?;
            tx.execute("UPDATE approval_policy SET required=?", [required])?;
            audit::append(
                tx,
                now,
                &user,
                "approval_policy",
                "fleet",
                if required { "required" } else { "optional" },
            )
        })
    }
    pub fn grant(&mut self, user: &str, account: &str, new_role: Role, now: i64) -> Result<()> {
        let user = email(user)?;
        let account = email(account)?;
        self.write(now, &user, "grant", &account, |tx| {
            allow(tx, &user, &[])?;
            if user == account && new_role != Role::SuperAdmin {
                return Err(Error::Conflict);
            }
            tx.execute(
                "INSERT INTO accounts VALUES(?1,?2) ON CONFLICT(email) DO UPDATE
                SET role=excluded.role",
                params![account, new_role.label()],
            )?;
            audit::append(tx, now, &user, "grant", &account, new_role.label())
        })
    }
    pub fn register_group(
        &mut self,
        user: &str,
        group: &str,
        owner: &str,
        window: Window,
        now: i64,
    ) -> Result<()> {
        let user = email(user)?;
        let owner = email(owner)?;
        window.validate()?;
        if !id(group) {
            return Err(Error::Invalid("group"));
        }
        self.write(now, &user, "register_group", group, |tx| {
            allow(tx, &user, &[])?;
            allow(tx, &owner, &[Role::Operator])?;
            tx.execute(
                "INSERT INTO groups_ VALUES(?,?,?,?)",
                params![group, owner, window.opens_ms, window.closes_ms],
            )?;
            audit::append(tx, now, &user, "register_group", group, &owner)
        })
    }
    /// A one-use token is reserved for this host. Enrollment accepts no identity hints.
    pub fn register_host(
        &mut self,
        user: &str,
        host: &str,
        group: &str,
        window: Window,
        deadline: i64,
        now: i64,
    ) -> Result<Secret> {
        let user = email(user)?;
        window.validate()?;
        if !id(host) || deadline <= now {
            return Err(Error::Invalid("host enrollment"));
        }
        self.write(now, &user, "register_host", host, |tx| {
            allow(tx, &user, &[])?;
            let token = Secret::generate()?;
            tx.execute(
                "INSERT INTO hosts(id,grp,opens,closes,enroll,deadline) VALUES(?,?,?,?,?,?)",
                params![
                    host,
                    group,
                    window.opens_ms,
                    window.closes_ms,
                    hash(token.expose().as_bytes()),
                    deadline
                ],
            )?;
            audit::append(tx, now, &user, "register_host", host, group)?;
            Ok(token)
        })
    }
    pub fn assign_host(&mut self, user: &str, host: &str, owner: &str, now: i64) -> Result<()> {
        let user = email(user)?;
        let owner = email(owner)?;
        self.write(now, &user, "assign_host", host, |tx| {
            allow(tx, &user, &[])?;
            allow(tx, &owner, &[Role::Operator])?;
            changed(tx.execute("UPDATE hosts SET owner=? WHERE id=?", params![owner, host])?)?;
            audit::append(tx, now, &user, "assign_host", host, &owner)
        })
    }
    pub fn enroll(&mut self, token: &str, now: i64) -> Result<Secret> {
        self.write(now, "enrollment", "enroll", "host", |tx| {
            if !digest(token) {
                return Err(Error::Unauthorized);
            }
            let token_hash = hash(token.as_bytes());
            let host: String = tx
                .query_row(
                    "SELECT id FROM hosts WHERE enroll=? AND deadline>?",
                    params![token_hash, now],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::Unauthorized)?;
            let key = Secret::generate()?;
            changed(tx.execute(
                "UPDATE hosts SET enroll=NULL,credential=? WHERE id=?",
                params![hash(key.expose().as_bytes()), host],
            )?)?;
            audit::append(
                tx,
                now,
                &format!("agent:{host}"),
                "enroll",
                &host,
                "credential issued",
            )?;
            Ok(key)
        })
    }
    /// Returns true if the agent should upload its new snapshot.
    pub fn heartbeat(&mut self, key: &str, state_hash: &str, now: i64) -> Result<bool> {
        if !digest(state_hash) {
            return Err(Error::Invalid("state_hash"));
        }
        self.write(now, "agent", "heartbeat", "host", |tx| {
            let host = agent(tx, key)?;
            tx.execute(
                "UPDATE hosts SET seen=max(coalesce(seen,0),?) WHERE id=?",
                params![now, host],
            )?;
            Ok(tx.query_row(
                "SELECT inventory IS NOT ? FROM hosts WHERE id=?",
                params![state_hash, host],
                |r| r.get(0),
            )?)
        })
    }
    pub fn inventory(&mut self, key: &str, body: &[u8], now: i64) -> Result<String> {
        if body.is_empty() || body.len() > 16 * 1024 * 1024 {
            return Err(Error::Invalid("inventory size"));
        }
        self.write(now, "agent", "inventory", "host", |tx| {
            let host = agent(tx, key)?;
            let digest = hex::encode(hash(body));
            blobs::put(tx, &digest, body)?;
            tx.execute(
                "INSERT OR IGNORE INTO inventories VALUES(?,?,?)",
                params![host, digest, now],
            )?;
            tx.execute(
                "UPDATE hosts SET inventory=? WHERE id=?",
                params![digest, host],
            )?;
            audit::append(
                tx,
                now,
                &format!("agent:{host}"),
                "inventory",
                &host,
                &digest,
            )?;
            Ok(digest)
        })
    }
    pub fn read_inventory(&self, user: &str, host: &str, digest: &str) -> Result<Vec<u8>> {
        let user = email(user)?;
        if role(&self.db, &user)? == "operator" {
            host_scope(&self.db, &user, host)?;
        }
        let bytes: Option<Vec<u8>> = self.db.query_row(
            "SELECT body FROM inventories JOIN blobs USING(digest)
                WHERE host=? AND digest=?",
            params![host, digest],
            |r| r.get(0),
        )?;
        blobs::read(&self.db, digest, bytes)
    }
}
