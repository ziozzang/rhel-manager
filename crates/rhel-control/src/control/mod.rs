//! Transactional control service. User emails must come from the trusted auth
//! middleware. All time arguments are trusted server UTC Unix milliseconds.
mod audit;
mod blobs;
mod campaigns;
mod dispatch;
mod envelope;
mod transfers;
pub use envelope::{verify_envelope, DenyPlanTrust, PlanTrust};
pub use transfers::{RecordedTransfer, TransferEvent};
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
    #[error("plan verifier unavailable")]
    TrustUnavailable,
    #[error("audit chain mismatch at sequence {0}")]
    Audit(i64),
}
pub struct SqliteStore {
    db: Connection,
    trust: std::sync::Arc<dyn PlanTrust>,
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
    pub fn with_plan_trust(mut self, trust: impl PlanTrust + 'static) -> Self {
        self.trust = std::sync::Arc::new(trust);
        self
    }
    /// Bootstrap is applied only during initial schema creation. Opening a
    /// populated store with another configured email cannot create an admin.
    pub fn open(path: impl AsRef<Path>, bootstrap: &str, now: i64) -> Result<Self> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let path = path.as_ref();
        if path == Path::new(":memory:") {
            return Self::from_connection(Connection::open_in_memory()?, bootstrap, now);
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Self::from_connection(Connection::open(path)?, bootstrap, now)
    }
    pub fn from_connection(mut db: Connection, bootstrap: &str, now: i64) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        if let Some(path) = db.path().filter(|p| !p.is_empty()) {
            for suffix in ["", "-wal", "-shm"] {
                match std::fs::set_permissions(
                    format!("{path}{suffix}"),
                    std::fs::Permissions::from_mode(0o600),
                ) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => (),
                    result => result?,
                }
            }
        }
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
            1..=4 => {}
            n => return Err(Error::Version(n)),
        }
        if tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 1 {
            tx.execute_batch(include_str!("upgrade-v2.sql"))?;
            let mut live = tx
                .prepare("SELECT id FROM campaigns WHERE phase IN ('active','tripped','paused')")?;
            let stopped = live
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for c in stopped {
                tx.execute("UPDATE campaigns SET phase='aborted' WHERE id=?", [&c])?;
                audit::append(
                    &tx,
                    now,
                    "migration",
                    "abort",
                    &c,
                    "v1 envelopes require fresh review",
                )?;
            }
            let mut stmt = tx.prepare("SELECT id FROM campaigns WHERE phase='done' AND EXISTS(SELECT 1 FROM targets WHERE campaign=id AND (undo!='none' OR status!='ok'))")?;
            let corrected = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for c in corrected {
                tx.execute("UPDATE campaigns SET phase='partial' WHERE id=?", [&c])?;
                audit::append(
                    &tx,
                    now,
                    "migration",
                    "finish_partial",
                    &c,
                    "recounted outcomes",
                )?;
            }
        }
        if tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 2 {
            tx.execute_batch(include_str!("upgrade-v3.sql"))?;
            let mut stmt = tx.prepare(
                "SELECT id,approved_hash FROM campaigns WHERE approved_hash IS NOT NULL",
            )?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (id, root) = row?;
                if campaigns::review_hash(&tx, &id)? != root {
                    return Err(Error::Conflict);
                }
                campaigns::save_leaves(&tx, &id, &root)?;
            }
        }
        if tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 3 {
            tx.execute_batch(include_str!("upgrade-v4.sql"))?;
        }
        let pending = {
            let mut stmt = tx.prepare("SELECT digest FROM inventory_reclaims")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for digest in pending {
            blobs::reclaim(&tx, &digest)?;
        }
        tx.commit()?;
        Ok(Self {
            db,
            origin: None,
            trust: std::sync::Arc::new(DenyPlanTrust),
        })
    }
    // Reject repeated invalid credentials before acquiring a database write lock.
    // The indexed audit marker is shared by all server connections.
    fn check_credential(&mut self, key: &str, enrollment: bool, now: i64) -> Result<()> {
        let valid = digest(key)
            && if enrollment {
                self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM hosts WHERE enroll=? AND deadline>?)",
                    params![hash(key.as_bytes()), now],
                    |r| r.get(0),
                )?
            } else {
                self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM hosts WHERE credential=?)",
                    [hash(key.as_bytes())],
                    |r| r.get(0),
                )?
            };
        if valid {
            return Ok(());
        }
        let recent = |db: &Connection| -> Result<bool> {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM audit WHERE event='credential_rejected' AND at>?)",
                [now.saturating_sub(60_000)],
                |r| r.get(0),
            )?)
        };
        if !recent(&self.db)? {
            self.write(now, "anonymous", "credential_rejected", "fleet", |tx| {
                if !recent(tx)? {
                    audit::denied(tx, now, "anonymous", "credential_rejected", "fleet")?;
                }
                Ok(())
            })?;
        }
        Err(Error::Unauthorized)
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
            Err(e @ Error::Forbidden) => {
                tx.rollback()?;
                let log = self
                    .db
                    .transaction_with_behavior(TransactionBehavior::Immediate)?;
                let recent: bool = log.query_row(
                    "SELECT EXISTS(SELECT 1 FROM audit WHERE status='denied' AND actor=? AND at>?)",
                    params![actor, now.saturating_sub(60_000)],
                    |r| r.get(0),
                )?;
                if !recent {
                    audit::denied(&log, now, actor, event, target)?;
                }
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
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO accounts VALUES(?,'pending')",
                [&user],
            )?;
            let role: String =
                tx.query_row("SELECT role FROM accounts WHERE email=?", [&user], |r| {
                    r.get(0)
                })?;
            if inserted != 0 {
                audit::append(tx, now, &user, "identify", &user, &role)?;
            }
            Ok(role)
        })
    }
    pub fn revoke_host(&mut self, user: &str, host: &str, now: i64) -> Result<()> {
        let user = email(user)?;
        self.write(now, &user, "revoke_host", host, |tx| {
            allow(tx, &user, &[])?;
            changed(tx.execute(
                "UPDATE hosts SET credential=NULL,privilege=NULL,privilege_at=NULL,enroll=NULL WHERE id=?",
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
    pub fn rotate_host(
        &mut self,
        user: &str,
        host: &str,
        deadline: i64,
        now: i64,
    ) -> Result<Secret> {
        if deadline <= now {
            return Err(Error::Invalid("enrollment deadline"));
        }
        let user = email(user)?;
        self.write(now, &user, "rotate_host", host, |tx| {
            allow(tx, &user, &[])?;
            let token = Secret::generate()?;
            changed(tx.execute(
                "UPDATE hosts SET credential=NULL,privilege=NULL,privilege_at=NULL,enroll=?,deadline=? WHERE id=?",
                params![hash(token.expose().as_bytes()), deadline, host],
            )?)?;
            audit::append(
                tx,
                now,
                &user,
                "rotate_host",
                host,
                "one-use enrollment issued",
            )?;
            Ok(token)
        })
    }
    /// Self-reported privilege of the collecting process. Missing means unreported.
    pub fn report_privilege(
        &mut self,
        key: &str,
        privilege: CollectorPrivilege,
        now: i64,
    ) -> Result<()> {
        self.check_credential(key, false, now)?;
        self.write(now, "agent", "privilege", "host", |tx| {
            let host = agent(tx, key)?;
            let encoded = serde_json::to_string(&privilege)?;
            let previous: Option<String> = tx.query_row(
                "SELECT privilege FROM hosts WHERE id=?", [&host], |r| r.get(0),
            )?;
            let updated = tx.execute(
                "UPDATE hosts SET privilege=?1,privilege_at=?3 WHERE id=?2 AND (privilege_at IS NULL OR privilege_at<=?3)",
                params![encoded, host, now],
            )?;
            if updated != 0 && previous.as_ref() != Some(&encoded) {
                audit::append(
                    tx,
                    now,
                    &format!("agent:{host}"),
                    "privilege",
                    &host,
                    &serde_json::to_string(&privilege)?,
                )?;
            }
            Ok(())
        })
    }
    pub fn host_privilege(
        &self,
        user: &str,
        host: &str,
    ) -> Result<Option<(CollectorPrivilege, Option<i64>)>> {
        let user = email(user)?;
        if role(&self.db, &user)? == "operator" {
            host_scope(&self.db, &user, host)?;
        }
        let (value, at): (Option<String>, Option<i64>) = self.db.query_row(
            "SELECT privilege, privilege_at FROM hosts WHERE id=?",
            [host],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        value
            .map(|s| Ok((serde_json::from_str(&s)?, at)))
            .transpose()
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
        self.enroll_bound(token, None, now)
    }
    /// Redeem only the invitation for the peer already authenticated by mutual TLS.
    pub fn enroll_peer(&mut self, token: &str, peer: &str, now: i64) -> Result<Secret> {
        self.enroll_bound(token, Some(peer), now)
    }
    pub fn authorize_peer(&self, credential: &str, peer: &str) -> Result<()> {
        if agent(&self.db, credential)? != peer {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn enroll_bound(&mut self, token: &str, peer: Option<&str>, now: i64) -> Result<Secret> {
        self.check_credential(token, true, now)?;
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
            if peer.is_some_and(|p| p != host) {
                return Err(Error::Unauthorized);
            }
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
        self.check_credential(key, false, now)?;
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
        self.check_credential(key, false, now)?;
        let mut retired = None;
        let digest = self.write(now, "agent", "inventory", "host", |tx| {
            let host = agent(tx, key)?;
            let digest = hex::encode(hash(body));
            let existing: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM inventories WHERE host=? AND digest=?)",
                params![host, digest],
                |r| r.get(0),
            )?;
            if !existing {
                let count: u32 = tx.query_row(
                    "SELECT count(*) FROM inventories WHERE host=?",
                    [&host],
                    |r| r.get(0),
                )?;
                if count >= 64 {
                    let oldest: String = tx
                        .query_row(
                            "SELECT i.digest FROM inventories i JOIN hosts h ON i.host=h.id
                         WHERE i.host=? AND i.digest!=h.inventory AND NOT EXISTS
                         (SELECT 1 FROM targets t WHERE t.host=i.host AND t.inventory=i.digest)
                         ORDER BY i.at,i.digest LIMIT 1",
                            [&host],
                            |r| r.get(0),
                        )
                        .optional()?
                        .ok_or(Error::Invalid("inventory quota"))?;
                    tx.execute(
                        "DELETE FROM inventories WHERE host=? AND digest=?",
                        params![host, oldest],
                    )?;
                    tx.execute(
                        "INSERT OR IGNORE INTO inventory_reclaims VALUES(?)",
                        [&oldest],
                    )?;
                    audit::append(tx, now, "retention", "retire_inventory", &host, &oldest)?;
                    retired = Some(oldest);
                }
            }
            blobs::put(tx, &digest, body)?;
            if existing
                && tx.query_row(
                    "SELECT inventory IS ? FROM hosts WHERE id=?",
                    params![digest, host],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Ok(digest);
            }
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
        })?;
        if let Some(oldest) = retired {
            self.write(now, "retention", "reclaim_inventory", "fleet", |tx| {
                blobs::reclaim(tx, &oldest)
            })?;
        }
        Ok(digest)
    }
    /// Retire an archived observation after an operator has retained any required copy.
    /// Never discard current inventory or the input to a reviewed plan.
    pub fn retire_inventory(
        &mut self,
        user: &str,
        host: &str,
        digest: &str,
        now: i64,
    ) -> Result<()> {
        if !types::digest(digest) {
            return Err(Error::Invalid("inventory digest"));
        }
        let user = email(user)?;
        self.write(now, &user, "retire_inventory", host, |tx| {
            host_scope(tx, &user, host)?;
            changed(tx.execute(
                "DELETE FROM inventories WHERE host=?1 AND digest=?2
                AND NOT EXISTS(SELECT 1 FROM hosts WHERE id=?1 AND inventory=?2)
                AND NOT EXISTS(SELECT 1 FROM targets WHERE host=?1 AND inventory=?2)",
                params![host, digest],
            )?)?;
            tx.execute(
                "INSERT OR IGNORE INTO inventory_reclaims VALUES(?)",
                [digest],
            )?;
            audit::append(tx, now, &user, "retire_inventory", host, digest)
        })?;
        // Only unlink after the index deletion commits. A writer holding this
        // second transaction cannot race with a new reference or publication.
        self.write(now, &user, "reclaim_inventory", host, |tx| {
            blobs::reclaim(tx, digest)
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
