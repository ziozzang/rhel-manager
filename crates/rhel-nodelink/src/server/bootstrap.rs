use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Operator-provided inventory metadata, never taken from the enrollment request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    pub group: Option<String>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Clone, Copy)]
pub enum Expiry {
    TtlSeconds(u32),
    AtMillis(i64),
    Never,
}

pub struct BootstrapOptions {
    /// None allows unlimited registrations. Zero is rejected.
    pub max_uses: Option<u32>,
    pub expiry: Expiry,
    pub assignment: Assignment,
}
impl Default for BootstrapOptions {
    fn default() -> Self {
        Self {
            max_uses: Some(1),
            expiry: Expiry::TtlSeconds(TOKEN_TTL),
            assignment: Assignment::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapWarning {
    MultipleUses,
    LongLived,
}

/// Contains a bearer secret. Use the public id alone for operator queries.
pub struct IssuedBootstrap {
    pub id: String,
    token: String,
    ca_pin: String,
    pub expires: Option<i64>,
    pub warnings: Vec<BootstrapWarning>,
}
impl IssuedBootstrap {
    /// Provision over a confidential channel. The existing pinned enrollment client handles this invitation.
    pub fn invitation_for(&self, host: HostId) -> Invitation {
        Invitation {
            host,
            token: self.token.clone(),
            ca_pin: self.ca_pin.clone(),
            expires: self.expires.unwrap_or(i64::MAX),
        }
    }
}

pub struct BootstrapStatus {
    /// Unspent registrations, including when the token is expired, locked or revoked.
    pub remaining: Option<u32>,
    pub expires: Option<i64>,
    pub revoked: bool,
    pub locked: bool,
    pub hosts: Vec<HostId>,
}

impl Server {
    /// Set from trusted deployment configuration at startup; defaults to false.
    pub fn with_nonexpiring_bootstrap(mut self, allowed: bool) -> Self {
        self.allow_nonexpiring = allowed;
        self
    }

    pub fn issue_bootstrap(&self, options: BootstrapOptions, now: i64) -> Result<IssuedBootstrap> {
        let expires = match options.expiry {
            Expiry::AtMillis(t) if t > now => Some(t),
            Expiry::TtlSeconds(s) if s > 0 => Some(
                now.checked_add(i64::from(s) * 1000)
                    .ok_or(Error::Invalid("expiry overflow"))?,
            ),
            Expiry::Never if self.allow_nonexpiring => None,
            _ => return Err(Error::Invalid("bootstrap expiry")),
        };
        if options.max_uses == Some(0) {
            return Err(Error::Invalid("max_uses"));
        }
        let assignment = encode(&options.assignment)?;
        let id = hex::encode(random::<16>()?);
        let token = format!("{id}.{}", hex::encode(random::<32>()?));
        let mac = hmac::sign(&self.registry.pepper, token.as_bytes());
        let mut warnings = Vec::new();
        if options.max_uses != Some(1) {
            warnings.push(BootstrapWarning::MultipleUses);
        }
        if expires.is_none_or(|end| now.abs_diff(end) > u64::from(TOKEN_TTL) * 1000) {
            warnings.push(BootstrapWarning::LongLived);
        }
        self.registry.write(|tx| {
            self.signer(tx)?;
            tx.execute("INSERT INTO bootstrap_token(id, mac, issued, expires, max_uses, assignment) VALUES(?,?,?,?,?,?)",
                params![id, mac.as_ref(), now, expires, options.max_uses, assignment])?;
            token_audit(tx, now, &id, None, "bootstrap_issued")?;
            for warning in &warnings {
                let reason = match warning {
                    BootstrapWarning::MultipleUses => "warning_multiple_uses",
                    BootstrapWarning::LongLived => "warning_long_lived",
                };
                token_audit(tx, now, &id, None, reason)?;
            }
            Ok(())
        })?;
        Ok(IssuedBootstrap {
            id,
            token,
            ca_pin: self.ca.pin.clone(),
            expires,
            warnings,
        })
    }

    pub(super) fn redeem_bootstrap(
        &self,
        tx: &Transaction<'_>,
        req: &Enrollment,
        id: &str,
        now: i64,
    ) -> Result<std::result::Result<Vec<u8>, &'static str>> {
        let record = tx
            .query_row(
                "SELECT mac, issued, expires, revoked, failures, COALESCE(uses >= max_uses, 0)
             FROM bootstrap_token WHERE id=?",
                [id],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, u32>(4)?,
                        row.get::<_, bool>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((mac, issued, expires, revoked, failures, spent)) = record else {
            return Ok(Err("unknown_invitation"));
        };
        if revoked {
            return Ok(Err("revoked_invitation"));
        }
        if now < issued || expires.is_some_and(|end| now >= end) {
            return Ok(Err("expired_invitation"));
        }
        if spent {
            return Ok(Err("used_invitation"));
        }
        if failures >= MAX_FAILURES {
            return Ok(Err("locked_invitation"));
        }
        let key = if hmac::verify(&self.registry.pepper, req.token.as_bytes(), &mac).is_err() {
            Err("incorrect_token")
        } else {
            verify_csr(&req.csr).map_err(|_| "invalid_csr")
        };
        let key = match key {
            Ok(key) => key,
            Err(reason) => {
                tx.execute(
                    "UPDATE bootstrap_token SET failures=failures+1 WHERE id=?",
                    [id],
                )?;
                if failures + 1 == MAX_FAILURES {
                    token_audit(tx, now, id, Some(req.host.as_str()), "bootstrap_locked")?;
                    return Ok(Err("invitation_locked"));
                }
                return Ok(Err(reason));
            }
        };
        let host = req.host.as_str();
        let reserved: bool = tx.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM node WHERE host=?1
                 UNION ALL SELECT 1 FROM invitation WHERE host=?1
                 UNION ALL SELECT 1 FROM node_audit WHERE host=?1 AND outcome='host_revoked'
             )",
            [host],
            |row| row.get(0),
        )?;
        if reserved {
            return Ok(Err("host_reserved"));
        }
        // The enclosing IMMEDIATE transaction serializes issuance across database connections.
        tx.execute("UPDATE bootstrap_token SET uses=uses+1 WHERE id=?", [id])?;
        initialize_node(tx, &req.host)?;
        let cert = self.ca.issue(&req.host, &key, now, self.lifetime)?;
        self.register_cert(tx, &req.host, &cert, now)?;
        tx.execute(
            "INSERT INTO bootstrap_member(host,token_id) VALUES(?,?)",
            [host, id],
        )?;
        token_audit(tx, now, id, Some(host), "enrolled")?;
        Ok(Ok(cert))
    }
}

fn token_audit(tx: &Connection, now: i64, id: &str, host: Option<&str>, event: &str) -> Result<()> {
    audit(tx, now, host, &format!("{event} {id}"))
}

impl Registry {
    pub fn revoke_bootstrap(&self, id: &str, now: i64) -> Result<()> {
        self.write(|tx| {
            if tx.execute(
                "UPDATE bootstrap_token SET revoked=1 WHERE id=? AND revoked=0",
                [id],
            )? != 1
            {
                return Err(Error::Conflict);
            }
            token_audit(tx, now, id, None, "bootstrap_revoked")
        })
    }

    pub fn bootstrap_status(&self, id: &str) -> Result<BootstrapStatus> {
        let mut db = self.lock()?;
        let tx = db.transaction()?;
        let mut status = tx
            .query_row(
                "SELECT max_uses-uses, expires, revoked, failures FROM bootstrap_token WHERE id=?",
                [id],
                |r| {
                    Ok(BootstrapStatus {
                        remaining: r.get(0)?,
                        expires: r.get(1)?,
                        revoked: r.get(2)?,
                        locked: r.get::<_, u32>(3)? >= MAX_FAILURES,
                        hosts: vec![],
                    })
                },
            )
            .optional()?
            .ok_or(Error::Conflict)?;
        let mut stmt =
            tx.prepare("SELECT host FROM bootstrap_member WHERE token_id=? ORDER BY host")?;
        for host in stmt.query_map([id], |r| r.get::<_, String>(0))? {
            status.hosts.push(host?.try_into()?);
        }
        Ok(status)
    }

    pub fn bootstrap_assignment(&self, host: &HostId) -> Result<Option<Assignment>> {
        let raw: Option<Vec<u8>> = self.lock()?.query_row(
            "SELECT assignment FROM bootstrap_member JOIN bootstrap_token ON token_id=id WHERE host=?",
            [host.as_str()],
            |row| row.get(0),
        ).optional()?;
        raw.map(|v| decode(&v)).transpose()
    }
}
