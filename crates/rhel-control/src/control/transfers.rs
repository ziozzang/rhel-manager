//! The ledger records requests and attempts. Receipt, activation and execution
//! require separate evidence and are never inferred from a local request.
use super::*;
use rhel_crypto::Exchange;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TransferEvent {
    Exchange(Exchange),
    HostDelivery {
        delivery_id: String,
        deployment_id: String,
        exchange_id: String,
        host: String,
    },
    Attempt {
        attempt_id: String,
        operation_id: String,
    },
}

impl TransferEvent {
    fn id(&self) -> &str {
        match self {
            Self::Exchange(e) => &e.exchange_id,
            Self::HostDelivery { delivery_id, .. } => delivery_id,
            Self::Attempt { attempt_id, .. } => attempt_id,
        }
    }

    fn parent(&self) -> Option<&str> {
        match self {
            Self::Exchange(_) => None,
            Self::HostDelivery { exchange_id, .. } => Some(exchange_id),
            Self::Attempt { operation_id, .. } => Some(operation_id),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedTransfer {
    pub event: TransferEvent,
    pub audit_sequence: i64,
    pub actor: String,
    pub recorded_at_ms: i64,
}

fn load(db: &Connection, user: &str, id: &str) -> Result<Option<RecordedTransfer>> {
    let row = db
        .query_row(
            "SELECT t.host,t.body,a.seq,a.actor,a.at FROM transfer_events t
         JOIN audit a ON a.seq=t.audit_seq WHERE t.id=?",
            [id],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                ))
            },
        )
        .optional()?;
    let Some((host, body, audit_sequence, actor, recorded_at_ms)) = row else {
        return Ok(None);
    };
    if let Some(host) = host {
        host_scope(db, user, &host)?;
    }
    Ok(Some(RecordedTransfer {
        event: serde_json::from_str(&body)?,
        audit_sequence,
        actor,
        recorded_at_ms,
    }))
}

fn pin_release(tx: &Transaction<'_>, e: &Exchange) -> Result<()> {
    let purpose = serde_json::to_string(&e.purpose)?;
    let sequence = e.sequence.to_string();
    let digest = hex::encode(e.digest.0);
    let length = i64::try_from(e.length).map_err(|_| Error::Invalid("release length"))?;
    let inserted = tx.execute(
        "INSERT INTO transfer_releases(issuer,purpose,sequence,digest,byte_length)
         VALUES(?1,?2,?3,?4,?5) ON CONFLICT(issuer,purpose,sequence) DO NOTHING",
        params![e.issuer, purpose, sequence, digest, length],
    )?;
    if inserted == 0
        && !tx.query_row(
            "SELECT digest=?4 AND byte_length=?5 FROM transfer_releases
         WHERE issuer=?1 AND purpose=?2 AND sequence=?3",
            params![e.issuer, purpose, sequence, digest, length],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

impl SqliteStore {
    /// Use a stable id across transport retries. A deliberate new attempt has
    /// its own id and the same parent. A lost response can be replayed after restart.
    pub fn record_transfer(
        &mut self,
        user: &str,
        event: &TransferEvent,
        now: i64,
    ) -> Result<RecordedTransfer> {
        let user = email(user)?;
        let key = event.id();
        if !token(key, b".-_:") {
            return Err(Error::Invalid("transfer id"));
        }
        self.write(now, &user, "record_transfer", key, |tx| {
            allow(tx, &user, &[Role::Operator])?;
            if let Some(existing) = load(tx, &user, key)? {
                return if existing.event == *event {
                    Ok(existing)
                } else {
                    Err(Error::Conflict)
                };
            }
            if !tx.query_row(
                "SELECT writes_enabled FROM transfer_settings WHERE singleton=1",
                [],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(Error::Conflict);
            }

            let parent = event
                .parent()
                .map(|id| load(tx, &user, id)?.ok_or(Error::Invalid("transfer parent")))
                .transpose()?;
            let host = match (event, parent.as_ref().map(|p| &p.event)) {
                (TransferEvent::Exchange(e), None) => {
                    e.validate().map_err(|_| Error::Invalid("exchange"))?;
                    pin_release(tx, e)?;
                    None
                }
                (TransferEvent::HostDelivery { deployment_id, host, .. }, Some(TransferEvent::Exchange(_))) => {
                    if !id(deployment_id) {
                        return Err(Error::Invalid("deployment id"));
                    }
                    host_scope(tx, &user, host)?;
                    Some(host)
                }
                (TransferEvent::Attempt { .. }, Some(TransferEvent::HostDelivery { host, .. })) => {
                    Some(host)
                }
                (TransferEvent::Attempt { .. }, Some(TransferEvent::Exchange(_))) => None,
                _ => return Err(Error::Invalid("transfer parent type")),
            };
            let body = serde_json::to_string(event)?;
            let audit_sequence = audit::append_sequence(
                tx,
                now,
                &user,
                "record_transfer",
                key,
                &hex::encode(hash(body.as_bytes())),
            )?;
            changed(tx.execute(
                "INSERT INTO transfer_events(id,parent,host,body,audit_seq) VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING",
                params![key, event.parent(), host, body, audit_sequence],
            )?)?;
            Ok(RecordedTransfer {
                event: event.clone(),
                audit_sequence,
                actor: user.clone(),
                recorded_at_ms: now,
            })
        })
    }

    pub fn transfer(&self, user: &str, id: &str) -> Result<Option<RecordedTransfer>> {
        let user = email(user)?;
        allow(&self.db, &user, &[Role::Operator])?;
        load(&self.db, &user, id)
    }

    /// Direct child ids in commit order. Use the last sequence as the next
    /// cursor. Host-scoped rows are filtered before pagination.
    pub fn transfer_children(
        &self,
        user: &str,
        parent: &str,
        after: i64,
        limit: u16,
    ) -> Result<Vec<(i64, String)>> {
        if after < 0 || !(1..=256).contains(&limit) {
            return Err(Error::Invalid("transfer cursor or limit"));
        }
        let user = email(user)?;
        allow(&self.db, &user, &[Role::Operator])?;
        load(&self.db, &user, parent)?.ok_or(Error::Invalid("transfer parent"))?;
        let mut stmt = self.db.prepare(
            "SELECT t.audit_seq,t.id FROM transfer_events t
             LEFT JOIN hosts h ON h.id=t.host LEFT JOIN groups_ g ON g.id=h.grp
             WHERE t.parent=?1 AND t.audit_seq>?2 AND (t.host IS NULL OR h.owner=?3 OR g.owner=?3
                OR EXISTS(SELECT 1 FROM accounts WHERE email=?3 AND role='super_admin'))
             ORDER BY t.audit_seq LIMIT ?4",
        )?;
        let rows = stmt.query_map(params![parent, after, user, limit], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Stop or resume new ledger writes for every connection without rolling
    /// back the schema or dropping any evidence. Existing requests remain readable.
    pub fn set_transfer_writes(&mut self, user: &str, enabled: bool, now: i64) -> Result<()> {
        let user = email(user)?;
        self.write(now, &user, "transfer_writes", "fleet", |tx| {
            allow(tx, &user, &[])?;
            tx.execute(
                "UPDATE transfer_settings SET writes_enabled=? WHERE singleton=1",
                [enabled],
            )?;
            audit::append(
                tx,
                now,
                &user,
                "transfer_writes",
                "fleet",
                if enabled { "enabled" } else { "disabled" },
            )
        })
    }
}
