use super::*;
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};

/// An externally retained, trusted checkpoint also detects removal of the tail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub sequence: i64,
    pub hash: Vec<u8>,
}
impl Anchor {
    /// Bytes that the independently held audit key signs after chain verification.
    pub fn signing_bytes(&self, fleet: &str) -> Result<Vec<u8>> {
        if !id(fleet) || self.hash.len() != 32 || self.sequence <= 0 {
            return Err(Error::Invalid("audit checkpoint"));
        }
        Ok(serde_json::to_vec(&(
            "rhel-control/audit-anchor/v1",
            fleet,
            self.sequence,
            hex::encode(&self.hash),
        ))?)
    }
}
fn genesis() -> Anchor {
    Anchor {
        sequence: 0,
        hash: vec![0; 32],
    }
}

/// A connection can be borrowed for one authenticated HTTP request. Dropping
/// the guard restores its previous context, including during unwinding.
pub struct Request<'a> {
    store: &'a mut SqliteStore,
    previous: Option<(IpAddr, String)>,
}
impl Deref for Request<'_> {
    type Target = SqliteStore;
    fn deref(&self) -> &Self::Target {
        self.store
    }
}
impl DerefMut for Request<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.store
    }
}
impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.store.origin = self.previous.take();
    }
}

fn entry(prev: &Anchor, seq: i64, at: i64, fields: [&str; 7]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"rhel-control/audit/v1");
    h.update(&prev.hash);
    h.update(seq.to_be_bytes());
    h.update(at.to_be_bytes());
    for field in fields {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field.as_bytes());
    }
    h.finalize().to_vec()
}
pub(super) fn append(
    tx: &Transaction<'_>,
    at: i64,
    actor: &str,
    event: &str,
    target: &str,
    detail: &str,
) -> Result<()> {
    append_sequence(tx, at, actor, event, target, detail).map(|_| ())
}
pub(super) fn append_sequence(
    tx: &Transaction<'_>,
    at: i64,
    actor: &str,
    event: &str,
    target: &str,
    detail: &str,
) -> Result<i64> {
    record(tx, at, [actor, event, target, detail, "ok"])
}
pub(super) fn denied(
    tx: &Transaction<'_>,
    at: i64,
    actor: &str,
    event: &str,
    target: &str,
) -> Result<()> {
    record(
        tx,
        at,
        [
            actor,
            event,
            target,
            "permission or credential rejected",
            "denied",
        ],
    )
    .map(|_| ())
}
fn record(tx: &Transaction<'_>, at: i64, fields: [&str; 5]) -> Result<i64> {
    let prev = tx
        .query_row(
            "SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| {
                Ok(Anchor {
                    sequence: r.get(0)?,
                    hash: r.get(1)?,
                })
            },
        )
        .optional()?
        .unwrap_or_else(genesis);
    let seq = prev
        .sequence
        .checked_add(1)
        .ok_or(Error::Audit(prev.sequence))?;
    let (origin, request): (String, String) =
        tx.query_row("SELECT origin,request FROM temp.audit_context", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let [actor, event, target, detail, status] = fields;
    fn bounded(s: &str) -> &str {
        let mut end = s.len().min(256);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }
    let target = bounded(target);
    let detail = bounded(detail);
    let hash = entry(
        &prev,
        seq,
        at,
        [actor, event, target, detail, status, &origin, &request],
    );
    changed(tx.execute(
        "INSERT INTO audit(seq,at,actor,event,target,detail,status,origin,request,hash)
                VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![seq, at, actor, event, target, detail, status, origin, request, hash],
    )?)?;
    Ok(seq)
}
impl SqliteStore {
    /// Use the source address verified by the transport and a non-secret correlation ID.
    pub fn request(&mut self, source: IpAddr, correlation: &str) -> Result<Request<'_>> {
        if !token(correlation, b"-_.:") {
            return Err(Error::Invalid("request ID"));
        }
        let previous = self.origin.replace((source, correlation.to_owned()));
        Ok(Request {
            store: self,
            previous,
        })
    }
    pub fn verify_signed_anchor(
        &self,
        user: &str,
        fleet: &str,
        anchor: &Anchor,
        signature: &[u8; 64],
        trusted_key: &ed25519_dalek::VerifyingKey,
    ) -> Result<Anchor> {
        trusted_key
            .verify_strict(
                &anchor.signing_bytes(fleet)?,
                &ed25519_dalek::Signature::from_bytes(signature),
            )
            .map_err(|_| Error::Audit(anchor.sequence))?;
        self.verify_chain(user, Some(anchor))
    }
    pub fn verify_chain(&self, user: &str, anchor: Option<&Anchor>) -> Result<Anchor> {
        allow(&self.db, &email(user)?, &[Role::Viewer, Role::Approver])?;
        let mut stmt = self.db.prepare(
            "SELECT seq,at,actor,event,target,detail,status,origin,request,hash
                FROM audit ORDER BY seq",
        )?;
        let mut rows = stmt.query([])?;
        let mut prev = genesis();
        let mut anchored = anchor.is_none_or(|a| a == &prev);
        while let Some(row) = rows.next()? {
            let seq = row.get(0)?;
            let text =
                |i| -> Result<&str> { row.get_ref(i)?.as_str().map_err(|_| Error::Audit(seq)) };
            let hash = entry(
                &prev,
                seq,
                row.get(1)?,
                [
                    text(2)?,
                    text(3)?,
                    text(4)?,
                    text(5)?,
                    text(6)?,
                    text(7)?,
                    text(8)?,
                ],
            );
            if prev.sequence.checked_add(1) != Some(seq) || hash != row.get::<_, Vec<u8>>(9)? {
                return Err(Error::Audit(seq));
            }
            prev = Anchor {
                sequence: seq,
                hash,
            };
            anchored |= anchor == Some(&prev);
        }
        if !anchored || prev.sequence == 0 {
            return Err(Error::Audit(prev.sequence));
        }
        Ok(prev)
    }
}
