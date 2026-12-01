use super::*;
use crate::rollout::{self, Command, Event, Phase, Policy, State};
use std::collections::BTreeSet;

pub struct Draft<'a> {
    pub campaign: &'a str,
    pub snapshot_id: &'a str,
    pub targets: Vec<Target>,
    pub policy: Policy,
    pub expires_ms: i64,
}
pub(super) fn campaign_scope(db: &Connection, user: &str, campaign: &str) -> Result<()> {
    allow(db, user, &[Role::Operator])?;
    let denied: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM targets t
                JOIN hosts h ON h.id=t.host JOIN groups_ g
                ON g.id=h.grp WHERE campaign=?1 AND h.owner IS NOT ?2
                AND g.owner!=?2)",
        params![campaign, user],
        |r| r.get(0),
    )?;
    if denied && role(db, user)? != "super_admin" {
        Err(Error::Forbidden)
    } else {
        Ok(())
    }
}
pub(super) fn state(db: &Connection, c: &str) -> Result<State> {
    let (phase, ring, bake, policy): (String, u8, Option<i64>, String) = db.query_row(
        "SELECT phase,ring,bake,policy FROM campaigns WHERE id=?",
        [c],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let phase = match phase.as_str() {
        "active" => Phase::Running,
        "paused" => Phase::Paused,
        "tripped" => Phase::Tripped,
        "done" | "partial" => Phase::Done,
        "aborted" => Phase::Aborted,
        _ => return Err(Error::Conflict),
    };
    let (outstanding, verified, failed) = db.query_row(
        "SELECT count(*) FILTER(WHERE status IN ('waiting','running')),count(*)
                FILTER(WHERE status='ok' AND undo='none'),count(*) FILTER(WHERE status IN
                ('failed','unknown')) FROM targets WHERE campaign=?
                AND ring=?",
        params![c, ring],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(State {
        phase,
        ring,
        bake_since: bake,
        policy: serde_json::from_str(&policy)?,
        outstanding,
        verified,
        failed,
    })
}
/// An undo request remains inert until a signer binds the verified host and its
/// original plan ID to a separate envelope. The executor looks up the local transaction. Late results of work
/// already in flight at a trip must also enter this queue.
pub(super) fn request_undo(tx: &Transaction<'_>, c: &str) -> Result<()> {
    let mut candidates = tx.prepare("SELECT host,status,undo_changes FROM targets WHERE campaign=? AND compensate=1 AND undo='none' AND json_extract(result,'$.dnf_history_id') IS NOT NULL")?;
    for row in candidates.query_map([c], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })? {
        let (host, status, changes) = row?;
        let changes = serde_json::from_str(&changes)?;
        let undo = if status == "ok" && super::types::undo_allowed(&changes) {
            "requested"
        } else {
            "unknown"
        };
        tx.execute(
            "UPDATE targets SET undo=? WHERE campaign=? AND host=?",
            params![undo, c, host],
        )?;
    }
    Ok(())
}
pub(super) fn transition(
    tx: &Transaction<'_>,
    c: &str,
    event: Event,
    actor: &str,
    now: i64,
) -> Result<bool> {
    let s = state(tx, c)?;
    if matches!(event, Event::Tick | Event::ApproveRing)
        && s.phase == Phase::Running
        && s.outstanding == 0
    {
        let stale: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM targets t
                JOIN hosts h ON h.id=t.host WHERE campaign=?
                AND ring=? AND status='ok' AND undo='none' AND (seen IS NULL
                OR seen<=?))",
            params![c, s.ring, now.saturating_sub(s.policy.timeout_ms)],
            |r| r.get(0),
        )?;
        if stale {
            if s.bake_since.is_some() {
                tx.execute("UPDATE campaigns SET bake=NULL WHERE id=?", [c])?;
                audit::append(tx, now, actor, "bake_reset", c, "missing heartbeat")?;
            }
            return Ok(false);
        }
    }
    if let Some(cmd) = rollout::step(s, event, now).into_iter().next() {
        let label = match cmd {
            Command::StartBake => {
                tx.execute("UPDATE campaigns SET bake=? WHERE id=?", params![now, c])?;
                "bake"
            }
            Command::Advance => {
                tx.execute("UPDATE campaigns SET bake=NULL,ring=ring+1 WHERE id=?", [c])?;
                "next_ring"
            }
            Command::Finish => {
                let partial: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM targets WHERE campaign=? AND (status!='ok' OR undo!='none'))", [c], |r| r.get(0))?;
                let phase = if partial { "partial" } else { "done" };
                tx.execute("UPDATE campaigns SET phase=? WHERE id=?", params![phase, c])?;
                if partial {
                    "finish_partial"
                } else {
                    "finish"
                }
            }
            Command::TripAndRequestUndo => {
                tx.execute(
                    "UPDATE campaigns SET phase='tripped',bake=NULL WHERE id=?",
                    [c],
                )?;
                tx.execute(
                    "UPDATE targets SET compensate=1 WHERE campaign=?
                AND status IN ('ok','failed','running','unknown')",
                    [c],
                )?;
                request_undo(tx, c)?;
                "breaker_rollback"
            }
            Command::Pause => {
                tx.execute(
                    "UPDATE campaigns SET phase='paused',bake=NULL WHERE id=?",
                    [c],
                )?;
                "pause"
            }
            Command::Resume => {
                let unresolved: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM targets WHERE campaign=?
                AND (status='unknown' OR (compensate=1
                AND status='running') OR undo != 'none'))",
                    [c],
                    |r| r.get(0),
                )?;
                if unresolved || (s.phase == Phase::Tripped && s.ring == 0) {
                    return Err(Error::Conflict);
                }
                tx.execute(
                    "UPDATE campaigns SET phase='active',bake=NULL WHERE id=?",
                    [c],
                )?;
                "resume"
            }
            Command::Abort => {
                tx.execute(
                    "UPDATE campaigns SET phase='aborted',bake=NULL WHERE id=?",
                    [c],
                )?;
                "abort"
            }
            Command::Dispatch => return Err(Error::Conflict),
        };
        audit::append(tx, now, actor, label, c, &s.ring.to_string())?;
        return Ok(true);
    }
    Ok(false)
}
impl SqliteStore {
    pub fn create_plan(&mut self, user: &str, mut draft: Draft<'_>, now: i64) -> Result<()> {
        let user = email(user)?;
        let c = draft.campaign;
        if !id(c)
            || c.len() > 110
            || !id(draft.snapshot_id)
            || draft.expires_ms > now.saturating_add(7 * 86_400_000)
            || draft.expires_ms <= now
            || draft.expires_ms % 1000 != 0
            || !draft.policy.valid()
            || !(1..=10000).contains(&draft.targets.len())
        {
            return Err(Error::Invalid("draft"));
        }
        draft
            .targets
            .sort_by(|a, b| a.action.host_id.cmp(&b.action.host_id));
        self.write(now, &user, "create_plan", c, |tx| {
            allow(tx, &user, &[Role::Operator])?;
            tx.execute(
                "INSERT INTO campaigns(id,author,policy,phase,created,expires)
                VALUES(?,?,?,'draft',?,?)",
                params![
                    c,
                    user,
                    serde_json::to_string(&draft.policy)?,
                    now,
                    draft.expires_ms
                ],
            )?;
            let total = draft.targets.len();
            let mut size = 0usize;
            let mut seen = BTreeSet::new();
            for (index, target) in draft.targets.into_iter().enumerate() {
                let host = &target.action.host_id;
                if !target.action.valid()
                    || target.undo_changes
                        != target
                            .action
                            .changes
                            .iter()
                            .map(|change| PkgTransition {
                                kind: change.kind.inverse(),
                                package: change.package.clone(),
                            })
                            .collect::<BTreeSet<_>>()
                    || !digest(&target.inventory_digest)
                    || !seen.insert(host.clone())
                {
                    return Err(Error::Invalid("host transaction"));
                }
                host_scope(tx, &user, host)?;
                let current: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?
                AND inventory=? AND credential IS NOT NULL)",
                    params![host, target.inventory_digest],
                    |r| r.get(0),
                )?;
                if !current {
                    return Err(Error::Conflict);
                }
                let ring = rollout::ring(index, total);
                let plan = PatchPlan {
                    plan_id: format!("{c}-{index}"),
                    snapshot_id: draft.snapshot_id.to_owned(),
                    validity: Validity {
                        created_at: (now / 1000) as u64,
                        expires_at: (draft.expires_ms / 1000) as u64,
                    },
                    action: target.action,
                };
                let encoded = serde_json::to_string(&plan)?;
                let undo = serde_json::to_string(&target.undo_changes)?;
                size += encoded.len() + undo.len();
                if size > 128 * 1024 * 1024 {
                    return Err(Error::Invalid("plan data size"));
                }
                tx.execute(
                    "INSERT INTO targets(campaign,host,ring,plan_id,plan,inventory,undo_changes)
                VALUES(?,?,?,?,?,?,?)",
                    params![
                        c,
                        plan.action.host_id,
                        ring,
                        plan.plan_id,
                        encoded,
                        target.inventory_digest,
                        undo
                    ],
                )?;
            }
            audit::append(
                tx,
                now,
                &user,
                "create_plan",
                c,
                &format!("{} hosts, snapshot {}", total, draft.snapshot_id),
            )
        })
    }
    pub fn approve(&mut self, user: &str, c: &str, now: i64) -> Result<()> {
        let user = email(user)?;
        self.trust.ready()?;
        self.write(now, &user, "approve", c, |tx| {
            allow(tx, &user, &[Role::Approver])?;
            let (author, policy): (String, String) =
                tx.query_row("SELECT author,policy FROM campaigns WHERE id=?", [c], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            let required: bool =
                tx.query_row("SELECT required FROM approval_policy", [], |r| r.get(0))?;
            if (required || serde_json::from_str::<Policy>(&policy)?.two_person) && author == user {
                return Err(Error::Forbidden);
            }
            let digest = review_hash(tx, c)?;
            save_leaves(tx, c, &digest)?;
            changed(tx.execute(
                "UPDATE campaigns SET phase='approved',approver=?,approved_hash=?
                WHERE id=? AND phase='draft' AND expires>?",
                params![user, digest, c, now],
            )?)?;
            audit::append(tx, now, &user, "approve", c, &digest)
        })
    }
    /// Sign outside the write transaction. No poll can observe a partial set.
    /// An adapter may be called more than once after a crash or simultaneous requests.
    pub fn sign(&mut self, user: &str, c: &str, signer: &impl Signer, now: i64) -> Result<()> {
        let trust = self.trust.clone();
        trust.ready()?;
        let user = email(user)?;
        let plans = self.write(now, &user, "sign", c, |tx| {
            signing_allowed(tx, &user, c, now)?;
            let mut stmt = tx.prepare("SELECT plan FROM targets WHERE campaign=? ORDER BY host")?;
            let rows = stmt.query_map([c], |r| r.get::<_, String>(0))?;
            rows.map(|r| Ok(serde_json::from_str::<PatchPlan>(&r?)?))
                .collect::<Result<Vec<_>>>()
        })?;
        let mut signed = Vec::with_capacity(plans.len());
        let mut size = 0;
        for plan in plans {
            let envelope = signer.sign(&plan)?;
            verify_envelope(trust.as_ref(), &envelope, &plan, (now / 1000) as u64)?;
            size += envelope.len();
            if size > 128 * 1024 * 1024 {
                return Err(Error::Invalid("campaign envelope size"));
            }
            signed.push((plan.plan_id, envelope));
        }
        self.write(now, &user, "sign", c, |tx| {
            signing_allowed(tx, &user, c, now)?;
            for (id, envelope) in signed {
                changed(tx.execute(
                    "UPDATE targets SET envelope=? WHERE campaign=? AND plan_id=?",
                    params![envelope, c, id],
                )?)?;
            }
            tx.execute("UPDATE campaigns SET phase='active' WHERE id=?", [c])?;
            audit::append(tx, now, &user, "signed", c, "canary released")
        })
    }
    pub fn sign_undo(
        &mut self,
        user: &str,
        c: &str,
        host: &str,
        signer: &impl Signer,
        now: i64,
    ) -> Result<()> {
        let trust = self.trust.clone();
        trust.ready()?;
        let user = email(user)?;
        let undo = self.write(now, &user, "sign_undo", c, |tx| {
            host_scope(tx, &user, host)?;
            check_leaf(tx, c, host)?;
            let (plan, changes): (String, String) = tx.query_row(
                "SELECT plan,undo_changes FROM targets
                JOIN campaigns ON campaigns.id=campaign
                WHERE campaign=? AND host=? AND undo='requested'",
                params![c, host],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let plan: PatchPlan = serde_json::from_str(&plan)?;
            let expires = now
                .checked_add(3_600_000)
                .ok_or(Error::Invalid("undo deadline"))?;
            let validity = Validity {
                created_at: (now / 1000) as u64,
                expires_at: (expires / 1000) as u64,
            };
            plan.into_undo(&changes, validity)
        })?;
        let envelope = signer.sign(&undo)?;
        verify_envelope(trust.as_ref(), &envelope, &undo, (now / 1000) as u64)?;
        self.write(now, &user, "sign_undo", c, |tx| {
            host_scope(tx, &user, host)?;
            check_leaf(tx, c, host)?;
            changed(tx.execute(
                "UPDATE targets SET undo='ready',undo_envelope=?,undo_created=?,undo_expires=?
                WHERE campaign=? AND host=? AND undo='requested'",
                params![
                    envelope,
                    undo.validity.created_at as i64 * 1000,
                    undo.validity.expires_at as i64 * 1000,
                    c,
                    host
                ],
            )?)?;
            audit::append(tx, now, &user, "signed_undo", host, &undo.plan_id)
        })
    }
    pub fn operate(&mut self, user: &str, c: &str, event: OperatorEvent, now: i64) -> Result<()> {
        let user = email(user)?;
        self.write(now, &user, "campaign_control", c, |tx| {
            campaign_scope(tx, &user, c)?;
            if !transition(tx, c, event.into(), &user, now)? {
                return Err(Error::Conflict);
            }
            Ok(())
        })
    }
    pub fn exclude(&mut self, user: &str, c: &str, host: &str, now: i64) -> Result<()> {
        let user = email(user)?;
        self.write(now, &user, "exclude", c, |tx| {
            campaign_scope(tx, &user, c)?;
            changed(tx.execute(
                "UPDATE targets SET status='excluded'
                WHERE campaign=? AND host=?
                AND status='waiting' AND EXISTS(SELECT 1
                FROM campaigns WHERE id=campaign AND phase IN ('active','paused','tripped'))",
                params![c, host],
            )?)?;
            let ring: u8 = tx.query_row(
                "SELECT ring FROM targets WHERE campaign=? AND host=?",
                params![c, host],
                |r| r.get(0),
            )?;
            if ring == 0 {
                transition(tx, c, Event::Abort, &user, now)?;
            }
            audit::append(tx, now, &user, "exclude", host, c)
        })
    }
    /// Record manual reconciliation after checking the machine or fencing its executor.
    pub fn resolve_host(
        &mut self,
        user: &str,
        c: &str,
        host: &str,
        reason: &str,
        now: i64,
    ) -> Result<()> {
        if reason.trim().is_empty() || reason.len() > 512 {
            return Err(Error::Invalid("resolution reason"));
        }
        let user = email(user)?;
        self.write(now,&user,"resolve_host",host,|tx| {
            host_scope(tx,&user,host)?;
            changed(tx.execute("UPDATE targets SET status='resolved',undo='resolved' WHERE campaign=? AND host=?
                AND (status='unknown' OR undo IN ('unknown','failed','requested','ready') OR
                (EXISTS(SELECT 1 FROM hosts WHERE id=host AND credential IS NULL) AND (status='running' OR undo='running')))",
                params![c,host])?)?;
            audit::append(tx,now,&user,"resolve_host",host,&format!("{c} {reason}"))
        })
    }
    pub fn campaign_status(&self, user: &str, c: &str) -> Result<(String, u8)> {
        let user = email(user)?;
        if role(&self.db, &user)? == "operator" {
            campaign_scope(&self.db, &user, c)?
        }
        Ok(self
            .db
            .query_row("SELECT phase,ring FROM campaigns WHERE id=?", [c], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?)
    }
}
/// Length-prefixed fields bind both plans, ordering and dispatch policy to review.
fn leaf(db: &Connection, c: &str, host: &str, root: &str) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"rhel-control/approved-target/v1");
    let fields: [String; 6] = db.query_row(
        "SELECT plan, inventory, undo_changes, CAST(targets.ring AS TEXT), policy, host
         FROM targets JOIN campaigns ON campaign=id WHERE campaign=? AND host=?",
        params![c, host],
        |r| {
            Ok([
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ])
        },
    )?;
    for field in [root, c]
        .into_iter()
        .chain(fields.iter().map(String::as_str))
    {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field.as_bytes());
    }
    Ok(hex::encode(h.finalize()))
}
pub(super) fn save_leaves(db: &Connection, c: &str, root: &str) -> Result<()> {
    let mut stmt = db.prepare("SELECT host FROM targets WHERE campaign=? ORDER BY host")?;
    let hosts = stmt
        .query_map([c], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for host in hosts {
        db.execute(
            "UPDATE targets SET review_leaf=? WHERE campaign=? AND host=?",
            params![leaf(db, c, &host, root)?, c, host],
        )?;
    }
    Ok(())
}
fn check_leaf(db: &Connection, c: &str, host: &str) -> Result<()> {
    let (root, saved): (String, Option<String>) = db.query_row(
        "SELECT approved_hash,review_leaf FROM targets JOIN campaigns ON campaign=id
         WHERE campaign=? AND host=?",
        params![c, host],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if saved.as_deref() != Some(&leaf(db, c, host, &root)?) {
        return Err(Error::Conflict);
    }
    Ok(())
}
pub(super) fn review_hash(db: &Connection, c: &str) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"rhel-control/review/v1");
    let policy: String =
        db.query_row("SELECT policy FROM campaigns WHERE id=?", [c], |r| r.get(0))?;
    let mut field = |s: &str| {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    };
    field(&policy);
    let mut stmt = db.prepare(
        "SELECT plan,inventory,undo_changes,CAST(ring AS TEXT)
                FROM targets WHERE campaign=? ORDER BY host",
    )?;
    let mut rows = stmt.query([c])?;
    while let Some(r) = rows.next()? {
        for i in 0..4 {
            field(&r.get::<_, String>(i)?);
        }
    }
    Ok(hex::encode(h.finalize()))
}
fn signing_allowed(db: &Connection, user: &str, c: &str, now: i64) -> Result<()> {
    campaign_scope(db, user, c)?;
    let approved: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM campaigns c JOIN accounts a ON a.email=c.approver
                CROSS JOIN approval_policy p WHERE c.id=?1 AND c.phase='approved'
                AND c.created<=?2 AND c.expires>?2 AND a.role IN ('approver','super_admin')
                AND (c.approver!=c.author OR (p.required=0 AND json_extract(c.policy,'$.two_person')=0)))",
        params![c, now],
        |r| r.get(0),
    )?;
    if !approved {
        return Err(Error::Conflict);
    }
    let reviewed: String =
        db.query_row("SELECT approved_hash FROM campaigns WHERE id=?", [c], |r| {
            r.get(0)
        })?;
    if reviewed != review_hash(db, c)? {
        return Err(Error::Conflict);
    }
    let overlapping: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM targets a
                JOIN targets b ON b.host=a.host AND b.campaign!=a.campaign
                JOIN campaigns other ON other.id=b.campaign
                WHERE a.campaign=? AND ((other.phase IN ('active','paused','tripped') AND b.status NOT IN ('resolved','excluded'))
                OR b.status IN ('running','unknown')
                OR b.undo IN ('requested','ready','running','unknown','failed')))",
        [c],
        |r| r.get(0),
    )?;
    if overlapping {
        Err(Error::Conflict)
    } else {
        Ok(())
    }
}
#[derive(Debug, Clone, Copy)]
pub enum OperatorEvent {
    Pause,
    Resume,
    Abort,
    ApproveRing,
}
impl From<OperatorEvent> for Event {
    fn from(e: OperatorEvent) -> Self {
        match e {
            OperatorEvent::Pause => Self::Pause,
            OperatorEvent::Resume => Self::Resume,
            OperatorEvent::Abort => Self::Abort,
            OperatorEvent::ApproveRing => Self::ApproveRing,
        }
    }
}

/// Immutable review inputs and a cursor-ordered page of host IDs. Pass the last
/// returned host as `after` when loading the next page.
#[derive(Debug)]
pub struct Review {
    pub author: String,
    pub policy: Policy,
    pub expires_ms: i64,
    pub total: u32,
    pub hosts: Vec<String>,
}
impl SqliteStore {
    pub fn review(&self, user: &str, c: &str, after: &str, limit: u16) -> Result<Review> {
        let user = email(user)?;
        if role(&self.db, &user)? == "operator" {
            campaign_scope(&self.db, &user, c)?;
        }
        if !(1..=1000).contains(&limit) {
            return Err(Error::Invalid("page size"));
        }
        let (author, policy, expires_ms): (String, String, i64) = self.db.query_row(
            "SELECT author,policy,expires FROM campaigns WHERE id=?",
            [c],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let total =
            self.db
                .query_row("SELECT count(*) FROM targets WHERE campaign=?", [c], |r| {
                    r.get(0)
                })?;
        let mut stmt = self.db.prepare(
            "SELECT host FROM targets WHERE campaign=? AND host>? ORDER BY host LIMIT ?",
        )?;
        let hosts = stmt
            .query_map(params![c, after, limit], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Review {
            author,
            policy: serde_json::from_str(&policy)?,
            expires_ms,
            total,
            hosts,
        })
    }
    /// Poll this durable queue in the control worker, including after restart.
    /// Each entry still requires a signature over the approved undo transaction.
    pub fn pending_undos(&self, user: &str, c: &str, limit: u16) -> Result<Vec<String>> {
        campaign_scope(&self.db, &email(user)?, c)?;
        if !(1..=1000).contains(&limit) {
            return Err(Error::Invalid("page size"));
        }
        let mut stmt = self.db.prepare(
            "SELECT host FROM targets WHERE campaign=? AND undo='requested' ORDER BY host LIMIT ?",
        )?;
        let rows = stmt.query_map(params![c, limit], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
    /// Independently reconstruct campaign phase and ring from ordered committed
    /// transitions. Combine with verify_chain and an external anchor for audits.
    pub fn replay_status(&self, user: &str, c: &str) -> Result<(String, u8)> {
        let user = email(user)?;
        if role(&self.db, &user)? == "operator" {
            campaign_scope(&self.db, &user, c)?;
        }
        let mut stmt = self
            .db
            .prepare("SELECT event FROM audit WHERE target=? AND status='ok' ORDER BY seq")?;
        let mut phase = None;
        let mut ring = 0u8;
        for event in stmt.query_map([c], |r| r.get::<_, String>(0))? {
            match event?.as_str() {
                "create_plan" => phase = Some("draft"),
                "approve" => phase = Some("approved"),
                "signed" | "resume" => phase = Some("active"),
                "pause" => phase = Some("paused"),
                "abort" => phase = Some("aborted"),
                "breaker_rollback" => phase = Some("tripped"),
                "finish_partial" => phase = Some("partial"),
                "finish" => phase = Some("done"),
                "next_ring" => {
                    ring = ring
                        .checked_add(1)
                        .filter(|n| *n <= 3)
                        .ok_or(Error::Conflict)?
                }
                _ => {}
            }
        }
        Ok((phase.ok_or(Error::Conflict)?.into(), ring))
    }
}
