use super::campaigns::{campaign_scope, request_undo, state, transition};
use super::*;
use crate::rollout::{step, Command, Event};

/// Transport-independent agent boundary. The caller supplies the validated TLS
/// channel's bearer credential and server clock. There is no push operation.
pub trait Store {
    fn poll(&mut self, key: &str, now: i64) -> Result<Option<Job>>;
    /// Confirm durable receipt of an assignment before executing it.
    fn acknowledge(&mut self, key: &str, plan: &str, kind: Kind, now: i64) -> Result<()>;
    fn progress(&mut self, key: &str, plan: &str, percent: u8, now: i64) -> Result<()>;
    fn report(
        &mut self,
        key: &str,
        plan: &str,
        kind: Kind,
        result: &Outcome,
        now: i64,
    ) -> Result<()>;
}

struct Candidate {
    c: String,
    id: String,
    ring: u8,
    undo: bool,
    window: bool,
    group: String,
    bytes: Vec<u8>,
}

fn group_slot(tx: &Transaction<'_>, group: &str, limit: u32) -> Result<(u32, u32)> {
    Ok(tx.query_row(
        "SELECT
                count(*),min(coalesce(min(json_extract(c.policy,'$.max_per_group')),?2),?2)
                FROM targets t JOIN hosts h ON h.id=t.host
                JOIN campaigns c ON c.id=t.campaign WHERE h.grp=?1
                AND (t.status IN ('running','unknown')
                OR t.undo IN ('running','unknown'))",
        params![group, limit],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

fn tick(tx: &Transaction<'_>, c: &str, now: i64) -> Result<()> {
    let s = state(tx, c)?;
    tx.execute("UPDATE targets SET undo='requested',undo_envelope=NULL WHERE campaign=? AND undo='ready' AND undo_expires<=?",params![c,now])?;
    let cutoff = now.saturating_sub(s.policy.timeout_ms);
    let mut stmt = tx.prepare(
        "SELECT host FROM targets WHERE campaign=?1 AND status='running' AND started<=?2
                UNION SELECT host FROM targets WHERE campaign=?1 AND undo='running' AND undo_started<=?2
                ORDER BY host",
    )?;
    let hosts = stmt
        .query_map(params![c, cutoff], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for host in hosts {
        let n = tx.execute(
            "UPDATE targets SET status='unknown' WHERE campaign=?
                AND host=? AND status='running'",
            params![c, host],
        )?;
        tx.execute(
            "UPDATE targets SET undo='unknown' WHERE campaign=?
                AND host=? AND undo='running'",
            params![c, host],
        )?;
        audit::append(tx, now, "scheduler", "timeout", &host, c)?;
        if n == 1 {
            transition(tx, c, Event::Failure, "scheduler", now)?;
        }
    }
    // Begin and finish a bake on separate ticks, including zero-duration bakes.
    transition(tx, c, Event::Tick, "scheduler", now)?;
    Ok(())
}

impl Store for SqliteStore {
    fn poll(&mut self, key: &str, now: i64) -> Result<Option<Job>> {
        self.check_credential(key, false, now)?;
        let trust = self.trust.clone();
        self.write(now, "agent", "poll", "host", |tx| {
            let host = agent(tx, key)?;
            // Timeout observation and claiming the next job are serialized with reports.
            let campaign: Option<String> = tx
                .query_row(
                    "SELECT t.campaign FROM targets t JOIN campaigns c
                ON c.id=t.campaign WHERE t.host=? AND (c.phase IN
                ('active','paused','tripped') AND t.status NOT IN ('resolved','excluded') OR t.undo='ready')
                ORDER BY c.created LIMIT 1",
                    [&host],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(c) = campaign else { return Ok(None) };
            tick(tx, &c, now)?;
            let candidate = tx
                .query_row(
                    "SELECT c.id,t.plan_id,t.ring,t.undo='ready', (?1>=h.opens
                AND ?1<h.closes AND ?1>=g.opens AND ?1<g.closes),h.grp, CASE WHEN
                t.undo='ready' THEN t.undo_envelope ELSE t.envelope END
                FROM targets t JOIN campaigns c ON c.id=t.campaign
                JOIN hosts h ON h.id=t.host JOIN groups_ g
                ON g.id=h.grp WHERE t.host=?2 AND c.id=?3
                AND ((c.created<=?1 AND c.expires>?1 AND c.phase='active'
                AND t.status='waiting' AND c.ring=t.ring
                AND t.inventory=h.inventory AND t.envelope IS NOT NULL)
                OR (t.undo='ready' AND t.undo_created<=?1 AND t.undo_expires>?1 AND t.undo_envelope IS NOT NULL))",
                    params![now, host, c],
                    |r| {
                        Ok(Candidate {
                            c: r.get(0)?,
                            id: r.get(1)?,
                            ring: r.get(2)?,
                            undo: r.get(3)?,
                            window: r.get(4)?,
                            group: r.get(5)?,
                            bytes: r.get(6)?,
                        })
                    },
                )
                .optional()?;
            let Some(job) = candidate else {
                return Ok(None);
            };
            let mut s = state(tx, &job.c)?;
            let (active, limit) = group_slot(tx, &job.group, s.policy.max_per_group)?;
            s.policy.max_per_group = limit;
            let dispatch = if job.undo {
                job.window && active < limit
            } else {
                step(
                    s,
                    Event::Poll {
                        pending: true,
                        window_open: job.window,
                        target_ring: job.ring,
                        group_active: active,
                    },
                    now,
                )
                .contains(&Command::Dispatch)
            };
            if !dispatch {
                return Ok(None);
            }
            let (plan, changes, created, expires): (String, String, Option<i64>, Option<i64>) =
                tx.query_row(
                    "SELECT plan,undo_changes,undo_created,undo_expires FROM targets
                     WHERE campaign=? AND host=?",
                    params![c, host],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
            let mut expected: PatchPlan = serde_json::from_str(&plan)?;
            if job.undo {
                let validity = Validity {
                    created_at: (created.ok_or(Error::Conflict)? / 1000) as u64,
                    expires_at: (expires.ok_or(Error::Conflict)? / 1000) as u64,
                };
                expected = expected.into_undo(&changes, validity)?;
            }
            verify_envelope(trust.as_ref(), &job.bytes, &expected, (now / 1000) as u64)?;
            let (kind, id, event) = if job.undo {
                changed(tx.execute(
                    "UPDATE targets SET undo='running',undo_started=?
                WHERE campaign=? AND host=? AND undo='ready'",
                    params![now, job.c, host],
                )?)?;
                (Kind::Undo, format!("{}-undo", job.id), "dispatch_undo")
            } else {
                changed(tx.execute(
                    "UPDATE targets SET status='running',started=?
                WHERE campaign=? AND host=? AND status='waiting'",
                    params![now, job.c, host],
                )?)?;
                (Kind::Apply, job.id, "dispatch")
            };
            audit::append(tx, now, &format!("agent:{host}"), event, &id, &job.c)?;
            Ok(Some(Job {
                campaign: job.c,
                plan_id: id,
                kind,
                envelope: job.bytes,
            }))
        })
    }
    fn acknowledge(&mut self, key: &str, plan: &str, kind: Kind, now: i64) -> Result<()> {
        if !id(plan) {
            return Err(Error::Invalid("plan ID"));
        }
        let (id, column, state) = match kind {
            Kind::Apply => (plan, "received", "status"),
            Kind::Undo => (
                plan.strip_suffix("-undo")
                    .ok_or(Error::Invalid("undo ID"))?,
                "undo_received",
                "undo",
            ),
        };
        self.check_credential(key, false, now)?;
        self.write(now, "agent", "receipt", plan, |tx| {
            let host = agent(tx, key)?;
            let sql = format!("SELECT {column},{state} FROM targets WHERE plan_id=? AND host=?");
            let (received, status): (Option<i64>, String) = tx
                .query_row(&sql, params![id, host], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?
                .ok_or(Error::Conflict)?;
            if received.is_some() {
                return Ok(());
            }
            if status != "running" {
                return Err(Error::Conflict);
            }
            tx.execute(
                &format!("UPDATE targets SET {column}=? WHERE plan_id=? AND host=?"),
                params![now, id, host],
            )?;
            audit::append(
                tx,
                now,
                &format!("agent:{host}"),
                "receipt",
                plan,
                "durably received",
            )
        })
    }
    fn progress(&mut self, key: &str, plan: &str, percent: u8, now: i64) -> Result<()> {
        if !id(plan) {
            return Err(Error::Invalid("plan ID"));
        }
        if percent > 100 {
            return Err(Error::Invalid("progress"));
        }
        self.check_credential(key, false, now)?;
        self.write(now, "agent", "progress", plan, |tx| {
            let host = agent(tx, key)?;
            let previous: Option<u8> = tx
                .query_row(
                    "SELECT progress FROM targets WHERE plan_id=? AND host=? AND status='running'",
                    params![plan, host],
                    |r| r.get(0),
                )
                .optional()?;
            if previous == Some(percent) {
                return Ok(());
            }
            changed(tx.execute(
                "UPDATE targets SET progress=?1 WHERE plan_id=?2
                AND host=?3 AND status='running' AND progress<?1",
                params![percent, plan, host],
            )?)?;
            audit::append(
                tx,
                now,
                &format!("agent:{host}"),
                "progress",
                plan,
                &percent.to_string(),
            )
        })
    }
    fn report(
        &mut self,
        key: &str,
        plan: &str,
        kind: Kind,
        result: &Outcome,
        now: i64,
    ) -> Result<()> {
        if result
            .dnf_history_id
            .is_some_and(|n| n == 0 || n > i64::MAX as u64)
        {
            return Err(Error::Invalid("transaction ID"));
        }
        if !id(plan) {
            return Err(Error::Invalid("plan ID"));
        }
        let original = match kind {
            Kind::Apply => plan,
            Kind::Undo => plan
                .strip_suffix("-undo")
                .ok_or(Error::Invalid("undo ID"))?,
        };
        self.check_credential(key, false, now)?;
        let actor = format!("agent:{}", agent(&self.db, key)?);
        self.write(now, &actor, "report", plan, |tx| {
            let host = agent(tx, key)?;
            let actor = format!("agent:{host}");
            let (c, status, prev): (String, String, Option<String>) = tx
                .query_row(
                    "SELECT campaign,CASE WHEN ?3 THEN undo ELSE status END,CASE WHEN ?3 THEN
                undo_result ELSE result END FROM targets
                WHERE host=?1 AND plan_id=?2",
                    params![host, original, kind == Kind::Undo],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?
                .ok_or(Error::Forbidden)?;
            let dry_run: bool = tx.query_row(
                "SELECT json_extract(plan,'$.action.dry_run')
                FROM targets WHERE plan_id=?",
                [original],
                |r| r.get(0),
            )?;
            if (dry_run && result.dnf_history_id.is_some())
                || (!dry_run && result.success() && result.dnf_history_id.is_none())
            {
                return Err(Error::Invalid("transaction evidence"));
            }
            let data = serde_json::to_string(result)?;
            if let Some(old) = prev {
                return if data == old {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                };
            }
            if !matches!(status.as_str(), "running" | "unknown") {
                return Err(Error::Conflict);
            }
            tx.execute(
                "UPDATE hosts SET seen=max(coalesce(seen,0),?) WHERE id=?",
                params![now, host],
            )?;
            // A late report can arrive before the timer worker wakes up.
            if status == "running" {
                tick(tx, &c, now)?;
            }
            let status = if result.success() { "ok" } else { "failed" };
            match kind {
                Kind::Undo => {
                    tx.execute(
                        "UPDATE targets SET undo=?,undo_result=? WHERE plan_id=?",
                        params![status, data, original],
                    )?;
                }
                Kind::Apply => {
                    tx.execute(
                        "UPDATE targets SET status=?,result=?,progress=100 WHERE plan_id=?",
                        params![status, data, original],
                    )?;
                    if !result.success() {
                        transition(tx, &c, Event::Failure, &actor, now)?;
                    }
                    request_undo(tx, &c)?;
                }
            }
            audit::append(
                tx,
                now,
                &actor,
                if kind == Kind::Apply {
                    "apply_result"
                } else {
                    "undo_result"
                },
                plan,
                &data,
            )
        })
    }
}
impl SqliteStore {
    /// Run periodically even when no agent polls, so silent hosts become unknown.
    pub fn tick(&mut self, user: &str, c: &str, now: i64) -> Result<()> {
        let user = email(user)?;
        self.write(now, &user, "tick", c, |tx| {
            campaign_scope(tx, &user, c)?;
            tick(tx, c, now)
        })
    }
    pub fn host_state(&self, user: &str, c: &str, host: &str) -> Result<HostState> {
        let user = email(user)?;
        if role(&self.db, &user)? == "operator" {
            host_scope(&self.db, &user, host)?;
        }
        let (mut state, result, undo_result) = self.db.query_row(
            "SELECT CASE WHEN undo='ok' THEN 'rolled_back' ELSE status END,
                progress,result,undo,undo_result,received,undo_received
             FROM targets WHERE campaign=? AND host=?",
            params![c, host],
            |row| {
                Ok((
                    HostState {
                        status: row.get(0)?,
                        progress: row.get(1)?,
                        result: None,
                        undo: row.get(3)?,
                        undo_result: None,
                        received: row.get(5)?,
                        undo_received: row.get(6)?,
                    },
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            },
        )?;
        state.result = result.map(|s| serde_json::from_str(&s)).transpose()?;
        state.undo_result = undo_result.map(|s| serde_json::from_str(&s)).transpose()?;
        Ok(state)
    }
    /// Approved compensating transaction and inventory that informed a host's plan.
    pub fn review_undo(
        &self,
        user: &str,
        c: &str,
        host: &str,
    ) -> Result<(String, std::collections::BTreeSet<PkgTransition>)> {
        let user = email(user)?;
        if role(&self.db, &user)? == "operator" {
            campaign_scope(&self.db, &user, c)?;
        }
        let (digest, changes): (String, String) = self.db.query_row(
            "SELECT inventory,undo_changes FROM targets WHERE campaign=? AND host=?",
            params![c, host],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((digest, serde_json::from_str(&changes)?))
    }
    /// Review the exact target bytes before approving an immutable draft.
    pub fn review_plan(&self, user: &str, c: &str, host: &str) -> Result<PatchPlan> {
        let user = email(user)?;
        if role(&self.db, &user)? == "operator" {
            campaign_scope(&self.db, &user, c)?;
        }
        let plan: String = self.db.query_row(
            "SELECT plan FROM targets WHERE campaign=? AND host=?",
            params![c, host],
            |r| r.get(0),
        )?;
        Ok(serde_json::from_str(&plan)?)
    }
}

impl SqliteStore {
    /// Re-deliver only an authenticated outstanding assignment still permitted by the
    /// campaign, host inventory, maintenance windows, deadline and current trust policy.
    pub fn resume_job(&self, key: &str, now: i64) -> Result<Option<Job>> {
        let host = agent(&self.db, key)?;
        let job = self.db.query_row(
            "SELECT c.id,t.plan,t.undo_changes,t.undo_created,t.undo_expires,t.undo='running',
                CASE WHEN t.undo='running' THEN t.undo_envelope ELSE t.envelope END
             FROM targets t JOIN campaigns c ON c.id=t.campaign JOIN hosts h ON h.id=t.host
             JOIN groups_ g ON g.id=h.grp WHERE t.host=?1 AND h.opens<=?2 AND h.closes>?2
             AND g.opens<=?2 AND g.closes>?2 AND ((t.undo='running' AND t.undo_created<=?2 AND t.undo_expires>?2 AND t.undo_started>?2-json_extract(c.policy,'$.timeout_ms'))
             OR (t.status='running' AND c.phase='active' AND c.created<=?2 AND c.expires>?2 AND h.inventory=t.inventory AND t.started>?2-json_extract(c.policy,'$.timeout_ms')))
             ORDER BY c.created LIMIT 1",
            params![host,now], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,
            r.get::<_,Option<i64>>(3)?,r.get::<_,Option<i64>>(4)?,r.get::<_,bool>(5)?,r.get::<_,Vec<u8>>(6)?))
        ).optional()?;
        let Some((campaign, plan, changes, start, end, undo, envelope)) = job else {
            return Ok(None);
        };
        let mut plan: PatchPlan = serde_json::from_str(&plan)?;
        if undo {
            plan = plan.into_undo(
                &changes,
                Validity {
                    created_at: u64::try_from(start.ok_or(Error::Conflict)? / 1000)
                        .map_err(|_| Error::Conflict)?,
                    expires_at: u64::try_from(end.ok_or(Error::Conflict)? / 1000)
                        .map_err(|_| Error::Conflict)?,
                },
            )?;
        }
        verify_envelope(
            self.trust.as_ref(),
            &envelope,
            &plan,
            u64::try_from(now / 1000).map_err(|_| Error::Conflict)?,
        )?;
        Ok(Some(Job {
            campaign,
            plan_id: plan.plan_id,
            kind: if undo { Kind::Undo } else { Kind::Apply },
            envelope,
        }))
    }
}

impl SqliteStore {
    /// Bind a retryable receipt to its exact saved envelope, including after the report is stored.
    pub fn assignment_matches(
        &self,
        key: &str,
        plan_id: &str,
        kind: Kind,
        digest: &[u8; 32],
    ) -> Result<()> {
        let host = agent(&self.db, key)?;
        let (id, column) = match kind {
            Kind::Apply => (plan_id, "envelope"),
            Kind::Undo => (
                plan_id.strip_suffix("-undo").ok_or(Error::Conflict)?,
                "undo_envelope",
            ),
        };
        let sql = format!("SELECT {column} FROM targets WHERE host=? AND plan_id=?");
        let envelope = self
            .db
            .query_row(&sql, params![host, id], |r| r.get::<_, Option<Vec<u8>>>(0))
            .optional()?
            .flatten()
            .ok_or(Error::Conflict)?;
        if hash(&envelope).as_slice() != digest {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
