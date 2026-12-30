//! What operators took back, and which device has it (`docs/spec/multi-tenancy.md`, `MT-176` to `MT-178`;
//! `docs/spec/protocol.md`, `PR-208`).
//!
//! An operator signed each withdrawal. The server carries it to the devices, and stops by itself what it can.

use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{RULE_LIFE_MS, TakenBack, Withdrawal, rule_signed_ms};
use sqlx::types::Uuid;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::jobs::CancelJobOutcome;
use crate::scope::TenantTx;
use crate::withdrawal::OwedCancel;

/// The withdrawals that one tenant may have stored (`MT-177`, item 1).
pub const SIGNATURE_WITHDRAWALS_PER_TENANT: u64 = 10_000;
/// The devices that are named for one withdrawal (`MT-177`, item 5).
const PENDING_SHOWN: i64 = 20;

/// A withdrawal, to be stored. The caller has verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSignatureWithdrawal {
    /// The row, if this was not taken back before.
    pub row_id: Id,
    /// What it says.
    pub withdrawal: Withdrawal,
    /// The key that signed it.
    pub key_id: String,
    /// The envelope, as text.
    pub statement: String,
}

/// Until when it is of use to take this back (`MT-176`, item 1).
#[must_use]
pub const fn withdrawal_ends_ms(withdrawn: &TakenBack) -> u64 {
    match withdrawn {
        TakenBack::Once(once) => once.expires_ms,
        TakenBack::Rule(rule) => rule.signed_ms.saturating_add(RULE_LIFE_MS),
    }
}

/// One that waits for a device (`PR-208`, item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingWithdrawal {
    /// Its row.
    pub id: Id,
    /// The envelope, as text.
    pub statement: String,
}

/// What a device said about one (`PR-208`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithdrawalAnswer<'a> {
    /// It is in the device's ledger.
    Accepted,
    /// It is not, for this reason and this detail.
    Refused(&'a str, Option<&'a str>),
}

/// A device that does not have a withdrawal yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDevice {
    /// The device.
    pub device: Id,
    /// Its name.
    pub hostname: String,
    /// What it said last, if it said anything.
    pub reason: Option<String>,
}

/// What was taken back, as it is listed (`MT-177`, item 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedWithdrawal {
    /// Its row.
    pub id: Id,
    /// The device and the job, or `None` for a rule.
    pub run: Option<(Id, Id)>,
    /// The rule, or `None` for a run.
    pub rule: Option<Id>,
    /// The device's name, or that of the rule, where it is known here.
    pub name: Option<String>,
    /// When it was signed what is taken back.
    pub withdrawn_signed_ms: u64,
    /// Until when the withdrawal is of use.
    pub ends_ms: u64,
    /// The key that signed the withdrawal, and when.
    pub key_id: String,
    /// When it was signed.
    pub signed_ms: u64,
    /// When it was stored.
    pub stored_ms: u64,
    /// The devices reporting an anchor for this tenant that accepted this withdrawal at their current mark.
    pub accepted: u32,
    /// The devices reporting an unreadable record or an anchor for this tenant without acceptance at their current mark.
    pub pending: u32,
    /// The devices that explicitly reported `none` (not in signed-script mode).
    pub outside: u32,
    /// The devices with no stored `trust.report` (`SI-38`).
    pub unknown: u32,
    /// The devices reporting an anchor for another tenant.
    pub other_tenant: u32,
    /// Some of those that do not have it.
    pub pending_devices: Vec<PendingDevice>,
}

/// A statement that is still stored here (`MT-177`, item 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredStatement {
    /// The envelope, as text.
    pub statement: String,
    /// The name of its script or its rule.
    pub called: String,
}

/// A job that was cancelled because its statement was taken back (`MT-178`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelledStatement {
    /// What the device has to be told, whether or not it is.
    pub cancel: OwedCancel,
    /// Whether it has to be.
    pub owed: bool,
    /// Whether the job has ended with it.
    pub ended: bool,
}

impl TenantTx {
    /// How many withdrawals this tenant has.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn count_signature_withdrawals(&mut self) -> Result<u64, Error> {
        let count = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM app.signature_withdrawals WHERE tenant_id = $1"#,
            self.tenant
        )
        .fetch_one(&mut *self.tx)
        .await?;
        convert::unsigned(count)
    }

    /// Which of these devices are here, not revoked and with their agent, once their rows are locked in ascending order.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn lock_devices_for_withdrawals(&mut self, devices: &[Id]) -> Result<Vec<Id>, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let mut ids: Vec<Uuid> = devices.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        ids.sort_unstable();
        ids.dedup();
        for id in &ids {
            self.held.take(Place::Device, *id, Hold::Exclusive)?;
        }
        let found = sqlx::query!(
            r#"SELECT id, (revoked_at IS NULL AND agent_removed_at IS NULL) AS "there!" FROM app.devices
               WHERE tenant_id = $1 AND id = ANY($2)
               ORDER BY id ASC
               FOR NO KEY UPDATE"#,
            self.tenant,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(found.into_iter().filter(|row| row.there).map(|row| convert::id(row.id)).collect())
    }

    /// The jobs here that this takes back, with their devices (`MT-178`, items 1 and 2): each job that a withdrawal names,
    /// whatever it is of and also when it has ended, and those of a rule that still have a statement. The tenant's row is
    /// held exclusively, so no other is made meanwhile.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn jobs_taken_back(&mut self, withdrawn: &[Withdrawal]) -> Result<Vec<(Id, Id)>, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let (mut jobs, mut devices, mut rules) = (Vec::new(), Vec::new(), Vec::new());
        for one in withdrawn {
            match (&one.withdrawn, &one.device_id) {
                (TakenBack::Once(once), Some(device)) => {
                    jobs.push(convert::uuid(&once.statement_id)?);
                    devices.push(convert::uuid(device)?);
                }
                (TakenBack::Rule(rule), _) => rules.push((convert::uuid(&rule.rule_id)?, rule.signed_ms)),
                (TakenBack::Once(_), None) => {}
            }
        }
        let rule_ids: Vec<Uuid> = rules.iter().map(|(rule, _)| *rule).collect();
        let found = sqlx::query!(
            r#"SELECT j.id, j.device_id, j.rule_id, j.statement,
                      ((j.id, j.device_id) IN (SELECT * FROM unnest($2::uuid[], $3::uuid[]))) AS "named!"
               FROM app.jobs AS j
               WHERE j.tenant_id = $1
                 AND (j.id = ANY($2) OR (j.rule_id = ANY($4) AND j.statement IS NOT NULL))"#,
            self.tenant,
            &jobs,
            &devices,
            &rule_ids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut taken_back = Vec::new();
        for row in found {
            // A job of a later signature of the same rule goes on.
            let signed_ms = row.statement.as_deref().and_then(rule_signed_ms);
            let until_ms = rules.iter().filter(|(rule, _)| row.rule_id == Some(*rule)).map(|(_, until_ms)| *until_ms);
            if row.named || until_ms.max().is_some_and(|until_ms| Some(until_ms) >= signed_ms) {
                taken_back.push((convert::id(row.id), convert::id(row.device_id)));
            }
        }
        Ok(taken_back)
    }

    /// Cancels these jobs as an operator's cancel does (`MT-178`; `PR-156`). The caller holds their devices' rows.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn cancel_taken_back(
        &mut self,
        jobs: &[(Id, Id)],
        by_operator: &Id,
        now_ms: u64,
    ) -> Result<Vec<CancelledStatement>, Error> {
        let mut rows: Vec<(Uuid, Uuid)> = Vec::with_capacity(jobs.len());
        for (job, device) in jobs {
            rows.push((convert::uuid(job)?, convert::uuid(device)?));
        }
        rows.sort_unstable();
        let mut cancelled = Vec::new();
        for (job, device) in rows {
            self.held.require_exclusive(Place::Device, device)?;
            let (owed, ended) = match self.cancel_job_of(device, job, by_operator, now_ms).await? {
                CancelJobOutcome::CancelledBeforeGrant { cancel_owed, .. } => (cancel_owed, true),
                CancelJobOutcome::CancelRequestedAfterGrant { .. } => (true, false),
                CancelJobOutcome::NotFound
                | CancelJobOutcome::AlreadyFinal { .. }
                | CancelJobOutcome::AlreadyRequested { .. } => continue,
            };
            let left = sqlx::query!(
                r#"SELECT (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!", output_kept_bytes
                   FROM app.jobs WHERE tenant_id = $1 AND id = $2"#,
                self.tenant,
                job,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            cancelled.push(CancelledStatement {
                cancel: OwedCancel {
                    device: convert::id(device),
                    job: convert::id(job),
                    expires_ms: convert::unsigned(left.expires_ms)?,
                    received: convert::unsigned(left.output_kept_bytes)?,
                },
                owed,
                ended,
            });
        }
        Ok(cancelled)
    }

    /// Whether any of these statements for one run was taken back (`MT-178`, item 3).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn any_taken_back(&mut self, statements: &[Id]) -> Result<bool, Error> {
        let ids = statements.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM app.signature_withdrawals WHERE tenant_id = $1 AND statement_id = ANY($2)
               ) AS "found!""#,
            self.tenant,
            &ids,
        )
        .fetch_one(&mut *self.tx)
        .await?)
    }

    /// Stores withdrawals, each in the place of an earlier one of the same thing (`MT-176`, item 3), and says for each
    /// whether anything changed: not when the stored one takes back more, or is this very one. The caller holds the tenant's
    /// row exclusively, calls this once in its transaction, and writes the audit entries.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Check`] for a value the table refuses, or a database error.
    pub async fn store_signature_withdrawals(
        &mut self,
        all: &[NewSignatureWithdrawal],
        operator: &Id,
        now_ms: u64,
    ) -> Result<Vec<bool>, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take_batch(Place::SignatureWithdrawal, Hold::Exclusive)?;
        self.held.take_batch(Place::SignatureWithdrawalDevice, Hold::Exclusive)?;
        let mut stored = Vec::with_capacity(all.len());
        for new in all {
            stored.push(self.store_signature_withdrawal(new, operator, now_ms).await?);
        }
        Ok(stored)
    }

    async fn store_signature_withdrawal(
        &mut self,
        new: &NewSignatureWithdrawal,
        operator: &Id,
        now_ms: u64,
    ) -> Result<bool, Error> {
        let device = new.withdrawal.device_id.as_ref().map(convert::uuid).transpose()?;
        let (statement_id, rule_id, withdrawn_ms) = match &new.withdrawal.withdrawn {
            TakenBack::Once(once) => (Some(convert::uuid(&once.statement_id)?), None, once.signed_ms),
            TakenBack::Rule(rule) => (None, Some(convert::uuid(&rule.rule_id)?), rule.signed_ms),
        };
        if device.is_some() == rule_id.is_some() {
            return Err(Error::new(ErrorKind::Invalid, "a rule is taken back on every device, and a run on one"));
        }
        let ends_ms = withdrawal_ends_ms(&new.withdrawal.withdrawn);
        let before = sqlx::query!(
            r#"SELECT id, statement, round(extract(epoch FROM ends_at) * 1000)::bigint AS "ends_ms!"
               FROM app.signature_withdrawals
               WHERE tenant_id = $1 AND (rule_id = $2 OR (device_id = $3 AND statement_id = $4))
               FOR NO KEY UPDATE"#,
            self.tenant,
            rule_id,
            device,
            statement_id,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let row_id = convert::uuid(&new.row_id)?;
        if let Some(before) = before {
            // The end of a rule's follows from when it was signed, so this judges both kinds.
            let before_ms = convert::unsigned(before.ends_ms)?;
            if before_ms > ends_ms || before.statement == new.statement {
                return Ok(false);
            }
            // Under a new identifier: an answer to the old one that is still on its way does not count for it, and no
            // connection leaves it alone. What was accepted stays so when the same is taken back once more, and a later
            // time is another matter.
            sqlx::query!(
                "DELETE FROM app.signature_withdrawal_devices
                 WHERE tenant_id = $1 AND withdrawal_id = $2 AND (mark_ms IS NULL OR NOT $3)",
                self.tenant,
                before.id,
                before_ms == ends_ms,
            )
            .execute(&mut *self.tx)
            .await?;
            // In one statement with the answers that are left: no foreign key cascades (`MT-16`), and it is checked at
            // the end.
            sqlx::query!(
                "WITH answers AS (
                     UPDATE app.signature_withdrawal_devices SET withdrawal_id = $3
                     WHERE tenant_id = $1 AND withdrawal_id = $2
                 )
                 UPDATE app.signature_withdrawals SET id = $3 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                before.id,
                row_id,
            )
            .execute(&mut *self.tx)
            .await?;
        }
        sqlx::query!(
            r#"INSERT INTO app.signature_withdrawals
                   (id, tenant_id, device_id, statement_id, rule_id, withdrawn_signed_at, ends_at, statement, key_id,
                    signed_at, stored_at, stored_by)
               VALUES ($1, $2, $3, $4, $5, 'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $7::bigint * interval '1 millisecond', $8, $9,
                       'epoch'::timestamptz + $10::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $11::bigint * interval '1 millisecond', $12)
               ON CONFLICT (id) DO UPDATE
               SET withdrawn_signed_at = EXCLUDED.withdrawn_signed_at, ends_at = EXCLUDED.ends_at,
                   statement = EXCLUDED.statement, key_id = EXCLUDED.key_id, signed_at = EXCLUDED.signed_at,
                   stored_at = EXCLUDED.stored_at, stored_by = EXCLUDED.stored_by"#,
            row_id,
            self.tenant,
            device,
            statement_id,
            rule_id,
            convert::ms(withdrawn_ms)?,
            convert::ms(ends_ms)?,
            new.statement,
            new.key_id,
            convert::ms(new.withdrawal.signed_ms)?,
            convert::ms(now_ms)?,
            convert::uuid(operator)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(true)
    }

    /// The first withdrawal that this device should be sent now, but for those in `left_alone` (`PR-208`, item 2).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn withdrawal_to_send(
        &mut self,
        device_id: &Id,
        left_alone: &[Id],
        now_ms: u64,
    ) -> Result<Option<WaitingWithdrawal>, Error> {
        let left_alone = left_alone.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        let row = sqlx::query!(
            r#"SELECT w.id, w.statement
               FROM app.signature_withdrawals AS w
               JOIN app.device_trust AS t ON t.tenant_id = w.tenant_id AND t.device_id = $2 AND t.state = 'anchor'
                                         AND t.anchor_tenant_id = w.tenant_id
               JOIN app.tenant_settings AS s ON s.tenant_id = w.tenant_id AND s.id = w.tenant_id
               LEFT JOIN app.signature_withdrawal_devices AS a ON a.tenant_id = w.tenant_id AND a.withdrawal_id = w.id
                                                              AND a.device_id = $2
               WHERE w.tenant_id = $1 AND (w.device_id = $2 OR w.device_id IS NULL)
                 AND w.ends_at > 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
                 AND NOT (w.id = ANY($3))
                 AND s.signing_key_list IS NOT NULL
                 AND (s.signing_key_ids IS NULL OR w.key_id = ANY(s.signing_key_ids))
                 -- Another mark than when it accepted: it may have forgotten.
                 AND a.mark_ms IS DISTINCT FROM t.mark_ms
               ORDER BY w.stored_at, w.id
               LIMIT 1"#,
            self.tenant,
            convert::uuid(device_id)?,
            &left_alone,
            convert::ms(now_ms)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(row.map(|row| WaitingWithdrawal { id: convert::id(row.id), statement: row.statement }))
    }

    /// Writes what a device said about a withdrawal, if that is still there (`PR-208`, items 3 and 4). The caller holds
    /// the device's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn note_withdrawal_answer(
        &mut self,
        row_id: &Id,
        device_id: &Id,
        withdrawal: &Id,
        answer: WithdrawalAnswer<'_>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let (device, withdrawal) = (convert::uuid(device_id)?, convert::uuid(withdrawal)?);
        self.held.require_exclusive(Place::Device, device)?;
        // Acquire Place::SignatureWithdrawal (`FOR KEY SHARE`) before inserting/updating child rows so a
        // concurrent `x_drop_signature_withdrawals` sweep either waits/skips or commits first and EvalPlanQual
        // returns 0 rows cleanly instead of failing with SQLSTATE 23503 (`MT-95`, `PR-208`).
        self.held.take(Place::SignatureWithdrawal, withdrawal, Hold::Shared)?;
        let present = sqlx::query_scalar!(
            "SELECT id FROM app.signature_withdrawals WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE",
            self.tenant,
            withdrawal,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if present.is_none() {
            return Ok(());
        }
        self.held.take(Place::SignatureWithdrawalDevice, withdrawal, Hold::Exclusive)?;
        let (accepted, reason, detail) = match answer {
            WithdrawalAnswer::Accepted => (true, None, None),
            WithdrawalAnswer::Refused(reason, detail) => (false, Some(reason), detail),
        };
        sqlx::query!(
            r#"INSERT INTO app.signature_withdrawal_devices
                   (id, tenant_id, withdrawal_id, device_id, answered_at, mark_ms, reason, detail)
               SELECT $1, w.tenant_id, w.id, $4, 'epoch'::timestamptz + $5::bigint * interval '1 millisecond',
                      CASE WHEN $6::boolean THEN t.mark_ms END, $7, $8
               FROM app.signature_withdrawals AS w
               LEFT JOIN app.device_trust AS t ON t.tenant_id = w.tenant_id AND t.device_id = $4
               WHERE w.tenant_id = $2 AND w.id = $3
                 AND (NOT $6::boolean OR (t.state = 'anchor' AND t.anchor_tenant_id = w.tenant_id))
               ON CONFLICT (tenant_id, withdrawal_id, device_id) DO UPDATE
               SET answered_at = EXCLUDED.answered_at, mark_ms = EXCLUDED.mark_ms, reason = EXCLUDED.reason,
                   detail = EXCLUDED.detail"#,
            convert::uuid(row_id)?,
            self.tenant,
            withdrawal,
            device,
            convert::ms(now_ms)?,
            accepted,
            reason,
            detail,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// A page of what was taken back, the last stored first, after the one named, and whether there are more
    /// (`MT-177`, item 5). `None` when that one is gone.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn signature_withdrawals(
        &mut self,
        after: Option<&Id>,
        limit: u32,
    ) -> Result<Option<(Vec<ListedWithdrawal>, bool)>, Error> {
        let after = after.map(convert::uuid).transpose()?;
        if let Some(after) = after {
            let there = sqlx::query_scalar!(
                "SELECT id FROM app.signature_withdrawals WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                after
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            if there.is_none() {
                return Ok(None);
            }
        }
        let mut rows = sqlx::query!(
            r#"WITH page AS MATERIALIZED (
                   SELECT w.*
                   FROM app.signature_withdrawals AS w
                   WHERE w.tenant_id = $1
                     AND ($2::uuid IS NULL OR (w.stored_at, w.id) < (
                         SELECT b.stored_at, b.id FROM app.signature_withdrawals AS b WHERE b.tenant_id = $1 AND b.id = $2
                     ))
                   ORDER BY w.stored_at DESC, w.id DESC
                   LIMIT $3
               )
               SELECT p.id, p.device_id, p.statement_id, p.rule_id, p.key_id, d.hostname, r.name AS "rule_name?",
                      round(extract(epoch FROM p.withdrawn_signed_at) * 1000)::bigint AS "withdrawn_ms!",
                      round(extract(epoch FROM p.ends_at) * 1000)::bigint AS "ends_ms!",
                      round(extract(epoch FROM p.signed_at) * 1000)::bigint AS "signed_ms!",
                      round(extract(epoch FROM p.stored_at) * 1000)::bigint AS "stored_ms!",
                      c.accepted AS "accepted!", c.pending AS "pending!", c.outside AS "outside!",
                      c.unknown AS "unknown!", c.other_tenant AS "other_tenant!"
               FROM page AS p
               LEFT JOIN app.devices AS d ON d.tenant_id = p.tenant_id AND d.id = p.device_id
               LEFT JOIN app.rules AS r ON r.tenant_id = p.tenant_id AND r.id = p.rule_id
               CROSS JOIN LATERAL (
                   SELECT count(*) FILTER (
                              WHERE t.state = 'anchor' AND t.anchor_tenant_id = v.tenant_id AND a.mark_ms = t.mark_ms
                          ) AS accepted,
                          count(*) FILTER (
                              WHERE t.state = 'unreadable'
                                 OR (t.state = 'anchor' AND t.anchor_tenant_id = v.tenant_id
                                     AND (a.mark_ms IS NULL OR a.mark_ms <> t.mark_ms))
                          ) AS pending,
                          count(*) FILTER (WHERE t.state = 'none') AS outside,
                          count(*) FILTER (WHERE t.state IS NULL) AS unknown,
                          count(*) FILTER (
                              WHERE t.state = 'anchor' AND t.anchor_tenant_id <> v.tenant_id
                          ) AS other_tenant
                   FROM app.devices AS v
                   LEFT JOIN app.device_trust AS t ON t.tenant_id = v.tenant_id AND t.device_id = v.id
                   LEFT JOIN app.signature_withdrawal_devices AS a
                       ON a.tenant_id = v.tenant_id AND a.withdrawal_id = p.id AND a.device_id = v.id
                   WHERE v.tenant_id = $1 AND v.revoked_at IS NULL AND v.agent_removed_at IS NULL
                     AND (p.device_id IS NULL OR v.id = p.device_id)
               ) AS c
               ORDER BY p.stored_at DESC, p.id DESC"#,
            self.tenant,
            after,
            i64::from(limit) + 1,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let more = rows.len() > usize::try_from(limit).unwrap_or(usize::MAX);
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        let mut listed = Vec::with_capacity(rows.len());
        for row in rows {
            let count = |value: i64| u32::try_from(value).unwrap_or(u32::MAX);
            let mut one = ListedWithdrawal {
                id: convert::id(row.id),
                run: row.device_id.zip(row.statement_id).map(|(device, job)| (convert::id(device), convert::id(job))),
                rule: row.rule_id.map(convert::id),
                name: row.hostname.or(row.rule_name),
                withdrawn_signed_ms: convert::unsigned(row.withdrawn_ms)?,
                ends_ms: convert::unsigned(row.ends_ms)?,
                key_id: row.key_id,
                signed_ms: convert::unsigned(row.signed_ms)?,
                stored_ms: convert::unsigned(row.stored_ms)?,
                accepted: count(row.accepted),
                pending: count(row.pending),
                outside: count(row.outside),
                unknown: count(row.unknown),
                other_tenant: count(row.other_tenant),
                pending_devices: Vec::new(),
            };
            if one.pending > 0 {
                let pending = sqlx::query!(
                    r#"SELECT v.id, coalesce(v.hostname, '') AS "hostname!",
                              CASE WHEN t.state = 'unreadable' THEN 'no_record' ELSE a.reason END AS "reason?"
                       FROM app.devices AS v
                       JOIN app.device_trust AS t ON t.tenant_id = v.tenant_id AND t.device_id = v.id
                       LEFT JOIN app.signature_withdrawal_devices AS a
                           ON a.tenant_id = v.tenant_id AND a.withdrawal_id = $2 AND a.device_id = v.id
                       WHERE v.tenant_id = $1 AND v.revoked_at IS NULL AND v.agent_removed_at IS NULL
                         AND ($3::uuid IS NULL OR v.id = $3)
                         AND (t.state = 'unreadable'
                              OR (t.state = 'anchor' AND t.anchor_tenant_id = $1
                                  AND (a.mark_ms IS NULL OR a.mark_ms <> t.mark_ms)))
                       ORDER BY lower(v.hostname), v.hostname, v.id
                       LIMIT $4"#,
                    self.tenant,
                    row.id,
                    row.device_id,
                    PENDING_SHOWN,
                )
                .fetch_all(&mut *self.tx)
                .await?;
                one.pending_devices = pending
                    .into_iter()
                    .map(|row| PendingDevice {
                        device: convert::id(row.id),
                        hostname: row.hostname,
                        reason: row.reason,
                    })
                    .collect();
            }
            listed.push(one);
        }
        Ok(Some((listed, more)))
    }

    /// The statements that are stored here, the newest first, at most `limit`, and how many there are (`MT-177`, item 4;
    /// `MT-284` item 2): one for each rule that is signed first, then each run that has not ended, and (for admins)
    /// unused per-PC `policy_statement` and pending `device_uninstall_requests.statement` rows. A `technician` gets the
    /// runs that a technician could have started, and no rule or protection statement.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn stored_statements(
        &mut self,
        technician: bool,
        limit: u32,
    ) -> Result<(Vec<StoredStatement>, u64), Error> {
        let rows = sqlx::query!(
            r#"WITH stored AS (
                   SELECT j.statement, j.created_at AS at, j.id, 1 AS grp,
                          coalesce(ts.name, gs.name, 'a one-off script') AS called
                   FROM app.jobs AS j
                   LEFT JOIN app.tenant_script_versions AS tv ON tv.tenant_id = j.tenant_id
                                                             AND tv.id = j.tenant_script_version_id
                   LEFT JOIN app.tenant_scripts AS ts ON ts.tenant_id = tv.tenant_id AND ts.id = tv.script_id
                   LEFT JOIN app.global_script_versions AS gv ON gv.id = j.global_script_version_id
                   LEFT JOIN app.global_scripts AS gs ON gs.id = gv.script_id
                   WHERE j.tenant_id = $1 AND j.statement IS NOT NULL AND j.rule_id IS NULL
                     AND (NOT $2 OR tv.approved_for_technicians OR gv.approved_for_technicians)
                   UNION ALL
                   SELECT s.statement, r.signed_at, r.id, 2, r.name
                   FROM app.rules AS r
                   CROSS JOIN LATERAL (
                       SELECT s.statement FROM app.rule_statements AS s
                       WHERE s.tenant_id = r.tenant_id AND s.rule_id = r.id
                       ORDER BY s.id LIMIT 1
                   ) AS s
                   WHERE r.tenant_id = $1 AND r.signed_at IS NOT NULL AND NOT $2
                   UNION ALL
                   SELECT d.policy_statement, d.enrolled_at, d.id, 0,
                          coalesce(d.hostname, 'a PC') || ' (protection policy)'
                   FROM app.devices AS d
                   WHERE d.tenant_id = $1 AND d.policy_statement IS NOT NULL
                     AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL AND NOT $2
                   UNION ALL
                   SELECT u.statement, u.requested_at, u.id, 0,
                          coalesce(d.hostname, 'a PC') || ' (agent removal)'
                   FROM app.device_uninstall_requests AS u
                   JOIN app.devices AS d ON d.tenant_id = u.tenant_id AND d.id = u.device_id
                   WHERE u.tenant_id = $1 AND u.status = 'pending' AND u.statement IS NOT NULL AND NOT $2
               )
               SELECT statement AS "statement!", called AS "called!", count(*) OVER () AS "all!"
               FROM stored
               ORDER BY grp DESC, at DESC, id
               LIMIT $3"#,
            self.tenant,
            technician,
            i64::from(limit),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let all = rows.first().map_or(Ok(0), |row| convert::unsigned(row.all))?;
        let stored = rows.into_iter().map(|row| StoredStatement { statement: row.statement, called: row.called });
        Ok((stored.collect(), all))
    }

    /// Returns any `(device_id, statement_id)` pairs from `pairs` that match a stored `policy_statement_id` on
    /// `app.devices` or any `id` in `app.device_uninstall_requests` (`MT-284` item 3).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn protection_statements_matching(&mut self, pairs: &[(Id, Id)]) -> Result<Vec<(Id, Id)>, Error> {
        if pairs.is_empty() {
            return Ok(Vec::new());
        }
        let mut device_uuids = Vec::with_capacity(pairs.len());
        let mut stmt_uuids = Vec::with_capacity(pairs.len());
        let mut stmt_texts = Vec::with_capacity(pairs.len());
        for (device_id, statement_id) in pairs {
            device_uuids.push(convert::uuid(device_id)?);
            stmt_uuids.push(convert::uuid(statement_id)?);
            stmt_texts.push(statement_id.as_str().to_owned());
        }
        let rows = sqlx::query!(
            r#"SELECT d.id AS "device_id!", d.policy_statement_id AS "statement_id!"
               FROM app.devices AS d
               JOIN unnest($2::uuid[], $3::text[]) AS p(device_id, stmt_id)
                 ON p.device_id = d.id AND p.stmt_id = d.policy_statement_id
               WHERE d.tenant_id = $1 AND d.policy_statement_id IS NOT NULL
               UNION
               SELECT r.device_id AS "device_id!", r.id::text AS "statement_id!"
               FROM app.device_uninstall_requests AS r
               JOIN unnest($2::uuid[], $4::uuid[]) AS p(device_id, stmt_id)
                 ON p.device_id = r.device_id AND p.stmt_id = r.id
               WHERE r.tenant_id = $1"#,
            self.tenant,
            &device_uuids,
            &stmt_texts,
            &stmt_uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if let Ok(stmt_id) = Id::parse(&row.statement_id) {
                out.push((convert::id(row.device_id), stmt_id));
            }
        }
        Ok(out)
    }

    /// Clears matching unused `policy_statement*` on `app.devices` and matching pending
    /// `device_uninstall_requests.statement` inside the withdrawal transaction (`MT-284` item 4).
    ///
    /// Lock order: caller holds `Tenant (8, E)` and all matching `Device (11, E)` rows; this takes
    /// `Place::DeviceUninstallRequest (13, E, batch)` before `TenantScriptVersion`/`GlobalScriptVersion`/`Rule`.
    ///
    /// Returns `(policy_statements_cleared, uninstall_statements_cleared)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn clear_withdrawn_protection_statements(&mut self, pairs: &[(Id, Id)]) -> Result<(u64, u64), Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        if pairs.is_empty() {
            return Ok((0, 0));
        }
        let mut device_uuids = Vec::with_capacity(pairs.len());
        let mut stmt_uuids = Vec::with_capacity(pairs.len());
        let mut stmt_texts = Vec::with_capacity(pairs.len());
        for (device_id, statement_id) in pairs {
            let d = convert::uuid(device_id)?;
            self.held.require_exclusive(Place::Device, d)?;
            device_uuids.push(d);
            stmt_uuids.push(convert::uuid(statement_id)?);
            stmt_texts.push(statement_id.as_str().to_owned());
        }

        let policy_cleared = sqlx::query!(
            "UPDATE app.devices AS d
             SET policy_statement = NULL,
                 policy_statement_id = NULL,
                 policy_statement_sha256 = NULL
             FROM unnest($2::uuid[], $3::text[]) AS p(device_id, stmt_id)
             WHERE d.tenant_id = $1 AND d.id = p.device_id AND d.policy_statement_id = p.stmt_id",
            self.tenant,
            &device_uuids,
            &stmt_texts,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        self.held.take_batch(Place::DeviceUninstallRequest, Hold::Exclusive)?;
        let uninstall_cleared = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT r.id
                 FROM app.device_uninstall_requests AS r
                 JOIN unnest($2::uuid[], $3::uuid[]) AS p(device_id, stmt_id)
                   ON p.device_id = r.device_id AND p.stmt_id = r.id
                 WHERE r.tenant_id = $1 AND r.status = 'pending' AND r.statement IS NOT NULL
                 ORDER BY r.id ASC
                 FOR NO KEY UPDATE OF r
             )
             UPDATE app.device_uninstall_requests AS r
             SET statement = NULL
             FROM targets
             WHERE r.tenant_id = $1 AND r.id = targets.id",
            self.tenant,
            &device_uuids,
            &stmt_uuids,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        Ok((policy_cleared, uninstall_cleared))
    }
}
