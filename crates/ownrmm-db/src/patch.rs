//! What the server keeps of a device's `patch.report` (`docs/spec/multi-tenancy.md`, `MT-158`;
//! `docs/spec/protocol.md`, `PR-193`).
//!
//! Two tables: the latest report, and each outcome an agent has reported. Both change in the transaction whose
//! commit lets the server answer `accepted`, so nothing is confirmed that is not kept.

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{Moment, OutcomeOperation, OutcomeState, PatchOutcome, PatchReport, UpdateIdentity};
use sqlx::types::Uuid;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Most outcomes kept for one device. Those received first make room (`MT-158`, item 5).
pub const PATCH_OUTCOMES_PER_DEVICE: u32 = 4_096;

/// Largest stored report that is read back, well above what one frame can carry.
const MAX_STORED_REPORT_BYTES: usize = 1024 * 1024;

/// Input to [`TenantTx::commit_patch_report`].
#[derive(Debug, Clone, Copy)]
pub struct CommitPatchReportInput<'a> {
    /// Identifier for the report's row, if the device has none yet (`MT-12`).
    pub row_id: &'a Id,
    /// Identifiers for the rows of outcomes that are new, one for each outcome of the report.
    pub outcome_row_ids: &'a [Id],
    /// The device that sent it, from its connection.
    pub device_id: &'a Id,
    /// The report, as its reader accepted it.
    pub report: &'a PatchReport,
    /// The server's clock.
    pub received_at_ms: u64,
}

/// What became of a report (`PR-193`, `PR-174`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitPatchReportOutcome {
    /// Everything it says is stored, once the transaction commits.
    Accepted {
        /// How many outcomes named another update than the stored one, and were passed over (`MT-158`, item 4).
        passed_over: usize,
    },
    /// It is the stored report. Nothing was written.
    Duplicate,
    /// A newer one is stored. Nothing was written.
    Stale {
        /// The stored sequence.
        accepted_sequence: u64,
        /// The stored report.
        accepted_report_id: Id,
    },
    /// The device is gone or revoked.
    DeviceRevoked,
    /// The device's agent was removed (`PR-186`).
    DeviceAgentRemoved,
}

/// The latest report of one device (`app.device_patch_reports`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPatchReport {
    /// The report. Its `outcomes` are empty: they have rows of their own.
    pub report: PatchReport,
    /// When the server received it.
    pub received_at_ms: u64,
    /// When the server first received the snapshot in it (`WU-25`).
    pub snapshot_received_at_ms: Option<u64>,
}

/// One stored outcome (`app.device_patch_outcomes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPatchOutcome {
    /// The outcome, as last reported.
    pub outcome: PatchOutcome,
    /// When the server first received it.
    pub first_received_at_ms: u64,
    /// When a report last named it.
    pub last_received_at_ms: u64,
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

/// The report as it is stored: what its writer makes of it, without the outcomes.
fn stored_form(report: &PatchReport) -> Result<String, Error> {
    let value = report.to_value().map_err(|_| invalid("patch.report failed validation"))?;
    let Value::Object(mut members) = value else { return Err(invalid("patch.report is not an object")) };
    members.remove("outcomes");
    String::from_utf8(json::to_canonical(&Value::Object(members))).map_err(|_| invalid("patch.report is not UTF-8"))
}

pub(crate) fn read_stored(text: &str) -> Result<PatchReport, Error> {
    let value = json::parse(text.as_bytes(), MAX_STORED_REPORT_BYTES)
        .map_err(|_| invalid("a stored patch report does not parse"))?;
    let Value::Object(mut members) = value else { return Err(invalid("a stored patch report is not an object")) };
    members.insert("outcomes".to_owned(), Value::Array(Vec::new()));
    PatchReport::from_value(Value::Object(members)).map_err(|_| invalid("a stored patch report is not valid"))
}

fn moment(at_ms: i64, source: &str) -> Result<Moment, Error> {
    let time_source = InventoryTimeSource::parse(source).ok_or_else(|| invalid("a stored time source is unknown"))?;
    Ok(Moment { at_ms: convert::unsigned(at_ms)?, time_source })
}

impl TenantTx {
    /// Stores a `patch.report` and its outcomes, or says why not (`PR-193`, `MT-158`). The caller holds the
    /// tenant's row, shared, and has found the tenant not archived.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`] for a report its own writer refuses or a wrong number of
    /// row identifiers, or a database error.
    pub async fn commit_patch_report(
        &mut self,
        input: &CommitPatchReportInput<'_>,
    ) -> Result<CommitPatchReportOutcome, Error> {
        let report = input.report;
        if input.outcome_row_ids.len() != report.outcomes.len() {
            return Err(invalid("outcome_row_ids must match report.outcomes"));
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let document = stored_form(report)?;
        let device = convert::uuid(input.device_id)?;
        let row_id = convert::uuid(input.row_id)?;
        let report_id = convert::uuid(&report.report_id)?;
        let sequence = convert::ms(report.sequence)?;
        let collected = convert::ms(report.collected.at_ms)?;
        let received = convert::ms(input.received_at_ms)?;

        // Place 11: one report of a device at a time.
        self.held.take(Place::Device, device, Hold::Exclusive)?;
        let state = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!", agent_removed_at IS NOT NULL AS "removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        match state {
            Some(state) if state.revoked => return Ok(CommitPatchReportOutcome::DeviceRevoked),
            None => return Ok(CommitPatchReportOutcome::DeviceRevoked),
            Some(state) if state.removed => return Ok(CommitPatchReportOutcome::DeviceAgentRemoved),
            Some(_) => {}
        }

        // Place 13: the device's patch rows.
        self.held.take(Place::DevicePatch, device, Hold::Exclusive)?;
        let stored = sqlx::query!(
            r#"SELECT report_id,
                      sequence,
                      round(extract(epoch FROM snapshot_received_at) * 1000)::bigint AS snapshot_received_ms,
                      report::text AS "report!"
               FROM app.device_patch_reports
               WHERE tenant_id = $1 AND device_id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let mut snapshot_received = report.snapshot.as_ref().map(|_| received);
        if let Some(stored) = stored {
            let stored_id = convert::id(stored.report_id);
            if sequence == stored.sequence && report.report_id == stored_id {
                return Ok(CommitPatchReportOutcome::Duplicate);
            }
            if sequence <= stored.sequence {
                return Ok(CommitPatchReportOutcome::Stale {
                    accepted_sequence: convert::unsigned(stored.sequence)?,
                    accepted_report_id: stored_id,
                });
            }
            if let (Some(new), Some(first_received)) = (&report.snapshot, stored.snapshot_received_ms) {
                // A stored document that this version cannot read is no reason to refuse the device's news.
                let old = read_stored(&stored.report).ok().and_then(|old| old.snapshot);
                if old.is_some_and(|old| old.observed == new.observed && old.source == new.source) {
                    snapshot_received = Some(first_received);
                }
            }
        }

        let passed_over = self.store_patch_outcomes(device, input.outcome_row_ids, &report.outcomes, received).await?;

        // Persist `raised_settings` onto `app.devices` (already locked exclusively at place 11; `MT-282` item 2, `PR-275`).
        let raised_json: Option<String> = if report.raised_settings.is_empty() {
            None
        } else {
            let arr = Value::Array(report.raised_settings.iter().cloned().map(Value::Str).collect());
            Some(
                String::from_utf8(json::to_canonical(&arr))
                    .map_err(|_| invalid("raised_settings JSON is not UTF-8"))?,
            )
        };
        sqlx::query!(
            "UPDATE app.devices SET patch_raised_settings = $3::text::jsonb WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device,
            raised_json,
        )
        .execute(&mut *self.tx)
        .await?;

        sqlx::query!(
            r#"INSERT INTO app.device_patch_reports
                   (id, tenant_id, device_id, report_id, sequence, collected_at, time_source, received_at,
                    snapshot_received_at, report)
               VALUES ($1, $2, $3, $4, $5,
                       timezone('UTC', 'epoch'::timestamp
                           + make_interval(days => ($6::bigint / 86400000)::integer)
                           + ($6::bigint % 86400000) * interval '1 millisecond'),
                       $7,
                       'epoch'::timestamptz + $8::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                       $10::text::jsonb)
               ON CONFLICT (tenant_id, device_id) DO UPDATE
               SET report_id = EXCLUDED.report_id,
                   sequence = EXCLUDED.sequence,
                   collected_at = EXCLUDED.collected_at,
                   time_source = EXCLUDED.time_source,
                   received_at = EXCLUDED.received_at,
                   snapshot_received_at = EXCLUDED.snapshot_received_at,
                   report = EXCLUDED.report"#,
            row_id,
            self.tenant,
            device,
            report_id,
            sequence,
            collected,
            report.collected.time_source.as_str(),
            received,
            snapshot_received,
            document,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(CommitPatchReportOutcome::Accepted { passed_over })
    }

    /// Stores outcomes under the device's locks. Answers how many contradict what is stored and were passed over.
    async fn store_patch_outcomes(
        &mut self,
        device: Uuid,
        row_ids: &[Id],
        outcomes: &[PatchOutcome],
        received: i64,
    ) -> Result<usize, Error> {
        if outcomes.is_empty() {
            return Ok(0);
        }
        let mut passed_over = 0;
        for (row_id, outcome) in row_ids.iter().zip(outcomes) {
            let revision =
                i32::try_from(outcome.identity.revision()).map_err(|_| invalid("a revision is out of range"))?;
            let update_id = convert::uuid(outcome.identity.update_id())?;
            // `WHERE` refuses another update for a known outcome, and the statement then returns no row. A verified
            // outcome keeps what it says (`PR-193`, item 2); only its last receipt moves. The policy that allowed it is the
            // first one that was named (`PR-213`).
            let kept = sqlx::query_scalar!(
                r#"INSERT INTO app.device_patch_outcomes AS o
                       (id, tenant_id, device_id, outcome_id, operation, update_id, revision, state,
                        started_at, started_source, changed_at, changed_source, licence_accepted, hresult,
                        first_received_at, last_received_at, policy_sha256)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                           timezone('UTC', 'epoch'::timestamp
                               + make_interval(days => ($9::bigint / 86400000)::integer)
                               + ($9::bigint % 86400000) * interval '1 millisecond'),
                           $10,
                           timezone('UTC', 'epoch'::timestamp
                               + make_interval(days => ($11::bigint / 86400000)::integer)
                               + ($11::bigint % 86400000) * interval '1 millisecond'),
                           $12, $13, $14,
                           'epoch'::timestamptz + $15::bigint * interval '1 millisecond',
                           'epoch'::timestamptz + $15::bigint * interval '1 millisecond', $16)
                   ON CONFLICT (tenant_id, device_id, outcome_id) DO UPDATE
                   SET state = CASE WHEN o.state = 'verified' THEN o.state ELSE EXCLUDED.state END,
                       started_at = CASE WHEN o.state = 'verified' THEN o.started_at ELSE EXCLUDED.started_at END,
                       started_source =
                           CASE WHEN o.state = 'verified' THEN o.started_source ELSE EXCLUDED.started_source END,
                       changed_at = CASE WHEN o.state = 'verified' THEN o.changed_at ELSE EXCLUDED.changed_at END,
                       changed_source =
                           CASE WHEN o.state = 'verified' THEN o.changed_source ELSE EXCLUDED.changed_source END,
                       licence_accepted =
                           CASE WHEN o.state = 'verified' THEN o.licence_accepted ELSE EXCLUDED.licence_accepted END,
                       hresult = CASE WHEN o.state = 'verified' THEN o.hresult ELSE EXCLUDED.hresult END,
                       last_received_at = greatest(o.last_received_at, EXCLUDED.last_received_at),
                       policy_sha256 = coalesce(o.policy_sha256, EXCLUDED.policy_sha256)
                   WHERE o.operation = EXCLUDED.operation
                     AND o.update_id = EXCLUDED.update_id
                     AND o.revision = EXCLUDED.revision
                   RETURNING id"#,
                convert::uuid(row_id)?,
                self.tenant,
                device,
                convert::uuid(&outcome.outcome_id)?,
                outcome.operation.as_str(),
                update_id,
                revision,
                outcome.state.as_str(),
                convert::ms(outcome.started.at_ms)?,
                outcome.started.time_source.as_str(),
                convert::ms(outcome.changed.at_ms)?,
                outcome.changed.time_source.as_str(),
                outcome.licence_accepted,
                outcome.hresult.map(i64::from),
                received,
                outcome.policy_sha256.as_ref().map(|sha256| &sha256.0[..]),
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            passed_over += usize::from(kept.is_none());
        }
        // The bound of `MT-158`, item 5. The device's lock is held, so the count cannot change under this.
        sqlx::query!(
            "DELETE FROM app.device_patch_outcomes
             WHERE tenant_id = $1 AND device_id = $2 AND outcome_id IN (
                 SELECT outcome_id
                 FROM app.device_patch_outcomes
                 WHERE tenant_id = $1 AND device_id = $2
                 ORDER BY first_received_at DESC, outcome_id DESC
                 OFFSET $3)",
            self.tenant,
            device,
            i64::from(PATCH_OUTCOMES_PER_DEVICE),
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(passed_over)
    }

    /// The latest report of a device, or `None` if it never sent one (`WU-104`, `never_scanned`).
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored document that does not read back.
    pub async fn device_patch_report(&mut self, device_id: &Id) -> Result<Option<StoredPatchReport>, Error> {
        let row = sqlx::query!(
            r#"SELECT report::text AS "report!",
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!",
                      round(extract(epoch FROM snapshot_received_at) * 1000)::bigint AS snapshot_received_ms
               FROM app.device_patch_reports
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            convert::uuid(device_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(StoredPatchReport {
                report: read_stored(&row.report)?,
                received_at_ms: convert::unsigned(row.received_ms)?,
                snapshot_received_at_ms: row.snapshot_received_ms.map(convert::unsigned).transpose()?,
            })
        })
        .transpose()
    }

    /// The outcomes of a device in the order they were first received, at most `limit` after the first `skip`.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value this version does not know.
    pub async fn device_patch_outcomes(
        &mut self,
        device_id: &Id,
        skip: u32,
        limit: u32,
    ) -> Result<Vec<StoredPatchOutcome>, Error> {
        let rows = sqlx::query!(
            r#"SELECT outcome_id, operation, update_id, revision, state, started_source, changed_source,
                      licence_accepted, hresult, policy_sha256,
                      round(extract(epoch FROM started_at) * 1000)::bigint AS "started_ms!",
                      round(extract(epoch FROM changed_at) * 1000)::bigint AS "changed_ms!",
                      round(extract(epoch FROM first_received_at) * 1000)::bigint AS "first_received_ms!",
                      round(extract(epoch FROM last_received_at) * 1000)::bigint AS "last_received_ms!"
               FROM app.device_patch_outcomes
               WHERE tenant_id = $1 AND device_id = $2
               ORDER BY first_received_at, outcome_id
               OFFSET $3 LIMIT $4"#,
            self.tenant,
            convert::uuid(device_id)?,
            i64::from(skip),
            i64::from(limit.min(PATCH_OUTCOMES_PER_DEVICE)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let revision = u32::try_from(row.revision).map_err(|_| invalid("a stored revision is negative"))?;
                Ok(StoredPatchOutcome {
                    outcome: PatchOutcome {
                        outcome_id: convert::id(row.outcome_id),
                        operation: OutcomeOperation::parse(&row.operation)
                            .ok_or_else(|| invalid("a stored operation is unknown"))?,
                        identity: UpdateIdentity::new(convert::id(row.update_id), revision)
                            .map_err(|_| invalid("a stored revision is out of range"))?,
                        state: OutcomeState::parse(&row.state).ok_or_else(|| invalid("a stored state is unknown"))?,
                        started: moment(row.started_ms, &row.started_source)?,
                        changed: moment(row.changed_ms, &row.changed_source)?,
                        licence_accepted: row.licence_accepted,
                        hresult: row
                            .hresult
                            .map(|code| u32::try_from(code).map_err(|_| invalid("a stored HRESULT is out of range")))
                            .transpose()?,
                        policy_sha256: row
                            .policy_sha256
                            .map(|hash| {
                                hash.try_into()
                                    .map(Sha256Hex)
                                    .map_err(|_| invalid("a stored policy hash is not 32 bytes"))
                            })
                            .transpose()?,
                    },
                    first_received_at_ms: convert::unsigned(row.first_received_ms)?,
                    last_received_at_ms: convert::unsigned(row.last_received_ms)?,
                })
            })
            .collect()
    }
}
