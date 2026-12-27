//! The last `backup.report` of each device (`docs/spec/multi-tenancy.md`, `MT-220`; `docs/spec/protocol.md`,
//! `PR-262`).

use ownrmm_proto::backup::BackupReport;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Largest stored report that is read back, well above what one frame can carry.
const MAX_STORED_REPORT_BYTES: usize = 1024 * 1024;

/// Input to [`TenantTx::commit_backup_report`].
#[derive(Debug, Clone, Copy)]
pub struct CommitBackupReportInput<'a> {
    /// Identifier for the row, if the device has none yet (`MT-12`).
    pub row_id: &'a Id,
    /// The device that sent it, from its connection.
    pub device_id: &'a Id,
    /// The validated `backup.v2` report (`PR-261`, `BK-13`).
    pub report: &'a BackupReport,
    /// The server's clock.
    pub received_at_ms: u64,
}

/// What became of a report (`PR-262`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitBackupReportOutcome {
    /// It is stored, once the transaction commits.
    Accepted,
    /// It is the stored report. Nothing was written.
    Duplicate,
    /// The device is gone or revoked.
    DeviceRevoked,
    /// The device's agent was removed (`PR-186`).
    DeviceAgentRemoved,
}

/// The last report of one device (`app.device_backup_reports`). It is what the PC said, without a judgement (`BK-18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBackupReport {
    /// The report.
    pub report: BackupReport,
    /// When the server received it. Its age is counted from here.
    pub received_at_ms: u64,
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

impl TenantTx {
    /// Puts a `backup.report` in the place of the device's last one, or says why not (`PR-262`, `MT-220`). The caller
    /// holds the tenant's row, shared, and has found the tenant not archived.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`] for a report that its own reader would refuse, or a database error.
    pub async fn commit_backup_report(
        &mut self,
        input: &CommitBackupReportInput<'_>,
    ) -> Result<CommitBackupReportOutcome, Error> {
        let report = input.report;
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        report.validate().map_err(|_| invalid("backup.report failed validation"))?;
        let document = json::encode(report, MAX_STORED_REPORT_BYTES)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| invalid("backup.report cannot be written"))?;
        let device = convert::uuid(input.device_id)?;
        let report_id = convert::uuid(&report.report_id)?;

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
            None => return Ok(CommitBackupReportOutcome::DeviceRevoked),
            Some(state) if state.revoked => return Ok(CommitBackupReportOutcome::DeviceRevoked),
            Some(state) if state.removed => return Ok(CommitBackupReportOutcome::DeviceAgentRemoved),
            Some(_) => {}
        }

        // Place 13. The row of the stored report with this `report_id` is left alone, and the statement then changes none.
        self.held.take(Place::DeviceBackupReport, device, Hold::Exclusive)?;
        let written = sqlx::query!(
            r#"INSERT INTO app.device_backup_reports AS r
                   (id, tenant_id, device_id, report_id, sequence, collected_at, time_source, received_at, report)
               VALUES ($1, $2, $3, $4, $5,
                       timezone('UTC', 'epoch'::timestamp
                           + make_interval(days => ($6::bigint / 86400000)::integer)
                           + ($6::bigint % 86400000) * interval '1 millisecond'),
                       $7,
                       'epoch'::timestamptz + $8::bigint * interval '1 millisecond',
                       $9::text::jsonb)
               ON CONFLICT (tenant_id, device_id) DO UPDATE
               SET report_id = EXCLUDED.report_id,
                   sequence = EXCLUDED.sequence,
                   collected_at = EXCLUDED.collected_at,
                   time_source = EXCLUDED.time_source,
                   received_at = EXCLUDED.received_at,
                   report = EXCLUDED.report
               WHERE r.report_id <> EXCLUDED.report_id"#,
            convert::uuid(input.row_id)?,
            self.tenant,
            device,
            report_id,
            convert::ms(report.sequence)?,
            convert::ms(report.collected_at_ms)?,
            report.time_source.as_str(),
            convert::ms(input.received_at_ms)?,
            document,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(if written.rows_affected() == 1 {
            CommitBackupReportOutcome::Accepted
        } else {
            CommitBackupReportOutcome::Duplicate
        })
    }

    /// The last report of a device. `None` if it never sent one, which is *unknown* and never good (`BK-18`).
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored document that does not read back.
    pub async fn device_backup_report(&mut self, device_id: &Id) -> Result<Option<StoredBackupReport>, Error> {
        let row = sqlx::query!(
            r#"SELECT report::text AS "report!",
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!"
               FROM app.device_backup_reports
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            convert::uuid(device_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            let report: BackupReport = json::decode(row.report.as_bytes(), MAX_STORED_REPORT_BYTES)
                .map_err(|_| invalid("a stored backup report does not parse"))?;
            report.validate().map_err(|_| invalid("a stored backup report is not valid"))?;
            Ok(StoredBackupReport { report, received_at_ms: convert::unsigned(row.received_ms)? })
        })
        .transpose()
    }
}
