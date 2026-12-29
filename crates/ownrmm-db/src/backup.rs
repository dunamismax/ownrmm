//! Backup report storage, tenant backup monitor settings, and single-snapshot backup readers
//! (`docs/spec/multi-tenancy.md`, `MT-220`, `MT-304` to `MT-308`; `docs/spec/protocol.md`, `PR-262`;
//! `docs/spec/backup-monitoring.md`, `BK-18` to `BK-28`).

use ownrmm_proto::alert::{AlertEffectiveStatus, AlertSeverity, AlertState, MonitorPhase};
use ownrmm_proto::api::BackupMonitorMode;
use ownrmm_proto::backup::BackupReport;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Largest stored report that is read back, well above what one frame can carry.
const MAX_STORED_REPORT_BYTES: usize = 1024 * 1024;

/// Default page size for `/backups/devices` (`MT-306.3`, `MT-308.2`).
pub const BACKUP_DEVICES_PAGE: u32 = 100;

/// Maximum page size (`limit`) for `/backups/devices` (`MT-306.3`, `MT-308.2`).
pub const BACKUP_DEVICES_PAGE_MAX: u32 = 200;

/// Maximum site rollup rows returned in `/backups/summary` (`MT-306.3`, `MT-308.2`).
pub const BACKUP_SUMMARY_SITES_MAX: usize = 2_000;

/// Maximum active tenants evaluated by an unscoped `super_admin` fleet backup query (`MT-306.2`, `MT-308.2`).
pub const BACKUP_MAX_TENANTS: usize = 500;

/// Default number of active devices scanned per page by `BackupMonitorSweeper` (`MT-308.2`).
pub const BACKUP_SWEEP_DEVICES_PAGE: u32 = 100;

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

/// What became of a report (`PR-262`, `BK-23.3`, `BK-25`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitBackupReportOutcome {
    /// It is stored, once the transaction commits; carries the immediately preceding stored report (if any)
    /// read under `Place::DeviceBackupReport` before overwriting so incomplete reports retain missing jobs (`BK-23.3`).
    Accepted {
        /// Owning site identifier of this device (already read under `Place::Device`).
        site_id: Id,
        /// Enrollment timestamp (ms) of this device.
        enrolled_at_ms: u64,
        /// Immediately preceding stored report, if any.
        previous: Option<Box<StoredBackupReport>>,
    },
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

/// Stored tenant backup monitor settings (`app.tenant_settings`, `BK-19`, `MT-304`, `MT-307`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantBackupSettings {
    /// Active monitoring mode (`off`, `detected`, or `required`).
    pub mode: BackupMonitorMode,
    /// Hours after `last_completed_ms` before a job flips to `overdue` (`1..=720`).
    pub overdue_after_hours: u32,
    /// Hours after server `received_at` before a report flips to `stale` (`1..=168`).
    pub report_stale_after_hours: u32,
    /// Hours before sustained `not_finished` or `busy` alerts (`1..=72`).
    pub transient_after_hours: u32,
    /// Hours after device enrollment before `required` mode alerts on `no_report` (`1..=168`).
    pub no_report_grace_hours: u32,
    /// Server timestamp (ms) of the last backup settings update, or `None` if never updated.
    pub updated_ms: Option<u64>,
}

impl Default for TenantBackupSettings {
    fn default() -> Self {
        Self {
            mode: BackupMonitorMode::Detected,
            overdue_after_hours: 36,
            report_stale_after_hours: 3,
            transient_after_hours: 6,
            no_report_grace_hours: 3,
            updated_ms: None,
        }
    }
}

/// Input for updating tenant backup monitor settings (`MT-307`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateTenantBackupSettingsInput {
    /// Target monitoring mode.
    pub mode: BackupMonitorMode,
    /// Overdue threshold in hours (`1..=720`).
    pub overdue_after_hours: u32,
    /// Report staleness threshold in hours (`1..=168`).
    pub report_stale_after_hours: u32,
    /// Sustained transient threshold in hours (`1..=72`).
    pub transient_after_hours: u32,
    /// Enrollment grace window for `required` mode in hours (`1..=168`).
    pub no_report_grace_hours: u32,
}

/// Outcome of [`TenantTx::update_backup_monitor_settings`] (`MT-307.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatedTenantBackupSettings {
    /// Settings changed and were persisted; caller writes `1` audit entry and wakes `BackupMonitorSweeper`.
    Updated {
        /// Previous settings before the update.
        previous: TenantBackupSettings,
        /// New persisted settings after the update.
        current: TenantBackupSettings,
    },
    /// Effective settings were identical; `UPDATE` was skipped, `0` audits, and no sweeper wake.
    Unchanged(TenantBackupSettings),
    /// No `tenant_settings` row exists for this tenant (`404`).
    NotFound,
}

/// Active non-resolved `backup_status` alert metadata joined onto a device backup read (`MT-305`, `MT-306`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceBackupAlertRow {
    /// Alert identifier.
    pub alert_id: Id,
    /// Persisted lifecycle state (`open` or `acknowledged`).
    pub state: AlertState,
    /// Derived operator-facing status (`open`, `acknowledged`, or `suppressed`).
    pub effective_status: AlertEffectiveStatus,
    /// Severity.
    pub severity: AlertSeverity,
    /// Whether flapping suppression is active.
    pub flapping: bool,
    /// Whether observations are marked stale.
    pub observation_stale: bool,
    /// Static plain-text title.
    pub title: String,
    /// Server timestamp (ms) when opened.
    pub opened_ms: u64,
    /// Server timestamp (ms) when last seen.
    pub last_seen_ms: u64,
}

/// Single-device read snapshot for `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/backup` (`MT-305`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceBackupDetailSnapshot {
    /// Device identifier.
    pub device_id: Id,
    /// Owning site identifier.
    pub site_id: Id,
    /// Endpoint hostname, if reported.
    pub hostname: Option<String>,
    /// Enrollment timestamp (ms).
    pub enrolled_at_ms: u64,
    /// Tenant backup monitor settings.
    pub settings: TenantBackupSettings,
    /// Latest stored backup report, if any.
    pub report: Option<StoredBackupReport>,
    /// Stored `monitor_states.last_detail` JSON text for `backup_status:<device_id>`, if any.
    pub monitor_last_detail_json: Option<String>,
    /// Active non-resolved `backup_status` alert, if any.
    pub active_alert: Option<DeviceBackupAlertRow>,
}

/// One device's backup row inside a tenant snapshot (`MT-306`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBackupDeviceRow {
    /// Device identifier.
    pub device_id: Id,
    /// Owning site identifier.
    pub site_id: Id,
    /// Owning site name.
    pub site_name: String,
    /// Endpoint hostname, if reported.
    pub hostname: Option<String>,
    /// Whether connected on the active server presence epoch.
    pub connected: bool,
    /// Enrollment timestamp (ms).
    pub enrolled_at_ms: u64,
    /// Latest stored backup report, if any.
    pub report: Option<StoredBackupReport>,
    /// Stored `monitor_states.last_detail` JSON text, if any.
    pub monitor_last_detail_json: Option<String>,
    /// Active non-resolved `backup_status` alert, if any.
    pub active_alert: Option<DeviceBackupAlertRow>,
}

/// Single-snapshot tenant backup load (`MT-306`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBackupSnapshot {
    /// Tenant identifier.
    pub tenant_id: Id,
    /// Tenant name.
    pub tenant_name: String,
    /// Whether this tenant is archived.
    pub archived: bool,
    /// Tenant backup monitor settings.
    pub settings: TenantBackupSettings,
    /// Devices in ascending `device_id` order.
    pub devices: Vec<TenantBackupDeviceRow>,
}

/// Compact row loaded per page by `BackupMonitorSweeper`'s read-only candidate scan (`BK-26`, `MT-308`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSweepDeviceRow {
    /// Device identifier.
    pub device_id: Id,
    /// Owning site identifier.
    pub site_id: Id,
    /// Enrollment timestamp (ms).
    pub enrolled_at_ms: u64,
    /// Latest stored backup report, if any.
    pub report: Option<StoredBackupReport>,
    /// Persisted `monitor_states.phase` for `backup_status:<device_id>`, if a row exists.
    pub monitor_phase: Option<MonitorPhase>,
    /// Persisted `monitor_states.last_detail` JSON text, if a row exists.
    pub monitor_last_detail_json: Option<String>,
    /// Whether an active non-resolved `backup_status` alert exists.
    pub has_active_alert: bool,
    /// Active alert severity, if open.
    pub active_alert_severity: Option<AlertSeverity>,
}

/// Locked per-device state loaded inside `BackupMonitorSweeper`'s write transaction (`BK-26`, `Q-87 M3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedBackupMonitorDevice {
    /// Owning site identifier.
    pub site_id: Id,
    /// Enrollment timestamp (ms).
    pub enrolled_at_ms: u64,
    /// Latest stored backup report, if any.
    pub report: Option<StoredBackupReport>,
    /// Live tenant backup monitor settings.
    pub settings: TenantBackupSettings,
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

fn decode_stored_report(raw_json: &str, received_ms: i64) -> Result<StoredBackupReport, Error> {
    let report: BackupReport = json::decode(raw_json.as_bytes(), MAX_STORED_REPORT_BYTES)
        .map_err(|_| invalid("a stored backup report does not parse"))?;
    report.validate().map_err(|_| invalid("a stored backup report is not valid"))?;
    Ok(StoredBackupReport { report, received_at_ms: convert::unsigned(received_ms)? })
}

fn parse_settings_row(
    mode: &str,
    overdue_hours: i32,
    stale_hours: i32,
    transient_hours: i32,
    grace_hours: i32,
    updated_ms: Option<i64>,
) -> Result<TenantBackupSettings, Error> {
    let mode = BackupMonitorMode::parse(mode).ok_or_else(|| invalid("stored backup_monitor_mode is invalid"))?;
    let overdue_after_hours =
        u32::try_from(overdue_hours).map_err(|_| invalid("stored backup_overdue_after_hours is invalid"))?;
    let report_stale_after_hours =
        u32::try_from(stale_hours).map_err(|_| invalid("stored backup_report_stale_after_hours is invalid"))?;
    let transient_after_hours =
        u32::try_from(transient_hours).map_err(|_| invalid("stored backup_transient_after_hours is invalid"))?;
    let no_report_grace_hours =
        u32::try_from(grace_hours).map_err(|_| invalid("stored backup_no_report_grace_hours is invalid"))?;
    let updated_ms = updated_ms.map(convert::unsigned).transpose()?;
    Ok(TenantBackupSettings {
        mode,
        overdue_after_hours,
        report_stale_after_hours,
        transient_after_hours,
        no_report_grace_hours,
        updated_ms,
    })
}

#[expect(clippy::too_many_arguments, reason = "maps joined SQL alert columns into DeviceBackupAlertRow")]
fn decode_optional_alert(
    alert_id: Option<sqlx::types::Uuid>,
    state: Option<String>,
    severity: Option<String>,
    flapping: Option<bool>,
    observation_stale: Option<bool>,
    title: Option<String>,
    opened_ms: Option<i64>,
    last_seen_ms: Option<i64>,
) -> Result<Option<DeviceBackupAlertRow>, Error> {
    let Some(id) = alert_id else {
        return Ok(None);
    };
    let state =
        state.as_deref().and_then(AlertState::parse).ok_or_else(|| invalid("stored backup alert state is invalid"))?;
    let severity = severity
        .as_deref()
        .and_then(AlertSeverity::parse)
        .ok_or_else(|| invalid("stored backup alert severity is invalid"))?;
    let flapping = flapping.unwrap_or(false);
    let observation_stale = observation_stale.unwrap_or(false);
    let title = title.unwrap_or_default();
    let opened_ms = convert::unsigned(opened_ms.ok_or_else(|| invalid("stored backup alert opened_ms missing"))?)?;
    let last_seen_ms =
        convert::unsigned(last_seen_ms.ok_or_else(|| invalid("stored backup alert last_seen_ms missing"))?)?;
    Ok(Some(DeviceBackupAlertRow {
        alert_id: convert::id(id),
        state,
        effective_status: AlertEffectiveStatus::derive(state, flapping),
        severity,
        flapping,
        observation_stale,
        title,
        opened_ms,
        last_seen_ms,
    }))
}

impl TenantTx {
    /// Puts a `backup.report` in the place of the device's last one, or says why not (`PR-262`, `MT-220`, `BK-23.3`).
    /// The caller holds the tenant's row, shared, and has found the tenant not archived.
    ///
    /// Reads any existing row under `Place::DeviceBackupReport` before overwriting so incomplete reports retain
    /// missing jobs (`BK-18` item 8, `BK-23.3`).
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
            r#"SELECT site_id,
                      round(extract(epoch FROM enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      revoked_at IS NOT NULL AS "revoked!",
                      agent_removed_at IS NOT NULL AS "removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let (site_id, enrolled_at_ms) = match state {
            None => return Ok(CommitBackupReportOutcome::DeviceRevoked),
            Some(state) if state.revoked => return Ok(CommitBackupReportOutcome::DeviceRevoked),
            Some(state) if state.removed => return Ok(CommitBackupReportOutcome::DeviceAgentRemoved),
            Some(state) => (convert::id(state.site_id), convert::unsigned(state.enrolled_ms)?),
        };

        // Place 13. Read any existing row first (under the exclusive lock) so incomplete reports retain missing jobs.
        self.held.take(Place::DeviceBackupReport, device, Hold::Exclusive)?;
        let existing = sqlx::query!(
            r#"SELECT report_id,
                      report::text AS "report!",
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!"
               FROM app.device_backup_reports
               WHERE tenant_id = $1 AND device_id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let previous = match existing {
            Some(row) if row.report_id == report_id => return Ok(CommitBackupReportOutcome::Duplicate),
            Some(row) => Some(Box::new(decode_stored_report(&row.report, row.received_ms)?)),
            None => None,
        };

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
            CommitBackupReportOutcome::Accepted { site_id, enrolled_at_ms, previous }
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
        row.map(|row| decode_stored_report(&row.report, row.received_ms)).transpose()
    }

    /// Reads the tenant's backup monitor settings (`BK-19`, `MT-307`), falling back to [`TenantBackupSettings::default`]
    /// if the `tenant_settings` row is missing on a read path (`BK-19.7`).
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] if a stored column violates its enum/range.
    pub async fn backup_monitor_settings(&mut self) -> Result<TenantBackupSettings, Error> {
        let row = sqlx::query!(
            r#"SELECT backup_monitor_mode,
                      backup_overdue_after_hours,
                      backup_report_stale_after_hours,
                      backup_transient_after_hours,
                      backup_no_report_grace_hours,
                      round(extract(epoch FROM backup_settings_updated_at) * 1000)::bigint AS "updated_ms?"
               FROM app.tenant_settings
               WHERE tenant_id = $1 AND id = $1"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        match row {
            Some(r) => parse_settings_row(
                &r.backup_monitor_mode,
                r.backup_overdue_after_hours,
                r.backup_report_stale_after_hours,
                r.backup_transient_after_hours,
                r.backup_no_report_grace_hours,
                r.updated_ms,
            ),
            None => Ok(TenantBackupSettings::default()),
        }
    }

    /// Updates the tenant's backup monitor settings under `Tenant (8, S)` -> `TenantSettings (13, E, FOR NO KEY UPDATE)`
    /// (`BK-19`, `MT-307.3`). Leaves `tenant_settings.updated_at` untouched so `AL-43.5`'s remote-access policy key
    /// is never disturbed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn update_backup_monitor_settings(
        &mut self,
        input: UpdateTenantBackupSettingsInput,
        now_ms: u64,
    ) -> Result<UpdatedTenantBackupSettings, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.take(Place::TenantSettings, self.tenant, Hold::Exclusive)?;

        let row = sqlx::query!(
            r#"SELECT backup_monitor_mode,
                      backup_overdue_after_hours,
                      backup_report_stale_after_hours,
                      backup_transient_after_hours,
                      backup_no_report_grace_hours,
                      round(extract(epoch FROM backup_settings_updated_at) * 1000)::bigint AS "updated_ms?"
               FROM app.tenant_settings
               WHERE tenant_id = $1 AND id = $1
               FOR NO KEY UPDATE"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(UpdatedTenantBackupSettings::NotFound);
        };
        let previous = parse_settings_row(
            &row.backup_monitor_mode,
            row.backup_overdue_after_hours,
            row.backup_report_stale_after_hours,
            row.backup_transient_after_hours,
            row.backup_no_report_grace_hours,
            row.updated_ms,
        )?;

        if previous.mode == input.mode
            && previous.overdue_after_hours == input.overdue_after_hours
            && previous.report_stale_after_hours == input.report_stale_after_hours
            && previous.transient_after_hours == input.transient_after_hours
            && previous.no_report_grace_hours == input.no_report_grace_hours
        {
            return Ok(UpdatedTenantBackupSettings::Unchanged(previous));
        }

        let overdue = i32::try_from(input.overdue_after_hours).map_err(|_| invalid("overdue_after_hours"))?;
        let stale = i32::try_from(input.report_stale_after_hours).map_err(|_| invalid("report_stale_after_hours"))?;
        let transient = i32::try_from(input.transient_after_hours).map_err(|_| invalid("transient_after_hours"))?;
        let grace = i32::try_from(input.no_report_grace_hours).map_err(|_| invalid("no_report_grace_hours"))?;
        let now = convert::ms(now_ms)?;

        sqlx::query!(
            "UPDATE app.tenant_settings
             SET backup_monitor_mode = $2,
                 backup_overdue_after_hours = $3,
                 backup_report_stale_after_hours = $4,
                 backup_transient_after_hours = $5,
                 backup_no_report_grace_hours = $6,
                 backup_settings_updated_at = 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $1",
            self.tenant,
            input.mode.as_str(),
            overdue,
            stale,
            transient,
            grace,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        let current = TenantBackupSettings {
            mode: input.mode,
            overdue_after_hours: input.overdue_after_hours,
            report_stale_after_hours: input.report_stale_after_hours,
            transient_after_hours: input.transient_after_hours,
            no_report_grace_hours: input.no_report_grace_hours,
            updated_ms: Some(now_ms),
        };
        Ok(UpdatedTenantBackupSettings::Updated { previous, current })
    }

    /// Loads one device's backup detail snapshot on a `REPEATABLE READ, READ ONLY` transaction (`MT-305`).
    /// Returns `Ok(None)` if the device does not exist in this tenant.
    ///
    /// # Errors
    ///
    /// A database error or [`ErrorKind::Invalid`] if a stored report/alert row is malformed.
    pub async fn load_device_backup_detail(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<DeviceBackupDetailSnapshot>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let settings = self.backup_monitor_settings().await?;
        let row = sqlx::query!(
            r#"SELECT d.id AS device_id,
                      d.site_id,
                      d.hostname,
                      round(extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      r.report::text AS "report_json?",
                      round(extract(epoch FROM r.received_at) * 1000)::bigint AS "received_ms?",
                      ms.last_detail::text AS "monitor_last_detail_json?",
                      a.id AS "alert_id?",
                      a.state AS "alert_state?",
                      a.severity AS "alert_severity?",
                      a.flapping AS "alert_flapping?",
                      a.observation_stale AS "alert_observation_stale?",
                      a.title AS "alert_title?",
                      round(extract(epoch FROM a.opened_at) * 1000)::bigint AS "alert_opened_ms?",
                      round(extract(epoch FROM a.last_seen_at) * 1000)::bigint AS "alert_last_seen_ms?"
               FROM app.devices AS d
               LEFT JOIN app.device_backup_reports AS r
                 ON r.tenant_id = d.tenant_id AND r.device_id = d.id
               LEFT JOIN app.monitor_states AS ms
                 ON ms.tenant_id = d.tenant_id AND ms.device_id = d.id AND ms.kind = 'backup_status'
               LEFT JOIN app.alerts AS a
                 ON a.tenant_id = d.tenant_id
                AND a.device_id = d.id
                AND a.kind = 'backup_status'
                AND a.state <> 'resolved'
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let report = match (row.report_json, row.received_ms) {
            (Some(json_str), Some(rx_ms)) => Some(decode_stored_report(&json_str, rx_ms)?),
            _ => None,
        };
        let active_alert = decode_optional_alert(
            row.alert_id,
            row.alert_state,
            row.alert_severity,
            row.alert_flapping,
            row.alert_observation_stale,
            row.alert_title,
            row.alert_opened_ms,
            row.alert_last_seen_ms,
        )?;
        Ok(Some(DeviceBackupDetailSnapshot {
            device_id: convert::id(row.device_id),
            site_id: convert::id(row.site_id),
            hostname: row.hostname,
            enrolled_at_ms: convert::unsigned(row.enrolled_ms)?,
            settings,
            report,
            monitor_last_detail_json: row.monitor_last_detail_json,
            active_alert,
        }))
    }

    /// Loads one tenant's single-snapshot backup overview (`MT-306`).
    ///
    /// Returns `Ok(None)` if the tenant does not exist or if `site_id` is supplied and does not belong to this tenant.
    /// On active tenants (`include_inactive == false`), filters `revoked_at IS NULL AND agent_removed_at IS NULL`;
    /// on archived tenants (`include_inactive == true`), includes all historical devices (`MT-7`, `Q-87 C6`).
    ///
    /// # Errors
    ///
    /// A database error or [`ErrorKind::Invalid`].
    pub async fn load_tenant_backup_snapshot(
        &mut self,
        site_id: Option<&Id>,
        include_inactive: bool,
    ) -> Result<Option<TenantBackupSnapshot>, Error> {
        let tenant_row = sqlx::query!(
            r#"SELECT name, archived_at IS NOT NULL AS "archived!"
               FROM app.tenants
               WHERE id = $1"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(tenant_row) = tenant_row else {
            return Ok(None);
        };

        let site_uuid = site_id.map(convert::uuid).transpose()?;
        if let Some(site_uuid) = site_uuid {
            let exists = sqlx::query_scalar!(
                r#"SELECT EXISTS(
                       SELECT 1 FROM app.sites WHERE tenant_id = $1 AND id = $2
                   ) AS "exists!""#,
                self.tenant,
                site_uuid,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            if !exists {
                return Ok(None);
            }
        }

        let settings = self.backup_monitor_settings().await?;
        let epoch: i64 = sqlx::query_scalar!(r#"SELECT presence_epoch FROM app.platform_state WHERE singleton"#)
            .fetch_one(&mut *self.tx)
            .await?;

        let rows = sqlx::query!(
            r#"SELECT d.id AS device_id,
                      d.site_id,
                      s.name AS site_name,
                      d.hostname,
                      (d.connected AND d.presence_epoch = $4) AS "connected!",
                      round(extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      r.report::text AS "report_json?",
                      round(extract(epoch FROM r.received_at) * 1000)::bigint AS "received_ms?",
                      ms.last_detail::text AS "monitor_last_detail_json?",
                      a.id AS "alert_id?",
                      a.state AS "alert_state?",
                      a.severity AS "alert_severity?",
                      a.flapping AS "alert_flapping?",
                      a.observation_stale AS "alert_observation_stale?",
                      a.title AS "alert_title?",
                      round(extract(epoch FROM a.opened_at) * 1000)::bigint AS "alert_opened_ms?",
                      round(extract(epoch FROM a.last_seen_at) * 1000)::bigint AS "alert_last_seen_ms?"
               FROM app.devices AS d
               JOIN app.sites AS s
                 ON s.tenant_id = d.tenant_id AND s.id = d.site_id
               LEFT JOIN app.device_backup_reports AS r
                 ON r.tenant_id = d.tenant_id AND r.device_id = d.id
               LEFT JOIN app.monitor_states AS ms
                 ON ms.tenant_id = d.tenant_id AND ms.device_id = d.id AND ms.kind = 'backup_status'
               LEFT JOIN app.alerts AS a
                 ON a.tenant_id = d.tenant_id
                AND a.device_id = d.id
                AND a.kind = 'backup_status'
                AND a.state <> 'resolved'
               WHERE d.tenant_id = $1
                 AND ($2::uuid IS NULL OR d.site_id = $2)
                 AND ($3::boolean OR (d.revoked_at IS NULL AND d.agent_removed_at IS NULL))
               ORDER BY d.id ASC"#,
            self.tenant,
            site_uuid,
            include_inactive,
            epoch,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut devices = Vec::with_capacity(rows.len());
        for row in rows {
            let report = match (row.report_json, row.received_ms) {
                (Some(json_str), Some(rx_ms)) => Some(decode_stored_report(&json_str, rx_ms)?),
                _ => None,
            };
            let active_alert = decode_optional_alert(
                row.alert_id,
                row.alert_state,
                row.alert_severity,
                row.alert_flapping,
                row.alert_observation_stale,
                row.alert_title,
                row.alert_opened_ms,
                row.alert_last_seen_ms,
            )?;
            devices.push(TenantBackupDeviceRow {
                device_id: convert::id(row.device_id),
                site_id: convert::id(row.site_id),
                site_name: row.site_name,
                hostname: row.hostname,
                connected: row.connected,
                enrolled_at_ms: convert::unsigned(row.enrolled_ms)?,
                report,
                monitor_last_detail_json: row.monitor_last_detail_json,
                active_alert,
            });
        }

        Ok(Some(TenantBackupSnapshot {
            tenant_id: convert::id(self.tenant),
            tenant_name: tenant_row.name,
            archived: tenant_row.archived,
            settings,
            devices,
        }))
    }

    /// Reads one keyset page of active devices for `BackupMonitorSweeper`'s read-only scan (`BK-26`, `MT-308`).
    ///
    /// # Errors
    ///
    /// A database error or [`ErrorKind::Invalid`].
    pub async fn list_backup_sweep_page(
        &mut self,
        after_device_id: Option<&Id>,
        limit: u32,
    ) -> Result<Vec<BackupSweepDeviceRow>, Error> {
        let after_uuid = after_device_id.map(convert::uuid).transpose()?;
        let lim = i64::from(limit.clamp(1, 500));
        let rows = sqlx::query!(
            r#"SELECT d.id AS device_id,
                      d.site_id,
                      round(extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      r.report::text AS "report_json?",
                      round(extract(epoch FROM r.received_at) * 1000)::bigint AS "received_ms?",
                      ms.phase AS "monitor_phase?",
                      ms.last_detail::text AS "monitor_last_detail_json?",
                      a.severity AS "alert_severity?"
               FROM app.devices AS d
               LEFT JOIN app.device_backup_reports AS r
                 ON r.tenant_id = d.tenant_id AND r.device_id = d.id
               LEFT JOIN app.monitor_states AS ms
                 ON ms.tenant_id = d.tenant_id AND ms.device_id = d.id AND ms.kind = 'backup_status'
               LEFT JOIN app.alerts AS a
                 ON a.tenant_id = d.tenant_id
                AND a.device_id = d.id
                AND a.kind = 'backup_status'
                AND a.state <> 'resolved'
               WHERE d.tenant_id = $1
                 AND d.revoked_at IS NULL
                 AND d.agent_removed_at IS NULL
                 AND ($2::uuid IS NULL OR d.id > $2)
               ORDER BY d.id ASC
               LIMIT $3"#,
            self.tenant,
            after_uuid,
            lim,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let report = match (row.report_json, row.received_ms) {
                (Some(json_str), Some(rx_ms)) => Some(decode_stored_report(&json_str, rx_ms)?),
                _ => None,
            };
            let monitor_phase = row
                .monitor_phase
                .as_deref()
                .map(|p| MonitorPhase::parse(p).ok_or_else(|| invalid("stored monitor phase invalid")))
                .transpose()?;
            let active_alert_severity = row
                .alert_severity
                .as_deref()
                .map(|s| AlertSeverity::parse(s).ok_or_else(|| invalid("stored alert severity invalid")))
                .transpose()?;
            out.push(BackupSweepDeviceRow {
                device_id: convert::id(row.device_id),
                site_id: convert::id(row.site_id),
                enrolled_at_ms: convert::unsigned(row.enrolled_ms)?,
                report,
                monitor_phase,
                monitor_last_detail_json: row.monitor_last_detail_json,
                has_active_alert: active_alert_severity.is_some(),
                active_alert_severity,
            });
        }
        Ok(out)
    }

    /// Locks `Place::Device (11, E)` and re-reads `device_backup_reports` and `tenant_settings` for a
    /// TOCTOU-free `BackupMonitorSweeper` write transaction (`BK-26`, `MT-308`, `Q-87 M3`).
    /// Returns `Ok(None)` if the device is missing, revoked, or has `agent_removed_at IS NOT NULL`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn lock_device_for_backup_monitor(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<LockedBackupMonitorDevice>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT site_id,
                      round(extract(epoch FROM enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      revoked_at IS NOT NULL AS "revoked!",
                      agent_removed_at IS NOT NULL AS "removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        if row.revoked || row.removed {
            return Ok(None);
        }
        let report = self.device_backup_report(device_id).await?;
        let settings = self.backup_monitor_settings().await?;
        Ok(Some(LockedBackupMonitorDevice {
            site_id: convert::id(row.site_id),
            enrolled_at_ms: convert::unsigned(row.enrolled_ms)?,
            report,
            settings,
        }))
    }
}
