//! Agent uninstall requests, immutable confirmed uninstall history, and atomic `agent_removed`
//! confirmation (`docs/spec/multi-tenancy.md`, `MT-139` to `MT-142`; `docs/spec/protocol.md`,
//! `PR-183` to `PR-186`; `docs/spec/alerting.md`, `AL-17`, `AL-42`; `P2.6f`).

use std::collections::BTreeMap;

use ownrmm_proto::alert::{AlertKind, AlertSeverity, alert_event_id, alert_incident_id};
use ownrmm_proto::api::{
    DeviceUninstallHistoryResponse, DeviceUninstallRecord, DeviceUninstallRequestInfo, UninstallActorInfo,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::uninstall::{
    AgentUninstallReport, DeviceUninstallRequestStatus, UninstallHistoryCursor, UninstallMechanism,
    UninstallRecordActorKind, UninstallSource,
};

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Default page size for `GET /api/v1/tenants/{tenant_id}/uninstall-history` (`MT-141.2`).
pub const UNINSTALL_HISTORY_PAGE: u32 = 100;

/// Maximum page size for `GET /api/v1/tenants/{tenant_id}/uninstall-history` (`MT-141.2`).
pub const UNINSTALL_HISTORY_PAGE_MAX: u32 = 200;

/// Outcome of [`TenantTx::request_device_uninstall`] (`MT-140.2`, `MT-141.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestUninstallOutcome {
    /// A new pending request was inserted and `device.uninstall_request` was queued for audit.
    Created(DeviceUninstallRequestInfo),
    /// A pending request already existed for this device; nothing was written and no audit entry was queued.
    AlreadyPending(DeviceUninstallRequestInfo),
    /// A signed `remove_agent` statement was attached to an existing pending request (`MT-283`, `MT-288`, `MT-72`).
    StatementAttached(DeviceUninstallRequestInfo),
    /// The device is already revoked (`409 device_revoked`).
    DeviceRevoked,
    /// The device is already confirmed `agent_removed` (`409 device_already_removed`).
    DeviceAlreadyRemoved,
    /// No device of this tenant has that identifier (`404 not_found`).
    NotFound,
    /// A pending request already exists with a different `request_id` than the supplied signed removal statement (`MT-283`).
    StatementConflict,
}

/// Input to [`TenantTx::confirm_device_uninstall`] (`PR-184`, `PR-185`, `MT-139`, `MT-140`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmUninstallInput {
    /// Server-generated primary key for `app.device_uninstall_history.id` (`MT-12`, `MT-82`).
    pub history_id: Id,
    /// Authenticated device that sent `agent.uninstall_report`.
    pub device_id: Id,
    /// Validated `agent.uninstall_report` payload.
    pub report: AgentUninstallReport,
    /// Server wall-clock confirmation time read after locking the tenant row.
    pub now_ms: u64,
}

/// Outcome of [`TenantTx::confirm_device_uninstall`] (`PR-185`, `AL-42`, `MT-139`, `MT-140`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmUninstallOutcome {
    /// Removal was newly confirmed, history and `agent_removed` alert persisted, unfinished jobs
    /// interrupted with secrets erased, active offline memberships closed, and `device.agent_removed` audited.
    Confirmed {
        /// The immutable confirmed removal record.
        record: Box<DeviceUninstallRecord>,
        /// Deterministic `agent_removed` alert identifier (`AL-4.1`, `AL-42.4`).
        alert_id: Id,
        /// Severity of the opened `agent_removed` alert (`high` for local, `warning` for remote operator).
        alert_severity: AlertSeverity,
        /// Count of unfinished jobs ended as `interrupted` with `secret_env_sealed` erased (`TM-50`).
        jobs_interrupted: u64,
    },
    /// The exact `report_id` was already confirmed for this device (idempotent lost-ack retry; 0 writes).
    Duplicate {
        /// Original server confirmation timestamp.
        confirmed_at_ms: u64,
    },
    /// A different `report_id` was already confirmed for this device (0 writes).
    AlreadyRemoved {
        /// Original server confirmation timestamp.
        confirmed_at_ms: u64,
    },
    /// `source == RemoteOperator` named no matching `pending` request for this device (`PR-185.4`; 0 writes).
    UnknownRequest,
    /// The device is missing or revoked (`PR-110`; caller closes with `4403`).
    DeviceRevokedOrMissing,
    /// The tenant is archived (`MT-7`; caller answers `rejected` `archived_tenant`).
    TenantArchived,
}

/// Filters for [`TenantTx::list_uninstall_history`] (`MT-141.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallHistoryFilter {
    /// Optional site filter (independently verified to exist in this tenant).
    pub site_id: Option<Id>,
    /// Optional device filter (independently verified to exist in this tenant).
    pub device_id: Option<Id>,
    /// Optional source filter (`local` or `remote_operator`).
    pub source: Option<UninstallSource>,
    /// Composite `<confirmed_ms>:<id>` keyset cursor.
    pub after: Option<UninstallHistoryCursor>,
    /// Page size (`1..=200`).
    pub limit: u32,
}

impl Default for UninstallHistoryFilter {
    fn default() -> Self {
        Self { site_id: None, device_id: None, source: None, after: None, limit: UNINSTALL_HISTORY_PAGE }
    }
}

fn parse_time_source(raw: &str) -> Result<InventoryTimeSource, Error> {
    match raw {
        "server_estimate" => Ok(InventoryTimeSource::ServerEstimate),
        "device_wall_clock" => Ok(InventoryTimeSource::DeviceWallClock),
        _ => Err(Error::new(ErrorKind::Invalid, "a stored uninstall time_source is not known")),
    }
}

const fn time_source_str(ts: InventoryTimeSource) -> &'static str {
    match ts {
        InventoryTimeSource::ServerEstimate => "server_estimate",
        InventoryTimeSource::DeviceWallClock => "device_wall_clock",
    }
}

struct RequestRowRaw {
    id: sqlx::types::Uuid,
    device_id: sqlx::types::Uuid,
    requested_by: sqlx::types::Uuid,
    requested_by_display_name: Option<String>,
    status: String,
    requested_at_ms: i64,
    dispatched_at_ms: Option<i64>,
    resolved_at_ms: Option<i64>,
}

fn request_from_raw(row: RequestRowRaw) -> Result<DeviceUninstallRequestInfo, Error> {
    let status = DeviceUninstallRequestStatus::parse(&row.status)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored uninstall request status is not known"))?;
    Ok(DeviceUninstallRequestInfo {
        id: convert::id(row.id),
        device_id: convert::id(row.device_id),
        requested_by: convert::id(row.requested_by),
        requested_by_display_name: row.requested_by_display_name,
        status,
        requested_at_ms: convert::unsigned(row.requested_at_ms)?,
        dispatched_at_ms: row.dispatched_at_ms.map(convert::unsigned).transpose()?,
        resolved_at_ms: row.resolved_at_ms.map(convert::unsigned).transpose()?,
    })
}

struct HistoryRowRaw {
    id: sqlx::types::Uuid,
    report_id: sqlx::types::Uuid,
    site_id: sqlx::types::Uuid,
    device_id: sqlx::types::Uuid,
    device_hostname: Option<String>,
    agent_version: Option<String>,
    source: String,
    mechanism: String,
    actor_kind: String,
    operator_id: Option<sqlx::types::Uuid>,
    operator_display_name: Option<String>,
    actor_name: Option<String>,
    actor_sid: Option<String>,
    uninstall_request_id: Option<sqlx::types::Uuid>,
    reported_at_ms: i64,
    time_source: String,
    confirmed_at_ms: i64,
}

fn history_from_raw(row: HistoryRowRaw) -> Result<DeviceUninstallRecord, Error> {
    let source = UninstallSource::parse(&row.source)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored uninstall source is not known"))?;
    let mechanism = UninstallMechanism::parse(&row.mechanism)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored uninstall mechanism is not known"))?;
    let actor_kind = UninstallRecordActorKind::parse(&row.actor_kind)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored uninstall actor_kind is not known"))?;
    let time_source = parse_time_source(&row.time_source)?;
    Ok(DeviceUninstallRecord {
        id: convert::id(row.id),
        report_id: convert::id(row.report_id),
        site_id: convert::id(row.site_id),
        device_id: convert::id(row.device_id),
        device_hostname: row.device_hostname,
        agent_version: row.agent_version,
        source,
        mechanism,
        actor: UninstallActorInfo {
            kind: actor_kind,
            operator_id: row.operator_id.map(convert::id),
            operator_display_name: row.operator_display_name,
            name: row.actor_name,
            sid: row.actor_sid,
        },
        uninstall_request_id: row.uninstall_request_id.map(convert::id),
        reported_at_ms: convert::unsigned(row.reported_at_ms)?,
        time_source,
        confirmed_at_ms: convert::unsigned(row.confirmed_at_ms)?,
    })
}

impl TenantTx {
    /// Creates a pending operator-initiated remote uninstall request for `device_id`, or returns the
    /// existing pending request idempotently without writing a second audit entry (`MT-139.2`, `MT-140.2`,
    /// `MT-141.1`). Never marks `devices.agent_removed_at` or opens an `agent_removed` alert.
    ///
    /// Lock order: `Tenant (8, S)` held -> `Device (11, E)` -> `DeviceUninstallRequest (13, E, batch)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held or locks are out of order, or a database error.
    pub async fn request_device_uninstall(
        &mut self,
        request_id: &Id,
        device_id: &Id,
        requested_by: &Id,
        now_ms: u64,
    ) -> Result<RequestUninstallOutcome, Error> {
        self.request_device_uninstall_with_statement(request_id, device_id, requested_by, None, now_ms).await
    }

    /// Looks up the identifier of any currently `pending` uninstall request for `device_id` (`MT-288` item 2).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn pending_uninstall_request_id(&mut self, device_id: &Id) -> Result<Option<Id>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let id = sqlx::query_scalar!(
            "SELECT id FROM app.device_uninstall_requests
             WHERE tenant_id = $1 AND device_id = $2 AND status = 'pending'
             ORDER BY id ASC
             LIMIT 1",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(id.map(convert::id))
    }

    /// Creates a pending operator-initiated remote uninstall request, optionally carrying a verified
    /// `ownrmm.v1.protection` `kind = "remove_agent"` envelope (`MT-283`, `PF-23`, `PR-274`).
    ///
    /// If a pending request already exists (`AlreadyPending(existing)`): a supplied `statement` attaches only
    /// when `statement_id == existing.id`; otherwise returns [`RequestUninstallOutcome::StatementConflict`].
    ///
    /// Lock order: `Tenant (8, S)` held -> `Device (11, E)` -> `DeviceUninstallRequest (13, E, batch)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held or locks are out of order, or a database error.
    pub async fn request_device_uninstall_with_statement(
        &mut self,
        request_id: &Id,
        device_id: &Id,
        requested_by: &Id,
        statement: Option<(&Id, &str)>,
        now_ms: u64,
    ) -> Result<RequestUninstallOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device_id)?;
        let request_uuid = convert::uuid(request_id)?;
        let operator_uuid = convert::uuid(requested_by)?;
        self.held.check_batch(Place::DeviceUninstallRequest)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let device_row = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!",
                      agent_removed_at IS NOT NULL AS "agent_removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(device_row) = device_row else {
            return Ok(RequestUninstallOutcome::NotFound);
        };
        if device_row.revoked {
            return Ok(RequestUninstallOutcome::DeviceRevoked);
        }
        if device_row.agent_removed {
            return Ok(RequestUninstallOutcome::DeviceAlreadyRemoved);
        }

        // Place 13: lock any existing pending request for this device via ordered batch lock (`MT-140.1`).
        self.held.take_batch(Place::DeviceUninstallRequest, Hold::Exclusive)?;
        let existing = sqlx::query_as!(
            RequestRowRaw,
            r#"SELECT r.id,
                      r.device_id,
                      r.requested_by,
                      o.display_name AS "requested_by_display_name?",
                      r.status,
                      round(extract(epoch FROM r.requested_at) * 1000)::bigint AS "requested_at_ms!",
                      round(extract(epoch FROM r.dispatched_at) * 1000)::bigint AS "dispatched_at_ms?",
                      round(extract(epoch FROM r.resolved_at) * 1000)::bigint AS "resolved_at_ms?"
               FROM app.device_uninstall_requests AS r
               LEFT JOIN app.operators AS o ON o.id = r.requested_by
               WHERE r.tenant_id = $1 AND r.device_id = $2 AND r.status = 'pending'
               ORDER BY r.id ASC
               FOR NO KEY UPDATE OF r"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        if let Some(existing) = existing {
            let info = request_from_raw(existing)?;
            if let Some((stmt_id, stmt_json)) = statement {
                if *stmt_id != info.id {
                    return Ok(RequestUninstallOutcome::StatementConflict);
                }
                let existing_uuid = convert::uuid(&info.id)?;
                let updated = sqlx::query!(
                    "UPDATE app.device_uninstall_requests
                     SET statement = $3
                     WHERE tenant_id = $1 AND id = $2 AND statement IS DISTINCT FROM $3",
                    self.tenant,
                    existing_uuid,
                    stmt_json,
                )
                .execute(&mut *self.tx)
                .await?
                .rows_affected();
                if updated > 0 {
                    return Ok(RequestUninstallOutcome::StatementAttached(info));
                }
            }
            return Ok(RequestUninstallOutcome::AlreadyPending(info));
        }

        let stmt_json = statement.map(|(_, s)| s);
        let now = convert::ms(now_ms)?;
        sqlx::query!(
            "INSERT INTO app.device_uninstall_requests
                 (id, tenant_id, device_id, requested_by, status, requested_at, statement)
             VALUES ($1, $2, $3, $4, 'pending', 'epoch'::timestamptz + $5::bigint * interval '1 millisecond', $6)",
            request_uuid,
            self.tenant,
            device_uuid,
            operator_uuid,
            now,
            stmt_json,
        )
        .execute(&mut *self.tx)
        .await?;

        let display_name = sqlx::query_scalar!("SELECT display_name FROM app.operators WHERE id = $1", operator_uuid)
            .fetch_optional(&mut *self.tx)
            .await?;

        let mut detail = BTreeMap::from([("request_id".to_owned(), Value::Str(request_id.as_str().to_owned()))]);
        if statement.is_some() {
            detail.insert("signed".to_owned(), Value::Bool(true));
        }
        self.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(requested_by.clone()),
            action: "device.uninstall_request".to_owned(),
            target: Some(("device".to_owned(), Some(device_id.clone()))),
            detail,
        });

        Ok(RequestUninstallOutcome::Created(DeviceUninstallRequestInfo {
            id: request_id.clone(),
            device_id: device_id.clone(),
            requested_by: requested_by.clone(),
            requested_by_display_name: display_name,
            status: DeviceUninstallRequestStatus::Pending,
            requested_at_ms: now_ms,
            dispatched_at_ms: None,
            resolved_at_ms: None,
        }))
    }

    /// Reads the currently `pending` remote uninstall request for `device_id`, if any (`MT-139.2`, `PR-183`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn pending_uninstall_request(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<DeviceUninstallRequestInfo>, Error> {
        Ok(self.pending_uninstall_request_with_statement(device_id).await?.map(|(info, _)| info))
    }

    /// Reads the currently `pending` remote uninstall request for `device_id` together with its optional signed
    /// `remove_agent` envelope (`MT-283`, `PR-274`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn pending_uninstall_request_with_statement(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<(DeviceUninstallRequestInfo, Option<String>)>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let row = sqlx::query!(
            r#"SELECT r.id,
                      r.device_id,
                      r.requested_by,
                      o.display_name AS "requested_by_display_name?",
                      r.status,
                      round(extract(epoch FROM r.requested_at) * 1000)::bigint AS "requested_at_ms!",
                      round(extract(epoch FROM r.dispatched_at) * 1000)::bigint AS "dispatched_at_ms?",
                      round(extract(epoch FROM r.resolved_at) * 1000)::bigint AS "resolved_at_ms?",
                      r.statement
               FROM app.device_uninstall_requests AS r
               LEFT JOIN app.operators AS o ON o.id = r.requested_by
               WHERE r.tenant_id = $1 AND r.device_id = $2 AND r.status = 'pending'"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|r| {
            let statement = r.statement;
            let info = request_from_raw(RequestRowRaw {
                id: r.id,
                device_id: r.device_id,
                requested_by: r.requested_by,
                requested_by_display_name: r.requested_by_display_name,
                status: r.status,
                requested_at_ms: r.requested_at_ms,
                dispatched_at_ms: r.dispatched_at_ms,
                resolved_at_ms: r.resolved_at_ms,
            })?;
            Ok((info, statement))
        })
        .transpose()
    }

    /// Reads the confirmed uninstall record for `device_id`, if any (`MT-139.3`, `MT-141.3`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_uninstall_record(&mut self, device_id: &Id) -> Result<Option<DeviceUninstallRecord>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let row = sqlx::query_as!(
            HistoryRowRaw,
            r#"SELECT h.id,
                      h.report_id,
                      h.site_id,
                      h.device_id,
                      h.device_hostname,
                      h.agent_version,
                      h.source,
                      h.mechanism,
                      h.actor_kind,
                      h.operator_id,
                      o.display_name AS "operator_display_name?",
                      h.actor_name,
                      h.actor_sid,
                      h.uninstall_request_id,
                      round(extract(epoch FROM h.reported_at) * 1000)::bigint AS "reported_at_ms!",
                      h.time_source,
                      round(extract(epoch FROM h.confirmed_at) * 1000)::bigint AS "confirmed_at_ms!"
               FROM app.device_uninstall_history AS h
               LEFT JOIN app.operators AS o ON o.id = h.operator_id
               WHERE h.tenant_id = $1 AND h.device_id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(history_from_raw).transpose()
    }

    /// Records the first dispatch timestamp (`dispatched_at = coalesce(dispatched_at, now)`) for a pending
    /// remote uninstall request (`MT-140.2`, `PR-183`). Safely returns `false` without mutating anything if
    /// the tenant is archived, the device is revoked or already `agent_removed`, or the request is no longer
    /// `pending`.
    ///
    /// Lock order: `Tenant (8, S)` held -> `Device (11, E)` -> `DeviceUninstallRequest (13, E)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if locks are out of order, or a database error.
    pub async fn mark_uninstall_request_dispatched(
        &mut self,
        device_id: &Id,
        request_id: &Id,
        now_ms: u64,
    ) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device_id)?;
        let request_uuid = convert::uuid(request_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let active = sqlx::query_scalar!(
            r#"SELECT (t.archived_at IS NULL AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL) AS "active!"
               FROM app.devices AS d
               JOIN app.tenants AS t ON t.id = d.tenant_id
               WHERE d.tenant_id = $1 AND d.id = $2
               FOR NO KEY UPDATE OF d"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if active != Some(true) {
            return Ok(false);
        }

        self.held.take(Place::DeviceUninstallRequest, request_uuid, Hold::Exclusive)?;
        let now = convert::ms(now_ms)?;
        let updated = sqlx::query!(
            "UPDATE app.device_uninstall_requests
             SET dispatched_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND device_id = $2 AND id = $3 AND status = 'pending' AND dispatched_at IS NULL",
            self.tenant,
            device_uuid,
            request_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(updated.rows_affected() == 1)
    }

    /// Durably confirms an authenticated `agent.uninstall_report` inside one tenant-scoped transaction
    /// (`PR-184`, `PR-185`, `AL-17`, `AL-42`, `TM-50`, `MT-139`, `MT-140`).
    ///
    /// Lock order: `Tenant (8, S)` held -> `Device (11, E)` -> `Job (12, E, batch)` ->
    /// `DeviceUninstallRequest (13, E, batch)` -> `DeviceUninstallHistory (13, E)` ->
    /// `Site (13, E, batch)` -> `MonitorState (13, E, batch)` -> `Alert (13, E)` ->
    /// `SiteOfflineMember (13, E, batch)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if locks are out of order, [`ErrorKind::Invalid`] if the report fails
    /// `PR-184` validation, or a database error.
    pub async fn confirm_device_uninstall(
        &mut self,
        input: &ConfirmUninstallInput,
    ) -> Result<ConfirmUninstallOutcome, Error> {
        input.report.validate().map_err(|_| Error::new(ErrorKind::Invalid, "uninstall report failed validation"))?;
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(&input.device_id)?;
        let history_uuid = convert::uuid(&input.history_id)?;
        let report_uuid = convert::uuid(&input.report.report_id)?;

        // Verify downstream lock eligibility before mutating anything (`MT-95`).
        self.held.check_batch(Place::Job)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let device_row = sqlx::query!(
            r#"SELECT d.site_id,
                      d.hostname,
                      d.agent_version,
                      d.revoked_at IS NOT NULL AS "revoked!",
                      t.archived_at IS NOT NULL AS "tenant_archived!"
               FROM app.devices AS d
               JOIN app.tenants AS t ON t.id = d.tenant_id
               WHERE d.tenant_id = $1 AND d.id = $2
               FOR NO KEY UPDATE OF d"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(device_row) = device_row else {
            return Ok(ConfirmUninstallOutcome::DeviceRevokedOrMissing);
        };
        if device_row.tenant_archived {
            return Ok(ConfirmUninstallOutcome::TenantArchived);
        }
        if device_row.revoked {
            return Ok(ConfirmUninstallOutcome::DeviceRevokedOrMissing);
        }

        // Check existing confirmed uninstall history under exclusive Device lock (`PR-185.3`, `MT-82`).
        let existing_history = sqlx::query!(
            r#"SELECT report_id,
                      round(extract(epoch FROM confirmed_at) * 1000)::bigint AS "confirmed_at_ms!"
               FROM app.device_uninstall_history
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if let Some(existing) = existing_history {
            let confirmed_at_ms = convert::unsigned(existing.confirmed_at_ms)?;
            if existing.report_id == report_uuid {
                return Ok(ConfirmUninstallOutcome::Duplicate { confirmed_at_ms });
            }
            return Ok(ConfirmUninstallOutcome::AlreadyRemoved { confirmed_at_ms });
        }

        // Verify remote request existence under exclusive Device lock BEFORE mutating jobs (`PR-185.4`).
        let matched_remote: Option<(sqlx::types::Uuid, sqlx::types::Uuid)> = match input.report.source {
            UninstallSource::RemoteOperator => {
                let Some(ref req_id) = input.report.request_id else {
                    return Ok(ConfirmUninstallOutcome::UnknownRequest);
                };
                let req_uuid = convert::uuid(req_id)?;
                let found = sqlx::query!(
                    "SELECT id, requested_by
                     FROM app.device_uninstall_requests
                     WHERE tenant_id = $1 AND device_id = $2 AND id = $3 AND status = 'pending'",
                    self.tenant,
                    device_uuid,
                    req_uuid,
                )
                .fetch_optional(&mut *self.tx)
                .await?;
                let Some(found) = found else {
                    return Ok(ConfirmUninstallOutcome::UnknownRequest);
                };
                Some((found.id, found.requested_by))
            }
            UninstallSource::Local => None,
        };

        let now = convert::ms(input.now_ms)?;
        let reported_ms = convert::ms(input.report.collected_at_ms)?;

        // Place 12: end unfinished jobs as `interrupted` and erase `secret_env_sealed` (`TM-50`, `PR-185.6`).
        self.held.take_batch(Place::Job, Hold::Exclusive)?;
        let jobs_interrupted = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT j.id
                 FROM app.jobs AS j
                 WHERE j.tenant_id = $1 AND j.device_id = $2
                   AND j.state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')
                 ORDER BY j.id ASC
                 FOR NO KEY UPDATE OF j
             )
             UPDATE app.jobs AS j
             SET state = 'interrupted',
                 finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL,
                 cancel_resolved_at = CASE
                     WHEN j.cancelled_at IS NOT NULL THEN coalesce(j.cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                     ELSE NULL
                 END,
                 restore_reconcile_needed = false
             FROM targets
             WHERE j.tenant_id = $1 AND j.id = targets.id",
            self.tenant,
            device_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        // Place 13: DeviceUninstallRequest (confirm matching remote request or supersede unrelated pending).
        self.held.take_batch(Place::DeviceUninstallRequest, Hold::Exclusive)?;
        if let Some((req_uuid, _)) = matched_remote {
            let confirmed_req = sqlx::query!(
                "WITH targets AS MATERIALIZED (
                     SELECT r.id
                     FROM app.device_uninstall_requests AS r
                     WHERE r.tenant_id = $1 AND r.device_id = $2 AND r.id = $3 AND r.status = 'pending'
                     ORDER BY r.id ASC
                     FOR NO KEY UPDATE OF r
                 )
                 UPDATE app.device_uninstall_requests AS r
                 SET status = 'confirmed',
                     dispatched_at = coalesce(r.dispatched_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                     resolved_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                     statement = NULL
                 FROM targets
                 WHERE r.tenant_id = $1 AND r.id = targets.id",
                self.tenant,
                device_uuid,
                req_uuid,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
            if confirmed_req.rows_affected() != 1 {
                return Err(Error::new(ErrorKind::Invalid, "a locked pending uninstall request disappeared"));
            }
        } else {
            sqlx::query!(
                "WITH targets AS MATERIALIZED (
                     SELECT r.id
                     FROM app.device_uninstall_requests AS r
                     WHERE r.tenant_id = $1 AND r.device_id = $2 AND r.status = 'pending'
                     ORDER BY r.id ASC
                     FOR NO KEY UPDATE OF r
                 )
                 UPDATE app.device_uninstall_requests AS r
                 SET status = 'superseded_local',
                     resolved_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                     statement = NULL
                 FROM targets
                 WHERE r.tenant_id = $1 AND r.id = targets.id",
                self.tenant,
                device_uuid,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
        }

        // Resolve authoritative actor fields (`PR-185.4`, `PR-185.5`, `MT-139.3`).
        let (uninstall_request_uuid, actor_kind, operator_uuid, actor_name, actor_sid) = match matched_remote {
            Some((req_uuid, op_uuid)) => {
                (Some(req_uuid), UninstallRecordActorKind::Operator, Some(op_uuid), None, None)
            }
            None => (
                None,
                UninstallRecordActorKind::from(input.report.actor.kind),
                None,
                input.report.actor.name.clone(),
                input.report.actor.sid.clone(),
            ),
        };

        // Place 13: DeviceUninstallHistory (immutable insert, day-split timestamp for full PR-15 range).
        self.held.take(Place::DeviceUninstallHistory, history_uuid, Hold::Exclusive)?;
        sqlx::query!(
            "INSERT INTO app.device_uninstall_history
                 (id, tenant_id, site_id, device_id, report_id, uninstall_request_id, source, mechanism,
                  actor_kind, operator_id, actor_name, actor_sid, device_hostname, agent_version,
                  reported_at, time_source, confirmed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                     timezone('UTC', 'epoch'::timestamp
                         + make_interval(days => ($15::bigint / 86400000)::integer)
                         + ($15::bigint % 86400000) * interval '1 millisecond'),
                     $16,
                     'epoch'::timestamptz + $17::bigint * interval '1 millisecond')",
            history_uuid,
            self.tenant,
            device_row.site_id,
            device_uuid,
            report_uuid,
            uninstall_request_uuid,
            input.report.source.as_str(),
            input.report.mechanism.as_str(),
            actor_kind.as_str(),
            operator_uuid,
            actor_name.as_deref(),
            actor_sid.as_deref(),
            device_row.hostname.as_deref(),
            device_row.agent_version.as_deref(),
            reported_ms,
            time_source_str(input.report.time_source),
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        // Update device row (already held exclusively at place 11).
        sqlx::query!(
            "UPDATE app.devices
             SET agent_removed_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 connected = false,
                 policy_lease_until = NULL
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        // Place 13: Site batch (clear site_offline_lease_until on {d.site_id} U active member sites in
        // ascending UUID order, closing the site-move + uninstall lease race, `AL-17.2`, `MT-140.2`).
        self.held.take_batch(Place::Site, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT s.id
                 FROM app.sites AS s
                 WHERE s.tenant_id = $1
                   AND (
                       s.id = $2
                       OR EXISTS (
                           SELECT 1
                           FROM app.site_offline_members AS m
                           WHERE m.tenant_id = $1 AND m.device_id = $3
                             AND m.site_id = s.id AND m.recovered_at IS NULL
                       )
                   )
                 ORDER BY s.id ASC
                 FOR NO KEY UPDATE OF s
             )
             UPDATE app.sites AS s
             SET site_offline_lease_until = NULL
             FROM targets
             WHERE s.tenant_id = $1 AND s.id = targets.id",
            self.tenant,
            device_row.site_id,
            device_uuid,
        )
        .execute(&mut *self.tx)
        .await?;

        // Place 13: MonitorState batch (clear stale timers/leases for device-scoped monitors without
        // resolving any open security/health alerts, `PR-185.6`).
        self.held.take_batch(Place::MonitorState, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT m.id
                 FROM app.monitor_states AS m
                 WHERE m.tenant_id = $1 AND m.device_id = $2
                   AND (m.stale_due_at IS NOT NULL OR m.lease_until IS NOT NULL)
                 ORDER BY m.id ASC
                 FOR NO KEY UPDATE OF m
             )
             UPDATE app.monitor_states AS m
             SET stale_due_at = NULL,
                 lease_until = NULL
             FROM targets
             WHERE m.tenant_id = $1 AND m.id = targets.id",
            self.tenant,
            device_uuid,
        )
        .execute(&mut *self.tx)
        .await?;

        // Place 13: Alert — open deterministic `agent_removed` incident (`AL-4.1`, `AL-42`).
        let dedup_key = format!("{}:{}", AlertKind::AgentRemoved.as_str(), input.device_id);
        let alert_id = alert_incident_id(&self.tenant_id, &dedup_key, 1);
        let alert_uuid = convert::uuid(&alert_id)?;
        let open_event_id = alert_event_id(&self.tenant_id, &alert_id, 1);
        let open_event_uuid = convert::uuid(&open_event_id)?;
        let (alert_severity, alert_title) = match input.report.source {
            UninstallSource::Local => (AlertSeverity::High, "Agent removed locally"),
            UninstallSource::RemoteOperator => (AlertSeverity::Warning, "Agent removed by operator"),
        };

        let mut detail_map = BTreeMap::from([
            ("actor_kind".to_owned(), Value::Str(actor_kind.as_str().to_owned())),
            ("confirmed_at_ms".to_owned(), Value::Int(now)),
            ("mechanism".to_owned(), Value::Str(input.report.mechanism.as_str().to_owned())),
            ("report_id".to_owned(), Value::Str(input.report.report_id.as_str().to_owned())),
            ("reported_at_ms".to_owned(), Value::Int(reported_ms)),
            ("source".to_owned(), Value::Str(input.report.source.as_str().to_owned())),
            ("time_source".to_owned(), Value::Str(time_source_str(input.report.time_source).to_owned())),
        ]);
        if let Some(op_uuid) = operator_uuid {
            detail_map.insert("operator_id".to_owned(), Value::Str(convert::id(op_uuid).as_str().to_owned()));
        }
        if let Some(req_uuid) = uninstall_request_uuid {
            detail_map.insert("uninstall_request_id".to_owned(), Value::Str(convert::id(req_uuid).as_str().to_owned()));
        }
        if let Some(ref name) = actor_name {
            detail_map.insert("actor_name".to_owned(), Value::Str(name.clone()));
        }
        if let Some(ref sid) = actor_sid {
            detail_map.insert("actor_sid".to_owned(), Value::Str(sid.clone()));
        }
        let detail_json = String::from_utf8(json::to_canonical(&Value::Object(detail_map)))
            .map_err(|_| Error::new(ErrorKind::Invalid, "an alert detail is not UTF-8"))?;

        self.held.check_unknown_key(Place::Alert)?;
        let alert_row = sqlx::query!(
            r#"INSERT INTO app.alerts
                   (id, tenant_id, site_id, device_id, kind, severity, dedup_key, state, title, detail,
                    occurrences, opened_at, last_seen_at, notify_due_at, last_event_seq, last_event_id)
               VALUES ($1, $2, $3, $4, 'agent_removed', $5, $6, 'open', $7, $8::text::jsonb,
                       1,
                       'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                       1, $10)
               ON CONFLICT (tenant_id, dedup_key) WHERE state <> 'resolved'
               DO UPDATE SET
                   occurrences = CASE
                       WHEN app.alerts.occurrences < 2147483647 THEN app.alerts.occurrences + 1
                       ELSE 2147483647
                   END,
                   last_seen_at = EXCLUDED.last_seen_at,
                   detail = EXCLUDED.detail
               RETURNING id, (xmax = 0) AS "opened!""#,
            alert_uuid,
            self.tenant,
            device_row.site_id,
            device_uuid,
            alert_severity.as_str(),
            dedup_key,
            alert_title,
            detail_json,
            now,
            open_event_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        self.held.take(Place::Alert, alert_row.id, Hold::Exclusive)?;

        if alert_row.opened {
            sqlx::query!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                      actor_kind, actor_id, detail, occurred_at, notify_eligible)
                 VALUES ($1, $2, $3, 1, 'opened', 'open', $4, false, false,
                         'device', $5, $6::text::jsonb,
                         'epoch'::timestamptz + $7::bigint * interval '1 millisecond', true)",
                open_event_uuid,
                self.tenant,
                alert_row.id,
                alert_severity.as_str(),
                device_uuid,
                detail_json,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
        }

        // Place 13: SiteOfflineMember batch (synchronously close active offline membership, `AL-17.2`).
        self.held.take_batch(Place::SiteOfflineMember, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT m.id
                 FROM app.site_offline_members AS m
                 WHERE m.tenant_id = $1 AND m.device_id = $2 AND m.recovered_at IS NULL
                 ORDER BY m.id ASC
                 FOR NO KEY UPDATE OF m
             )
             UPDATE app.site_offline_members AS m
             SET recovered_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             FROM targets
             WHERE m.tenant_id = $1 AND m.id = targets.id",
            self.tenant,
            device_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        let stored_alert_id = convert::id(alert_row.id);

        // Tenant audit entry (`MT-141.4`).
        let mut audit_detail = BTreeMap::from([
            ("actor_kind".to_owned(), Value::Str(actor_kind.as_str().to_owned())),
            ("alert_id".to_owned(), Value::Str(stored_alert_id.as_str().to_owned())),
            ("mechanism".to_owned(), Value::Str(input.report.mechanism.as_str().to_owned())),
            ("report_id".to_owned(), Value::Str(input.report.report_id.as_str().to_owned())),
            ("source".to_owned(), Value::Str(input.report.source.as_str().to_owned())),
        ]);
        if let Some(op_uuid) = operator_uuid {
            audit_detail.insert("operator_id".to_owned(), Value::Str(convert::id(op_uuid).as_str().to_owned()));
        }
        if let Some(req_uuid) = uninstall_request_uuid {
            audit_detail
                .insert("uninstall_request_id".to_owned(), Value::Str(convert::id(req_uuid).as_str().to_owned()));
        }
        if let Some(ref name) = actor_name {
            audit_detail.insert("actor_name".to_owned(), Value::Str(name.clone()));
        }
        if let Some(ref sid) = actor_sid {
            audit_detail.insert("actor_sid".to_owned(), Value::Str(sid.clone()));
        }
        self.audit(AuditRecord {
            time_ms: input.now_ms,
            actor: AuditActor::Device(input.device_id.clone()),
            action: "device.agent_removed".to_owned(),
            target: Some(("device".to_owned(), Some(input.device_id.clone()))),
            detail: audit_detail,
        });

        let operator_display_name = match operator_uuid {
            Some(op_uuid) => {
                sqlx::query_scalar!("SELECT display_name FROM app.operators WHERE id = $1", op_uuid)
                    .fetch_optional(&mut *self.tx)
                    .await?
            }
            None => None,
        };

        let record = DeviceUninstallRecord {
            id: input.history_id.clone(),
            report_id: input.report.report_id.clone(),
            site_id: convert::id(device_row.site_id),
            device_id: input.device_id.clone(),
            device_hostname: device_row.hostname,
            agent_version: device_row.agent_version,
            source: input.report.source,
            mechanism: input.report.mechanism,
            actor: UninstallActorInfo {
                kind: actor_kind,
                operator_id: operator_uuid.map(convert::id),
                operator_display_name,
                name: actor_name,
                sid: actor_sid,
            },
            uninstall_request_id: uninstall_request_uuid.map(convert::id),
            reported_at_ms: input.report.collected_at_ms,
            time_source: input.report.time_source,
            confirmed_at_ms: input.now_ms,
        };

        Ok(ConfirmUninstallOutcome::Confirmed {
            record: Box::new(record),
            alert_id: stored_alert_id,
            alert_severity,
            jobs_interrupted,
        })
    }

    /// Paginated read of confirmed uninstall history for this tenant, ordered by `(confirmed_at DESC, id DESC)`
    /// with `limit + 1` lookahead (`MT-141.2`).
    ///
    /// Returns `Ok(None)` (`404 not_found`) if an explicit `site_id` or `device_id` filter does not exist in
    /// this tenant (checked independently so historical uninstalls at a prior site remain queryable).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn list_uninstall_history(
        &mut self,
        filter: &UninstallHistoryFilter,
    ) -> Result<Option<DeviceUninstallHistoryResponse>, Error> {
        let site_uuid = filter.site_id.as_ref().map(convert::uuid).transpose()?;
        if let Some(sid) = site_uuid {
            let exists = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM app.sites WHERE tenant_id = $1 AND id = $2) AS "exists!""#,
                self.tenant,
                sid,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            if !exists {
                return Ok(None);
            }
        }
        let device_uuid = filter.device_id.as_ref().map(convert::uuid).transpose()?;
        if let Some(did) = device_uuid {
            let exists = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM app.devices WHERE tenant_id = $1 AND id = $2) AS "exists!""#,
                self.tenant,
                did,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            if !exists {
                return Ok(None);
            }
        }

        let page_limit = filter.limit.clamp(1, UNINSTALL_HISTORY_PAGE_MAX);
        let fetch_limit = i64::from(page_limit) + 1;
        let source_str = filter.source.map(UninstallSource::as_str);
        let (after_ms, after_id) = match &filter.after {
            Some(c) => (Some(convert::ms(c.confirmed_ms)?), Some(convert::uuid(&c.id)?)),
            None => (None, None),
        };

        let rows = sqlx::query_as!(
            HistoryRowRaw,
            r#"SELECT h.id,
                      h.report_id,
                      h.site_id,
                      h.device_id,
                      h.device_hostname,
                      h.agent_version,
                      h.source,
                      h.mechanism,
                      h.actor_kind,
                      h.operator_id,
                      o.display_name AS "operator_display_name?",
                      h.actor_name,
                      h.actor_sid,
                      h.uninstall_request_id,
                      round(extract(epoch FROM h.reported_at) * 1000)::bigint AS "reported_at_ms!",
                      h.time_source,
                      round(extract(epoch FROM h.confirmed_at) * 1000)::bigint AS "confirmed_at_ms!"
               FROM app.device_uninstall_history AS h
               LEFT JOIN app.operators AS o ON o.id = h.operator_id
               WHERE h.tenant_id = $1
                 AND ($2::uuid IS NULL OR h.site_id = $2)
                 AND ($3::uuid IS NULL OR h.device_id = $3)
                 AND ($4::text IS NULL OR h.source = $4)
                 AND (
                     $5::bigint IS NULL
                     OR (h.confirmed_at, h.id) < (
                         'epoch'::timestamptz + $5::bigint * interval '1 millisecond',
                         $6::uuid
                     )
                 )
               ORDER BY h.confirmed_at DESC, h.id DESC
               LIMIT $7"#,
            self.tenant,
            site_uuid,
            device_uuid,
            source_str,
            after_ms,
            after_id,
            fetch_limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut items: Vec<DeviceUninstallRecord> =
            rows.into_iter().map(history_from_raw).collect::<Result<Vec<_>, _>>()?;
        let page_usize = usize::try_from(page_limit).unwrap_or(usize::MAX);
        let next_cursor = if items.len() > page_usize {
            items.truncate(page_usize);
            items
                .last()
                .map(|last| UninstallHistoryCursor { confirmed_ms: last.confirmed_at_ms, id: last.id.clone() }.encode())
        } else {
            None
        };
        Ok(Some(DeviceUninstallHistoryResponse { items, next_cursor }))
    }
}
