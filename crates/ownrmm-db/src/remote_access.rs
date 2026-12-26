//! Tenant remote-access allowlist, RustDesk relay settings, and per-device remote-access
//! observation storage (`docs/spec/multi-tenancy.md`, `MT-143` to `MT-145`; `docs/spec/protocol.md`,
//! `PR-188` to `PR-190`; `docs/spec/alerting.md`, `AL-43`, `AL-44`).

use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
use ownrmm_proto::remote_access::{
    MAX_ALLOWED_REMOTE_ACCESS_PRODUCTS, ObservedProcesses, ObservedRustDeskState, RemoteAccessReport,
    RustDeskConfigSource, RustDeskIdProblem, RustDeskObservationStatus, RustDeskRelayConfig, RustDeskServiceState,
};

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Maximum active devices returned per batch page for policy-change monitor re-evaluation (`MT-145.2`).
pub const ACTIVE_DEVICES_REEVAL_PAGE_MAX: u32 = 500;

/// Stored tenant remote-access policy (`app.tenant_settings`, `MT-143.1`, `MT-145`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantRemoteAccessPolicy {
    /// Sorted, deduplicated canonical catalog `product_id`s allowlisted for this tenant.
    pub allowed_products: Vec<String>,
    /// Configured tenant RustDesk relay identity (`D-19`), if any.
    pub rustdesk_relay: Option<RustDeskRelayConfig>,
    /// Last update timestamp of `app.tenant_settings` in Unix milliseconds.
    pub updated_ms: u64,
}

/// Outcome of updating a tenant's remote-access policy (`MT-144.2`, `MT-145.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdatedTenantRemoteAccessPolicy {
    /// Settings changed and were persisted; `changed_fields` is sorted from the closed vocabulary
    /// `["allowed_products", "rustdesk_relay_host", "rustdesk_relay_port", "rustdesk_relay_public_key"]`.
    Updated {
        /// Persisted policy after the update.
        policy: TenantRemoteAccessPolicy,
        /// Sorted closed-vocabulary field names that changed.
        changed_fields: Vec<&'static str>,
    },
    /// Effective settings were identical; `UPDATE` was skipped and caller writes `0` audit entries (`MT-72`).
    Unchanged(TenantRemoteAccessPolicy),
    /// No `tenant_settings` row exists for this tenant.
    NotFound,
}

/// Stored latest `remote_access.report` observation for one device (`app.device_remote_access_observations`, `MT-143.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRemoteAccessObservation {
    /// Server-generated row identifier (`MT-12`).
    pub id: Id,
    /// Owning device identifier.
    pub device_id: Id,
    /// Agent-supplied idempotency key from the latest committed report.
    pub report_id: Id,
    /// Per-process monotonic sequence reported by the agent.
    pub sequence: u64,
    /// Bounded running-process executable basename observation.
    pub processes: ObservedProcesses,
    /// Structured local RustDesk relay configuration observation.
    pub rustdesk: ObservedRustDeskState,
    /// Endpoint collection timestamp in Unix milliseconds (`PR-15`).
    pub collected_at_ms: u64,
    /// Source clock classification (`server_estimate` or `device_wall_clock`).
    pub time_source: InventoryTimeSource,
    /// Server receipt timestamp in Unix milliseconds (used for `AL-43`/`AL-44` freshness).
    pub received_at_ms: u64,
}

/// Input to [`TenantTx::record_device_remote_access_observation`] (`PR-188`, `PR-189`, `MT-143`, `MT-144`).
#[derive(Debug, Clone, Copy)]
pub struct RecordRemoteAccessObservationInput<'a> {
    /// Server-generated UUID used if inserting a new observation row (`MT-12`).
    pub row_id: &'a Id,
    /// Target device identifier.
    pub device_id: &'a Id,
    /// Validated `remote_access.report` frame.
    pub report: &'a RemoteAccessReport,
    /// Server wall clock in Unix milliseconds.
    pub now_ms: u64,
}

/// Outcome of committing a `remote_access.report` observation (`PR-189`, `MT-144.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordRemoteAccessObservationOutcome {
    /// Observation persisted cleanly; caller may immediately evaluate `AL-43` inside the same transaction.
    Stored(Box<DeviceRemoteAccessObservation>),
    /// Exact `report_id` was already committed previously; nothing was mutated.
    Duplicate,
    /// Owning tenant is archived (`MT-7`).
    ArchivedTenant,
    /// Device is missing or revoked (`PR-110`).
    DeviceRevoked,
    /// Device already has a confirmed `agent_removed_at` timestamp (`PR-186.3`).
    DeviceAgentRemoved,
}

fn parse_relay_tuple(
    host: Option<String>,
    port: Option<i32>,
    public_key: Option<String>,
) -> Result<Option<RustDeskRelayConfig>, Error> {
    match (host, port, public_key) {
        (None, None, None) => Ok(None),
        (Some(host), Some(port), Some(public_key)) => {
            let port = u16::try_from(port)
                .map_err(|_| Error::new(ErrorKind::Invalid, "stored rustdesk_relay_port out of u16 range"))?;
            let cfg = RustDeskRelayConfig { host, port, public_key };
            cfg.validate_canonical()
                .map_err(|_| Error::new(ErrorKind::Invalid, "stored rustdesk relay config is invalid"))?;
            Ok(Some(cfg))
        }
        _ => Err(Error::new(ErrorKind::Invalid, "stored rustdesk relay tuple is incomplete")),
    }
}

fn parse_observation_status(value: &str) -> Result<ObservationStatus, Error> {
    match value {
        "ok" => Ok(ObservationStatus::Ok),
        "partial" => Ok(ObservationStatus::Partial),
        "not_applicable" => Ok(ObservationStatus::NotApplicable),
        "access_denied" => Ok(ObservationStatus::AccessDenied),
        "unavailable" => Ok(ObservationStatus::Unavailable),
        _ => Err(Error::new(ErrorKind::Invalid, "stored processes_status is invalid")),
    }
}

const fn observation_status_str(status: ObservationStatus) -> &'static str {
    match status {
        ObservationStatus::Ok => "ok",
        ObservationStatus::Partial => "partial",
        ObservationStatus::NotApplicable => "not_applicable",
        ObservationStatus::AccessDenied => "access_denied",
        ObservationStatus::Unavailable => "unavailable",
    }
}

fn parse_time_source(value: &str) -> Result<InventoryTimeSource, Error> {
    match value {
        "server_estimate" => Ok(InventoryTimeSource::ServerEstimate),
        "device_wall_clock" => Ok(InventoryTimeSource::DeviceWallClock),
        _ => Err(Error::new(ErrorKind::Invalid, "stored time_source is invalid")),
    }
}

const fn time_source_str(source: InventoryTimeSource) -> &'static str {
    match source {
        InventoryTimeSource::ServerEstimate => "server_estimate",
        InventoryTimeSource::DeviceWallClock => "device_wall_clock",
    }
}

impl TenantTx {
    /// Reads this tenant's remote-access allowlist and configured RustDesk relay (`MT-143.1`, `MT-145.1`).
    ///
    /// Takes no row lock; safe on read-only snapshots (`begin_read`) and inside monitor evaluation.
    ///
    /// # Errors
    ///
    /// A database or stored-value decoding error.
    pub async fn tenant_remote_access_policy(&mut self) -> Result<Option<TenantRemoteAccessPolicy>, Error> {
        let row = sqlx::query!(
            r#"SELECT remote_access_allowed_products,
                      rustdesk_relay_host,
                      rustdesk_relay_port,
                      rustdesk_relay_public_key,
                      round(extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.tenant_settings
               WHERE tenant_id = $1 AND id = $1"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut allowed_products = row.remote_access_allowed_products;
        allowed_products.sort();
        allowed_products.dedup();
        let rustdesk_relay =
            parse_relay_tuple(row.rustdesk_relay_host, row.rustdesk_relay_port, row.rustdesk_relay_public_key)?;
        let updated_ms = convert::unsigned(row.updated_ms)?;
        Ok(Some(TenantRemoteAccessPolicy { allowed_products, rustdesk_relay, updated_ms }))
    }

    /// Updates this tenant's remote-access allowlist and configured RustDesk relay under `MT-95` / `MT-144.2`:
    /// requires `Place::Tenant` held at least `Shared` and takes `Place::TenantSettings (13, E)`
    /// `FOR NO KEY UPDATE`.
    ///
    /// Expects `allowed_products` to be validated, deduplicated, and sorted (`<= 64`) and `rustdesk_relay`
    /// to be canonically normalized (`PR-190`). Skips the `UPDATE` (preserving `updated_at`) when effective
    /// values are unchanged (`MT-72`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn update_tenant_remote_access_policy(
        &mut self,
        allowed_products: &[String],
        rustdesk_relay: Option<&RustDeskRelayConfig>,
        now_ms: u64,
    ) -> Result<UpdatedTenantRemoteAccessPolicy, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        if allowed_products.len() > MAX_ALLOWED_REMOTE_ACCESS_PRODUCTS {
            return Err(Error::new(ErrorKind::Invalid, "allowed_products exceeds per-tenant cap"));
        }
        let mut normalized_allowed = allowed_products.to_vec();
        normalized_allowed.sort();
        normalized_allowed.dedup();
        if normalized_allowed.len() != allowed_products.len() {
            return Err(Error::new(ErrorKind::Invalid, "allowed_products contains duplicates"));
        }
        let normalized_relay = match rustdesk_relay {
            Some(cfg) => Some(
                cfg.normalize()
                    .map_err(|_| Error::new(ErrorKind::Invalid, "rustdesk_relay failed canonical validation"))?,
            ),
            None => None,
        };
        let now = convert::ms(now_ms)?;

        // Place 13: lock this tenant's single settings row exclusively (MT-144.2).
        self.held.take(Place::TenantSettings, self.tenant, Hold::Exclusive)?;
        let existing = sqlx::query!(
            r#"SELECT remote_access_allowed_products,
                      rustdesk_relay_host,
                      rustdesk_relay_port,
                      rustdesk_relay_public_key,
                      round(extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.tenant_settings
               WHERE tenant_id = $1 AND id = $1
               FOR NO KEY UPDATE"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(existing) = existing else {
            return Ok(UpdatedTenantRemoteAccessPolicy::NotFound);
        };
        let mut current_allowed = existing.remote_access_allowed_products;
        current_allowed.sort();
        current_allowed.dedup();
        let current_relay = parse_relay_tuple(
            existing.rustdesk_relay_host,
            existing.rustdesk_relay_port,
            existing.rustdesk_relay_public_key,
        )?;
        let current_updated_ms = convert::unsigned(existing.updated_ms)?;

        let mut changed_fields = Vec::new();
        if current_allowed != normalized_allowed {
            changed_fields.push("allowed_products");
        }
        if current_relay.as_ref().map(|r| r.host.as_str()) != normalized_relay.as_ref().map(|r| r.host.as_str()) {
            changed_fields.push("rustdesk_relay_host");
        }
        if current_relay.as_ref().map(|r| r.port) != normalized_relay.as_ref().map(|r| r.port) {
            changed_fields.push("rustdesk_relay_port");
        }
        if current_relay.as_ref().map(|r| r.public_key.as_str())
            != normalized_relay.as_ref().map(|r| r.public_key.as_str())
        {
            changed_fields.push("rustdesk_relay_public_key");
        }

        if changed_fields.is_empty() {
            return Ok(UpdatedTenantRemoteAccessPolicy::Unchanged(TenantRemoteAccessPolicy {
                allowed_products: current_allowed,
                rustdesk_relay: current_relay,
                updated_ms: current_updated_ms,
            }));
        }

        let relay_host = normalized_relay.as_ref().map(|r| r.host.as_str());
        let relay_port = normalized_relay.as_ref().map(|r| i32::from(r.port));
        let relay_public_key = normalized_relay.as_ref().map(|r| r.public_key.as_str());

        sqlx::query!(
            r#"UPDATE app.tenant_settings
               SET remote_access_allowed_products = $2,
                   rustdesk_relay_host = $3,
                   rustdesk_relay_port = $4,
                   rustdesk_relay_public_key = $5,
                   updated_at = 'epoch'::timestamptz + $6::bigint * interval '1 millisecond'
               WHERE tenant_id = $1 AND id = $1"#,
            self.tenant,
            &normalized_allowed,
            relay_host,
            relay_port,
            relay_public_key,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(UpdatedTenantRemoteAccessPolicy::Updated {
            policy: TenantRemoteAccessPolicy {
                allowed_products: normalized_allowed,
                rustdesk_relay: normalized_relay,
                updated_ms: now_ms,
            },
            changed_fields,
        })
    }

    /// Reads the latest committed `remote_access.report` observation for one device (`MT-143.2`).
    ///
    /// Takes no row lock; safe on read-only snapshots and inside monitor evaluation.
    ///
    /// # Errors
    ///
    /// A database or stored-value decoding error.
    pub async fn device_remote_access_observation(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<DeviceRemoteAccessObservation>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let row = sqlx::query!(
            r#"SELECT id,
                      device_id,
                      report_id,
                      sequence,
                      processes_status,
                      running_processes,
                      rustdesk_status,
                      rustdesk_server_host,
                      rustdesk_server_port,
                      rustdesk_relay_host,
                      rustdesk_public_key,
                      rustdesk_config_source,
                      rustdesk_client_id,
                      rustdesk_service_version,
                      rustdesk_service_state,
                      rustdesk_client_id_problem,
                      round(extract(epoch FROM collected_at) * 1000)::bigint AS "collected_at_ms!",
                      time_source,
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_at_ms!"
               FROM app.device_remote_access_observations
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let processes_status = parse_observation_status(&row.processes_status)?;
        let processes = ObservedProcesses { status: processes_status, executables: row.running_processes };
        processes
            .validate()
            .map_err(|_| Error::new(ErrorKind::Invalid, "stored running_processes observation is invalid"))?;

        let rustdesk_status = RustDeskObservationStatus::parse(&row.rustdesk_status)
            .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored rustdesk_status is invalid"))?;
        let server_port = match row.rustdesk_server_port {
            Some(p) => Some(
                u16::try_from(p)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "stored rustdesk_server_port out of range"))?,
            ),
            None => None,
        };
        let config_source = match row.rustdesk_config_source.as_deref() {
            Some(s) => Some(
                RustDeskConfigSource::parse(s)
                    .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored rustdesk_config_source is invalid"))?,
            ),
            None => None,
        };
        let rustdesk = ObservedRustDeskState {
            status: rustdesk_status,
            server_host: row.rustdesk_server_host,
            server_port,
            relay_host: row.rustdesk_relay_host,
            public_key: row.rustdesk_public_key,
            config_source,
            // A server from before `P4.1a` can have written an ID and left the problem (migration 0036).
            client_id_problem: row
                .rustdesk_client_id_problem
                .as_deref()
                .filter(|_| row.rustdesk_client_id.is_none())
                .map(RustDeskIdProblem::read),
            client_id: row.rustdesk_client_id,
            service_version: row.rustdesk_service_version,
            service_state: row.rustdesk_service_state.as_deref().map(RustDeskServiceState::read),
        };
        rustdesk.validate().map_err(|_| Error::new(ErrorKind::Invalid, "stored rustdesk observation is invalid"))?;

        Ok(Some(DeviceRemoteAccessObservation {
            id: convert::id(row.id),
            device_id: convert::id(row.device_id),
            report_id: convert::id(row.report_id),
            sequence: convert::unsigned(row.sequence)?,
            processes,
            rustdesk,
            collected_at_ms: convert::unsigned(row.collected_at_ms)?,
            time_source: parse_time_source(&row.time_source)?,
            received_at_ms: convert::unsigned(row.received_at_ms)?,
        }))
    }

    /// Commits a validated `remote_access.report` for an active device under strict `MT-95` / `MT-144.2`
    /// lock order (`Tenant (8, S) -> Device (11, E) -> DeviceRemoteAccessObservation (13, E)`), leaving the
    /// transaction positioned before `Place::MonitorState` and `Place::Alert` so the caller can atomically
    /// evaluate `AL-43` in the same transaction (`PR-189.5`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn record_device_remote_access_observation(
        &mut self,
        input: &RecordRemoteAccessObservationInput<'_>,
    ) -> Result<RecordRemoteAccessObservationOutcome, Error> {
        input
            .report
            .validate()
            .map_err(|_| Error::new(ErrorKind::Invalid, "remote_access.report failed validation"))?;
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;

        let archived = sqlx::query_scalar!(
            r#"SELECT archived_at IS NOT NULL AS "archived!"
               FROM app.tenants
               WHERE id = $1"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(archived) = archived else {
            return Ok(RecordRemoteAccessObservationOutcome::ArchivedTenant);
        };
        if archived {
            return Ok(RecordRemoteAccessObservationOutcome::ArchivedTenant);
        }

        let device_uuid = convert::uuid(input.device_id)?;
        let row_uuid = convert::uuid(input.row_id)?;
        let report_uuid = convert::uuid(&input.report.report_id)?;
        let sequence = convert::ms(input.report.sequence)?;
        let collected_at_ms = convert::ms(input.report.collected_at_ms)?;
        let now = convert::ms(input.now_ms)?;

        // Place 11: lock the device row exclusively and verify it is neither revoked nor agent_removed.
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
            return Ok(RecordRemoteAccessObservationOutcome::DeviceRevoked);
        };
        if device_row.revoked {
            return Ok(RecordRemoteAccessObservationOutcome::DeviceRevoked);
        }
        if device_row.agent_removed {
            return Ok(RecordRemoteAccessObservationOutcome::DeviceAgentRemoved);
        }

        // Place 13: lock this device's observation row (keyed by device_uuid, before MonitorState / Alert).
        self.held.take(Place::DeviceRemoteAccessObservation, device_uuid, Hold::Exclusive)?;
        let existing = sqlx::query!(
            r#"SELECT id, report_id
               FROM app.device_remote_access_observations
               WHERE tenant_id = $1 AND device_id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let processes_status = observation_status_str(input.report.processes.status);
        let running_processes = &input.report.processes.executables;
        let rustdesk_status = input.report.rustdesk.status.as_str();
        let rustdesk_server_host = input.report.rustdesk.server_host.as_deref();
        let rustdesk_server_port = input.report.rustdesk.server_port.map(i32::from);
        let rustdesk_relay_host = input.report.rustdesk.relay_host.as_deref();
        let rustdesk_public_key = input.report.rustdesk.public_key.as_deref();
        let rustdesk_config_source = input.report.rustdesk.config_source.map(RustDeskConfigSource::as_str);
        let rustdesk_client_id = input.report.rustdesk.client_id.as_deref();
        let rustdesk_service_version = input.report.rustdesk.service_version.as_deref();
        let rustdesk_service_state = input.report.rustdesk.service_state.map(RustDeskServiceState::as_str);
        let rustdesk_client_id_problem = input.report.rustdesk.client_id_problem.map(RustDeskIdProblem::as_str);
        let time_source = time_source_str(input.report.time_source);

        let persisted_id = if let Some(existing) = existing {
            if existing.report_id == report_uuid {
                return Ok(RecordRemoteAccessObservationOutcome::Duplicate);
            }
            sqlx::query!(
                r#"UPDATE app.device_remote_access_observations
                   SET report_id = $3,
                       sequence = $4,
                       processes_status = $5,
                       running_processes = $6,
                       rustdesk_status = $7,
                       rustdesk_server_host = $8,
                       rustdesk_server_port = $9,
                       rustdesk_relay_host = $10,
                       rustdesk_public_key = $11,
                       rustdesk_config_source = $12,
                       rustdesk_client_id = $13,
                       rustdesk_service_version = $14,
                       collected_at = timezone(
                           'UTC',
                           'epoch'::timestamp
                               + make_interval(days => ($15::bigint / 86400000)::integer)
                               + ($15::bigint % 86400000) * interval '1 millisecond'
                       ),
                       time_source = $16,
                       received_at = 'epoch'::timestamptz + $17::bigint * interval '1 millisecond',
                       rustdesk_service_state = $18,
                       rustdesk_client_id_problem = $19
                   WHERE tenant_id = $1 AND device_id = $2"#,
                self.tenant,
                device_uuid,
                report_uuid,
                sequence,
                processes_status,
                running_processes,
                rustdesk_status,
                rustdesk_server_host,
                rustdesk_server_port,
                rustdesk_relay_host,
                rustdesk_public_key,
                rustdesk_config_source,
                rustdesk_client_id,
                rustdesk_service_version,
                collected_at_ms,
                time_source,
                now,
                rustdesk_service_state,
                rustdesk_client_id_problem,
            )
            .execute(&mut *self.tx)
            .await?;
            convert::id(existing.id)
        } else {
            sqlx::query!(
                r#"INSERT INTO app.device_remote_access_observations (
                       id, tenant_id, device_id, report_id, sequence,
                       processes_status, running_processes,
                       rustdesk_status, rustdesk_server_host, rustdesk_server_port,
                       rustdesk_relay_host, rustdesk_public_key, rustdesk_config_source,
                       rustdesk_client_id, rustdesk_service_version,
                       collected_at, time_source, received_at,
                       rustdesk_service_state, rustdesk_client_id_problem
                   ) VALUES (
                       $1, $2, $3, $4, $5,
                       $6, $7,
                       $8, $9, $10,
                       $11, $12, $13,
                       $14, $15,
                       timezone(
                           'UTC',
                           'epoch'::timestamp
                               + make_interval(days => ($16::bigint / 86400000)::integer)
                               + ($16::bigint % 86400000) * interval '1 millisecond'
                       ),
                       $17,
                       'epoch'::timestamptz + $18::bigint * interval '1 millisecond',
                       $19, $20
                   )"#,
                row_uuid,
                self.tenant,
                device_uuid,
                report_uuid,
                sequence,
                processes_status,
                running_processes,
                rustdesk_status,
                rustdesk_server_host,
                rustdesk_server_port,
                rustdesk_relay_host,
                rustdesk_public_key,
                rustdesk_config_source,
                rustdesk_client_id,
                rustdesk_service_version,
                collected_at_ms,
                time_source,
                now,
                rustdesk_service_state,
                rustdesk_client_id_problem,
            )
            .execute(&mut *self.tx)
            .await?;
            input.row_id.clone()
        };

        Ok(RecordRemoteAccessObservationOutcome::Stored(Box::new(DeviceRemoteAccessObservation {
            id: persisted_id,
            device_id: input.device_id.clone(),
            report_id: input.report.report_id.clone(),
            sequence: input.report.sequence,
            processes: input.report.processes.clone(),
            rustdesk: input.report.rustdesk.clone(),
            collected_at_ms: input.report.collected_at_ms,
            time_source: input.report.time_source,
            received_at_ms: input.now_ms,
        })))
    }

    /// Lists a bounded keyset page of active (`revoked_at IS NULL AND agent_removed_at IS NULL`) device IDs
    /// in ascending UUID order for background monitor re-evaluation after a tenant remote-access policy update
    /// (`MT-145.2`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn list_active_device_ids_page(&mut self, after: Option<&Id>, limit: u32) -> Result<Vec<Id>, Error> {
        let clamped = i64::from(limit.clamp(1, ACTIVE_DEVICES_REEVAL_PAGE_MAX));
        let rows = match after {
            Some(cursor) => {
                let cursor_uuid = convert::uuid(cursor)?;
                sqlx::query_scalar!(
                    r#"SELECT id
                       FROM app.devices
                       WHERE tenant_id = $1
                         AND revoked_at IS NULL
                         AND agent_removed_at IS NULL
                         AND id > $2
                       ORDER BY id ASC
                       LIMIT $3"#,
                    self.tenant,
                    cursor_uuid,
                    clamped,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
            None => {
                sqlx::query_scalar!(
                    r#"SELECT id
                       FROM app.devices
                       WHERE tenant_id = $1
                         AND revoked_at IS NULL
                         AND agent_removed_at IS NULL
                       ORDER BY id ASC
                       LIMIT $2"#,
                    self.tenant,
                    clamped,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
        };
        Ok(rows.into_iter().map(convert::id).collect())
    }
}
