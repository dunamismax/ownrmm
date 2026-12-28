//! Tenant remote-access allowlist, RustDesk relay policy API, 3-source `unapproved_remote_access`
//! monitor evaluation, and bounded background policy re-evaluation worker (`P2.6` Session 2;
//! `docs/spec/remote-access-catalog.md`; `docs/spec/alerting.md`, `AL-43`, `AL-44`;
//! `docs/spec/protocol.md`, `PR-187` to `PR-190`; `docs/spec/multi-tenancy.md`, `MT-143` to `MT-145`).
//!
//! Two operator routes:
//! - `GET /api/v1/tenants/{tenant_id}/remote-access-policy` (`Action::SeeDevices`, all four roles,
//!   read-only `REPEATABLE READ, READ ONLY` snapshot, never renews session `Q-45`, `0` audit entries).
//! - `PUT /api/v1/tenants/{tenant_id}/remote-access-policy` (`Action::ChangeTenantSettings`,
//!   `super_admin` and `tenant_admin`, ruling out `Condition::LoosensTenantSetting` so no step-up is
//!   required; `403` for `technician` and `auditor`; `404` for foreign tenant; `409` for `super_admin`
//!   and `404` for tenant roles on archived tenant; `0` audit entries on no-op, `1` tenant audit entry
//!   `tenant.remote_access_policy_update` on change; wakes [`RemoteAccessReevaluator`] inside
//!   `commit_then`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::cross_tenant::Claimed;
use ownrmm_db::{
    AuditRecord, DeviceRemoteAccessObservation, Hold, TenantRemoteAccessPolicy, TenantScope, TenantTx,
    UpdatedTenantRemoteAccessPolicy,
};
use ownrmm_policy::monitor::{
    AlertMutation, EvalOutcome, MonitorEval, MonitorObservation, MonitorPolicyConfig, MonitorSnapshot, evaluate_monitor,
};
use ownrmm_policy::remote_access::{
    REMOTE_ACCESS_CATALOG_VERSION, RemoteAccessMonitorInput, catalog_entries, evaluate_rustdesk_relay_identity,
    evaluate_unapproved_remote_access, extract_tracked_sources, is_observation_fresh,
    validate_allowed_remote_access_products,
};
use ownrmm_proto::alert::{MonitorKind, MonitorPhase};
use ownrmm_proto::api::{
    DeviceRemoteAccessSummary, RustDeskConnectRequest, RustDeskConnectResponse, SMALL_REQUEST_BYTES,
    TenantRemoteAccessPolicyResponse, UpdateTenantRemoteAccessPolicyRequest,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, Sha256Hex, hex_encode};
use ownrmm_proto::inventory::{InventorySection, InventorySectionData, ObservationStatus, Observed, SoftwarePackage};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::remote_access::{
    RUSTDESK_RELAY_STALE_AFTER_MS, RustDeskObservationStatus, RustDeskRelayConfig, RustDeskServiceState,
    format_rustdesk_launch_uri, is_valid_rustdesk_client_id,
};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, watch};

use crate::access::Granted;
use crate::authz::{Condition, Facts};
use crate::entropy::new_id;
use crate::log::{Log, Value as Logged};
use crate::monitor_worker::{
    MonitorCommitResult, MonitorEventActor, MonitorWorkerError, canonical_object_json, event_writes_from_planned,
    snapshot_from_record, transition_from_mutation, write_from_snapshot,
};
use crate::policy_api::DEVICE_PARAMETER;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};

/// Maximum JSON byte length accepted when parsing internal `monitor_states.last_detail` metadata (`AL-43.3`).
const MONITOR_DETAIL_PARSE_LIMIT: usize = 65_536;

/// Default maximum distinct tenants queued in [`RemoteAccessReevaluator`] (`MT-145.2`).
pub const DEFAULT_REMOTE_ACCESS_REEVAL_QUEUE_MAX: usize = 1_024;

/// Default active devices listed per keyset page during policy-change re-evaluation (`MT-145.2`, clamped `1..=500`).
pub const DEFAULT_REMOTE_ACCESS_REEVAL_BATCH_LIMIT: u32 = 100;

/// Default maximum device pages processed per pass before yielding (`MT-145.2`).
pub const DEFAULT_REMOTE_ACCESS_REEVAL_MAX_BATCHES_PER_PASS: usize = 25;

/// Minimum interval between rate-limited queue-overflow warning logs.
const REEVAL_DROP_LOG_MIN_INTERVAL_MS: u64 = 10_000;

/// Domain separation prefix for `ra:policy:<updated_ms>:<policy_sha16>` (`AL-43.5`).
const POLICY_OBSERVATION_KEY_PREFIX: &[u8] = b"ownrmm.v1.ra_policy_key\0";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn reject_non_empty_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_some_and(|q| !q.is_empty()) { Err(Refusal::BadRequest) } else { Ok(()) }
}

fn policy_response(policy: TenantRemoteAccessPolicy) -> TenantRemoteAccessPolicyResponse {
    TenantRemoteAccessPolicyResponse {
        catalog_version: REMOTE_ACCESS_CATALOG_VERSION.to_owned(),
        catalog: catalog_entries(),
        allowed_products: policy.allowed_products,
        rustdesk_relay: policy.rustdesk_relay,
        updated_ms: policy.updated_ms,
    }
}

/// Builds the additive [`DeviceRemoteAccessSummary`] embedded on `DeviceInfo` (`MT-145.3`, `P4.1a`). The ID is in it only if
/// `may_start_a_session`: whoever asks has a role that may, and the PC is still one of the tenant's (`MT-271`).
#[must_use]
pub(crate) fn device_remote_access_summary(
    obs: &DeviceRemoteAccessObservation,
    tenant_relay: Option<&RustDeskRelayConfig>,
    may_start_a_session: bool,
    now_ms: u64,
) -> DeviceRemoteAccessSummary {
    let verdict = evaluate_rustdesk_relay_identity(
        tenant_relay,
        Some(&obs.rustdesk),
        Some(obs.received_at_ms),
        now_ms,
        RUSTDESK_RELAY_STALE_AFTER_MS,
    );
    DeviceRemoteAccessSummary {
        collected_at_ms: obs.collected_at_ms,
        time_source: obs.time_source,
        received_at_ms: obs.received_at_ms,
        processes_status: obs.processes.status,
        running_process_count: u32::try_from(obs.processes.executables.len()).unwrap_or(u32::MAX),
        rustdesk_status: obs.rustdesk.status,
        rustdesk_server_host: obs.rustdesk.server_host.clone(),
        rustdesk_server_port: obs.rustdesk.server_port,
        rustdesk_relay_host: obs.rustdesk.relay_host.clone(),
        rustdesk_public_key: obs.rustdesk.public_key.clone(),
        rustdesk_relay_verdict: verdict.code(),
        rustdesk_client_id: obs.rustdesk.client_id.clone().filter(|_| may_start_a_session),
        rustdesk_client_id_withheld: obs.rustdesk.client_id.is_some() && !may_start_a_session,
        rustdesk_client_id_problem: obs.rustdesk.client_id_problem,
        rustdesk_service_version: obs.rustdesk.service_version.clone(),
        rustdesk_service_state: obs.rustdesk.service_state,
    }
}

/// `GET /api/v1/tenants/{tenant_id}/remote-access-policy`: reads the dated remote-access catalog,
/// tenant allowlist, and configured RustDesk relay identity (`MT-145.1`, `Q-45`).
///
/// Sits behind `Action::SeeDevices` (all four roles; no step-up; `404` for foreign tenant; archived
/// tenant returns `200` for `super_admin` and `404` for tenant roles). Uses a `REPEATABLE READ, READ ONLY`
/// snapshot, never renews the session, rejects non-empty query strings (`400`), and writes `0` audit entries.
pub async fn show(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_show(&state.0, granted, request.uri().query()).await)
}

async fn try_show(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let policy = reading.tx.tenant_remote_access_policy().await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &policy_response(policy)))
}

/// `PUT /api/v1/tenants/{tenant_id}/remote-access-policy`: replaces the tenant's allowlisted remote-access
/// product IDs and configured RustDesk relay identity (`MT-144.2`, `MT-145.2`).
///
/// Sits behind `Action::ChangeTenantSettings` (`super_admin` and `tenant_admin`), ruling out
/// `Condition::LoosensTenantSetting` because remote-access policy modifies neither `signed_script_mode`
/// nor `technician_terminals`. Rejects non-empty query strings (`400`), validates all inputs before taking
/// the operator's turn, skips `UPDATE` and writes `0` audit entries when effective values are unchanged
/// (`MT-72`), writes `1` `tenant.remote_access_policy_update` audit entry (zero secrets) on change, and
/// synchronously wakes [`RemoteAccessReevaluator`] inside `commit_then`.
pub async fn update(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_update(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_update(state: &Shared, granted: Granted, query: Option<&str>, body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::LoosensTenantSetting))?;
    reject_non_empty_query(query)?;
    let req: UpdateTenantRemoteAccessPolicyRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;

    // Validate and canonically normalize inputs BEFORE acquiring the operator's turn or a DB connection (`MT-95`).
    let allowed_products =
        validate_allowed_remote_access_products(&req.allowed_products).map_err(|_| Refusal::BadRequest)?;
    let rustdesk_relay =
        req.rustdesk_relay.as_ref().map(RustDeskRelayConfig::normalize).transpose().map_err(|_| Refusal::BadRequest)?;

    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let outcome = change
        .tx
        .update_tenant_remote_access_policy(&allowed_products, rustdesk_relay.as_ref(), now_ms)
        .await
        .map_err(failed)?;

    match outcome {
        UpdatedTenantRemoteAccessPolicy::NotFound => Err(Refusal::NotFound),
        UpdatedTenantRemoteAccessPolicy::Unchanged(policy) => {
            // Pure no-op: UPDATE skipped, 0 audit entries, no background re-evaluation wakeup (`MT-72`).
            change.commit(state).await?;
            Ok(respond::body(StatusCode::OK, &policy_response(policy)))
        }
        UpdatedTenantRemoteAccessPolicy::Updated { policy, changed_fields } => {
            let mut detail = BTreeMap::new();
            detail.insert(
                "allowed_products".to_owned(),
                Value::Array(policy.allowed_products.iter().map(|id| Value::Str(id.clone())).collect()),
            );
            detail.insert(
                "allowed_products_count".to_owned(),
                Value::Int(i64::try_from(policy.allowed_products.len()).unwrap_or(i64::MAX)),
            );
            detail.insert(
                "changed_fields".to_owned(),
                Value::Array(changed_fields.iter().map(|field| Value::Str((*field).to_owned())).collect()),
            );
            detail.insert("rustdesk_relay_configured".to_owned(), Value::Bool(policy.rustdesk_relay.is_some()));
            if let Some(relay) = &policy.rustdesk_relay {
                detail.insert("rustdesk_relay_host".to_owned(), Value::Str(relay.host.clone()));
                detail.insert("rustdesk_relay_port".to_owned(), Value::Int(i64::from(relay.port)));
            }

            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(actor),
                action: "tenant.remote_access_policy_update".to_owned(),
                target: Some(("tenant".to_owned(), Some(tenant_id.clone()))),
                detail,
            });

            let reeval = state.remote_access_reeval.clone();
            let reeval_tenant = tenant_id;
            // Wake the bounded background re-evaluation worker inside `commit_then` so an operator disconnect
            // mid-commit can never skip fleet re-evaluation (`MT-145.2`).
            change
                .commit_then(state, move || {
                    reeval.enqueue_tenant(reeval_tenant);
                })
                .await?;
            Ok(respond::body(StatusCode::OK, &policy_response(policy)))
        }
    }
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/rustdesk/connect`: atomically records a
/// `device.rustdesk_launch_request` entry in the tenant audit chain and returns the canonical
/// `rustdesk://<id>` launch URI (`MT-273` to `MT-275`, `P4.1b`).
///
/// Sits behind `Action::StartRustDesk` (`super_admin`, `tenant_admin`, and `technician`; `403` for
/// `auditor`; `404` for foreign tenant; `StepUp::Never`; `POST` requires operator `Origin` and renews
/// the session). Stores no RustDesk password, makes no outbound call, and sends no agent frame
/// (`PR-149`, `PR-152`, `TM-18`, `TM-38`, `SI-33`).
pub async fn connect(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_connect(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_connect(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let device_id = parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)?;
    let req: RustDeskConnectRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;

    // Validate optional `expected_rustdesk_client_id` before acquiring the operator's turn or a DB connection (`MT-273`, `MT-274`).
    if let Some(expected) = req.expected_rustdesk_client_id.as_deref()
        && !is_valid_rustdesk_client_id(expected)
    {
        return Err(Refusal::BadRequest);
    }

    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    // Exact MT-95 lock order: Operator (2, E) -> Session (3, E) -> Tenant (8, S) -> [Role (9, S)].
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;

    // Place 11 (`Device`, E, FOR NO KEY UPDATE): check existence, revocation, and agent removal in `MT-274` precedence.
    let locked = change.tx.lock_devices_for_run(std::slice::from_ref(&device_id)).await.map_err(failed)?;
    let Some(device_lock) = locked.first() else {
        return Err(Refusal::NotFound);
    };
    if device_lock.revoked {
        return Err(Refusal::DeviceRevoked);
    }
    if device_lock.agent_removed {
        return Err(Refusal::DeviceAgentRemoved);
    }

    let obs = change
        .tx
        .device_remote_access_observation(&device_id)
        .await
        .map_err(failed)?
        .ok_or(Refusal::RustDeskUnavailable)?;
    if obs.rustdesk.status == RustDeskObservationStatus::NotInstalled
        || obs.rustdesk.service_state == Some(RustDeskServiceState::NotRegistered)
    {
        return Err(Refusal::RustDeskUnavailable);
    }
    let client_id = obs
        .rustdesk
        .client_id
        .as_deref()
        .filter(|id| is_valid_rustdesk_client_id(id))
        .ok_or(Refusal::RustDeskUnavailable)?;
    let launch_uri = format_rustdesk_launch_uri(client_id).map_err(|_| Refusal::RustDeskUnavailable)?;

    if let Some(expected) = req.expected_rustdesk_client_id.as_deref()
        && expected != client_id
    {
        return Err(Refusal::RustDeskIdChanged);
    }

    let policy = change.tx.tenant_remote_access_policy().await.map_err(failed)?;
    let tenant_relay = policy.as_ref().and_then(|p| p.rustdesk_relay.as_ref());
    let device_detail = change.tx.device_detail(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;

    let verdict = evaluate_rustdesk_relay_identity(
        tenant_relay,
        Some(&obs.rustdesk),
        Some(obs.received_at_ms),
        now_ms,
        RUSTDESK_RELAY_STALE_AFTER_MS,
    );
    let verdict_code = verdict.code();
    // `MT-273`: observation freshness is independent of whether a tenant relay is configured.
    let observation_stale = !is_observation_fresh(obs.received_at_ms, now_ms, RUSTDESK_RELAY_STALE_AFTER_MS);

    // `MT-275`: fixed vocabulary and UUIDs only; never record `rustdesk_client_id`, `expected_rustdesk_client_id`, or `launch_uri`.
    let mut detail = BTreeMap::new();
    detail.insert("outcome".to_owned(), Value::Str("launch_requested".to_owned()));
    detail.insert("rustdesk_observation_stale".to_owned(), Value::Bool(observation_stale));
    detail.insert("rustdesk_relay_verdict".to_owned(), Value::Str(verdict_code.as_str().to_owned()));
    if let Some(service_state) = obs.rustdesk.service_state {
        detail.insert("rustdesk_service_state".to_owned(), Value::Str(service_state.as_str().to_owned()));
    }
    detail.insert("rustdesk_status".to_owned(), Value::Str(obs.rustdesk.status.as_str().to_owned()));
    detail.insert("site_id".to_owned(), Value::Str(device_detail.summary.site.as_str().to_owned()));

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "device.rustdesk_launch_request".to_owned(),
        target: Some(("device".to_owned(), Some(device_id.clone()))),
        detail,
    });

    // Place 14 (`TenantHead`, E) + re-judge session/time limits + atomic COMMIT.
    change.commit(state).await?;

    let response = RustDeskConnectResponse {
        device_id,
        rustdesk_client_id: client_id.to_owned(),
        launch_uri,
        audit_recorded_ms: now_ms,
        rustdesk_status: obs.rustdesk.status,
        rustdesk_service_state: obs.rustdesk.service_state,
        rustdesk_relay_verdict: verdict_code,
        observation_stale,
    };
    Ok(respond::body(StatusCode::OK, &response))
}

// =========================================================================================================
// Atomic 3-source `unapproved_remote_access` monitor evaluation (`AL-43`, `AL-44`, `MT-144.2`, `PR-189.5`)
// =========================================================================================================

/// What triggered an `AL-43` `unapproved_remote_access` monitor evaluation.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RemoteAccessEvalTrigger<'a> {
    /// Newly committed `remote_access.report` observation (`PR-189.5`).
    Observation(&'a DeviceRemoteAccessObservation),
    /// Newly committed or refreshed `inventory.software` / `inventory.services` section (`AL-43.1`).
    Inventory {
        /// Either `InventorySection::Software` or `InventorySection::Services`.
        section: InventorySection,
        /// Committed inventory section generation.
        generation: u64,
        /// Committed inventory section SHA-256.
        section_sha256: Sha256Hex,
    },
    /// Background fleet re-evaluation after a tenant remote-access policy update (`MT-145.2`).
    PolicyUpdate,
}

/// Computes the collision-free `AL-43.5` observation key `ra:policy:<updated_ms>:<policy_sha16>`
/// where `<policy_sha16>` is the first 16 lowercase hex chars of
/// `SHA-256("ownrmm.v1.ra_policy_key\0" || canonical_policy_json)`.
#[must_use]
pub(crate) fn policy_observation_key(policy: &TenantRemoteAccessPolicy) -> String {
    let mut map = BTreeMap::new();
    map.insert(
        "allowed_products".to_owned(),
        Value::Array(policy.allowed_products.iter().map(|id| Value::Str(id.clone())).collect()),
    );
    if let Some(relay) = &policy.rustdesk_relay {
        let mut relay_map = BTreeMap::new();
        relay_map.insert("host".to_owned(), Value::Str(relay.host.clone()));
        relay_map.insert("port".to_owned(), Value::Int(i64::from(relay.port)));
        relay_map.insert("public_key".to_owned(), Value::Str(relay.public_key.clone()));
        map.insert("rustdesk_relay".to_owned(), Value::Object(relay_map));
    } else {
        map.insert("rustdesk_relay".to_owned(), Value::Null);
    }
    let canonical = json::to_canonical(&Value::Object(map));
    let mut hasher = Sha256::new();
    hasher.update(POLICY_OBSERVATION_KEY_PREFIX);
    hasher.update(&canonical);
    let digest = hasher.finalize();
    let policy_sha16 = hex_encode(&digest[..8]);
    format!("ra:policy:{}:{policy_sha16}", policy.updated_ms)
}

fn observation_key_for_trigger(
    trigger: RemoteAccessEvalTrigger<'_>,
    policy: &TenantRemoteAccessPolicy,
) -> (String, bool) {
    match trigger {
        RemoteAccessEvalTrigger::Observation(obs) => (format!("ra:obs:{}", obs.report_id), true),
        RemoteAccessEvalTrigger::Inventory { section, generation, section_sha256 } => {
            let prefix = match section {
                InventorySection::Software => "sw",
                InventorySection::Services => "svc",
                _ => "inv",
            };
            let sha16 = hex_encode(&section_sha256.0[..8]);
            (format!("ra:{prefix}:{generation}:{sha16}"), true)
        }
        RemoteAccessEvalTrigger::PolicyUpdate => (policy_observation_key(policy), false),
    }
}

fn parse_last_detail_map(last_detail_json: &str) -> Option<BTreeMap<String, Value>> {
    match json::parse(last_detail_json.as_bytes(), MONITOR_DETAIL_PARSE_LIMIT) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

/// Evaluates `AL-43` `unapproved_remote_access` inside an already-open [`TenantTx`] that holds
/// `Place::Tenant (8, S)` (active) and `Place::Device (11, E)` (non-revoked, non-`agent_removed`),
/// strictly before `Place::MonitorState` / `Place::Alert` (`MT-95`, `MT-144.2`, `PR-189.5`).
///
/// Returns `(MonitorCommitResult, wrote)` where `wrote` indicates whether `app.monitor_states` /
/// `app.alerts` was mutated in this transaction.
///
/// # Errors
///
/// [`MonitorWorkerError`] on config, entropy, canonical encoding, or database/lock-order error.
pub(crate) async fn evaluate_unapproved_remote_access_in_tx(
    tx: &mut TenantTx,
    tenant_id: &Id,
    device_id: &Id,
    site_id: Option<Id>,
    now_ms: u64,
    trigger: RemoteAccessEvalTrigger<'_>,
) -> Result<(MonitorCommitResult, bool), MonitorWorkerError> {
    let config = MonitorPolicyConfig::for_kind(MonitorKind::UnapprovedRemoteAccess);
    config.validate()?;
    let dedup_key = format!("unapproved_remote_access:{device_id}");

    // Place 13 (`MonitorState`, E): lock existing monitor row first so sticky `tracked_sources` is read
    // atomically against any concurrent observation or policy evaluation (`AL-43.3`, `MT-144.2`).
    let existing = tx.lock_monitor_state_by_key(&dedup_key).await?;
    let active_alert_open = existing.as_ref().is_some_and(|rec| rec.alert_id.is_some());
    let parsed_detail = existing.as_ref().and_then(|rec| parse_last_detail_map(&rec.last_detail_json));
    let previously_tracked = extract_tracked_sources(active_alert_open, parsed_detail.as_ref());

    // Read-only lookups inside the same transaction (zero extra row locks).
    let policy = tx.tenant_remote_access_policy().await?.unwrap_or(TenantRemoteAccessPolicy {
        allowed_products: Vec::new(),
        rustdesk_relay: None,
        updated_ms: 0,
    });
    let sw_snapshot = tx.device_inventory_section(device_id, InventorySection::Software).await?.flatten();
    let svc_snapshot = tx.device_inventory_section(device_id, InventorySection::Services).await?.flatten();
    let loaded_obs = match trigger {
        RemoteAccessEvalTrigger::Observation(_) => None,
        RemoteAccessEvalTrigger::Inventory { .. } | RemoteAccessEvalTrigger::PolicyUpdate => {
            tx.device_remote_access_observation(device_id).await?
        }
    };
    let active_obs = match trigger {
        RemoteAccessEvalTrigger::Observation(obs) => Some(obs),
        RemoteAccessEvalTrigger::Inventory { .. } | RemoteAccessEvalTrigger::PolicyUpdate => loaded_obs.as_ref(),
    };

    // `AL-43.3` / `IN-3`: if unloaded user profile inspection is incomplete (`Partial`, `Unavailable`, or
    // `AccessDenied`), downgrade the effective software status view to `Partial` so `fresh_ok_sources` never
    // falsely resolves an open incident while still alerting on any readable unapproved packages.
    let effective_software: Option<(Cow<'_, Observed<Vec<SoftwarePackage>>>, u64)> =
        sw_snapshot.as_ref().and_then(|snap| match &snap.payload {
            InventorySectionData::Software(sw) => {
                let obs = if sw.packages.status == ObservationStatus::Ok
                    && !matches!(sw.unloaded_profiles.status, ObservationStatus::Ok | ObservationStatus::NotApplicable)
                {
                    let mut downgraded = sw.packages.clone();
                    downgraded.status = ObservationStatus::Partial;
                    Cow::Owned(downgraded)
                } else {
                    Cow::Borrowed(&sw.packages)
                };
                Some((obs, snap.received_at_ms))
            }
            _ => None,
        });
    let installed_software = effective_software.as_ref().map(|(obs, ts)| (obs.as_ref(), *ts));
    let services = svc_snapshot.as_ref().and_then(|snap| match &snap.payload {
        InventorySectionData::Services(svcs) => Some((&svcs.services, snap.received_at_ms)),
        _ => None,
    });
    let running_processes = active_obs.map(|obs| (&obs.processes, obs.received_at_ms));
    let rustdesk = active_obs.map(|obs| (&obs.rustdesk, obs.received_at_ms));

    let (computed_key, verdict) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
        device_id,
        now_ms,
        allowed_products: &policy.allowed_products,
        tenant_rustdesk_relay: policy.rustdesk_relay.as_ref(),
        installed_software,
        services,
        running_processes,
        rustdesk,
        previously_tracked_sources: &previously_tracked,
    });
    debug_assert_eq!(computed_key, dedup_key);

    let (obs_key, is_device_actor) = observation_key_for_trigger(trigger, &policy);
    let actor = if is_device_actor { MonitorEventActor::Device(device_id.clone()) } else { MonitorEventActor::System };
    let observation = MonitorObservation { observed_at_ms: now_ms, observation_key: Some(obs_key), verdict };

    let record = match existing {
        Some(row) => row,
        None => {
            let probe =
                evaluate_monitor(tenant_id, &dedup_key, &config, &MonitorSnapshot::new(), &observation, now_ms)?;
            let needs_row = probe.outcome == EvalOutcome::Applied
                && (probe.next.phase != MonitorPhase::Healthy
                    || probe.alert_mutation != AlertMutation::None
                    || !probe.events.is_empty());
            if !needs_row {
                return Ok((
                    MonitorCommitResult::Evaluated {
                        outcome: probe.outcome,
                        alert_id: None,
                        event_ids: Vec::new(),
                        next: Box::new(probe.next),
                    },
                    false,
                ));
            }
            let seed_id = new_id().map_err(|_| MonitorWorkerError::Entropy)?;
            tx.ensure_and_lock_monitor_state(
                &seed_id,
                Some(device_id),
                site_id.as_ref(),
                MonitorKind::UnapprovedRemoteAccess.as_str(),
                &dedup_key,
                now_ms,
            )
            .await?
        }
    };

    let snapshot = snapshot_from_record(&record);
    let output = evaluate_monitor(tenant_id, &dedup_key, &config, &snapshot, &observation, now_ms)?;
    if output.outcome != EvalOutcome::Applied {
        return Ok((
            MonitorCommitResult::Evaluated {
                outcome: output.outcome,
                alert_id: record.alert_id,
                event_ids: Vec::new(),
                next: Box::new(output.next),
            },
            false,
        ));
    }

    let resolved_site_id = site_id.or_else(|| record.site_id.clone());
    let event_writes = event_writes_from_planned(&output.events, &actor)?;

    let event_ids = if let Some(transition) = transition_from_mutation(
        &output.alert_mutation,
        Some(device_id),
        resolved_site_id.as_ref(),
        &record.kind,
        &record.dedup_key,
    )? {
        tx.apply_alert_transition(&transition, &event_writes, now_ms).await?
    } else {
        Vec::new()
    };

    let last_detail_json = match &observation.verdict {
        MonitorEval::Failing { detail, .. } | MonitorEval::SubThreshold { detail } => canonical_object_json(detail)?,
        MonitorEval::Healthy | MonitorEval::NoOpinion => record.last_detail_json.clone(),
    };

    let state_write = write_from_snapshot(
        &record,
        &output.next,
        Some(device_id.clone()),
        resolved_site_id,
        last_detail_json,
        None,
        now_ms,
    );
    tx.save_monitor_state(&state_write, true).await?;

    let alert_id = output.next.alert_id.clone().or(record.alert_id);
    Ok((
        MonitorCommitResult::Evaluated {
            outcome: EvalOutcome::Applied,
            alert_id,
            event_ids,
            next: Box::new(output.next),
        },
        true,
    ))
}

// =========================================================================================================
// Bounded background policy-change re-evaluation worker (`MT-145.2`, `TM-56`)
// =========================================================================================================

#[derive(Debug, Default)]
struct ReevalQueueState {
    pending: VecDeque<Id>,
    queued: BTreeSet<Id>,
    in_progress: Option<Id>,
    rerun_current: bool,
    dropped_overflow: u64,
}

/// Process-wide bounded coordinator that re-evaluates `AL-43` `unapproved_remote_access` across active
/// devices of a tenant after a non-no-op `PUT /api/v1/tenants/{tenant_id}/remote-access-policy` (`MT-145.2`).
///
/// Runs strictly in `ServerMode::Active` (never in `ServerMode::Candidate`, `TM-56`). Rapid policy updates
/// for the same tenant coalesce without losing the latest update.
pub struct RemoteAccessReevaluator {
    queue: Mutex<ReevalQueueState>,
    queue_max: usize,
    wake_notify: Notify,
    passes_completed: AtomicU64,
    devices_evaluated: AtomicU64,
    last_drop_log_ms: AtomicU64,
    log: Log,
}

impl fmt::Debug for RemoteAccessReevaluator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("RemoteAccessReevaluator")
            .field("pending", &state.pending.len())
            .field("in_progress", &state.in_progress.is_some())
            .field("queue_max", &self.queue_max)
            .field("passes_completed", &self.passes_completed.load(Ordering::Acquire))
            .field("devices_evaluated", &self.devices_evaluated.load(Ordering::Acquire))
            .finish()
    }
}

impl RemoteAccessReevaluator {
    /// Creates a new bounded re-evaluation coordinator.
    #[must_use]
    pub fn new(queue_max: usize, log: Log) -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(ReevalQueueState::default()),
            queue_max: queue_max.max(1),
            wake_notify: Notify::new(),
            passes_completed: AtomicU64::new(0),
            devices_evaluated: AtomicU64::new(0),
            last_drop_log_ms: AtomicU64::new(0),
            log,
        })
    }

    /// Enqueues `tenant_id` for bounded background re-evaluation and wakes the worker synchronously.
    /// Safe to invoke inside `Kept::commit_then` (`MT-145.2`): non-blocking and O(log N).
    pub fn enqueue_tenant(&self, tenant_id: Id) {
        let mut dropped_total = None;
        {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.in_progress.as_ref() == Some(&tenant_id) {
                guard.rerun_current = true;
            } else if !guard.queued.contains(&tenant_id) {
                if guard.pending.len() >= self.queue_max
                    && let Some(evicted) = guard.pending.pop_front()
                {
                    guard.queued.remove(&evicted);
                    guard.dropped_overflow = guard.dropped_overflow.saturating_add(1);
                    dropped_total = Some(guard.dropped_overflow);
                }
                guard.queued.insert(tenant_id.clone());
                guard.pending.push_back(tenant_id);
            }
        }
        if let Some(total) = dropped_total {
            self.log_drop_rate_limited(total);
        }
        self.wake_notify.notify_one();
    }

    fn log_drop_rate_limited(&self, dropped_total: u64) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let prev = self.last_drop_log_ms.load(Ordering::Acquire);
        if (prev == 0 || now_ms.saturating_sub(prev) >= REEVAL_DROP_LOG_MIN_INTERVAL_MS)
            && self.last_drop_log_ms.compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Acquire).is_ok()
        {
            self.log.warn(
                "remote_access_reeval_queue_overflow",
                &[
                    ("dropped_total", Logged::Number(dropped_total)),
                    ("queue_max", Logged::Number(u64::try_from(self.queue_max).unwrap_or(u64::MAX))),
                ],
            );
        }
    }

    fn pop_next_tenant(&self) -> Option<Id> {
        let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let next = guard.pending.pop_front()?;
        guard.queued.remove(&next);
        guard.in_progress = Some(next.clone());
        guard.rerun_current = false;
        Some(next)
    }

    fn finish_current_tenant(&self) {
        let mut requeued = false;
        {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(finished) = guard.in_progress.take()
                && guard.rerun_current
            {
                guard.rerun_current = false;
                if !guard.queued.contains(&finished) {
                    if guard.pending.len() >= self.queue_max
                        && let Some(evicted) = guard.pending.pop_front()
                    {
                        guard.queued.remove(&evicted);
                        guard.dropped_overflow = guard.dropped_overflow.saturating_add(1);
                    }
                    guard.queued.insert(finished.clone());
                    guard.pending.push_back(finished);
                    requeued = true;
                }
            }
        }
        self.passes_completed.fetch_add(1, Ordering::AcqRel);
        if requeued {
            self.wake_notify.notify_one();
        }
    }

    /// Returns `true` when zero tenants are pending or currently being re-evaluated.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        let guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        guard.pending.is_empty() && guard.in_progress.is_none()
    }

    /// Number of completed tenant re-evaluation passes since process start.
    #[must_use]
    pub fn passes_completed(&self) -> u64 {
        self.passes_completed.load(Ordering::Acquire)
    }

    /// Total active devices evaluated by background policy-change passes since process start.
    #[must_use]
    pub fn devices_evaluated(&self) -> u64 {
        self.devices_evaluated.load(Ordering::Acquire)
    }
}

/// Evaluates `AL-43` `unapproved_remote_access` for one active device in its own short transaction
/// (`Tenant (8, S) -> Device (11, E) -> MonitorState (13, E) -> Alert (13, E)`), waking outbound
/// delivery fanout if any alert event committed (`MT-145.2`).
async fn evaluate_device_for_policy(
    state: &Shared,
    tenant_id: &Id,
    device_id: &Id,
) -> Result<bool, MonitorWorkerError> {
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: device_id.clone() })?;
    let mut tx = scope.begin(&state.db).await?;
    match tx.lock_tenant(Hold::Shared).await? {
        Some(false) => {}
        Some(true) | None => {
            let _ = tx.rollback().await;
            return Ok(false);
        }
    }

    let locked = match tx.lock_devices_for_run(std::slice::from_ref(device_id)).await {
        Ok(rows) => rows,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    if !locked.first().is_some_and(|dev| !dev.revoked && !dev.agent_removed) {
        let _ = tx.rollback().await;
        return Ok(false);
    }
    let live_site_id = match tx.device(device_id).await {
        Ok(Some(dev)) => Some(dev.site),
        Ok(None) => {
            let _ = tx.rollback().await;
            return Ok(false);
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };

    let now_ms = state.wall.now_ms();
    let (result, wrote) = match evaluate_unapproved_remote_access_in_tx(
        &mut tx,
        tenant_id,
        device_id,
        live_site_id,
        now_ms,
        RemoteAccessEvalTrigger::PolicyUpdate,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    if !wrote {
        let _ = tx.rollback().await;
        return Ok(true);
    }

    tx.commit().await?;
    if matches!(&result, MonitorCommitResult::Evaluated { event_ids, .. } if !event_ids.is_empty()) {
        state.delivery.request_fanout();
    }
    Ok(true)
}

async fn list_active_devices_batch(
    state: &Shared,
    tenant_id: &Id,
    after: Option<&Id>,
    batch_limit: u32,
) -> Result<Option<Vec<Id>>, ownrmm_db::Error> {
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: tenant_id.clone() })?;
    let mut tx = scope.begin_read(&state.db).await?;
    let Some(tenant) = tx.tenant().await? else {
        return Ok(None);
    };
    if tenant.archived {
        return Ok(None);
    }
    let ids = tx.list_active_device_ids_page(after, batch_limit).await?;
    Ok(Some(ids))
}

async fn reevaluate_tenant_devices(state: &Shared, tenant_id: &Id, stop: &watch::Receiver<bool>) {
    let batch_limit = state.bounds.remote_access_reeval_batch_limit.max(1);
    let max_batches = state.bounds.remote_access_reeval_max_batches_per_pass.max(1);
    let mut cursor: Option<Id> = None;
    let mut batches_since_yield = 0usize;

    loop {
        if *stop.borrow() {
            return;
        }
        let batch = match list_active_devices_batch(state, tenant_id, cursor.as_ref(), batch_limit).await {
            Ok(Some(ids)) => ids,
            Ok(None) => return,
            Err(err) => {
                state
                    .log
                    .warn("remote_access_reeval_batch_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return;
            }
        };
        if batch.is_empty() {
            return;
        }
        let last_id = batch.last().cloned();
        let full_page = batch.len() >= usize::try_from(batch_limit).unwrap_or(usize::MAX);

        for device_id in &batch {
            if *stop.borrow() {
                return;
            }
            match evaluate_device_for_policy(state, tenant_id, device_id).await {
                Ok(_) => {
                    state.remote_access_reeval.devices_evaluated.fetch_add(1, Ordering::AcqRel);
                }
                Err(err) => {
                    let kind = match &err {
                        MonitorWorkerError::Database(db_err) => format!("{:?}", db_err.kind()),
                        MonitorWorkerError::Config(_) => "Config".to_owned(),
                        MonitorWorkerError::Retry => "Retry".to_owned(),
                        MonitorWorkerError::Entropy => "Entropy".to_owned(),
                        MonitorWorkerError::Encoding => "Encoding".to_owned(),
                    };
                    state.log.warn("remote_access_reeval_device_failed", &[("kind", Logged::Text(&kind))]);
                }
            }
        }

        if !full_page {
            return;
        }
        cursor = last_id;
        batches_since_yield += 1;
        if batches_since_yield >= max_batches {
            batches_since_yield = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// Runs the bounded background tenant policy-change re-evaluation worker until `stop` signals (`MT-145.2`, `TM-56`).
///
/// Spawned strictly in `ServerMode::Active` (never in `ServerMode::Candidate`).
pub async fn run_reevaluator(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    loop {
        if *stop.borrow() {
            return;
        }
        if let Some(tenant_id) = shared.remote_access_reeval.pop_next_tenant() {
            reevaluate_tenant_devices(shared, &tenant_id, &stop).await;
            shared.remote_access_reeval.finish_current_tenant();
            continue;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            () = shared.remote_access_reeval.wake_notify.notified() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn al_43_5_policy_observation_key_is_deterministic_and_distinct_same_ms() {
        let p1 = TenantRemoteAccessPolicy {
            allowed_products: vec!["anydesk".to_owned()],
            rustdesk_relay: None,
            updated_ms: 1_700_000_000_000,
        };
        let p2 = TenantRemoteAccessPolicy {
            allowed_products: vec!["teamviewer".to_owned()],
            rustdesk_relay: None,
            updated_ms: 1_700_000_000_000,
        };
        let p3 = TenantRemoteAccessPolicy {
            allowed_products: vec!["anydesk".to_owned()],
            rustdesk_relay: Some(RustDeskRelayConfig {
                host: "rustdesk.example.com".to_owned(),
                port: 21116,
                public_key: "PubKey123==".to_owned(),
            }),
            updated_ms: 1_700_000_000_000,
        };

        let k1 = policy_observation_key(&p1);
        let k1_again = policy_observation_key(&p1);
        let k2 = policy_observation_key(&p2);
        let k3 = policy_observation_key(&p3);

        assert_eq!(k1, k1_again);
        assert!(k1.starts_with("ra:policy:1700000000000:"));
        assert_eq!(k1.len(), "ra:policy:1700000000000:".len() + 16);
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k2, k3);
    }

    #[test]
    fn reevaluator_queue_coalesces_duplicates_and_reruns_in_progress_tenant() {
        let (log, _captured) = Log::captured();
        let reeval = RemoteAccessReevaluator::new(2, log);
        let t1 = Id::from_bytes([1; 16]);
        let t2 = Id::from_bytes([2; 16]);
        let t3 = Id::from_bytes([3; 16]);

        assert!(reeval.is_idle());
        reeval.enqueue_tenant(t1.clone());
        reeval.enqueue_tenant(t1.clone());
        assert!(!reeval.is_idle());

        assert_eq!(reeval.pop_next_tenant(), Some(t1.clone()));
        // Re-enqueue while in progress -> schedules rerun once current pass finishes.
        reeval.enqueue_tenant(t1.clone());
        reeval.enqueue_tenant(t2.clone());
        reeval.enqueue_tenant(t3.clone());
        reeval.finish_current_tenant();
        assert_eq!(reeval.passes_completed(), 1);
        assert!(!reeval.is_idle());

        // Bounded queue of 2 evicted t2 when t1 was re-enqueued after t2 and t3 filled the queue.
        let first = reeval.pop_next_tenant().expect("first queued");
        reeval.finish_current_tenant();
        let second = reeval.pop_next_tenant().expect("second queued");
        reeval.finish_current_tenant();
        assert_eq!((first, second), (t3, t1));
        assert!(reeval.is_idle());
        assert_eq!(reeval.passes_completed(), 3);
    }
}
