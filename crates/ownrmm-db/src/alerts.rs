//! Tenant-scoped incident tracking, persistent monitor evaluation state, immutable alert event history,
//! operator acknowledgement, and site-level device-offline membership (`P2.6c`; `docs/spec/alerting.md`,
//! `AL-1` to `AL-20`; `docs/spec/multi-tenancy.md`, `MT-130`, `MT-131`, `MT-134`).
//!
//! All queries are literal SQL compiled against PostgreSQL 18 via `sqlx`, scoped strictly by `tenant_id`
//! inside [`TenantTx`], and enforce `MT-95` / `MT-131` lock order through [`crate::authority::Held`].

use std::collections::BTreeMap;

use ownrmm_proto::alert::{
    AlertActorKind, AlertCursor, AlertEffectiveStatus, AlertEventKind, AlertKind, AlertResolvedReason, AlertSeverity,
    AlertState, MonitorPhase, SiteOfflineMemberCursor, alert_event_id, validate_ack_note,
};
use ownrmm_proto::api::{
    AcknowledgeAlertResponse, AlertDetailResponse, AlertEventInfo, AlertListResponse, AlertStatusCounts, AlertSummary,
    SiteOfflineMemberInfo, SiteOfflineMembersPage,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value};

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Maximum alert rows returned in one tenant page (`MT-134`).
pub const ALERTS_PAGE_MAX: u32 = 200;

/// Maximum immutable events returned inline in [`AlertDetailResponse`] (`MT-134`).
pub const ALERT_EVENTS_INLINE_MAX: i64 = 100;

/// Maximum site-offline members returned inline in [`AlertDetailResponse`] or one `/members` page (`MT-134`).
pub const SITE_OFFLINE_MEMBERS_PAGE_MAX: u32 = 200;

/// Persisted monitor state loaded under `Place::MonitorState` (`FOR NO KEY UPDATE`), joined with active and
/// last-resolved incident metadata so the pure state machine in `ownrmm-policy` has one complete snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorStateRecord {
    /// Row identifier (`app.monitor_states.id`).
    pub id: Id,
    /// Optional device identifier (`None` for site-level monitors).
    pub device_id: Option<Id>,
    /// Optional site identifier.
    pub site_id: Option<Id>,
    /// Monitor kind (`disk_space`, `device_offline`, etc.).
    pub kind: String,
    /// Tenant-unique deduplication key (`AL-3`).
    pub dedup_key: String,
    /// Current evaluation phase (`AL-5`).
    pub phase: MonitorPhase,
    /// Monotonic incident epoch (`>= 0`).
    pub incident_epoch: u64,
    /// Active incident identifier (`Some` iff `phase` is `Open` or `Recovering`).
    pub alert_id: Option<Id>,
    /// Active incident lifecycle state, if active.
    pub alert_state: Option<AlertState>,
    /// Active incident's `last_event_seq` (`0` when no active incident).
    pub alert_last_event_seq: u64,
    /// Active incident's `delivery_watermark_seq` (`0` when no active incident).
    pub alert_delivery_watermark_seq: u64,
    /// Active incident's pending `notify_due_at` (ms), if any.
    pub alert_notify_due_at_ms: Option<u64>,
    /// Sequence number of the active incident's latest `opened`/`reopened` event (loaded under `Place::Alert`).
    pub alert_opened_or_reopened_seq: u64,
    /// Whether the active incident's latest `opened`/`reopened` event had `notify_eligible = true`.
    pub alert_opened_or_reopened_notify_eligible: bool,
    /// Optional `notify_after` (ms) of the active incident's latest `opened`/`reopened` event.
    pub alert_opened_or_reopened_notify_after_ms: Option<u64>,
    /// Optional planned patch maintenance silence deadline (`app.alerts.maintenance_silenced_until`, `AL-21.4`).
    pub alert_maintenance_silenced_until_ms: Option<u64>,
    /// Active incident's `observation_stale` flag.
    pub alert_observation_stale: bool,
    /// Active incident's `observation_stale_at` (ms), if any.
    pub alert_observation_stale_at_ms: Option<u64>,
    /// Most recently resolved incident identifier (cleared on reopen).
    pub last_resolved_alert_id: Option<Id>,
    /// Timestamp (ms) when `last_resolved_alert_id` resolved.
    pub last_resolved_at_ms: Option<u64>,
    /// Resolution reason of `last_resolved_alert_id`.
    pub last_resolved_reason: Option<AlertResolvedReason>,
    /// Latest event sequence of `last_resolved_alert_id` (`0` when none).
    pub last_resolved_event_seq: u64,
    /// Consecutive failing observations in `Debouncing`.
    pub consecutive_fail: u32,
    /// First failing observation timestamp (ms) in `Debouncing`.
    pub first_fail_at_ms: Option<u64>,
    /// Consecutive healthy observations in `Recovering`.
    pub consecutive_ok: u32,
    /// First healthy observation timestamp (ms) in `Recovering`.
    pub first_ok_at_ms: Option<u64>,
    /// Whether flapping suppression is active.
    pub flapping: bool,
    /// Timestamp (ms) when flapping began.
    pub flapping_since_ms: Option<u64>,
    /// Timestamp (ms) since which polarity remained stable while flapping.
    pub flap_stable_since_ms: Option<u64>,
    /// Recent transition timestamps inside `flap_window_ms` (`<= 32`).
    pub flap_transitions_ms: Vec<u64>,
    /// Last accepted observation timestamp (ms).
    pub last_observed_at_ms: Option<u64>,
    /// Last accepted observation idempotency key.
    pub last_observation_key: Option<String>,
    /// Raw failing polarity of last accepted observation.
    pub last_sample_failing: Option<bool>,
    /// Last recorded severity.
    pub last_severity: Option<AlertSeverity>,
    /// Canonical JSON string of `last_detail`.
    pub last_detail_json: String,
    /// Last canonical `DF-41` authority digest.
    pub last_owners_digest: Option<String>,
    /// Next stale-expiry deadline (ms), if any.
    pub stale_due_at_ms: Option<u64>,
}

/// Per-device read-only snapshot used to evaluate `WU-99` / `AL-21.2` planned patch maintenance silencing
/// during site-grouped `device_offline` reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePatchSilenceRow {
    /// Device identifier.
    pub device_id: Id,
    /// Last policy SHA-256 confirmed/reported by the device (`app.devices.reported_policy_sha256`).
    pub reported_policy_sha256: Option<[u8; 32]>,
    /// Policy SHA-256 refused by the device, if any (`app.devices.policy_refused_sha256`).
    pub policy_refused_sha256: Option<[u8; 32]>,
    /// Current compiled policy SHA-256 (`app.compiled_policies.sha256`).
    pub compiled_sha256: Option<[u8; 32]>,
    /// Canonical compiled policy document bytes (loaded only when the device has a candidate `restarting`
    /// report or `install` `restart_pending` outcome per `AL-21.5`).
    pub compiled_document: Option<Vec<u8>>,
    /// Latest stored `patch.report` JSON text (`app.device_patch_reports.report`), without `outcomes`.
    pub patch_report_json: Option<String>,
    /// Server receipt timestamp (ms) of the latest stored `patch.report`.
    pub patch_report_received_ms: Option<u64>,
    /// `true` iff `app.device_patch_outcomes` contains an `operation = 'install'` row in `state = 'restart_pending'`.
    pub has_install_restart_pending: bool,
    /// `true` iff an active non-cancelled operator `kind = 'restart'` job (`granted` or `running`) covers
    /// `pr.received_at` (`pr.received_at >= j.created_at AND pr.received_at <= j.expires_at`, `AL-21.2`).
    pub has_running_operator_restart: bool,
}

/// Write payload for upserting `app.monitor_states` (`MT-130.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorStateWrite {
    /// Row identifier used on initial `INSERT` (existing row keeps its `id` on `ON CONFLICT`).
    pub id: Id,
    /// Optional device identifier.
    pub device_id: Option<Id>,
    /// Optional site identifier.
    pub site_id: Option<Id>,
    /// Monitor kind (`^[a-z][a-z0-9_.]{0,63}$`).
    pub kind: String,
    /// Tenant-unique deduplication key (`1..=256` bytes).
    pub dedup_key: String,
    /// Next phase.
    pub phase: MonitorPhase,
    /// Next monotonic incident epoch.
    pub incident_epoch: u64,
    /// Active incident identifier (`Some` iff `phase` is `Open` or `Recovering`).
    pub alert_id: Option<Id>,
    /// Most recently resolved incident identifier.
    pub last_resolved_alert_id: Option<Id>,
    /// Timestamp (ms) when `last_resolved_alert_id` resolved.
    pub last_resolved_at_ms: Option<u64>,
    /// Resolution reason of `last_resolved_alert_id`.
    pub last_resolved_reason: Option<AlertResolvedReason>,
    /// Consecutive failing count (`> 0` iff `Debouncing`).
    pub consecutive_fail: u32,
    /// First failing observation timestamp (`Some` iff `consecutive_fail > 0`).
    pub first_fail_at_ms: Option<u64>,
    /// Consecutive healthy count (`> 0` iff `Recovering`).
    pub consecutive_ok: u32,
    /// First healthy observation timestamp (`Some` iff `consecutive_ok > 0`).
    pub first_ok_at_ms: Option<u64>,
    /// Flapping suppression flag.
    pub flapping: bool,
    /// Flapping start timestamp (`Some` iff `flapping`).
    pub flapping_since_ms: Option<u64>,
    /// Polarity stability timestamp (`Some` iff `flapping`).
    pub flap_stable_since_ms: Option<u64>,
    /// Sliding transition timestamps (`<= 32`).
    pub flap_transitions_ms: Vec<u64>,
    /// Last accepted observation timestamp.
    pub last_observed_at_ms: Option<u64>,
    /// Last accepted observation idempotency key.
    pub last_observation_key: Option<String>,
    /// Last accepted observation polarity.
    pub last_sample_failing: Option<bool>,
    /// Last severity.
    pub last_severity: Option<AlertSeverity>,
    /// Canonical JSON object for `last_detail`.
    pub last_detail_json: String,
    /// Canonical `DF-41` authority digest, if applicable.
    pub last_owners_digest: Option<String>,
    /// Next stale-expiry deadline (`None` when `Healthy` or `observation_stale`).
    pub stale_due_at_ms: Option<u64>,
    /// Clear or set `lease_until` (ms); `None` clears the sweep lease.
    pub lease_until_ms: Option<u64>,
    /// Server wall-clock timestamp (ms) for `updated_at`.
    pub updated_at_ms: u64,
}

/// One immutable event row to insert into `app.alert_events` (`AL-1`, `AL-4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertEventWrite {
    /// Deterministic `alert_event_id(tenant_id, alert_id, seq)`.
    pub id: Id,
    /// Parent incident identifier.
    pub alert_id: Id,
    /// Strictly sequential per-incident event sequence (`>= 1`).
    pub seq: u64,
    /// Transition kind.
    pub event_kind: AlertEventKind,
    /// Lifecycle state after this event.
    pub state_after: AlertState,
    /// Severity at this event.
    pub severity: AlertSeverity,
    /// Flapping state after this event.
    pub flapping: bool,
    /// Whether outbound notification was suppressed.
    pub suppressed: bool,
    /// Actor kind (`System`, `Operator`, `Device`, `Rule`).
    pub actor_kind: AlertActorKind,
    /// Actor identifier (`None` iff `System`).
    pub actor_id: Option<Id>,
    /// Canonical JSON object string.
    pub detail_json: String,
    /// Server timestamp (ms).
    pub occurred_ms: u64,
    /// Whether outbound delivery should consider this event.
    pub notify_eligible: bool,
    /// Optional per-event delivery hold timestamp in ms (`AL-6.3`, `AL-17.2`, `AL-29.2`).
    pub notify_after_ms: Option<u64>,
}

/// Lifecycle mutation to apply to `app.alerts` at `Place::Alert` (`FOR NO KEY UPDATE`, `MT-131`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertTransitionWrite {
    /// Open a brand new incident (`state = 'open'`).
    Open {
        /// Deterministic incident identifier (`AL-4`).
        alert_id: Id,
        /// Optional device identifier.
        device_id: Option<Id>,
        /// Optional site identifier.
        site_id: Option<Id>,
        /// Incident kind.
        kind: String,
        /// Deduplication key.
        dedup_key: String,
        /// Severity.
        severity: AlertSeverity,
        /// Bounded title.
        title: String,
        /// Canonical JSON object string.
        detail_json: String,
        /// Flapping flag.
        flapping: bool,
        /// Flapping start timestamp (`Some` iff `flapping`).
        flapping_since_ms: Option<u64>,
        /// Notification schedule timestamp (ms).
        notify_due_at_ms: Option<u64>,
    },
    /// Reopen an existing resolved incident in place (`resolved -> open`, `AL-6.3`).
    Reopen {
        /// Existing resolved incident identifier.
        alert_id: Id,
        /// Current severity.
        severity: AlertSeverity,
        /// Updated title.
        title: String,
        /// Updated canonical JSON detail.
        detail_json: String,
        /// Flapping flag.
        flapping: bool,
        /// Flapping start timestamp.
        flapping_since_ms: Option<u64>,
        /// Notification schedule timestamp.
        notify_due_at_ms: Option<u64>,
    },
    /// Update an already active (`open` or `acknowledged`) incident.
    UpdateActive {
        /// Active incident identifier.
        alert_id: Id,
        /// Current severity.
        severity: AlertSeverity,
        /// Optional updated title.
        title: Option<String>,
        /// Optional updated canonical JSON detail.
        detail_json: Option<String>,
        /// Increment `occurrences` saturating at `i32::MAX`.
        bump_occurrences: bool,
        /// Increment `version` (`AL-5`).
        bump_version: bool,
        /// Updated `flapping` flag.
        flapping: bool,
        /// Updated `flapping_since` timestamp.
        flapping_since_ms: Option<u64>,
        /// Updated `observation_stale` flag.
        observation_stale: bool,
        /// Updated `observation_stale_at` timestamp.
        observation_stale_at_ms: Option<u64>,
        /// If `Some(ts)`, set `notify_due_at = coalesce(notify_due_at, ts)`.
        schedule_notify_at_ms: Option<u64>,
    },
    /// Resolve an active incident (`open | acknowledged -> resolved`).
    Resolve {
        /// Active incident identifier.
        alert_id: Id,
        /// Resolution reason.
        reason: AlertResolvedReason,
        /// If `Some(ts)`, set `notify_due_at = coalesce(notify_due_at, ts)`.
        schedule_notify_at_ms: Option<u64>,
        /// Clear `notify_due_at = NULL` and `lease_until = NULL` (coalesced-away site drop, `AL-17.2`).
        clear_notify: bool,
        /// Updated `delivery_watermark_seq`.
        delivery_watermark_seq: u64,
        /// Sequence number of the resolved episode's `opened` or `reopened` event (`0` when unknown, `AL-17.2`).
        opened_or_reopened_seq: u64,
    },
}

/// Outcome of [`TenantTx::acknowledge_alert`] (`AL-9`, `MT-131`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcknowledgeOutcome {
    /// Incident transitioned `open -> acknowledged`, event recorded, `alert.acknowledge` audit queued.
    Acknowledged(AcknowledgeAlertResponse),
    /// Incident was already `acknowledged` (no writes performed).
    AlreadyAcknowledged(AlertSummary),
    /// Incident was already `resolved` (no writes performed — e.g. recovery won the ack-vs-recovery race).
    AlreadyResolved(AlertSummary),
    /// Incident does not exist in this tenant.
    NotFound,
}

/// Filters for [`TenantTx::list_alerts`] (`AL-19`, `AL-20`, `MT-134`).
#[derive(Debug, Clone, Default)]
pub struct TenantAlertFilter<'a> {
    /// Optional site filter (`COALESCE(a.site_id, d.site_id) = site_id`).
    pub site_id: Option<&'a Id>,
    /// Optional device filter.
    pub device_id: Option<&'a Id>,
    /// Optional lifecycle state filter (`open | acknowledged | resolved`).
    pub state: Option<AlertState>,
    /// Optional derived effective status filter (`open | acknowledged | suppressed | resolved`).
    pub status: Option<AlertEffectiveStatus>,
    /// Optional severity filter.
    pub severity: Option<AlertSeverity>,
    /// Optional exact kind filter.
    pub kind: Option<&'a str>,
    /// Optional `<opened_ms>:<alert_id>` keyset cursor.
    pub after: Option<&'a AlertCursor>,
    /// Page size (`1..=200`, clamped to `ALERTS_PAGE_MAX`).
    pub limit: u32,
}

/// One device row loaded for site-grouped offline evaluation (`AL-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteOfflineDeviceRow {
    /// Device identifier.
    pub device_id: Id,
    /// Last seen timestamp (ms), or `None` if never connected.
    pub last_seen_ms: Option<u64>,
    /// Whether the device is revoked.
    pub revoked: bool,
    /// Whether the agent's uninstall has been confirmed (`AL-17.1`, `MT-139.1`).
    pub agent_removed: bool,
}

/// Input row for [`TenantTx::upsert_site_offline_members`] (`AL-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteOfflineMemberUpsert {
    /// Fresh row UUID used on initial `INSERT`.
    pub row_id: Id,
    /// Offline device identifier.
    pub device_id: Id,
    /// Device's `last_seen_at` timestamp (ms) when it dropped offline.
    pub last_seen_ms: u64,
}

fn parse_severity(value: &str) -> Result<AlertSeverity, Error> {
    AlertSeverity::parse(value).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown stored alert severity"))
}

fn parse_state(value: &str) -> Result<AlertState, Error> {
    AlertState::parse(value).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown stored alert state"))
}

fn parse_event_kind(value: &str) -> Result<AlertEventKind, Error> {
    AlertEventKind::parse(value).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown stored alert event kind"))
}

fn parse_actor_kind(value: &str) -> Result<AlertActorKind, Error> {
    AlertActorKind::parse(value).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown stored alert actor kind"))
}

fn parse_resolved_reason(value: Option<String>) -> Result<Option<AlertResolvedReason>, Error> {
    value
        .map(|s| {
            AlertResolvedReason::parse(&s)
                .ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown stored alert resolved reason"))
        })
        .transpose()
}

fn parse_phase(value: &str) -> Result<MonitorPhase, Error> {
    MonitorPhase::parse(value).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown stored monitor phase"))
}

fn parse_json_object(raw: &str) -> Result<Value, Error> {
    json::parse(raw.as_bytes(), 262_144)
        .map_err(|_| Error::new(ErrorKind::Invalid, "stored alert json failed canonical parse"))
}

pub(crate) fn opt_ms(value: Option<i64>) -> Result<Option<u64>, Error> {
    value.map(convert::unsigned).transpose()
}

pub(crate) fn u32_from_i32(value: i32) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "negative stored counter"))
}

fn i32_from_u32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

#[expect(clippy::too_many_arguments, reason = "maps exact SQL projection columns into AlertSummary")]
pub(crate) fn build_alert_summary(
    id: sqlx::types::Uuid,
    tenant_id: sqlx::types::Uuid,
    tenant_name: String,
    site_id: Option<sqlx::types::Uuid>,
    site_name: Option<String>,
    device_id: Option<sqlx::types::Uuid>,
    device_hostname: Option<String>,
    kind: String,
    severity: &str,
    state: &str,
    flapping: bool,
    flapping_since_ms: Option<i64>,
    observation_stale: bool,
    observation_stale_ms: Option<i64>,
    title: String,
    occurrences: i32,
    reopen_count: i32,
    opened_ms: i64,
    last_seen_ms: i64,
    acknowledged_by: Option<sqlx::types::Uuid>,
    acknowledged_ms: Option<i64>,
    resolved_ms: Option<i64>,
    resolved_reason: Option<String>,
    last_event_id: Option<sqlx::types::Uuid>,
    last_event_seq: i64,
    version: i64,
    offline_member_count: i64,
) -> Result<AlertSummary, Error> {
    let sev = parse_severity(severity)?;
    let st = parse_state(state)?;
    Ok(AlertSummary {
        id: convert::id(id),
        tenant_id: convert::id(tenant_id),
        tenant_name,
        site_id: site_id.map(convert::id),
        site_name,
        device_id: device_id.map(convert::id),
        device_hostname,
        kind,
        severity: sev,
        state: st,
        effective_status: AlertEffectiveStatus::derive(st, flapping),
        flapping,
        flapping_since_ms: opt_ms(flapping_since_ms)?,
        observation_stale,
        observation_stale_ms: opt_ms(observation_stale_ms)?,
        title,
        occurrences: u32_from_i32(occurrences)?,
        reopen_count: u32_from_i32(reopen_count)?,
        opened_ms: convert::unsigned(opened_ms)?,
        last_seen_ms: convert::unsigned(last_seen_ms)?,
        acknowledged_by: acknowledged_by.map(convert::id),
        acknowledged_ms: opt_ms(acknowledged_ms)?,
        resolved_ms: opt_ms(resolved_ms)?,
        resolved_reason: parse_resolved_reason(resolved_reason)?,
        last_event_id: last_event_id.map(convert::id),
        last_event_seq: convert::unsigned(last_event_seq)?,
        version: convert::unsigned(version)?,
        offline_member_count: convert::unsigned(offline_member_count)?,
    })
}

/// Renumbers `events` strictly above `live_seq` using deterministic `AL-4` event IDs, optionally
/// rewriting `state_after` to the live locked alert state (`AL-1`, `AL-4`, `AL-8`, `AL-9`, `MT-131`).
fn renumber_events(
    tenant_id: &Id,
    alert_id: &Id,
    mut live_seq: u64,
    override_state_after: Option<AlertState>,
    events: &[AlertEventWrite],
) -> (Vec<AlertEventWrite>, u64) {
    let mut adjusted = Vec::with_capacity(events.len());
    for ev in events {
        live_seq = live_seq.saturating_add(1);
        let mut copy = ev.clone();
        copy.seq = live_seq;
        copy.id = alert_event_id(tenant_id, alert_id, live_seq);
        if let Some(state_after) = override_state_after {
            copy.state_after = state_after;
        }
        adjusted.push(copy);
    }
    (adjusted, live_seq)
}

impl TenantTx {
    /// Locks one `app.monitor_states` row by `(tenant_id, dedup_key)` (`Place::MonitorState`, `FOR NO KEY UPDATE`)
    /// and returns its complete evaluation snapshot including active and last-resolved incident sequence metadata.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held or locks are out of order, or a database error.
    pub async fn lock_monitor_state_by_key(&mut self, dedup_key: &str) -> Result<Option<MonitorStateRecord>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::MonitorState)?;
        let row = sqlx::query!(
            r#"SELECT m.id,
                      m.device_id,
                      m.site_id,
                      m.kind,
                      m.dedup_key,
                      m.phase,
                      m.incident_epoch,
                      m.alert_id,
                      a.state AS "alert_state?",
                      a.last_event_seq AS "alert_last_event_seq?",
                      a.delivery_watermark_seq AS "alert_delivery_watermark_seq?",
                      (extract(epoch FROM a.notify_due_at) * 1000)::bigint AS "alert_notify_due_at_ms?",
                      a.observation_stale AS "alert_observation_stale?",
                      (extract(epoch FROM a.observation_stale_at) * 1000)::bigint AS "alert_observation_stale_at_ms?",
                      m.last_resolved_alert_id,
                      (extract(epoch FROM m.last_resolved_at) * 1000)::bigint AS "last_resolved_at_ms?",
                      m.last_resolved_reason,
                      ra.last_event_seq AS "last_resolved_event_seq?",
                      m.consecutive_fail,
                      (extract(epoch FROM m.first_fail_at) * 1000)::bigint AS "first_fail_at_ms?",
                      m.consecutive_ok,
                      (extract(epoch FROM m.first_ok_at) * 1000)::bigint AS "first_ok_at_ms?",
                      m.flapping,
                      (extract(epoch FROM m.flapping_since) * 1000)::bigint AS "flapping_since_ms?",
                      (extract(epoch FROM m.flap_stable_since) * 1000)::bigint AS "flap_stable_since_ms?",
                      m.flap_transitions_ms,
                      (extract(epoch FROM m.last_observed_at) * 1000)::bigint AS "last_observed_at_ms?",
                      m.last_observation_key,
                      m.last_sample_failing,
                      m.last_severity,
                      m.last_detail::text AS "last_detail_json!",
                      m.last_owners_digest,
                      (extract(epoch FROM m.stale_due_at) * 1000)::bigint AS "stale_due_at_ms?"
               FROM app.monitor_states AS m
               LEFT JOIN app.alerts AS a ON a.tenant_id = m.tenant_id AND a.id = m.alert_id
               LEFT JOIN app.alerts AS ra ON ra.tenant_id = m.tenant_id AND ra.id = m.last_resolved_alert_id
               WHERE m.tenant_id = $1 AND m.dedup_key = $2
               FOR NO KEY UPDATE OF m"#,
            self.tenant,
            dedup_key,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        self.held.take(Place::MonitorState, row.id, Hold::Exclusive)?;
        Ok(Some(MonitorStateRecord {
            id: convert::id(row.id),
            device_id: row.device_id.map(convert::id),
            site_id: row.site_id.map(convert::id),
            kind: row.kind,
            dedup_key: row.dedup_key,
            phase: parse_phase(&row.phase)?,
            incident_epoch: convert::unsigned(row.incident_epoch)?,
            alert_id: row.alert_id.map(convert::id),
            alert_state: row.alert_state.as_deref().map(parse_state).transpose()?,
            alert_last_event_seq: row.alert_last_event_seq.map(convert::unsigned).transpose()?.unwrap_or(0),
            alert_delivery_watermark_seq: row
                .alert_delivery_watermark_seq
                .map(convert::unsigned)
                .transpose()?
                .unwrap_or(0),
            alert_notify_due_at_ms: opt_ms(row.alert_notify_due_at_ms)?,
            alert_opened_or_reopened_seq: 0,
            alert_opened_or_reopened_notify_eligible: false,
            alert_opened_or_reopened_notify_after_ms: None,
            alert_maintenance_silenced_until_ms: None,
            alert_observation_stale: row.alert_observation_stale.unwrap_or(false),
            alert_observation_stale_at_ms: opt_ms(row.alert_observation_stale_at_ms)?,
            last_resolved_alert_id: row.last_resolved_alert_id.map(convert::id),
            last_resolved_at_ms: opt_ms(row.last_resolved_at_ms)?,
            last_resolved_reason: parse_resolved_reason(row.last_resolved_reason)?,
            last_resolved_event_seq: row.last_resolved_event_seq.map(convert::unsigned).transpose()?.unwrap_or(0),
            consecutive_fail: u32_from_i32(row.consecutive_fail)?,
            first_fail_at_ms: opt_ms(row.first_fail_at_ms)?,
            consecutive_ok: u32_from_i32(row.consecutive_ok)?,
            first_ok_at_ms: opt_ms(row.first_ok_at_ms)?,
            flapping: row.flapping,
            flapping_since_ms: opt_ms(row.flapping_since_ms)?,
            flap_stable_since_ms: opt_ms(row.flap_stable_since_ms)?,
            flap_transitions_ms: row
                .flap_transitions_ms
                .into_iter()
                .map(convert::unsigned)
                .collect::<Result<Vec<_>, _>>()?,
            last_observed_at_ms: opt_ms(row.last_observed_at_ms)?,
            last_observation_key: row.last_observation_key,
            last_sample_failing: row.last_sample_failing,
            last_severity: row.last_severity.as_deref().map(parse_severity).transpose()?,
            last_detail_json: row.last_detail_json,
            last_owners_digest: row.last_owners_digest,
            stale_due_at_ms: opt_ms(row.stale_due_at_ms)?,
        }))
    }

    /// Locks one `app.monitor_states` row by `(tenant_id, id)` (`Place::MonitorState`, `FOR NO KEY UPDATE`),
    /// used by the stale-monitor sweep worker (`x_due_stale_monitors`, `MT-132.3`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn lock_monitor_state_by_id(&mut self, id: &Id) -> Result<Option<MonitorStateRecord>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let row_uuid = convert::uuid(id)?;
        self.held.take(Place::MonitorState, row_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT m.id,
                      m.device_id,
                      m.site_id,
                      m.kind,
                      m.dedup_key,
                      m.phase,
                      m.incident_epoch,
                      m.alert_id,
                      a.state AS "alert_state?",
                      a.last_event_seq AS "alert_last_event_seq?",
                      a.delivery_watermark_seq AS "alert_delivery_watermark_seq?",
                      (extract(epoch FROM a.notify_due_at) * 1000)::bigint AS "alert_notify_due_at_ms?",
                      a.observation_stale AS "alert_observation_stale?",
                      (extract(epoch FROM a.observation_stale_at) * 1000)::bigint AS "alert_observation_stale_at_ms?",
                      m.last_resolved_alert_id,
                      (extract(epoch FROM m.last_resolved_at) * 1000)::bigint AS "last_resolved_at_ms?",
                      m.last_resolved_reason,
                      ra.last_event_seq AS "last_resolved_event_seq?",
                      m.consecutive_fail,
                      (extract(epoch FROM m.first_fail_at) * 1000)::bigint AS "first_fail_at_ms?",
                      m.consecutive_ok,
                      (extract(epoch FROM m.first_ok_at) * 1000)::bigint AS "first_ok_at_ms?",
                      m.flapping,
                      (extract(epoch FROM m.flapping_since) * 1000)::bigint AS "flapping_since_ms?",
                      (extract(epoch FROM m.flap_stable_since) * 1000)::bigint AS "flap_stable_since_ms?",
                      m.flap_transitions_ms,
                      (extract(epoch FROM m.last_observed_at) * 1000)::bigint AS "last_observed_at_ms?",
                      m.last_observation_key,
                      m.last_sample_failing,
                      m.last_severity,
                      m.last_detail::text AS "last_detail_json!",
                      m.last_owners_digest,
                      (extract(epoch FROM m.stale_due_at) * 1000)::bigint AS "stale_due_at_ms?"
               FROM app.monitor_states AS m
               LEFT JOIN app.alerts AS a ON a.tenant_id = m.tenant_id AND a.id = m.alert_id
               LEFT JOIN app.alerts AS ra ON ra.tenant_id = m.tenant_id AND ra.id = m.last_resolved_alert_id
               WHERE m.tenant_id = $1 AND m.id = $2
               FOR NO KEY UPDATE OF m"#,
            self.tenant,
            row_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(MonitorStateRecord {
            id: convert::id(row.id),
            device_id: row.device_id.map(convert::id),
            site_id: row.site_id.map(convert::id),
            kind: row.kind,
            dedup_key: row.dedup_key,
            phase: parse_phase(&row.phase)?,
            incident_epoch: convert::unsigned(row.incident_epoch)?,
            alert_id: row.alert_id.map(convert::id),
            alert_state: row.alert_state.as_deref().map(parse_state).transpose()?,
            alert_last_event_seq: row.alert_last_event_seq.map(convert::unsigned).transpose()?.unwrap_or(0),
            alert_delivery_watermark_seq: row
                .alert_delivery_watermark_seq
                .map(convert::unsigned)
                .transpose()?
                .unwrap_or(0),
            alert_notify_due_at_ms: opt_ms(row.alert_notify_due_at_ms)?,
            alert_opened_or_reopened_seq: 0,
            alert_opened_or_reopened_notify_eligible: false,
            alert_opened_or_reopened_notify_after_ms: None,
            alert_maintenance_silenced_until_ms: None,
            alert_observation_stale: row.alert_observation_stale.unwrap_or(false),
            alert_observation_stale_at_ms: opt_ms(row.alert_observation_stale_at_ms)?,
            last_resolved_alert_id: row.last_resolved_alert_id.map(convert::id),
            last_resolved_at_ms: opt_ms(row.last_resolved_at_ms)?,
            last_resolved_reason: parse_resolved_reason(row.last_resolved_reason)?,
            last_resolved_event_seq: row.last_resolved_event_seq.map(convert::unsigned).transpose()?.unwrap_or(0),
            consecutive_fail: u32_from_i32(row.consecutive_fail)?,
            first_fail_at_ms: opt_ms(row.first_fail_at_ms)?,
            consecutive_ok: u32_from_i32(row.consecutive_ok)?,
            first_ok_at_ms: opt_ms(row.first_ok_at_ms)?,
            flapping: row.flapping,
            flapping_since_ms: opt_ms(row.flapping_since_ms)?,
            flap_stable_since_ms: opt_ms(row.flap_stable_since_ms)?,
            flap_transitions_ms: row
                .flap_transitions_ms
                .into_iter()
                .map(convert::unsigned)
                .collect::<Result<Vec<_>, _>>()?,
            last_observed_at_ms: opt_ms(row.last_observed_at_ms)?,
            last_observation_key: row.last_observation_key,
            last_sample_failing: row.last_sample_failing,
            last_severity: row.last_severity.as_deref().map(parse_severity).transpose()?,
            last_detail_json: row.last_detail_json,
            last_owners_digest: row.last_owners_digest,
            stale_due_at_ms: opt_ms(row.stale_due_at_ms)?,
        }))
    }

    /// Resolves the open direct alert with this dedup key, if there is one, because what it was raised for is
    /// over (`MT-123.2`, `AL-18`, `AL-45`): as `recovered`, by the system and without a notification. Says
    /// whether there was one.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held or `Place::Alert` is out of order, or a database error.
    pub(crate) async fn resolve_direct_alert(&mut self, dedup_key: &str, now_ms: u64) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::Alert)?;
        let now = convert::ms(now_ms)?;
        let row = sqlx::query!(
            r#"SELECT id, severity, last_event_seq
               FROM app.alerts
               WHERE tenant_id = $1 AND dedup_key = $2 AND state <> 'resolved'
               FOR NO KEY UPDATE"#,
            self.tenant,
            dedup_key,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        self.held.take(Place::Alert, row.id, Hold::Exclusive)?;
        let next_seq = convert::unsigned(row.last_event_seq)?.saturating_add(1);
        let alert_id = convert::id(row.id);
        let event_id = alert_event_id(&self.tenant_id, &alert_id, next_seq);
        let event_uuid = convert::uuid(&event_id)?;
        let next_seq_i64 = convert::ms(next_seq)?;
        sqlx::query!(
            "UPDATE app.alerts
             SET state = 'resolved',
                 resolved_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 resolved_reason = 'recovered',
                 flapping = false,
                 flapping_since = NULL,
                 observation_stale = false,
                 observation_stale_at = NULL,
                 notify_due_at = NULL,
                 lease_until = NULL,
                 last_event_seq = $4,
                 last_event_id = $5,
                 version = CASE WHEN version < 9007199254740991 THEN version + 1 ELSE 9007199254740991 END
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            row.id,
            now,
            next_seq_i64,
            event_uuid,
        )
        .execute(&mut *self.tx)
        .await?;
        sqlx::query!(
            "INSERT INTO app.alert_events
                 (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                  actor_kind, actor_id, detail, occurred_at, notify_eligible)
             VALUES ($1, $2, $3, $4, 'recovered', 'resolved', $5, false, false,
                     'system', NULL, '{\"resolved_reason\":\"recovered\"}'::jsonb,
                     'epoch'::timestamptz + $6::bigint * interval '1 millisecond', false)",
            event_uuid,
            self.tenant,
            row.id,
            next_seq_i64,
            row.severity,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(true)
    }

    /// Applies an [`AlertTransitionWrite`] to `app.alerts` (`Place::Alert`, `FOR NO KEY UPDATE`) and appends
    /// every [`AlertEventWrite`] to `app.alert_events` atomically (`AL-1`, `AL-4`, `AL-8`, `AL-9`, `MT-131`),
    /// returning the persisted event IDs in sequence order after any lock-time renumbering.
    ///
    /// Note: when both `app.alerts` and `app.monitor_states` change in one transaction, lock `monitor_states`
    /// first (`lock_monitor_state_by_key` / `lock_monitor_state_by_id`), then call `apply_alert_transition`
    /// (so `app.alerts` exists before `monitor_states.alert_id` FK points at it!), then call `save_monitor_state`
    /// on the already-locked `monitor_states` row (or upsert a brand-new `monitor_states` row if none existed).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    #[expect(clippy::too_many_lines, reason = "handles all four AlertTransitionWrite variants atomically")]
    pub async fn apply_alert_transition(
        &mut self,
        transition: &AlertTransitionWrite,
        events: &[AlertEventWrite],
        now_ms: u64,
    ) -> Result<Vec<Id>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let now = convert::ms(now_ms)?;

        let (last_seq_i64, last_event_uuid) = match events.last() {
            Some(ev) => (Some(convert::ms(ev.seq)?), Some(convert::uuid(&ev.id)?)),
            None => (None, None),
        };

        // The kind and the device of an alert that opens or opens again, for the rules it sets off (MT-152).
        let (opened_kind, opened_device) = match transition {
            AlertTransitionWrite::Open {
                alert_id,
                device_id,
                site_id,
                kind,
                dedup_key,
                severity,
                title,
                detail_json,
                flapping,
                flapping_since_ms,
                notify_due_at_ms,
            } => {
                let alert_uuid = convert::uuid(alert_id)?;
                self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;
                let device_uuid = device_id.as_ref().map(convert::uuid).transpose()?;
                let site_uuid = site_id.as_ref().map(convert::uuid).transpose()?;
                let flap_since = flapping_since_ms.map(convert::ms).transpose()?;
                let notify_due = notify_due_at_ms.map(convert::ms).transpose()?;
                let seq_val = last_seq_i64.unwrap_or(0);
                sqlx::query!(
                    "INSERT INTO app.alerts
                         (id, tenant_id, site_id, device_id, kind, severity, dedup_key, state, title, detail,
                          occurrences, opened_at, last_seen_at, notify_due_at,
                          flapping, flapping_since, last_event_seq, last_event_id, delivery_watermark_seq, version)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', $8, $9::text::jsonb,
                             1,
                             'epoch'::timestamptz + $10::bigint * interval '1 millisecond',
                             'epoch'::timestamptz + $10::bigint * interval '1 millisecond',
                             CASE WHEN $11::bigint IS NOT NULL THEN 'epoch'::timestamptz + $11::bigint * interval '1 millisecond' ELSE NULL END,
                             $12,
                             CASE WHEN $13::bigint IS NOT NULL THEN 'epoch'::timestamptz + $13::bigint * interval '1 millisecond' ELSE NULL END,
                             $14, $15, 0, 1)",
                    alert_uuid,
                    self.tenant,
                    site_uuid,
                    device_uuid,
                    kind,
                    severity.as_str(),
                    dedup_key,
                    title,
                    detail_json,
                    now,
                    notify_due,
                    *flapping,
                    flap_since,
                    seq_val,
                    last_event_uuid,
                )
                .execute(&mut *self.tx)
                .await?;
                (AlertKind::parse(kind), device_id.clone())
            }
            AlertTransitionWrite::Reopen {
                alert_id,
                severity,
                title,
                detail_json,
                flapping,
                flapping_since_ms,
                notify_due_at_ms,
            } => {
                let alert_uuid = convert::uuid(alert_id)?;
                self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;
                let flap_since = flapping_since_ms.map(convert::ms).transpose()?;
                let notify_due = notify_due_at_ms.map(convert::ms).transpose()?;
                // Lock FOR NO KEY UPDATE before updating (MT-131.2).
                let locked = sqlx::query!(
                    "SELECT kind, device_id FROM app.alerts WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
                    self.tenant,
                    alert_uuid,
                )
                .fetch_optional(&mut *self.tx)
                .await?;
                let Some(locked) = locked else {
                    return Err(Error::new(ErrorKind::Invalid, "alert to reopen does not exist"));
                };
                sqlx::query!(
                    "UPDATE app.alerts
                     SET state = 'open',
                         severity = $3,
                         title = $4,
                         detail = $5::text::jsonb,
                         occurrences = CASE WHEN occurrences < 2147483647 THEN occurrences + 1 ELSE 2147483647 END,
                         last_seen_at = 'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                         acknowledged_by = NULL,
                         acknowledged_at = NULL,
                         acknowledged_note = NULL,
                         resolved_at = NULL,
                         resolved_reason = NULL,
                         reopen_count = CASE WHEN reopen_count < 2147483647 THEN reopen_count + 1 ELSE 2147483647 END,
                         last_reopened_at = 'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                         flapping = $7,
                         flapping_since = CASE WHEN $8::bigint IS NOT NULL THEN 'epoch'::timestamptz + $8::bigint * interval '1 millisecond' ELSE NULL END,
                         observation_stale = false,
                         observation_stale_at = NULL,
                         maintenance_silenced_until = NULL,
                         notify_due_at = LEAST(
                             notify_due_at,
                             CASE WHEN $9::bigint IS NOT NULL THEN 'epoch'::timestamptz + $9::bigint * interval '1 millisecond' ELSE NULL END
                         ),
                         last_event_seq = COALESCE($10, last_event_seq),
                         last_event_id = COALESCE($11, last_event_id),
                         version = CASE WHEN version < 9007199254740991 THEN version + 1 ELSE 9007199254740991 END
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    alert_uuid,
                    severity.as_str(),
                    title,
                    detail_json,
                    now,
                    *flapping,
                    flap_since,
                    notify_due,
                    last_seq_i64,
                    last_event_uuid,
                )
                .execute(&mut *self.tx)
                .await?;
                (AlertKind::parse(&locked.kind), locked.device_id.map(convert::id))
            }
            AlertTransitionWrite::UpdateActive {
                alert_id,
                severity,
                title,
                detail_json,
                bump_occurrences,
                bump_version,
                flapping,
                flapping_since_ms,
                observation_stale,
                observation_stale_at_ms,
                schedule_notify_at_ms,
            } => {
                let alert_uuid = convert::uuid(alert_id)?;
                self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;
                let flap_since = flapping_since_ms.map(convert::ms).transpose()?;
                let stale_at = observation_stale_at_ms.map(convert::ms).transpose()?;
                let notify_at = schedule_notify_at_ms.map(convert::ms).transpose()?;
                let current = sqlx::query!(
                    "SELECT state, last_event_seq
                     FROM app.alerts
                     WHERE tenant_id = $1 AND id = $2 AND state <> 'resolved'
                     FOR NO KEY UPDATE",
                    self.tenant,
                    alert_uuid,
                )
                .fetch_optional(&mut *self.tx)
                .await?;
                let Some(current) = current else {
                    return Err(Error::new(ErrorKind::Invalid, "active alert to update does not exist"));
                };
                // Re-number passed events strictly above the live locked row's `last_event_seq` and preserve
                // its live `state` (`open` or `acknowledged`) in `state_after` in case an operator acknowledged
                // concurrently before we acquired `Place::Alert` (`AL-1`, `AL-4`, `AL-8`, `AL-9`, `MT-131`).
                let live_state = parse_state(&current.state)?;
                let live_seq = convert::unsigned(current.last_event_seq)?;
                let (adjusted_events, _) =
                    renumber_events(&self.tenant_id, alert_id, live_seq, Some(live_state), events);
                let final_seq_i64 = adjusted_events.last().map(|e| convert::ms(e.seq)).transpose()?;
                let final_ev_uuid = adjusted_events.last().map(|e| convert::uuid(&e.id)).transpose()?;
                sqlx::query!(
                    "UPDATE app.alerts
                     SET severity = $3,
                         title = COALESCE($4, title),
                         detail = CASE WHEN $5::text IS NOT NULL THEN $5::text::jsonb ELSE detail END,
                         occurrences = CASE
                             WHEN $6 AND occurrences < 2147483647 THEN occurrences + 1
                             ELSE occurrences
                         END,
                         last_seen_at = CASE
                             WHEN $6 THEN 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
                             ELSE last_seen_at
                         END,
                         flapping = $8,
                         flapping_since = CASE WHEN $9::bigint IS NOT NULL THEN 'epoch'::timestamptz + $9::bigint * interval '1 millisecond' ELSE NULL END,
                         observation_stale = $10,
                         observation_stale_at = CASE WHEN $11::bigint IS NOT NULL THEN 'epoch'::timestamptz + $11::bigint * interval '1 millisecond' ELSE NULL END,
                         maintenance_silenced_until = CASE
                             WHEN $8 OR $12::bigint IS NOT NULL THEN NULL
                             ELSE maintenance_silenced_until
                         END,
                         notify_due_at = CASE
                             WHEN $12::bigint IS NOT NULL THEN LEAST(notify_due_at, 'epoch'::timestamptz + $12::bigint * interval '1 millisecond')
                             ELSE notify_due_at
                         END,
                         lease_until = CASE
                             WHEN $12::bigint IS NOT NULL AND (
                                 notify_due_at IS NULL
                                 OR ('epoch'::timestamptz + $12::bigint * interval '1 millisecond') < notify_due_at
                                 OR ('epoch'::timestamptz + $12::bigint * interval '1 millisecond') <= ('epoch'::timestamptz + $7::bigint * interval '1 millisecond')
                             ) THEN NULL
                             ELSE lease_until
                         END,
                         last_event_seq = COALESCE($13, last_event_seq),
                         last_event_id = COALESCE($14, last_event_id),
                         version = CASE
                             WHEN $15 AND version < 9007199254740991 THEN version + 1
                             ELSE version
                         END
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    alert_uuid,
                    severity.as_str(),
                    title.as_deref(),
                    detail_json.as_deref(),
                    *bump_occurrences,
                    now,
                    *flapping,
                    flap_since,
                    *observation_stale,
                    stale_at,
                    notify_at,
                    final_seq_i64,
                    final_ev_uuid,
                    *bump_version,
                )
                .execute(&mut *self.tx)
                .await?;
                self.insert_alert_events(&adjusted_events).await?;
                return Ok(adjusted_events.into_iter().map(|e| e.id).collect());
            }
            AlertTransitionWrite::Resolve {
                alert_id,
                reason,
                schedule_notify_at_ms,
                clear_notify,
                delivery_watermark_seq,
                opened_or_reopened_seq,
            } => {
                let alert_uuid = convert::uuid(alert_id)?;
                self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;
                // Lock FOR NO KEY UPDATE so concurrent operator acknowledgement and Stage 1 fan-out
                // serialize cleanly (`AL-9`, `AL-17.2`, `MT-131.3`).
                let current = sqlx::query!(
                    "SELECT kind, state, last_event_seq, delivery_watermark_seq
                     FROM app.alerts
                     WHERE tenant_id = $1 AND id = $2
                     FOR NO KEY UPDATE",
                    self.tenant,
                    alert_uuid,
                )
                .fetch_optional(&mut *self.tx)
                .await?;
                let Some(current) = current else {
                    return Err(Error::new(ErrorKind::Invalid, "alert to resolve does not exist"));
                };
                if current.state == "resolved" {
                    return Ok(Vec::new());
                }
                // Re-number any passed events strictly above the live locked row's `last_event_seq` in case
                // an operator acknowledged concurrently immediately before we acquired the row lock (AL-9)!
                let live_seq = convert::unsigned(current.last_event_seq)?;
                let live_wm = convert::unsigned(current.delivery_watermark_seq)?;
                let (mut adjusted_events, final_seq) =
                    renumber_events(&self.tenant_id, alert_id, live_seq, None, events);

                // Defense in depth (`AL-17.2`): never suppress a recovery if the opening/reopening was
                // already fanned out before Resolve acquired `Place::Alert`.
                let mut effective_clear_notify = *clear_notify;
                let mut effective_schedule_notify = *schedule_notify_at_ms;
                if effective_clear_notify && *opened_or_reopened_seq > 0 && live_wm >= *opened_or_reopened_seq {
                    effective_clear_notify = false;
                    effective_schedule_notify = Some(now_ms);
                    for ev in &mut adjusted_events {
                        if ev.event_kind == AlertEventKind::Recovered && ev.suppressed && !ev.notify_eligible {
                            ev.suppressed = false;
                            ev.notify_eligible = true;
                        }
                    }
                }

                // Under `Place::Alert` (`AL-17.2`): when coalescing away the current episode, check whether
                // any earlier undrained non-coalesced `notify_eligible` event remains before
                // `opened_or_reopened_seq`. If so, keep `delivery_watermark_seq` and `lease_until` intact
                // and schedule `notify_due_at` for that earliest remaining event; otherwise clear
                // `notify_due_at = NULL`, `lease_until = NULL`, and advance `delivery_watermark_seq` to `final_seq`.
                let earlier_due_ms: Option<i64> = if effective_clear_notify && *opened_or_reopened_seq > 0 {
                    let open_seq_i64 = convert::ms(*opened_or_reopened_seq)?;
                    sqlx::query_scalar!(
                        r#"SELECT (extract(epoch FROM coalesce(e.notify_after, e.occurred_at)) * 1000)::bigint AS "due_ms!"
                           FROM app.alert_events AS e
                           WHERE e.tenant_id = $1
                             AND e.alert_id = $2
                             AND e.seq > $3
                             AND e.seq < $4
                             AND e.notify_eligible = true
                             AND NOT (
                                 $5 = 'device_offline'
                                 AND e.event_kind IN ('opened', 'reopened')
                                 AND (
                                     SELECT (b.event_kind = 'recovered' AND b.suppressed AND NOT b.notify_eligible)
                                     FROM app.alert_events AS b
                                     WHERE b.tenant_id = e.tenant_id
                                       AND b.alert_id = e.alert_id
                                       AND b.seq > e.seq
                                       AND b.event_kind IN ('opened', 'reopened', 'recovered', 'resolved')
                                     ORDER BY b.seq ASC
                                     LIMIT 1
                                 ) IS TRUE
                             )
                           ORDER BY e.seq ASC
                           LIMIT 1"#,
                        self.tenant,
                        alert_uuid,
                        current.delivery_watermark_seq,
                        open_seq_i64,
                        current.kind,
                    )
                    .fetch_optional(&mut *self.tx)
                    .await?
                } else {
                    None
                };

                let final_seq_i64 = adjusted_events.last().map(|e| convert::ms(e.seq)).transpose()?;
                let final_ev_uuid = adjusted_events.last().map(|e| convert::uuid(&e.id)).transpose()?;
                let (clear_all_notify, override_notify_ms, final_watermark) = if effective_clear_notify {
                    if let Some(due_ms) = earlier_due_ms {
                        (false, Some(due_ms), current.delivery_watermark_seq)
                    } else {
                        (true, None, convert::ms(final_seq)?)
                    }
                } else {
                    (false, None, convert::ms(*delivery_watermark_seq)?)
                };
                let notify_at = effective_schedule_notify.map(convert::ms).transpose()?;
                sqlx::query!(
                    "UPDATE app.alerts
                     SET state = 'resolved',
                         resolved_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         resolved_reason = $4,
                         flapping = false,
                         flapping_since = NULL,
                         observation_stale = false,
                         observation_stale_at = NULL,
                         maintenance_silenced_until = NULL,
                         notify_due_at = CASE
                             WHEN $5 THEN NULL
                             WHEN $6::bigint IS NOT NULL THEN 'epoch'::timestamptz + $6::bigint * interval '1 millisecond'
                             WHEN $7::bigint IS NOT NULL THEN COALESCE(notify_due_at, 'epoch'::timestamptz + $7::bigint * interval '1 millisecond')
                             ELSE notify_due_at
                         END,
                         lease_until = CASE WHEN $5 THEN NULL ELSE lease_until END,
                         delivery_watermark_seq = GREATEST(delivery_watermark_seq, $8),
                         last_event_seq = COALESCE($9, last_event_seq),
                         last_event_id = COALESCE($10, last_event_id),
                         version = CASE WHEN version < 9007199254740991 THEN version + 1 ELSE 9007199254740991 END
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    alert_uuid,
                    now,
                    reason.as_str(),
                    clear_all_notify,
                    override_notify_ms,
                    notify_at,
                    final_watermark,
                    final_seq_i64,
                    final_ev_uuid,
                )
                .execute(&mut *self.tx)
                .await?;
                self.insert_alert_events(&adjusted_events).await?;
                return Ok(adjusted_events.into_iter().map(|e| e.id).collect());
            }
        };

        self.insert_alert_events(events).await?;
        if let Some(kind) = opened_kind {
            for event in events {
                if matches!(event.event_kind, AlertEventKind::Opened | AlertEventKind::Reopened) {
                    let alert = convert::uuid(&event.alert_id)?;
                    self.note_opened_alert(kind, opened_device.as_ref(), alert, event.id.clone(), now_ms);
                }
            }
        }
        Ok(events.iter().map(|e| e.id.clone()).collect())
    }

    async fn insert_alert_events(&mut self, events: &[AlertEventWrite]) -> Result<(), Error> {
        for ev in events {
            let ev_uuid = convert::uuid(&ev.id)?;
            let alert_uuid = convert::uuid(&ev.alert_id)?;
            let seq_i64 = convert::ms(ev.seq)?;
            let actor_uuid = ev.actor_id.as_ref().map(convert::uuid).transpose()?;
            let occurred = convert::ms(ev.occurred_ms)?;
            let notify_after = ev.notify_after_ms.map(convert::ms).transpose()?;
            sqlx::query!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                      actor_kind, actor_id, detail, occurred_at, notify_eligible, notify_after)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::text::jsonb,
                         'epoch'::timestamptz + $13::bigint * interval '1 millisecond', $14,
                         CASE WHEN $15::bigint IS NOT NULL THEN 'epoch'::timestamptz + $15::bigint * interval '1 millisecond' ELSE NULL END)",
                ev_uuid,
                self.tenant,
                alert_uuid,
                seq_i64,
                ev.event_kind.as_str(),
                ev.state_after.as_str(),
                ev.severity.as_str(),
                ev.flapping,
                ev.suppressed,
                ev.actor_kind.as_str(),
                actor_uuid,
                ev.detail_json,
                occurred,
                ev.notify_eligible,
                notify_after,
            )
            .execute(&mut *self.tx)
            .await?;
        }
        Ok(())
    }

    /// Inserts or updates a `monitor_states` row (`Place::MonitorState`).
    ///
    /// When updating a row that was already locked in this transaction via `lock_monitor_state_by_key` or
    /// `lock_monitor_state_by_id` BEFORE `apply_alert_transition`, `save_monitor_state` updates the already-held
    /// row without re-locking out of order; when inserting a brand-new row (`ON CONFLICT (tenant_id, dedup_key)`),
    /// call `upsert_monitor_state` before `Place::Alert` OR pass `already_locked = false` only when `Place::Alert`
    /// has not yet been taken.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn save_monitor_state(
        &mut self,
        write: &MonitorStateWrite,
        row_already_locked: bool,
    ) -> Result<Id, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let id_uuid = convert::uuid(&write.id)?;
        if !row_already_locked {
            self.held.check_unknown_key(Place::MonitorState)?;
        }
        let device_uuid = write.device_id.as_ref().map(convert::uuid).transpose()?;
        let site_uuid = write.site_id.as_ref().map(convert::uuid).transpose()?;
        let alert_uuid = write.alert_id.as_ref().map(convert::uuid).transpose()?;
        let last_resolved_uuid = write.last_resolved_alert_id.as_ref().map(convert::uuid).transpose()?;
        let last_resolved_at = write.last_resolved_at_ms.map(convert::ms).transpose()?;
        let first_fail_at = write.first_fail_at_ms.map(convert::ms).transpose()?;
        let first_ok_at = write.first_ok_at_ms.map(convert::ms).transpose()?;
        let flapping_since = write.flapping_since_ms.map(convert::ms).transpose()?;
        let flap_stable_since = write.flap_stable_since_ms.map(convert::ms).transpose()?;
        let flap_transitions: Vec<i64> =
            write.flap_transitions_ms.iter().copied().map(convert::ms).collect::<Result<_, _>>()?;
        let last_observed_at = write.last_observed_at_ms.map(convert::ms).transpose()?;
        let stale_due_at = write.stale_due_at_ms.map(convert::ms).transpose()?;
        let lease_until = write.lease_until_ms.map(convert::ms).transpose()?;
        let updated_at = convert::ms(write.updated_at_ms)?;
        let epoch_i64 = convert::ms(write.incident_epoch)?;

        let stored_id = if row_already_locked {
            sqlx::query_scalar!(
                "UPDATE app.monitor_states
                 SET device_id = $3,
                     site_id = $4,
                     phase = $5,
                     incident_epoch = $6,
                     alert_id = $7,
                     last_resolved_alert_id = $8,
                     last_resolved_at = CASE WHEN $9::bigint IS NOT NULL THEN 'epoch'::timestamptz + $9::bigint * interval '1 millisecond' ELSE NULL END,
                     last_resolved_reason = $10,
                     consecutive_fail = $11,
                     first_fail_at = CASE WHEN $12::bigint IS NOT NULL THEN 'epoch'::timestamptz + $12::bigint * interval '1 millisecond' ELSE NULL END,
                     consecutive_ok = $13,
                     first_ok_at = CASE WHEN $14::bigint IS NOT NULL THEN 'epoch'::timestamptz + $14::bigint * interval '1 millisecond' ELSE NULL END,
                     flapping = $15,
                     flapping_since = CASE WHEN $16::bigint IS NOT NULL THEN 'epoch'::timestamptz + $16::bigint * interval '1 millisecond' ELSE NULL END,
                     flap_stable_since = CASE WHEN $17::bigint IS NOT NULL THEN 'epoch'::timestamptz + $17::bigint * interval '1 millisecond' ELSE NULL END,
                     flap_transitions_ms = $18,
                     last_observed_at = CASE WHEN $19::bigint IS NOT NULL THEN 'epoch'::timestamptz + $19::bigint * interval '1 millisecond' ELSE NULL END,
                     last_observation_key = $20,
                     last_sample_failing = $21,
                     last_severity = $22,
                     last_detail = $23::text::jsonb,
                     last_owners_digest = $24,
                     stale_due_at = CASE WHEN $25::bigint IS NOT NULL THEN 'epoch'::timestamptz + $25::bigint * interval '1 millisecond' ELSE NULL END,
                     lease_until = CASE WHEN $26::bigint IS NOT NULL THEN 'epoch'::timestamptz + $26::bigint * interval '1 millisecond' ELSE NULL END,
                     updated_at = 'epoch'::timestamptz + $27::bigint * interval '1 millisecond'
                 WHERE tenant_id = $1 AND id = $2
                 RETURNING id",
                self.tenant,
                id_uuid,
                device_uuid,
                site_uuid,
                write.phase.as_str(),
                epoch_i64,
                alert_uuid,
                last_resolved_uuid,
                last_resolved_at,
                write.last_resolved_reason.map(AlertResolvedReason::as_str),
                i32_from_u32(write.consecutive_fail),
                first_fail_at,
                i32_from_u32(write.consecutive_ok),
                first_ok_at,
                write.flapping,
                flapping_since,
                flap_stable_since,
                &flap_transitions,
                last_observed_at,
                write.last_observation_key.as_deref(),
                write.last_sample_failing,
                write.last_severity.map(AlertSeverity::as_str),
                write.last_detail_json,
                write.last_owners_digest.as_deref(),
                stale_due_at,
                lease_until,
                updated_at,
            )
            .fetch_one(&mut *self.tx)
            .await?
        } else {
            let row_id = sqlx::query_scalar!(
                "INSERT INTO app.monitor_states
                     (id, tenant_id, device_id, site_id, kind, dedup_key, phase, incident_epoch, alert_id,
                      last_resolved_alert_id, last_resolved_at, last_resolved_reason,
                      consecutive_fail, first_fail_at, consecutive_ok, first_ok_at,
                      flapping, flapping_since, flap_stable_since, flap_transitions_ms,
                      last_observed_at, last_observation_key, last_sample_failing, last_severity,
                      last_detail, last_owners_digest, stale_due_at, lease_until, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                         $10,
                         CASE WHEN $11::bigint IS NOT NULL THEN 'epoch'::timestamptz + $11::bigint * interval '1 millisecond' ELSE NULL END,
                         $12,
                         $13,
                         CASE WHEN $14::bigint IS NOT NULL THEN 'epoch'::timestamptz + $14::bigint * interval '1 millisecond' ELSE NULL END,
                         $15,
                         CASE WHEN $16::bigint IS NOT NULL THEN 'epoch'::timestamptz + $16::bigint * interval '1 millisecond' ELSE NULL END,
                         $17,
                         CASE WHEN $18::bigint IS NOT NULL THEN 'epoch'::timestamptz + $18::bigint * interval '1 millisecond' ELSE NULL END,
                         CASE WHEN $19::bigint IS NOT NULL THEN 'epoch'::timestamptz + $19::bigint * interval '1 millisecond' ELSE NULL END,
                         $20,
                         CASE WHEN $21::bigint IS NOT NULL THEN 'epoch'::timestamptz + $21::bigint * interval '1 millisecond' ELSE NULL END,
                         $22, $23, $24, $25::text::jsonb, $26,
                         CASE WHEN $27::bigint IS NOT NULL THEN 'epoch'::timestamptz + $27::bigint * interval '1 millisecond' ELSE NULL END,
                         CASE WHEN $28::bigint IS NOT NULL THEN 'epoch'::timestamptz + $28::bigint * interval '1 millisecond' ELSE NULL END,
                         'epoch'::timestamptz + $29::bigint * interval '1 millisecond')
                 ON CONFLICT (tenant_id, dedup_key) DO UPDATE SET
                     device_id = EXCLUDED.device_id,
                     site_id = EXCLUDED.site_id,
                     phase = EXCLUDED.phase,
                     incident_epoch = EXCLUDED.incident_epoch,
                     alert_id = EXCLUDED.alert_id,
                     last_resolved_alert_id = EXCLUDED.last_resolved_alert_id,
                     last_resolved_at = EXCLUDED.last_resolved_at,
                     last_resolved_reason = EXCLUDED.last_resolved_reason,
                     consecutive_fail = EXCLUDED.consecutive_fail,
                     first_fail_at = EXCLUDED.first_fail_at,
                     consecutive_ok = EXCLUDED.consecutive_ok,
                     first_ok_at = EXCLUDED.first_ok_at,
                     flapping = EXCLUDED.flapping,
                     flapping_since = EXCLUDED.flapping_since,
                     flap_stable_since = EXCLUDED.flap_stable_since,
                     flap_transitions_ms = EXCLUDED.flap_transitions_ms,
                     last_observed_at = EXCLUDED.last_observed_at,
                     last_observation_key = EXCLUDED.last_observation_key,
                     last_sample_failing = EXCLUDED.last_sample_failing,
                     last_severity = EXCLUDED.last_severity,
                     last_detail = EXCLUDED.last_detail,
                     last_owners_digest = EXCLUDED.last_owners_digest,
                     stale_due_at = EXCLUDED.stale_due_at,
                     lease_until = EXCLUDED.lease_until,
                     updated_at = EXCLUDED.updated_at
                 RETURNING id",
                id_uuid,
                self.tenant,
                device_uuid,
                site_uuid,
                write.kind,
                write.dedup_key,
                write.phase.as_str(),
                epoch_i64,
                alert_uuid,
                last_resolved_uuid,
                last_resolved_at,
                write.last_resolved_reason.map(AlertResolvedReason::as_str),
                i32_from_u32(write.consecutive_fail),
                first_fail_at,
                i32_from_u32(write.consecutive_ok),
                first_ok_at,
                write.flapping,
                flapping_since,
                flap_stable_since,
                &flap_transitions,
                last_observed_at,
                write.last_observation_key.as_deref(),
                write.last_sample_failing,
                write.last_severity.map(AlertSeverity::as_str),
                write.last_detail_json,
                write.last_owners_digest.as_deref(),
                stale_due_at,
                lease_until,
                updated_at,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            self.held.take(Place::MonitorState, row_id, Hold::Exclusive)?;
            row_id
        };
        Ok(convert::id(stored_id))
    }

    /// Inserts a placeholder `healthy` row in `app.monitor_states` if none exists for `(tenant_id, dedup_key)`
    /// (`ON CONFLICT DO NOTHING`) and immediately locks it (`Place::MonitorState`, `FOR NO KEY UPDATE`), so a
    /// monitor evaluation transaction always holds `Place::MonitorState` strictly before `Place::Alert` even on
    /// the very first observation (`MT-131.3`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn ensure_and_lock_monitor_state(
        &mut self,
        seed_id: &Id,
        device_id: Option<&Id>,
        site_id: Option<&Id>,
        kind: &str,
        dedup_key: &str,
        now_ms: u64,
    ) -> Result<MonitorStateRecord, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::MonitorState)?;
        let seed_uuid = convert::uuid(seed_id)?;
        let device_uuid = device_id.map(convert::uuid).transpose()?;
        let site_uuid = site_id.map(convert::uuid).transpose()?;
        let now = convert::ms(now_ms)?;
        sqlx::query!(
            "INSERT INTO app.monitor_states
                 (id, tenant_id, device_id, site_id, kind, dedup_key, phase, incident_epoch, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, 'healthy', 0,
                     'epoch'::timestamptz + $7::bigint * interval '1 millisecond')
             ON CONFLICT (tenant_id, dedup_key) DO NOTHING",
            seed_uuid,
            self.tenant,
            device_uuid,
            site_uuid,
            kind,
            dedup_key,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        self.lock_monitor_state_by_key(dedup_key)
            .await?
            .ok_or_else(|| Error::new(ErrorKind::Invalid, "seeded monitor_states row disappeared"))
    }

    /// Updates ONLY `last_detail` and `updated_at` on an already-locked `app.monitor_states` row (`BK-24.4`, `AL-47`).
    ///
    /// Leaves `phase`, `alert_id`, `last_observed_at`, `last_observation_key`, `flapping`, and `stale_due_at`
    /// completely untouched so transient tracker metadata (`seen_jobs`, `transient_since_ms`, `fingerprint`)
    /// persists cleanly across `NoOpinion` and healthy-with-transient reports.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn save_monitor_tracker_detail(
        &mut self,
        monitor_id: &Id,
        last_detail_json: &str,
        now_ms: u64,
    ) -> Result<(), Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let id_uuid = convert::uuid(monitor_id)?;
        self.held.require_exclusive(Place::MonitorState, id_uuid)?;
        let now = convert::ms(now_ms)?;
        sqlx::query!(
            "UPDATE app.monitor_states
             SET last_detail = $3::text::jsonb,
                 updated_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            id_uuid,
            last_detail_json,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Refresh a locked service watch's active incident, or its last resolved incident if
    /// considering a reopen (MT-131.3, AL-11). Both ordinary and daily readings need this
    /// before using the incident. An acknowledgement can change it under the monitor lock.
    /// If the reopen window expires during the wait, roll back before opening a new incident.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] for a missing guard or out-of-order lock, [`ErrorKind::Invalid`]
    /// for an inconsistent incident, or a database error.
    pub async fn lock_service_incident(&mut self, watch: &mut MonitorStateRecord) -> Result<(), Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.require_held(Place::MonitorState, convert::uuid(&watch.id)?, Hold::Exclusive)?;
        if watch.kind != AlertKind::ServiceState.as_str() {
            return Err(Error::new(ErrorKind::Invalid, "expected a service watch"));
        }
        let Some(incident) = watch.alert_id.as_ref().or(watch.last_resolved_alert_id.as_ref()) else {
            return Ok(());
        };
        let alert = convert::uuid(incident)?;
        self.held.take(Place::Alert, alert, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT state, last_event_seq, delivery_watermark_seq, observation_stale,
                      (extract(epoch FROM notify_due_at) * 1000)::bigint AS "notify_due_ms?",
                      (extract(epoch FROM observation_stale_at) * 1000)::bigint AS "stale_ms?"
               FROM app.alerts
               WHERE tenant_id = $1 AND id = $2 AND kind = 'service_state' AND dedup_key = $3
               FOR NO KEY UPDATE"#,
            self.tenant,
            alert,
            watch.dedup_key,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "missing service incident"))?;
        let state = parse_state(&row.state)?;
        if (state == AlertState::Resolved) != watch.alert_id.is_none() {
            return Err(Error::new(ErrorKind::Invalid, "inconsistent service incident state"));
        }
        let seq = convert::unsigned(row.last_event_seq)?;
        if watch.alert_id.is_some() {
            watch.alert_state = Some(state);
            watch.alert_last_event_seq = seq;
            watch.alert_delivery_watermark_seq = convert::unsigned(row.delivery_watermark_seq)?;
            watch.alert_notify_due_at_ms = opt_ms(row.notify_due_ms)?;
            watch.alert_observation_stale = row.observation_stale;
            watch.alert_observation_stale_at_ms = opt_ms(row.stale_ms)?;
        } else {
            watch.last_resolved_event_seq = seq;
        }
        Ok(())
    }

    /// Locks the active `device_offline` alert row (`Place::Alert`, `FOR NO KEY UPDATE`) BEFORE evaluating
    /// `evaluate_site_offline` (`MT-131.3`, `AL-17.2`), refreshing live `delivery_watermark_seq`,
    /// `notify_due_at`, `state`, `last_event_seq`, and the latest `opened`/`reopened` event metadata strictly
    /// under `Place::Alert` (serializing against Stage 1 `fanout_alert_deliveries`), and returning the live
    /// parsed `detail->>'offline_device_count'` for count-divergence detection.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn lock_site_offline_incident(&mut self, record: &mut MonitorStateRecord) -> Result<Option<u64>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.require_held(Place::MonitorState, convert::uuid(&record.id)?, Hold::Exclusive)?;
        let Some(alert_id) = record.alert_id.as_ref() else {
            return Ok(None);
        };
        let alert_uuid = convert::uuid(alert_id)?;
        self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT state,
                      last_event_seq,
                      delivery_watermark_seq,
                      observation_stale,
                      (extract(epoch FROM notify_due_at) * 1000)::bigint AS "notify_due_ms?",
                      (extract(epoch FROM maintenance_silenced_until) * 1000)::bigint AS "maintenance_silenced_ms?",
                      (extract(epoch FROM observation_stale_at) * 1000)::bigint AS "stale_ms?",
                      detail->>'offline_device_count' AS "offline_device_count?"
               FROM app.alerts
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            alert_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "missing active site offline incident"))?;

        let open_ev = sqlx::query!(
            r#"SELECT seq,
                      notify_eligible,
                      (extract(epoch FROM notify_after) * 1000)::bigint AS "notify_after_ms?"
               FROM app.alert_events
               WHERE tenant_id = $1
                 AND alert_id = $2
                 AND event_kind IN ('opened', 'reopened')
               ORDER BY seq DESC
               LIMIT 1"#,
            self.tenant,
            alert_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        record.alert_state = Some(parse_state(&row.state)?);
        record.alert_last_event_seq = convert::unsigned(row.last_event_seq)?;
        record.alert_delivery_watermark_seq = convert::unsigned(row.delivery_watermark_seq)?;
        record.alert_notify_due_at_ms = opt_ms(row.notify_due_ms)?;
        record.alert_maintenance_silenced_until_ms = opt_ms(row.maintenance_silenced_ms)?;
        record.alert_observation_stale = row.observation_stale;
        record.alert_observation_stale_at_ms = opt_ms(row.stale_ms)?;
        if let Some(ev) = open_ev {
            record.alert_opened_or_reopened_seq = convert::unsigned(ev.seq)?;
            record.alert_opened_or_reopened_notify_eligible = ev.notify_eligible;
            record.alert_opened_or_reopened_notify_after_ms = opt_ms(ev.notify_after_ms)?;
        } else {
            record.alert_opened_or_reopened_seq = 0;
            record.alert_opened_or_reopened_notify_eligible = false;
            record.alert_opened_or_reopened_notify_after_ms = None;
        }
        Ok(row.offline_device_count.and_then(|s| s.parse::<u64>().ok()))
    }

    /// Operator acknowledgement of one alert (`AL-9`, `MT-95`, `MT-131`).
    ///
    /// Locks `Place::Alert` with `FOR NO KEY UPDATE` (never `MonitorState` or `SiteOfflineMember`).
    /// - `open` -> transitions to `acknowledged`, appends immutable `acknowledged` event with deterministic
    ///   `alert_event_id`, queues `alert.acknowledge` on the tenant audit chain in the same transaction.
    /// - `resolved` -> writes nothing, returns [`AcknowledgeOutcome::AlreadyResolved`].
    /// - `acknowledged` -> writes nothing, returns [`AcknowledgeOutcome::AlreadyAcknowledged`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] if `note` violates `AL-9`, [`ErrorKind::LockOrder`], or a database error.
    pub async fn acknowledge_alert(
        &mut self,
        actor: &Id,
        alert_id: &Id,
        note: Option<&str>,
        now_ms: u64,
    ) -> Result<AcknowledgeOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        if let Some(text) = note {
            validate_ack_note(text).map_err(|_| Error::new(ErrorKind::Invalid, "invalid acknowledgement note"))?;
        }
        let alert_uuid = convert::uuid(alert_id)?;
        let actor_uuid = convert::uuid(actor)?;
        self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;

        let row = sqlx::query!(
            r#"SELECT a.id,
                      a.tenant_id,
                      t.name AS tenant_name,
                      coalesce(a.site_id, d.site_id) AS "site_id?",
                      s.name AS "site_name?",
                      a.device_id,
                      d.hostname AS "device_hostname?",
                      a.kind,
                      a.severity,
                      a.state,
                      a.flapping,
                      (extract(epoch FROM a.flapping_since) * 1000)::bigint AS "flapping_since_ms?",
                      a.observation_stale,
                      (extract(epoch FROM a.observation_stale_at) * 1000)::bigint AS "observation_stale_ms?",
                      a.title,
                      a.occurrences,
                      a.reopen_count,
                      (extract(epoch FROM a.opened_at) * 1000)::bigint AS "opened_ms!",
                      (extract(epoch FROM a.last_seen_at) * 1000)::bigint AS "last_seen_ms!",
                      a.acknowledged_by,
                      (extract(epoch FROM a.acknowledged_at) * 1000)::bigint AS "acknowledged_ms?",
                      (extract(epoch FROM a.resolved_at) * 1000)::bigint AS "resolved_ms?",
                      a.resolved_reason,
                      a.last_event_id,
                      a.last_event_seq,
                      a.version,
                      CASE
                          WHEN a.kind = 'device_offline' THEN (
                              SELECT count(*)::bigint
                              FROM app.site_offline_members AS m
                              WHERE m.tenant_id = a.tenant_id
                                AND m.alert_id = a.id
                                AND m.recovered_at IS NULL
                          )
                          ELSE 0::bigint
                      END AS "offline_member_count!"
               FROM app.alerts AS a
               JOIN app.tenants AS t ON t.id = a.tenant_id
               LEFT JOIN app.devices AS d ON d.tenant_id = a.tenant_id AND d.id = a.device_id
               LEFT JOIN app.sites AS s ON s.tenant_id = a.tenant_id AND s.id = coalesce(a.site_id, d.site_id)
               WHERE a.tenant_id = $1 AND a.id = $2
               FOR NO KEY UPDATE OF a"#,
            self.tenant,
            alert_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(AcknowledgeOutcome::NotFound);
        };

        let existing = build_alert_summary(
            row.id,
            row.tenant_id,
            row.tenant_name,
            row.site_id,
            row.site_name,
            row.device_id,
            row.device_hostname,
            row.kind.clone(),
            &row.severity,
            &row.state,
            row.flapping,
            row.flapping_since_ms,
            row.observation_stale,
            row.observation_stale_ms,
            row.title,
            row.occurrences,
            row.reopen_count,
            row.opened_ms,
            row.last_seen_ms,
            row.acknowledged_by,
            row.acknowledged_ms,
            row.resolved_ms,
            row.resolved_reason,
            row.last_event_id,
            row.last_event_seq,
            row.version,
            row.offline_member_count,
        )?;

        match existing.state {
            AlertState::Resolved => return Ok(AcknowledgeOutcome::AlreadyResolved(existing)),
            AlertState::Acknowledged => return Ok(AcknowledgeOutcome::AlreadyAcknowledged(existing)),
            AlertState::Open => {}
        }

        let next_seq = existing.last_event_seq.saturating_add(1);
        let event_id = alert_event_id(&self.tenant_id, alert_id, next_seq);
        let event_uuid = convert::uuid(&event_id)?;
        let next_seq_i64 = convert::ms(next_seq)?;
        let now = convert::ms(now_ms)?;

        let mut ev_detail_map = BTreeMap::new();
        ev_detail_map.insert("has_note".to_owned(), Value::Bool(note.is_some()));
        let ev_detail_json = String::from_utf8(json::to_canonical(&Value::Object(ev_detail_map.clone())))
            .map_err(|_| Error::new(ErrorKind::Invalid, "alert event detail is not UTF-8"))?;

        let updated_version = sqlx::query_scalar!(
            "UPDATE app.alerts
             SET state = 'acknowledged',
                 acknowledged_by = $3,
                 acknowledged_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                 acknowledged_note = $5,
                 last_event_seq = $6,
                 last_event_id = $7,
                 version = CASE WHEN version < 9007199254740991 THEN version + 1 ELSE 9007199254740991 END
             WHERE tenant_id = $1 AND id = $2
             RETURNING version",
            self.tenant,
            alert_uuid,
            actor_uuid,
            now,
            note,
            next_seq_i64,
            event_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        sqlx::query!(
            "INSERT INTO app.alert_events
                 (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                  actor_kind, actor_id, detail, occurred_at, notify_eligible)
             VALUES ($1, $2, $3, $4, 'acknowledged', 'acknowledged', $5, $6, false,
                     'operator', $7, $8::text::jsonb,
                     'epoch'::timestamptz + $9::bigint * interval '1 millisecond', false)",
            event_uuid,
            self.tenant,
            alert_uuid,
            next_seq_i64,
            existing.severity.as_str(),
            existing.flapping,
            actor_uuid,
            ev_detail_json,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        // AL-9, MT-46, MT-72: write alert.acknowledge audit entry in the same transaction.
        let mut audit_detail = BTreeMap::new();
        audit_detail.insert("alert_id".to_owned(), Value::Str(alert_id.as_str().to_owned()));
        audit_detail.insert("event_id".to_owned(), Value::Str(event_id.as_str().to_owned()));
        audit_detail.insert("event_seq".to_owned(), Value::Int(next_seq_i64));
        audit_detail.insert("has_note".to_owned(), Value::Bool(note.is_some()));
        audit_detail.insert("kind".to_owned(), Value::Str(row.kind));
        self.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(actor.clone()),
            action: "alert.acknowledge".to_owned(),
            target: Some(("alert".to_owned(), Some(alert_id.clone()))),
            detail: audit_detail,
        });

        let mut updated_alert = existing;
        updated_alert.state = AlertState::Acknowledged;
        updated_alert.effective_status = AlertEffectiveStatus::derive(AlertState::Acknowledged, updated_alert.flapping);
        updated_alert.acknowledged_by = Some(actor.clone());
        updated_alert.acknowledged_ms = Some(now_ms);
        updated_alert.last_event_id = Some(event_id.clone());
        updated_alert.last_event_seq = next_seq;
        updated_alert.version = convert::unsigned(updated_version)?;

        let event_info = AlertEventInfo {
            id: event_id,
            alert_id: alert_id.clone(),
            seq: next_seq,
            event_kind: AlertEventKind::Acknowledged,
            state_after: AlertState::Acknowledged,
            severity: updated_alert.severity,
            flapping: updated_alert.flapping,
            suppressed: false,
            actor_kind: AlertActorKind::Operator,
            actor_id: Some(actor.clone()),
            detail: parse_json_object(&ev_detail_json)?.into(),
            occurred_ms: now_ms,
            notify_eligible: false,
        };

        Ok(AcknowledgeOutcome::Acknowledged(AcknowledgeAlertResponse { alert: updated_alert, event: event_info }))
    }

    /// Locks one site exclusively (`Place::Site`, `FOR NO KEY UPDATE`) and updates `site_offline_lease_until`
    /// (`None` to clear immediately after processing, or a short backoff ms on clock skew, `MT-131.3`).
    ///
    /// Returns `false` if the site does not exist in this tenant.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn lock_site_for_offline_check(
        &mut self,
        site_id: &Id,
        next_lease_until_ms: Option<u64>,
    ) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let site_uuid = convert::uuid(site_id)?;
        self.held.take(Place::Site, site_uuid, Hold::Exclusive)?;
        let lease = next_lease_until_ms.map(convert::ms).transpose()?;
        let updated = sqlx::query_scalar!(
            "UPDATE app.sites
             SET site_offline_lease_until = CASE
                 WHEN $3::bigint IS NOT NULL THEN 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                 ELSE NULL
             END
             WHERE tenant_id = $1 AND id = $2
             RETURNING id",
            self.tenant,
            site_uuid,
            lease,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(updated.is_some())
    }

    /// Reads all devices currently assigned to `site_id` plus all device IDs with active (`recovered_at IS NULL`)
    /// `app.site_offline_members` rows for `site_id` (`AL-17`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn list_site_devices_for_offline(
        &mut self,
        site_id: &Id,
    ) -> Result<(Vec<SiteOfflineDeviceRow>, Vec<Id>), Error> {
        let site_uuid = convert::uuid(site_id)?;
        let devices = sqlx::query!(
            r#"SELECT id,
                      (extract(epoch FROM last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                      (revoked_at IS NOT NULL) AS "revoked!",
                      (agent_removed_at IS NOT NULL) AS "agent_removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND site_id = $2
               ORDER BY id ASC"#,
            self.tenant,
            site_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let active_members = sqlx::query_scalar!(
            "SELECT device_id
             FROM app.site_offline_members
             WHERE tenant_id = $1 AND site_id = $2 AND recovered_at IS NULL
             ORDER BY device_id ASC",
            self.tenant,
            site_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let device_rows = devices
            .into_iter()
            .map(|d| {
                Ok(SiteOfflineDeviceRow {
                    device_id: convert::id(d.id),
                    last_seen_ms: opt_ms(d.last_seen_ms)?,
                    revoked: d.revoked,
                    agent_removed: d.agent_removed,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let active_ids = active_members.into_iter().map(convert::id).collect();
        Ok((device_rows, active_ids))
    }

    /// Read-only batch load of `WU-99` / `AL-21.2` patch-maintenance silencing inputs for a bounded chunk
    /// of offline devices (`AL-21.5`, zero extra row locks).
    ///
    /// Skips loading `compiled_policies.document` blobs for devices lacking a candidate `restarting` report
    /// or `install` `restart_pending` outcome so unplanned site-wide outages transfer zero policy blobs.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] for malformed stored hashes or a database error.
    pub async fn load_device_patch_silence_rows(
        &mut self,
        device_ids: &[Id],
    ) -> Result<Vec<DevicePatchSilenceRow>, Error> {
        if device_ids.is_empty() {
            return Ok(Vec::new());
        }
        let uuids: Vec<sqlx::types::Uuid> = device_ids.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        let rows = sqlx::query!(
            r#"SELECT d.id AS device_id,
                      d.reported_policy_sha256,
                      d.policy_refused_sha256,
                      c.sha256 AS "compiled_sha256?",
                      CASE
                          WHEN pr.id IS NOT NULL AND (
                              pr.report->'restart'->>'state' = 'restarting'
                              OR EXISTS (
                                  SELECT 1
                                  FROM app.device_patch_outcomes AS o
                                  WHERE o.tenant_id = d.tenant_id
                                    AND o.device_id = d.id
                                    AND o.operation = 'install'
                                    AND o.state = 'restart_pending'
                              )
                          ) THEN c.document
                          ELSE NULL
                      END AS "compiled_document?",
                      pr.report::text AS "patch_report_json?",
                      round(extract(epoch FROM pr.received_at) * 1000)::bigint AS "patch_report_received_ms?",
                      EXISTS (
                          SELECT 1
                          FROM app.device_patch_outcomes AS o
                          WHERE o.tenant_id = d.tenant_id
                            AND o.device_id = d.id
                            AND o.operation = 'install'
                            AND o.state = 'restart_pending'
                      ) AS "has_install_restart_pending!",
                      (
                          pr.id IS NOT NULL
                          AND EXISTS (
                              SELECT 1
                              FROM app.jobs AS j
                              WHERE j.tenant_id = d.tenant_id
                                AND j.device_id = d.id
                                AND j.kind = 'restart'
                                AND j.cancelled_at IS NULL
                                AND j.state IN ('granted', 'running')
                                AND pr.received_at >= j.created_at
                                AND pr.received_at <= j.expires_at
                          )
                      ) AS "has_running_operator_restart!"
               FROM app.devices AS d
               LEFT JOIN app.compiled_policies AS c
                 ON c.tenant_id = d.tenant_id AND c.device_id = d.id
               LEFT JOIN app.device_patch_reports AS pr
                 ON pr.tenant_id = d.tenant_id AND pr.device_id = d.id
               WHERE d.tenant_id = $1
                 AND d.id = ANY($2)
               ORDER BY d.id ASC"#,
            self.tenant,
            &uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        rows.into_iter()
            .map(|r| {
                Ok(DevicePatchSilenceRow {
                    device_id: convert::id(r.device_id),
                    reported_policy_sha256: r.reported_policy_sha256.as_deref().map(convert::bytes32).transpose()?,
                    policy_refused_sha256: r.policy_refused_sha256.as_deref().map(convert::bytes32).transpose()?,
                    compiled_sha256: r.compiled_sha256.as_deref().map(convert::bytes32).transpose()?,
                    compiled_document: r.compiled_document,
                    patch_report_json: r.patch_report_json,
                    patch_report_received_ms: opt_ms(r.patch_report_received_ms)?,
                    has_install_restart_pending: r.has_install_restart_pending,
                    has_running_operator_restart: r.has_running_operator_restart,
                })
            })
            .collect()
    }

    /// Updates `app.alerts.maintenance_silenced_until` and `notify_due_at` for an active, non-flapping
    /// `device_offline` incident under the already-held `Place::Alert` exclusive lock (`AL-21.4`, `WU-99`).
    ///
    /// Returns the resulting `notify_due_at` (ms) on the alert row so callers can wake Stage 1 fan-out
    /// immediately whenever `due <= now_ms`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn update_site_offline_maintenance_silence(
        &mut self,
        alert_id: &Id,
        site_silence_until_ms: Option<u64>,
        coalesce_floor_ms: Option<u64>,
        opened_or_reopened_seq: u64,
        now_ms: u64,
    ) -> Result<Option<u64>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let alert_uuid = convert::uuid(alert_id)?;
        self.held.require_exclusive(Place::Alert, alert_uuid)?;

        let row = sqlx::query!(
            r#"SELECT kind,
                      state,
                      flapping,
                      delivery_watermark_seq,
                      (extract(epoch FROM notify_due_at) * 1000)::bigint AS "notify_due_ms?"
               FROM app.alerts
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            alert_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "missing site offline incident for maintenance silence"))?;

        let old_due_ms = opt_ms(row.notify_due_ms)?;
        let live_wm = convert::unsigned(row.delivery_watermark_seq)?;
        if row.kind != "device_offline"
            || row.state == "resolved"
            || row.flapping
            || opened_or_reopened_seq == 0
            || live_wm >= opened_or_reopened_seq
        {
            sqlx::query!(
                "UPDATE app.alerts
                 SET maintenance_silenced_until = NULL
                 WHERE tenant_id = $1 AND id = $2 AND maintenance_silenced_until IS NOT NULL",
                self.tenant,
                alert_uuid,
            )
            .execute(&mut *self.tx)
            .await?;
            return Ok(old_due_ms);
        }

        let coalesce_floor_cmp = coalesce_floor_ms.unwrap_or(0);
        let unsilenced_due = coalesce_floor_ms.unwrap_or(now_ms);
        let effective_silence = site_silence_until_ms.filter(|&s| s > coalesce_floor_cmp);
        let silence_i64 = effective_silence.map(convert::ms).transpose()?;

        // Check whether any earlier undrained non-coalesced eligible event sits ahead of `opened_or_reopened_seq`
        // (`AL-21.4`, `AL-17.2`): if so, never push `notify_due_at` past that earlier event!
        let open_seq_i64 = convert::ms(opened_or_reopened_seq)?;
        let earlier_due_ms: Option<i64> = sqlx::query_scalar!(
            r#"SELECT (extract(epoch FROM coalesce(e.notify_after, e.occurred_at)) * 1000)::bigint AS "due_ms!"
               FROM app.alert_events AS e
               WHERE e.tenant_id = $1
                 AND e.alert_id = $2
                 AND e.seq > $3
                 AND e.seq < $4
                 AND e.notify_eligible = true
                 AND NOT (
                     e.event_kind IN ('opened', 'reopened')
                     AND (
                         SELECT (b.event_kind = 'recovered' AND b.suppressed AND NOT b.notify_eligible)
                         FROM app.alert_events AS b
                         WHERE b.tenant_id = e.tenant_id
                           AND b.alert_id = e.alert_id
                           AND b.seq > e.seq
                           AND b.event_kind IN ('opened', 'reopened', 'recovered', 'resolved')
                         ORDER BY b.seq ASC
                         LIMIT 1
                     ) IS TRUE
                 )
               ORDER BY e.seq ASC
               LIMIT 1"#,
            self.tenant,
            alert_uuid,
            row.delivery_watermark_seq,
            open_seq_i64,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let target_due_ms = if let Some(earlier_i64) = earlier_due_ms {
            let earlier_u64 = convert::unsigned(earlier_i64)?;
            old_due_ms.map_or(earlier_u64, |old| old.min(earlier_u64))
        } else {
            effective_silence.unwrap_or(unsilenced_due)
        };
        let target_due_i64 = convert::ms(target_due_ms)?;
        let clear_lease = target_due_ms <= now_ms || old_due_ms.is_some_and(|old| target_due_ms < old);

        sqlx::query!(
            "UPDATE app.alerts
             SET maintenance_silenced_until = CASE
                     WHEN $3::bigint IS NOT NULL THEN 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                     ELSE NULL
                 END,
                 notify_due_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                 lease_until = CASE WHEN $5 THEN NULL ELSE lease_until END
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            alert_uuid,
            silence_i64,
            target_due_i64,
            clear_lease,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(Some(target_due_ms))
    }

    /// Upserts newly offline devices into `app.site_offline_members` (`Place::SiteOfflineMember`, `AL-17.2`).
    ///
    /// On re-drop inside the same open or reopened site incident, clears `recovered_at = NULL`, updates
    /// `offline_since`/`last_seen_at`, and increments `drop_count` saturating at `i32::MAX`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn upsert_site_offline_members(
        &mut self,
        alert_id: &Id,
        site_id: &Id,
        members: &[SiteOfflineMemberUpsert],
        now_ms: u64,
    ) -> Result<(), Error> {
        if members.is_empty() {
            return Ok(());
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.take_batch(Place::SiteOfflineMember, Hold::Exclusive)?;
        let alert_uuid = convert::uuid(alert_id)?;
        let site_uuid = convert::uuid(site_id)?;
        let now = convert::ms(now_ms)?;

        let mut sorted: Vec<&SiteOfflineMemberUpsert> = members.iter().collect();
        sorted.sort_by(|a, b| a.device_id.as_str().cmp(b.device_id.as_str()));

        for member in sorted {
            let row_uuid = convert::uuid(&member.row_id)?;
            let device_uuid = convert::uuid(&member.device_id)?;
            let last_seen = convert::ms(member.last_seen_ms)?;
            sqlx::query!(
                "INSERT INTO app.site_offline_members
                     (id, tenant_id, alert_id, site_id, device_id, offline_since, last_seen_at, recovered_at, drop_count)
                 VALUES ($1, $2, $3, $4, $5,
                         'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                         'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                         NULL, 1)
                 ON CONFLICT (tenant_id, alert_id, device_id) DO UPDATE SET
                     recovered_at = NULL,
                     offline_since = EXCLUDED.offline_since,
                     last_seen_at = EXCLUDED.last_seen_at,
                     drop_count = CASE
                         WHEN app.site_offline_members.drop_count < 2147483647
                         THEN app.site_offline_members.drop_count + 1
                         ELSE 2147483647
                     END",
                row_uuid,
                self.tenant,
                alert_uuid,
                site_uuid,
                device_uuid,
                now,
                last_seen,
            )
            .execute(&mut *self.tx)
            .await?;
        }
        Ok(())
    }

    /// Marks recovered devices in `app.site_offline_members` (`recovered_at = now_ms`, `Place::SiteOfflineMember`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn mark_site_offline_members_recovered(
        &mut self,
        alert_id: &Id,
        device_ids: &[Id],
        now_ms: u64,
    ) -> Result<u64, Error> {
        if device_ids.is_empty() {
            return Ok(0);
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.take_batch(Place::SiteOfflineMember, Hold::Exclusive)?;
        let alert_uuid = convert::uuid(alert_id)?;
        let uuids: Vec<sqlx::types::Uuid> = device_ids.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        let now = convert::ms(now_ms)?;
        let updated = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT m.id
                 FROM app.site_offline_members AS m
                 WHERE m.tenant_id = $1
                   AND m.alert_id = $2
                   AND m.device_id = ANY($3)
                   AND m.recovered_at IS NULL
                 ORDER BY m.id ASC
                 FOR NO KEY UPDATE OF m
             )
             UPDATE app.site_offline_members AS m
             SET recovered_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
             FROM targets
             WHERE m.tenant_id = $1 AND m.id = targets.id",
            self.tenant,
            alert_uuid,
            &uuids,
            now,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        Ok(updated)
    }

    /// Closes any active `site_offline_members` row for `device_id` (`Place::SiteOfflineMember`, called strictly
    /// after `Place::Alert` when moving a device between sites, `MT-131.4`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn close_device_site_offline_membership(&mut self, device_id: &Id, now_ms: u64) -> Result<u64, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.take_batch(Place::SiteOfflineMember, Hold::Exclusive)?;
        let device_uuid = convert::uuid(device_id)?;
        let now = convert::ms(now_ms)?;
        let updated = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT m.id
                 FROM app.site_offline_members AS m
                 WHERE m.tenant_id = $1
                   AND m.device_id = $2
                   AND m.recovered_at IS NULL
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
        .await?
        .rows_affected();
        Ok(updated)
    }

    /// Lists alerts for this tenant with exact status totals and `<opened_ms>:<alert_id>` keyset pagination
    /// (`AL-19`, `AL-20`, `MT-134`). Designed for `begin_read`.
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn list_alerts(&mut self, filter: &TenantAlertFilter<'_>) -> Result<AlertListResponse, Error> {
        let site_uuid = filter.site_id.map(convert::uuid).transpose()?;
        let device_uuid = filter.device_id.map(convert::uuid).transpose()?;
        let state_str = filter.state.map(AlertState::as_str);
        let status_str = filter.status.map(AlertEffectiveStatus::as_str);
        let severity_str = filter.severity.map(AlertSeverity::as_str);
        let after_ms = filter.after.map(|c| convert::ms(c.opened_ms)).transpose()?;
        let after_uuid = filter.after.map(|c| convert::uuid(&c.id)).transpose()?;
        let page_size = filter.limit.clamp(1, ALERTS_PAGE_MAX);
        let fetch_limit = i64::from(page_size) + 1;

        let totals_row = sqlx::query!(
            r#"SELECT
                   count(*) FILTER (WHERE a.state = 'open' AND NOT a.flapping)::bigint AS "open_count!",
                   count(*) FILTER (WHERE a.state = 'acknowledged' AND NOT a.flapping)::bigint AS "acknowledged_count!",
                   count(*) FILTER (WHERE a.state <> 'resolved' AND a.flapping)::bigint AS "suppressed_count!",
                   count(*) FILTER (WHERE a.state = 'resolved')::bigint AS "resolved_count!"
               FROM app.alerts AS a
               LEFT JOIN app.devices AS d ON d.tenant_id = a.tenant_id AND d.id = a.device_id
               WHERE a.tenant_id = $1
                 AND ($2::uuid IS NULL OR coalesce(a.site_id, d.site_id) = $2)
                 AND ($3::uuid IS NULL OR a.device_id = $3)
                 AND ($4::text IS NULL OR a.severity = $4)
                 AND ($5::text IS NULL OR a.kind = $5)"#,
            self.tenant,
            site_uuid,
            device_uuid,
            severity_str,
            filter.kind,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let rows = sqlx::query!(
            r#"SELECT a.id,
                      a.tenant_id,
                      t.name AS tenant_name,
                      coalesce(a.site_id, d.site_id) AS "site_id?",
                      s.name AS "site_name?",
                      a.device_id,
                      d.hostname AS "device_hostname?",
                      a.kind,
                      a.severity,
                      a.state,
                      a.flapping,
                      (extract(epoch FROM a.flapping_since) * 1000)::bigint AS "flapping_since_ms?",
                      a.observation_stale,
                      (extract(epoch FROM a.observation_stale_at) * 1000)::bigint AS "observation_stale_ms?",
                      a.title,
                      a.occurrences,
                      a.reopen_count,
                      (extract(epoch FROM a.opened_at) * 1000)::bigint AS "opened_ms!",
                      (extract(epoch FROM a.last_seen_at) * 1000)::bigint AS "last_seen_ms!",
                      a.acknowledged_by,
                      (extract(epoch FROM a.acknowledged_at) * 1000)::bigint AS "acknowledged_ms?",
                      (extract(epoch FROM a.resolved_at) * 1000)::bigint AS "resolved_ms?",
                      a.resolved_reason,
                      a.last_event_id,
                      a.last_event_seq,
                      a.version,
                      CASE
                          WHEN a.kind = 'device_offline' THEN (
                              SELECT count(*)::bigint
                              FROM app.site_offline_members AS m
                              WHERE m.tenant_id = a.tenant_id
                                AND m.alert_id = a.id
                                AND m.recovered_at IS NULL
                          )
                          ELSE 0::bigint
                      END AS "offline_member_count!"
               FROM app.alerts AS a
               JOIN app.tenants AS t ON t.id = a.tenant_id
               LEFT JOIN app.devices AS d ON d.tenant_id = a.tenant_id AND d.id = a.device_id
               LEFT JOIN app.sites AS s ON s.tenant_id = a.tenant_id AND s.id = coalesce(a.site_id, d.site_id)
               WHERE a.tenant_id = $1
                 AND ($2::uuid IS NULL OR coalesce(a.site_id, d.site_id) = $2)
                 AND ($3::uuid IS NULL OR a.device_id = $3)
                 AND ($4::text IS NULL OR a.state = $4)
                 AND (
                     $5::text IS NULL
                     OR ($5 = 'open' AND a.state = 'open' AND NOT a.flapping)
                     OR ($5 = 'acknowledged' AND a.state = 'acknowledged' AND NOT a.flapping)
                     OR ($5 = 'suppressed' AND a.state <> 'resolved' AND a.flapping)
                     OR ($5 = 'resolved' AND a.state = 'resolved')
                 )
                 AND ($6::text IS NULL OR a.severity = $6)
                 AND ($7::text IS NULL OR a.kind = $7)
                 AND (
                     $8::bigint IS NULL
                     OR (a.opened_at, a.id) < ('epoch'::timestamptz + $8::bigint * interval '1 millisecond', $9::uuid)
                 )
               ORDER BY a.opened_at DESC, a.id DESC
               LIMIT $10"#,
            self.tenant,
            site_uuid,
            device_uuid,
            state_str,
            status_str,
            severity_str,
            filter.kind,
            after_ms,
            after_uuid,
            fetch_limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut alerts = Vec::with_capacity(rows.len().min(usize::try_from(page_size).unwrap_or(200)));
        let has_more = rows.len() > usize::try_from(page_size).unwrap_or(200);
        for row in rows.into_iter().take(usize::try_from(page_size).unwrap_or(200)) {
            alerts.push(build_alert_summary(
                row.id,
                row.tenant_id,
                row.tenant_name,
                row.site_id,
                row.site_name,
                row.device_id,
                row.device_hostname,
                row.kind,
                &row.severity,
                &row.state,
                row.flapping,
                row.flapping_since_ms,
                row.observation_stale,
                row.observation_stale_ms,
                row.title,
                row.occurrences,
                row.reopen_count,
                row.opened_ms,
                row.last_seen_ms,
                row.acknowledged_by,
                row.acknowledged_ms,
                row.resolved_ms,
                row.resolved_reason,
                row.last_event_id,
                row.last_event_seq,
                row.version,
                row.offline_member_count,
            )?);
        }
        let next_cursor = if has_more {
            alerts.last().map(|last| AlertCursor { opened_ms: last.opened_ms, id: last.id.clone() }.format())
        } else {
            None
        };

        Ok(AlertListResponse {
            alerts,
            next_cursor,
            totals: AlertStatusCounts {
                open: convert::unsigned(totals_row.open_count)?,
                acknowledged: convert::unsigned(totals_row.acknowledged_count)?,
                suppressed: convert::unsigned(totals_row.suppressed_count)?,
                resolved: convert::unsigned(totals_row.resolved_count)?,
            },
        })
    }

    /// Reads one alert with up to 100 inline events (`seq DESC`) and up to 200 inline site-offline members
    /// (`AL-19`, `AL-20`, `MT-134`). Designed for `begin_read`.
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn alert_detail(&mut self, alert_id: &Id) -> Result<Option<AlertDetailResponse>, Error> {
        let alert_uuid = convert::uuid(alert_id)?;
        let row = sqlx::query!(
            r#"SELECT a.id,
                      a.tenant_id,
                      t.name AS tenant_name,
                      coalesce(a.site_id, d.site_id) AS "site_id?",
                      s.name AS "site_name?",
                      a.device_id,
                      d.hostname AS "device_hostname?",
                      a.kind,
                      a.severity,
                      a.state,
                      a.flapping,
                      (extract(epoch FROM a.flapping_since) * 1000)::bigint AS "flapping_since_ms?",
                      a.observation_stale,
                      (extract(epoch FROM a.observation_stale_at) * 1000)::bigint AS "observation_stale_ms?",
                      a.title,
                      a.detail::text AS "detail_json!",
                      a.occurrences,
                      a.reopen_count,
                      (extract(epoch FROM a.opened_at) * 1000)::bigint AS "opened_ms!",
                      (extract(epoch FROM a.last_seen_at) * 1000)::bigint AS "last_seen_ms!",
                      a.acknowledged_by,
                      (extract(epoch FROM a.acknowledged_at) * 1000)::bigint AS "acknowledged_ms?",
                      a.acknowledged_note,
                      (extract(epoch FROM a.resolved_at) * 1000)::bigint AS "resolved_ms?",
                      a.resolved_reason,
                      a.last_event_id,
                      a.last_event_seq,
                      a.version,
                      CASE
                          WHEN a.kind = 'device_offline' THEN (
                              SELECT count(*)::bigint
                              FROM app.site_offline_members AS m
                              WHERE m.tenant_id = a.tenant_id
                                AND m.alert_id = a.id
                                AND m.recovered_at IS NULL
                          )
                          ELSE 0::bigint
                      END AS "offline_member_count!"
               FROM app.alerts AS a
               JOIN app.tenants AS t ON t.id = a.tenant_id
               LEFT JOIN app.devices AS d ON d.tenant_id = a.tenant_id AND d.id = a.device_id
               LEFT JOIN app.sites AS s ON s.tenant_id = a.tenant_id AND s.id = coalesce(a.site_id, d.site_id)
               WHERE a.tenant_id = $1 AND a.id = $2"#,
            self.tenant,
            alert_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let alert = build_alert_summary(
            row.id,
            row.tenant_id,
            row.tenant_name,
            row.site_id,
            row.site_name,
            row.device_id,
            row.device_hostname,
            row.kind,
            &row.severity,
            &row.state,
            row.flapping,
            row.flapping_since_ms,
            row.observation_stale,
            row.observation_stale_ms,
            row.title,
            row.occurrences,
            row.reopen_count,
            row.opened_ms,
            row.last_seen_ms,
            row.acknowledged_by,
            row.acknowledged_ms,
            row.resolved_ms,
            row.resolved_reason,
            row.last_event_id,
            row.last_event_seq,
            row.version,
            row.offline_member_count,
        )?;
        let detail = parse_json_object(&row.detail_json)?.into();

        let event_rows = sqlx::query!(
            r#"SELECT id,
                      alert_id,
                      seq,
                      event_kind,
                      state_after,
                      severity,
                      flapping,
                      suppressed,
                      actor_kind,
                      actor_id,
                      detail::text AS "detail_json!",
                      (extract(epoch FROM occurred_at) * 1000)::bigint AS "occurred_ms!",
                      notify_eligible
               FROM app.alert_events
               WHERE tenant_id = $1 AND alert_id = $2
               ORDER BY seq DESC
               LIMIT $3"#,
            self.tenant,
            alert_uuid,
            ALERT_EVENTS_INLINE_MAX + 1,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let ev_cap = usize::try_from(ALERT_EVENTS_INLINE_MAX).unwrap_or(100);
        let events_truncated = event_rows.len() > ev_cap;
        let mut events = Vec::with_capacity(event_rows.len().min(ev_cap));
        for ev in event_rows.into_iter().take(ev_cap) {
            events.push(AlertEventInfo {
                id: convert::id(ev.id),
                alert_id: convert::id(ev.alert_id),
                seq: convert::unsigned(ev.seq)?,
                event_kind: parse_event_kind(&ev.event_kind)?,
                state_after: parse_state(&ev.state_after)?,
                severity: parse_severity(&ev.severity)?,
                flapping: ev.flapping,
                suppressed: ev.suppressed,
                actor_kind: parse_actor_kind(&ev.actor_kind)?,
                actor_id: ev.actor_id.map(convert::id),
                detail: parse_json_object(&ev.detail_json)?.into(),
                occurred_ms: convert::unsigned(ev.occurred_ms)?,
                notify_eligible: ev.notify_eligible,
            });
        }

        let members_cap = i64::from(SITE_OFFLINE_MEMBERS_PAGE_MAX);
        let member_rows = sqlx::query!(
            r#"SELECT m.device_id,
                      d.hostname AS "hostname?",
                      m.site_id,
                      (extract(epoch FROM m.offline_since) * 1000)::bigint AS "offline_since_ms!",
                      (extract(epoch FROM m.last_seen_at) * 1000)::bigint AS "last_seen_ms!",
                      (extract(epoch FROM m.recovered_at) * 1000)::bigint AS "recovered_ms?",
                      m.drop_count
               FROM app.site_offline_members AS m
               JOIN app.devices AS d ON d.tenant_id = m.tenant_id AND d.id = m.device_id
               WHERE m.tenant_id = $1 AND m.alert_id = $2
               ORDER BY (m.recovered_at IS NOT NULL) ASC, m.offline_since DESC, m.device_id ASC
               LIMIT $3"#,
            self.tenant,
            alert_uuid,
            members_cap + 1,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let m_cap_usize = usize::try_from(SITE_OFFLINE_MEMBERS_PAGE_MAX).unwrap_or(200);
        let offline_members_truncated = member_rows.len() > m_cap_usize;
        let mut offline_members = Vec::with_capacity(member_rows.len().min(m_cap_usize));
        for m in member_rows.into_iter().take(m_cap_usize) {
            offline_members.push(SiteOfflineMemberInfo {
                device_id: convert::id(m.device_id),
                hostname: m.hostname,
                site_id: convert::id(m.site_id),
                offline_since_ms: convert::unsigned(m.offline_since_ms)?,
                last_seen_ms: convert::unsigned(m.last_seen_ms)?,
                recovered_ms: opt_ms(m.recovered_ms)?,
                drop_count: u32_from_i32(m.drop_count)?,
            });
        }

        Ok(Some(AlertDetailResponse {
            alert,
            detail,
            acknowledged_note: row.acknowledged_note,
            events,
            events_truncated,
            offline_members,
            offline_members_truncated,
        }))
    }

    /// Paginated reader for `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/members` (`AL-19`, `AL-20`).
    /// Returns `None` if `alert_id` does not exist in this tenant.
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn list_site_offline_members(
        &mut self,
        alert_id: &Id,
        active_only: bool,
        after: Option<&SiteOfflineMemberCursor>,
        limit: u32,
    ) -> Result<Option<SiteOfflineMembersPage>, Error> {
        let alert_uuid = convert::uuid(alert_id)?;
        let exists = sqlx::query_scalar!(
            "SELECT EXISTS (SELECT 1 FROM app.alerts WHERE tenant_id = $1 AND id = $2) AS \"exists!\"",
            self.tenant,
            alert_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if !exists {
            return Ok(None);
        }

        let page_size = limit.clamp(1, SITE_OFFLINE_MEMBERS_PAGE_MAX);
        let fetch_limit = i64::from(page_size) + 1;
        let after_recovered = after.map(|c| !c.active);
        let after_ms = after.map(|c| convert::ms(c.offline_since_ms)).transpose()?;
        let after_dev = after.map(|c| convert::uuid(&c.device_id)).transpose()?;

        let rows = sqlx::query!(
            r#"SELECT m.device_id,
                      d.hostname AS "hostname?",
                      m.site_id,
                      (extract(epoch FROM m.offline_since) * 1000)::bigint AS "offline_since_ms!",
                      (extract(epoch FROM m.last_seen_at) * 1000)::bigint AS "last_seen_ms!",
                      (extract(epoch FROM m.recovered_at) * 1000)::bigint AS "recovered_ms?",
                      m.drop_count
               FROM app.site_offline_members AS m
               JOIN app.devices AS d ON d.tenant_id = m.tenant_id AND d.id = m.device_id
               WHERE m.tenant_id = $1
                 AND m.alert_id = $2
                 AND (NOT $3 OR m.recovered_at IS NULL)
                 AND (
                     $4::boolean IS NULL
                     OR (m.recovered_at IS NOT NULL) > $4
                     OR (
                         (m.recovered_at IS NOT NULL) = $4
                         AND (
                             m.offline_since < ('epoch'::timestamptz + $5::bigint * interval '1 millisecond')
                             OR (
                                 m.offline_since = ('epoch'::timestamptz + $5::bigint * interval '1 millisecond')
                                 AND m.device_id > $6::uuid
                             )
                         )
                     )
                 )
               ORDER BY (m.recovered_at IS NOT NULL) ASC, m.offline_since DESC, m.device_id ASC
               LIMIT $7"#,
            self.tenant,
            alert_uuid,
            active_only,
            after_recovered,
            after_ms,
            after_dev,
            fetch_limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let cap = usize::try_from(page_size).unwrap_or(200);
        let has_more = rows.len() > cap;
        let mut members = Vec::with_capacity(rows.len().min(cap));
        for m in rows.into_iter().take(cap) {
            members.push(SiteOfflineMemberInfo {
                device_id: convert::id(m.device_id),
                hostname: m.hostname,
                site_id: convert::id(m.site_id),
                offline_since_ms: convert::unsigned(m.offline_since_ms)?,
                last_seen_ms: convert::unsigned(m.last_seen_ms)?,
                recovered_ms: opt_ms(m.recovered_ms)?,
                drop_count: u32_from_i32(m.drop_count)?,
            });
        }
        let next_cursor = if has_more {
            members.last().map(|last| {
                SiteOfflineMemberCursor {
                    active: last.recovered_ms.is_none(),
                    offline_since_ms: last.offline_since_ms,
                    device_id: last.device_id.clone(),
                }
                .format()
            })
        } else {
            None
        };
        Ok(Some(SiteOfflineMembersPage { members, next_cursor }))
    }
}
