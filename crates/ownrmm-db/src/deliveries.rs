//! Tenant-scoped outbound alert delivery queue, fan-out, guarded outcome commits, and route health visibility
//! (`P2.6d`; `docs/spec/alerting.md`, `AL-22` to `AL-30`; `docs/spec/multi-tenancy.md`, `MT-135` to `MT-137`).
//!
//! All queries are literal SQL compiled against PostgreSQL 18 via `sqlx`, scoped strictly by `tenant_id`
//! inside [`TenantTx`], and enforce `MT-95` / `MT-136` lock order through [`crate::authority::Held`].

use std::collections::BTreeMap;

use ownrmm_proto::alert::{
    AlertChannel, AlertDeliveryStatus, AlertEventKind, AlertSeverity, AlertState, alert_delivery_id,
};
use ownrmm_proto::encoding::Id;
use sqlx::types::Uuid;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::credentials::Sealed;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Maximum eligible `app.alert_events` rows fanned out per alert in one Stage 1 pass (`AL-29.2`).
pub const DELIVERY_FANOUT_EVENTS_PER_PASS: i64 = 64;

/// Maximum alert routes permitted per tenant (`AL-35`, `MT-138`, `Q-112`).
pub const ALERT_ROUTES_PER_TENANT: u32 = 100;

/// Default and maximum alert routes returned in one [`TenantTx::list_alert_routes`] page (`AL-35`, `MT-138`).
pub const ALERT_ROUTES_PAGE: u32 = 100;

/// Default `app.alert_deliveries` rows returned in one [`TenantTx::list_alert_deliveries_for_alert`] page (`AL-35`).
pub const ALERT_DELIVERIES_PAGE: u32 = 50;

/// Maximum `app.alert_deliveries` rows returned in one [`TenantTx::list_alert_deliveries`] page.
pub const ALERT_DELIVERIES_PAGE_MAX: u32 = 200;

/// Error code persisted when a tenant's pending delivery queue reaches its cap (`AL-29.2`).
pub const QUEUE_OVERFLOW_ERROR_CODE: &str = "queue_overflow";

/// Static redacted summary persisted on per-tenant queue overflow (`AL-28`, `AL-29.2`).
pub const QUEUE_OVERFLOW_ERROR_SUMMARY: &str = "outbound delivery queue limit exceeded";

/// Clock-skew backoff applied to `alerts.lease_until` when PostgreSQL `now()` ran ahead of server `Wall` (`AL-29.2`).
const FANOUT_CLOCK_SKEW_LEASE_MS: u64 = 5_000;

/// Summary of one Stage 1 [`TenantTx::fanout_alert_deliveries`] call (`AL-29.2`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlertFanoutOutcome {
    /// Whether the alert was skipped because it was missing or `notify_due_at` was already cleared.
    pub skipped_not_due: bool,
    /// Whether `alerts.notify_due_at > now_ms` (clock skew); lease was pushed 5 s without advancing watermark.
    pub deferred_clock_skew: bool,
    /// Number of newly queued `pending` deliveries inserted (`rows_affected == 1`).
    pub queued: u32,
    /// Newly inserted `queue_overflow` permanent failures (`(alert_id, route_id, delivery_id)` for logging).
    pub overflow_failures: Vec<(Id, Id, Id)>,
    /// Whether more than 64 eligible events remained and `notify_due_at` was left scheduled for an immediate next pass.
    pub has_more_events: bool,
}

/// Complete read-only snapshot loaded in Stage 2 before releasing the DB connection (`AL-29.2`).
///
/// `Debug` omits raw `route_secret_sealed` bytes (`TM-34`, `PR-144`).
#[derive(Clone, PartialEq, Eq)]
pub struct AlertDeliverySnapshot {
    /// Delivery row identifier (`app.alert_deliveries.id`).
    pub delivery_id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Parent alert identifier.
    pub alert_id: Id,
    /// Immutable alert event identifier.
    pub alert_event_id: Id,
    /// Target route identifier.
    pub alert_route_id: Id,
    /// Current delivery status (`pending` or `retrying`).
    pub status: AlertDeliveryStatus,
    /// Attempts completed prior to this dispatch.
    pub attempt_count: u32,
    /// Maximum attempts permitted for this delivery.
    pub max_attempts: u32,
    /// Rate-limit deferrals recorded prior to this dispatch.
    pub rate_limit_deferrals: u32,
    /// Next scheduled attempt timestamp (ms), if any.
    pub next_attempt_at_ms: Option<u64>,
    /// Event sequence number (`app.alert_events.seq`).
    pub event_seq: u64,
    /// Immutable event transition kind.
    pub event_kind: AlertEventKind,
    /// Immutable incident state after this event (`AL-30.2`).
    pub event_state_after: AlertState,
    /// Immutable event severity.
    pub event_severity: AlertSeverity,
    /// Immutable flapping state at this event.
    pub event_flapping: bool,
    /// Immutable event detail JSON string.
    pub event_detail_json: String,
    /// Immutable event timestamp (ms).
    pub event_occurred_ms: u64,
    /// Alert kind (`disk_space`, `device_offline`, etc.).
    pub alert_kind: String,
    /// Live alert title.
    pub alert_title: String,
    /// Live alert severity (used for coalesced `device_offline` `opened`/`reopened` per `AL-17.2`/`AL-30.2`).
    pub alert_severity: AlertSeverity,
    /// Live alert detail JSON string.
    pub alert_detail_json: String,
    /// Target route channel.
    pub route_channel: AlertChannel,
    /// Whether target route is still enabled.
    pub route_enabled: bool,
    /// Revision of the route used for this attempt, in the same snapshot as its settings.
    pub route_revision: i64,
    /// Required revision for an exceptional below-threshold recovery (Q-257).
    pub required_route_revision: Option<i64>,
    /// Route configuration JSON string (`app.alert_routes.config::text`).
    pub route_config_json: String,
    /// Optional sealed route secret (`SealedPlace::AlertRouteSecret`).
    pub route_secret_sealed: Option<Sealed>,
}

impl std::fmt::Debug for AlertDeliverySnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertDeliverySnapshot")
            .field("delivery_id", &self.delivery_id)
            .field("tenant_id", &self.tenant_id)
            .field("alert_id", &self.alert_id)
            .field("alert_event_id", &self.alert_event_id)
            .field("alert_route_id", &self.alert_route_id)
            .field("status", &self.status)
            .field("attempt_count", &self.attempt_count)
            .field("max_attempts", &self.max_attempts)
            .field("rate_limit_deferrals", &self.rate_limit_deferrals)
            .field("route_channel", &self.route_channel)
            .field("route_enabled", &self.route_enabled)
            .field("has_secret", &self.route_secret_sealed.is_some())
            .finish_non_exhaustive()
    }
}

/// Evidence and queue limits for a successfully delivered site opening (AL-17.2, Q-257).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupedOpening {
    /// Immutable opening or reopening event.
    pub event_id: Id,
    /// Route settings used by the successful attempt.
    pub route_revision: i64,
    /// Attempt budget for a late recovery.
    pub max_attempts: u32,
    /// Active queue cap for the tenant.
    pub queue_limit: usize,
}

/// Outcome of one Stage 2 dispatch attempt, persisted atomically in Stage 3 (`AL-29.2`, `MT-136.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertDeliveryTransition {
    /// Delivered cleanly (`200..=299`).
    Delivered {
        /// HTTP status code returned by remote receiver (optional for non-HTTP channels like SMTP).
        http_status: Option<u16>,
        /// Present only on a grouped opening or reopening.
        opening: Option<GroupedOpening>,
    },
    /// Transient failure with remaining retry budget (`attempt_count + 1 < max_attempts`).
    RetryAfterFailure {
        /// Latest attempt's HTTP status, or `None` if failed at DNS/TCP/TLS/timeout layer.
        http_status: Option<u16>,
        /// Fixed closed-vocabulary error code (`AL-28`).
        error_code: &'static str,
        /// Static redacted operator-safe diagnostic summary (`AL-28`).
        error_summary: &'static str,
        /// Backoff delay in milliseconds (also bounded against PostgreSQL `now()`).
        delay_ms: u64,
    },
    /// Deferred without consuming an attempt because global or per-tenant send rate was reached (`AL-29.3`).
    RateLimitedDeferral {
        /// Deferral delay in milliseconds (clamped `>= 1,000` ms).
        delay_ms: u64,
    },
    /// Terminal permanent failure (non-retryable error, retry budget exhausted, or rate-limit deferrals exhausted).
    PermanentFailure {
        /// Latest attempt's HTTP status, or `None`.
        http_status: Option<u16>,
        /// Fixed closed-vocabulary error code (`AL-28`).
        error_code: &'static str,
        /// Static redacted operator-safe diagnostic summary (`AL-28`).
        error_summary: &'static str,
        /// Whether this permanent failure consumed a network attempt (false for `rate_limit_exhausted`).
        consume_attempt: bool,
        /// Whether this permanent failure also incremented `rate_limit_deferrals`.
        increment_rate_deferral: bool,
    },
    /// Cancelled before sending (e.g., route was disabled while queued).
    Cancelled,
}

/// Input to [`TenantTx::commit_alert_delivery_outcome`] (`MT-136.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitAlertDeliveryInput {
    /// Delivery row identifier.
    pub delivery_id: Id,
    /// Parent alert identifier.
    pub alert_id: Id,
    /// Target route identifier.
    pub alert_route_id: Id,
    /// Expected `attempt_count` read in Stage 2 (optimistic expired-lease guard, `MT-136.3`).
    pub expected_attempt_count: u32,
    /// Expected `rate_limit_deferrals` read in Stage 2 (optimistic expired-lease guard, `MT-136.3`).
    pub expected_rate_limit_deferrals: u32,
    /// Server wall-clock timestamp (ms).
    pub now_ms: u64,
    /// Transition to apply.
    pub transition: AlertDeliveryTransition,
}

/// Result of [`TenantTx::commit_alert_delivery_outcome`] (`MT-136.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitAlertDeliveryOutcome {
    /// Outcome was committed atomically.
    Applied {
        /// New attempt count persisted on `app.alert_deliveries`.
        attempt_count: u32,
    },
    /// A delivered opening also recorded a missing recovery (AL-29.2).
    AppliedWithRecovery {
        /// Delivery of the original recovery event.
        delivery_id: Id,
        /// True for a new queue overflow instead of a pending row.
        overflow: bool,
    },
    /// Delivery was already modified/completed/cancelled by another worker or tenant was archived; wrote nothing.
    StaleOrInactive,
}

/// Persisted delivery row returned by [`TenantTx::list_alert_deliveries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertDeliveryRecord {
    /// Delivery identifier.
    pub id: Id,
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Parent alert identifier.
    pub alert_id: Id,
    /// Event identifier.
    pub alert_event_id: Id,
    /// Route identifier.
    pub alert_route_id: Id,
    /// Lifecycle status.
    pub status: AlertDeliveryStatus,
    /// Completed attempt count.
    pub attempt_count: u32,
    /// Maximum permitted attempts.
    pub max_attempts: u32,
    /// Rate-limit deferrals recorded.
    pub rate_limit_deferrals: u32,
    /// Next scheduled attempt time (ms), if active.
    pub next_attempt_at_ms: Option<u64>,
    /// Latest HTTP status, if any.
    pub last_http_status: Option<u16>,
    /// Redacted fixed error code, if any.
    pub last_error_code: Option<String>,
    /// Redacted static diagnostic summary, if any.
    pub last_error_summary: Option<String>,
    /// Creation timestamp (ms).
    pub created_ms: u64,
    /// Last update timestamp (ms).
    pub updated_ms: u64,
    /// Terminal completion timestamp (ms), if terminal.
    pub completed_ms: Option<u64>,
}

/// Delivery health summary stored on `app.alert_routes` (`MT-135.1`, `AL-29.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRouteHealth {
    /// Route identifier.
    pub route_id: Id,
    /// Route name.
    pub name: String,
    /// Channel kind.
    pub channel: AlertChannel,
    /// Minimum severity threshold.
    pub min_severity: AlertSeverity,
    /// Whether the route is enabled.
    pub enabled: bool,
    /// Last delivery status (`delivered`, `retrying`, `permanent_failure`, or `None`).
    pub last_delivery_status: Option<String>,
    /// Timestamp (ms) of last successful delivery, if any.
    pub last_delivery_at_ms: Option<u64>,
    /// Timestamp (ms) of last permanent failure, if any.
    pub last_permanent_failure_at_ms: Option<u64>,
    /// Consecutive failures since last success.
    pub consecutive_failures: u32,
    /// Total permanent failures recorded on this route.
    pub permanent_failure_count: u32,
    /// Latest redacted error code, if any.
    pub last_error_code: Option<String>,
    /// Latest redacted error summary, if any.
    pub last_error_summary: Option<String>,
}

/// Input to create a tenant alert route (`app.alert_routes`).
///
/// `Debug` omits raw `secret_sealed` bytes (`TM-34`).
#[derive(Clone, PartialEq, Eq)]
pub struct NewAlertRoute {
    /// Route identifier.
    pub id: Id,
    /// Tenant-unique route name (`1..=128` UTF-8 bytes).
    pub name: String,
    /// Notification channel kind.
    pub channel: AlertChannel,
    /// Minimum severity to deliver.
    pub min_severity: AlertSeverity,
    /// Whether the route starts enabled.
    pub enabled: bool,
    /// Canonical JSON object string for `config`.
    pub config_json: String,
    /// Optional sealed secret (`SealedPlace::AlertRouteSecret`).
    pub secret_sealed: Option<Sealed>,
    /// Timestamp (ms) for `updated_at`.
    pub updated_ms: u64,
}

impl std::fmt::Debug for NewAlertRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAlertRoute")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("channel", &self.channel)
            .field("min_severity", &self.min_severity)
            .field("enabled", &self.enabled)
            .field("has_secret", &self.secret_sealed.is_some())
            .finish_non_exhaustive()
    }
}

/// Complete persisted `app.alert_routes` row returned by CRUD reads (`AL-33`, `MT-138`).
///
/// Never carries raw `secret_sealed` bytes; `Debug` omits `config_json` (`AL-28`).
#[derive(Clone, PartialEq, Eq)]
pub struct AlertRouteRecord {
    /// Route identifier.
    pub id: Id,
    /// Tenant-unique route name.
    pub name: String,
    /// Channel kind (immutable after creation).
    pub channel: AlertChannel,
    /// Minimum incident severity delivered by this route.
    pub min_severity: AlertSeverity,
    /// Whether the route is enabled.
    pub enabled: bool,
    /// Stored non-secret configuration JSON text (`app.alert_routes.config::text`).
    pub config_json: String,
    /// Whether a sealed secret is currently stored (`secret_sealed IS NOT NULL`).
    pub has_secret: bool,
    /// Latest delivery status (`delivered`, `retrying`, `permanent_failure`, or `None`).
    pub last_delivery_status: Option<String>,
    /// Timestamp (ms) of last successful delivery, if any.
    pub last_delivery_ms: Option<u64>,
    /// Timestamp (ms) of last permanent failure, if any.
    pub last_permanent_failure_ms: Option<u64>,
    /// Consecutive failures since last success.
    pub consecutive_failures: u32,
    /// Total permanent failures recorded on this route.
    pub permanent_failure_count: u32,
    /// Latest redacted closed-vocabulary error code, if any.
    pub last_error_code: Option<String>,
    /// Latest redacted static error summary, if any.
    pub last_error_summary: Option<String>,
    /// Timestamp (ms) when the row was last updated.
    pub updated_ms: u64,
}

impl std::fmt::Debug for AlertRouteRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertRouteRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("channel", &self.channel)
            .field("min_severity", &self.min_severity)
            .field("enabled", &self.enabled)
            .field("has_secret", &self.has_secret)
            .finish_non_exhaustive()
    }
}

/// Route payload loaded in Phase 1 of `POST .../alert-routes/{route_id}/test` (`AL-34.1`).
///
/// `Debug` omits both `config_json` and `secret_sealed` (`AL-28`, `TM-34`).
#[derive(Clone, PartialEq, Eq)]
pub struct AlertRouteTestTarget {
    /// Route identifier.
    pub id: Id,
    /// Channel kind.
    pub channel: AlertChannel,
    /// Stored non-secret configuration JSON text.
    pub config_json: String,
    /// Optional sealed secret (`SealedPlace::AlertRouteSecret`).
    pub secret_sealed: Option<Sealed>,
}

impl std::fmt::Debug for AlertRouteTestTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertRouteTestTarget")
            .field("id", &self.id)
            .field("channel", &self.channel)
            .field("has_secret", &self.secret_sealed.is_some())
            .finish_non_exhaustive()
    }
}

/// Outcome of [`TenantTx::create_alert_route_checked`] (`AL-33`, `MT-138`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreatedAlertRoute {
    /// Route created and persisted.
    Created(AlertRouteRecord),
    /// Another route in this tenant already holds `name`.
    DuplicateName,
    /// Tenant already holds `max_routes` routes (`AL-35`).
    LimitReached,
}

/// Secret update operation for [`TenantTx::apply_alert_route_update`] (`AL-33`).
#[derive(Clone, PartialEq, Eq)]
pub enum AlertRouteSecretMutation {
    /// Leave `secret_sealed` and `secret_key_version` untouched.
    Keep,
    /// Clear both `secret_sealed` and `secret_key_version` to `NULL`.
    Clear,
    /// Replace `secret_sealed` and `secret_key_version` with a newly sealed value.
    Replace(Sealed),
}

impl std::fmt::Debug for AlertRouteSecretMutation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Keep => f.write_str("AlertRouteSecretMutation::Keep"),
            Self::Clear => f.write_str("AlertRouteSecretMutation::Clear"),
            Self::Replace(_) => f.write_str("AlertRouteSecretMutation::Replace(<redacted>)"),
        }
    }
}

/// Input to [`TenantTx::apply_alert_route_update`] after locking the route via [`TenantTx::lock_alert_route`].
#[derive(Clone, PartialEq, Eq)]
pub struct UpdateAlertRouteInput {
    /// Target route identifier (must already be locked via [`TenantTx::lock_alert_route`]).
    pub route_id: Id,
    /// Final route name.
    pub name: String,
    /// Final minimum severity threshold.
    pub min_severity: AlertSeverity,
    /// Final enabled flag.
    pub enabled: bool,
    /// Final canonical non-secret configuration JSON.
    pub config_json: String,
    /// Secret column mutation.
    pub secret: AlertRouteSecretMutation,
    /// Timestamp (ms) for `updated_at`.
    pub updated_ms: u64,
}

impl std::fmt::Debug for UpdateAlertRouteInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateAlertRouteInput")
            .field("route_id", &self.route_id)
            .field("name", &self.name)
            .field("min_severity", &self.min_severity)
            .field("enabled", &self.enabled)
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

/// Outcome of [`TenantTx::apply_alert_route_update`] (`AL-33`, `MT-138`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdatedAlertRoute {
    /// Route updated and returned.
    Updated(AlertRouteRecord),
    /// Another route in this tenant already holds the requested `name`.
    DuplicateName,
    /// Route no longer exists in this tenant.
    NotFound,
}

/// Outcome of [`TenantTx::delete_alert_route`] (`AL-30.3`, `AL-33`, `MT-16`, `MT-138`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeletedAlertRoute {
    /// Route deleted cleanly.
    Deleted {
        /// Deleted route identifier.
        id: Id,
        /// Deleted route name (for `alert_route.delete` audit detail).
        name: String,
        /// Deleted route channel (for `alert_route.delete` audit detail).
        channel: AlertChannel,
    },
    /// At least one `app.alert_deliveries` row references this route (`409 conflict`, `MT-16`).
    InUse,
    /// Route does not exist in this tenant.
    NotFound,
}

/// Delivery attempt joined with its route display metadata (`AL-32`, `AL-33`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertDeliveryWithRoute {
    /// Underlying delivery row.
    pub delivery: AlertDeliveryRecord,
    /// Target route display name.
    pub route_name: String,
    /// Target route channel.
    pub channel: AlertChannel,
}

/// Paginated/bounded alert deliveries list returned by [`TenantTx::list_alert_deliveries_for_alert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertDeliveriesPage {
    /// Delivery rows ordered by `(created_ms DESC, id DESC)`.
    pub deliveries: Vec<AlertDeliveryWithRoute>,
    /// `true` when more delivery rows exist beyond `limit`.
    pub truncated: bool,
}

fn parse_severity(raw: &str) -> Result<AlertSeverity, Error> {
    AlertSeverity::parse(raw).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown alert severity"))
}

fn parse_state(raw: &str) -> Result<AlertState, Error> {
    AlertState::parse(raw).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown alert state"))
}

fn parse_event_kind(raw: &str) -> Result<AlertEventKind, Error> {
    AlertEventKind::parse(raw).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown alert event kind"))
}

fn parse_channel(raw: &str) -> Result<AlertChannel, Error> {
    AlertChannel::parse(raw).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown alert channel"))
}

fn parse_delivery_status(raw: &str) -> Result<AlertDeliveryStatus, Error> {
    AlertDeliveryStatus::parse(raw).ok_or_else(|| Error::new(ErrorKind::Invalid, "unknown alert delivery status"))
}

fn u32_from_i32(value: i32) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "stored counter is negative"))
}

fn opt_ms(value: Option<i64>) -> Result<Option<u64>, Error> {
    value.map(convert::unsigned).transpose()
}

fn opt_http_status(value: Option<i16>) -> Result<Option<u16>, Error> {
    value
        .map(|code| u16::try_from(code).map_err(|_| Error::new(ErrorKind::Invalid, "stored HTTP status is negative")))
        .transpose()
}

fn opt_http_status_i16(value: Option<u16>) -> Result<Option<i16>, Error> {
    value
        .map(|code| {
            if !(100..=599).contains(&code) {
                return Err(Error::new(ErrorKind::Check, "HTTP status out of range"));
            }
            i16::try_from(code).map_err(|_| Error::new(ErrorKind::Check, "HTTP status out of range"))
        })
        .transpose()
}

struct PlannedDelivery {
    delivery_uuid: Uuid,
    delivery_id: Id,
    event_uuid: Uuid,
    route_uuid: Uuid,
    route_id: Id,
    overflow: bool,
    required_revision: Option<i64>,
}

impl TenantTx {
    /// Creates a new `app.alert_routes` row under `Tenant (8, E)` (`Place::AlertRoute`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Unique`], [`ErrorKind::Check`], or a database error.
    pub async fn create_alert_route(&mut self, input: &NewAlertRoute) -> Result<(), Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let route_uuid = convert::uuid(&input.id)?;
        self.held.take(Place::AlertRoute, route_uuid, Hold::Exclusive)?;
        let (secret_bytes, secret_ver) = match &input.secret_sealed {
            Some(sealed) => {
                let ver = i32::try_from(sealed.key_version)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "key version out of range"))?;
                (Some(sealed.bytes.as_slice()), Some(ver))
            }
            None => (None, None),
        };
        sqlx::query!(
            "INSERT INTO app.alert_routes (
                 id, tenant_id, name, channel, min_severity, enabled, config,
                 secret_sealed, secret_key_version, updated_at
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7::text::jsonb,
                 $8, $9, 'epoch'::timestamptz + $10::bigint * interval '1 millisecond'
             )",
            route_uuid,
            self.tenant,
            input.name,
            input.channel.as_str(),
            input.min_severity.as_str(),
            input.enabled,
            input.config_json,
            secret_bytes,
            secret_ver,
            convert::ms(input.updated_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Creates a new `app.alert_routes` row under `Tenant (8, E)` (`Place::AlertRoute`), enforcing
    /// `max_routes` (`AL-35`) and `(tenant_id, name)` uniqueness (`AL-33`, `MT-138`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Check`], [`ErrorKind::Invalid`], or a database error.
    pub async fn create_alert_route_checked(
        &mut self,
        input: &NewAlertRoute,
        max_routes: u32,
    ) -> Result<CreatedAlertRoute, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let route_uuid = convert::uuid(&input.id)?;
        self.held.take(Place::AlertRoute, route_uuid, Hold::Exclusive)?;
        let existing = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM app.alert_routes WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if existing >= i64::from(max_routes) {
            return Ok(CreatedAlertRoute::LimitReached);
        }
        let (secret_bytes, secret_ver) = match &input.secret_sealed {
            Some(sealed) => {
                let ver = i32::try_from(sealed.key_version)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "key version out of range"))?;
                (Some(sealed.bytes.as_slice()), Some(ver))
            }
            None => (None, None),
        };
        let inserted = sqlx::query!(
            "INSERT INTO app.alert_routes (
                 id, tenant_id, name, channel, min_severity, enabled, config,
                 secret_sealed, secret_key_version, updated_at
             ) VALUES (
                 $1, $2, $3, $4, $5, $6, $7::text::jsonb,
                 $8, $9, 'epoch'::timestamptz + $10::bigint * interval '1 millisecond'
             )
             ON CONFLICT (tenant_id, name) DO NOTHING",
            route_uuid,
            self.tenant,
            input.name,
            input.channel.as_str(),
            input.min_severity.as_str(),
            input.enabled,
            input.config_json,
            secret_bytes,
            secret_ver,
            convert::ms(input.updated_ms)?,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        if inserted != 1 {
            return Ok(CreatedAlertRoute::DuplicateName);
        }
        Ok(CreatedAlertRoute::Created(AlertRouteRecord {
            id: input.id.clone(),
            name: input.name.clone(),
            channel: input.channel,
            min_severity: input.min_severity,
            enabled: input.enabled,
            config_json: input.config_json.clone(),
            has_secret: input.secret_sealed.is_some(),
            last_delivery_status: None,
            last_delivery_ms: None,
            last_permanent_failure_ms: None,
            consecutive_failures: 0,
            permanent_failure_count: 0,
            last_error_code: None,
            last_error_summary: None,
            updated_ms: input.updated_ms,
        }))
    }

    /// Lists tenant alert routes ordered by `name ASC`, fetching `limit + 1` rows so exact-page-size lists
    /// return `has_more = false` (`AL-33`, `MT-138`).
    ///
    /// # Errors
    ///
    /// A database or stored-format error.
    pub async fn list_alert_routes(
        &mut self,
        after: Option<&str>,
        limit: u32,
    ) -> Result<(Vec<AlertRouteRecord>, bool), Error> {
        let page = limit.clamp(1, ALERT_ROUTES_PAGE);
        let fetch_limit = i64::from(page) + 1;
        let rows = sqlx::query!(
            r#"SELECT id,
                      name,
                      channel,
                      min_severity,
                      enabled,
                      config::text AS "config_json!",
                      (secret_sealed IS NOT NULL) AS "has_secret!",
                      last_delivery_status,
                      (extract(epoch FROM last_delivery_at) * 1000)::bigint AS "last_delivery_ms?",
                      (extract(epoch FROM last_permanent_failure_at) * 1000)::bigint AS "last_permanent_failure_ms?",
                      consecutive_failures,
                      permanent_failure_count,
                      last_error_code,
                      last_error_summary,
                      (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.alert_routes
               WHERE tenant_id = $1
                 AND ($2::text IS NULL OR name > $2)
               ORDER BY name ASC
               LIMIT $3"#,
            self.tenant,
            after,
            fetch_limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let page_usize = usize::try_from(page).unwrap_or(usize::MAX);
        let has_more = rows.len() > page_usize;
        let mut out = Vec::with_capacity(rows.len().min(page_usize));
        for row in rows.into_iter().take(page_usize) {
            out.push(AlertRouteRecord {
                id: convert::id(row.id),
                name: row.name,
                channel: parse_channel(&row.channel)?,
                min_severity: parse_severity(&row.min_severity)?,
                enabled: row.enabled,
                config_json: row.config_json,
                has_secret: row.has_secret,
                last_delivery_status: row.last_delivery_status,
                last_delivery_ms: opt_ms(row.last_delivery_ms)?,
                last_permanent_failure_ms: opt_ms(row.last_permanent_failure_ms)?,
                consecutive_failures: u32_from_i32(row.consecutive_failures)?,
                permanent_failure_count: u32_from_i32(row.permanent_failure_count)?,
                last_error_code: row.last_error_code,
                last_error_summary: row.last_error_summary,
                updated_ms: convert::unsigned(row.updated_ms)?,
            });
        }
        Ok((out, has_more))
    }

    /// Reads one tenant alert route without returning raw secret bytes (`AL-33`, `MT-138`).
    ///
    /// # Errors
    ///
    /// A database or stored-format error.
    pub async fn get_alert_route(&mut self, route_id: &Id) -> Result<Option<AlertRouteRecord>, Error> {
        let route_uuid = convert::uuid(route_id)?;
        let row = sqlx::query!(
            r#"SELECT id,
                      name,
                      channel,
                      min_severity,
                      enabled,
                      config::text AS "config_json!",
                      (secret_sealed IS NOT NULL) AS "has_secret!",
                      last_delivery_status,
                      (extract(epoch FROM last_delivery_at) * 1000)::bigint AS "last_delivery_ms?",
                      (extract(epoch FROM last_permanent_failure_at) * 1000)::bigint AS "last_permanent_failure_ms?",
                      consecutive_failures,
                      permanent_failure_count,
                      last_error_code,
                      last_error_summary,
                      (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.alert_routes
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            route_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(AlertRouteRecord {
            id: convert::id(row.id),
            name: row.name,
            channel: parse_channel(&row.channel)?,
            min_severity: parse_severity(&row.min_severity)?,
            enabled: row.enabled,
            config_json: row.config_json,
            has_secret: row.has_secret,
            last_delivery_status: row.last_delivery_status,
            last_delivery_ms: opt_ms(row.last_delivery_ms)?,
            last_permanent_failure_ms: opt_ms(row.last_permanent_failure_ms)?,
            consecutive_failures: u32_from_i32(row.consecutive_failures)?,
            permanent_failure_count: u32_from_i32(row.permanent_failure_count)?,
            last_error_code: row.last_error_code,
            last_error_summary: row.last_error_summary,
            updated_ms: convert::unsigned(row.updated_ms)?,
        }))
    }

    /// Phase 1 read-only load for `POST /api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test` (`AL-34.1`).
    ///
    /// # Errors
    ///
    /// A database or stored-format error.
    pub async fn get_alert_route_for_test(&mut self, route_id: &Id) -> Result<Option<AlertRouteTestTarget>, Error> {
        let route_uuid = convert::uuid(route_id)?;
        let row = sqlx::query!(
            r#"SELECT id,
                      channel,
                      config::text AS "config_json!",
                      secret_sealed,
                      secret_key_version
               FROM app.alert_routes
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            route_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let secret_sealed = match (row.secret_sealed, row.secret_key_version) {
            (Some(bytes), Some(ver)) => {
                let key_version = u32::try_from(ver)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "stored sealing key version is invalid"))?;
                Some(Sealed { key_version, bytes })
            }
            (None, None) => None,
            _ => return Err(Error::new(ErrorKind::Invalid, "inconsistent route secret columns")),
        };
        Ok(Some(AlertRouteTestTarget {
            id: convert::id(row.id),
            channel: parse_channel(&row.channel)?,
            config_json: row.config_json,
            secret_sealed,
        }))
    }

    /// Locks an existing `app.alert_routes` row `FOR NO KEY UPDATE` under `Tenant (8, E)` (`MT-95`, `MT-138.2`)
    /// so `PATCH` can inspect the current row before validating and applying an update.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn lock_alert_route(&mut self, route_id: &Id) -> Result<Option<AlertRouteRecord>, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let route_uuid = convert::uuid(route_id)?;
        self.held.take(Place::AlertRoute, route_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT id,
                      name,
                      channel,
                      min_severity,
                      enabled,
                      config::text AS "config_json!",
                      (secret_sealed IS NOT NULL) AS "has_secret!",
                      last_delivery_status,
                      (extract(epoch FROM last_delivery_at) * 1000)::bigint AS "last_delivery_ms?",
                      (extract(epoch FROM last_permanent_failure_at) * 1000)::bigint AS "last_permanent_failure_ms?",
                      consecutive_failures,
                      permanent_failure_count,
                      last_error_code,
                      last_error_summary,
                      (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.alert_routes
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            route_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(AlertRouteRecord {
            id: convert::id(row.id),
            name: row.name,
            channel: parse_channel(&row.channel)?,
            min_severity: parse_severity(&row.min_severity)?,
            enabled: row.enabled,
            config_json: row.config_json,
            has_secret: row.has_secret,
            last_delivery_status: row.last_delivery_status,
            last_delivery_ms: opt_ms(row.last_delivery_ms)?,
            last_permanent_failure_ms: opt_ms(row.last_permanent_failure_ms)?,
            consecutive_failures: u32_from_i32(row.consecutive_failures)?,
            permanent_failure_count: u32_from_i32(row.permanent_failure_count)?,
            last_error_code: row.last_error_code,
            last_error_summary: row.last_error_summary,
            updated_ms: convert::unsigned(row.updated_ms)?,
        }))
    }

    /// Applies an update to an already-locked `app.alert_routes` row under `Tenant (8, E)` (`AL-33`, `MT-138.2`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Check`], [`ErrorKind::Invalid`], or a database error.
    pub async fn apply_alert_route_update(
        &mut self,
        input: &UpdateAlertRouteInput,
    ) -> Result<UpdatedAlertRoute, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let route_uuid = convert::uuid(&input.route_id)?;
        self.held.require_exclusive(Place::AlertRoute, route_uuid)?;

        let taken = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM app.alert_routes WHERE tenant_id = $1 AND name = $2 AND id <> $3
               ) AS "taken!""#,
            self.tenant,
            input.name,
            route_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if taken {
            return Ok(UpdatedAlertRoute::DuplicateName);
        }

        let updated_ms = convert::ms(input.updated_ms)?;
        let rows_affected = match &input.secret {
            AlertRouteSecretMutation::Keep => sqlx::query!(
                "UPDATE app.alert_routes
                     SET name = $3, route_revision = route_revision + 1,
                         min_severity = $4,
                         enabled = $5,
                         config = $6::text::jsonb,
                         updated_at = 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                route_uuid,
                input.name,
                input.min_severity.as_str(),
                input.enabled,
                input.config_json,
                updated_ms,
            )
            .execute(&mut *self.tx)
            .await?
            .rows_affected(),
            AlertRouteSecretMutation::Clear => sqlx::query!(
                "UPDATE app.alert_routes
                     SET name = $3, route_revision = route_revision + 1,
                         min_severity = $4,
                         enabled = $5,
                         config = $6::text::jsonb,
                         secret_sealed = NULL,
                         secret_key_version = NULL,
                         updated_at = 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                route_uuid,
                input.name,
                input.min_severity.as_str(),
                input.enabled,
                input.config_json,
                updated_ms,
            )
            .execute(&mut *self.tx)
            .await?
            .rows_affected(),
            AlertRouteSecretMutation::Replace(sealed) => {
                let ver = i32::try_from(sealed.key_version)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "key version out of range"))?;
                sqlx::query!(
                    "UPDATE app.alert_routes
                     SET name = $3, route_revision = route_revision + 1,
                         min_severity = $4,
                         enabled = $5,
                         config = $6::text::jsonb,
                         secret_sealed = $7,
                         secret_key_version = $8,
                         updated_at = 'epoch'::timestamptz + $9::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    route_uuid,
                    input.name,
                    input.min_severity.as_str(),
                    input.enabled,
                    input.config_json,
                    sealed.bytes.as_slice(),
                    ver,
                    updated_ms,
                )
                .execute(&mut *self.tx)
                .await?
                .rows_affected()
            }
        };

        if rows_affected != 1 {
            return Ok(UpdatedAlertRoute::NotFound);
        }
        match self.get_alert_route(&input.route_id).await? {
            Some(record) => Ok(UpdatedAlertRoute::Updated(record)),
            None => Ok(UpdatedAlertRoute::NotFound),
        }
    }

    /// Deletes an unreferenced `app.alert_routes` row under `Tenant (8, E)` (`MT-16`, `MT-95`, `AL-30.3`, `AL-33`).
    ///
    /// Refuses with [`DeletedAlertRoute::InUse`] (`409 conflict`) if any `app.alert_deliveries` row references
    /// the route.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::ForeignKey`], or a database error.
    pub async fn delete_alert_route(&mut self, route_id: &Id) -> Result<DeletedAlertRoute, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let route_uuid = convert::uuid(route_id)?;
        self.held.take(Place::AlertRoute, route_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            "SELECT id, name, channel
             FROM app.alert_routes
             WHERE tenant_id = $1 AND id = $2
             FOR NO KEY UPDATE",
            self.tenant,
            route_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(DeletedAlertRoute::NotFound);
        };
        let in_use = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM app.alert_deliveries WHERE tenant_id = $1 AND alert_route_id = $2
               ) AS "in_use!""#,
            self.tenant,
            route_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if in_use {
            return Ok(DeletedAlertRoute::InUse);
        }
        sqlx::query!("DELETE FROM app.alert_routes WHERE tenant_id = $1 AND id = $2", self.tenant, route_uuid)
            .execute(&mut *self.tx)
            .await?;
        Ok(DeletedAlertRoute::Deleted {
            id: convert::id(row.id),
            name: row.name,
            channel: parse_channel(&row.channel)?,
        })
    }

    /// Enables or disables an existing `app.alert_routes` row (`Place::AlertRoute`, `FOR NO KEY UPDATE`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn set_alert_route_enabled(&mut self, route_id: &Id, enabled: bool, now_ms: u64) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let route_uuid = convert::uuid(route_id)?;
        self.held.take(Place::AlertRoute, route_uuid, Hold::Exclusive)?;
        let updated = sqlx::query!(
            "UPDATE app.alert_routes
             SET enabled = $3,
                 route_revision = route_revision + CASE WHEN enabled = $3 THEN 0 ELSE 1 END,
                 updated_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            route_uuid,
            enabled,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        Ok(updated == 1)
    }

    // AL-17.2. Match the preceding boundary before testing its kind. A suppressed reopening
    // still separates the cycles. The alert and enabled routes are already locked (MT-136).
    async fn group_opening_receipts(
        &mut self,
        alert: Uuid,
        recoveries: &[Uuid],
    ) -> Result<BTreeMap<(Uuid, Uuid), i64>, Error> {
        let rows = sqlx::query!(
            r#"SELECT e.id, r.id AS route_id, r.route_revision
               FROM app.alert_events e
               JOIN LATERAL (
                   SELECT id, event_kind FROM app.alert_events
                   WHERE tenant_id = $1 AND alert_id = $2 AND seq < e.seq
                     AND event_kind IN ('opened', 'reopened', 'recovered', 'resolved')
                   ORDER BY seq DESC LIMIT 1
               ) opening ON opening.event_kind IN ('opened', 'reopened')
               JOIN app.alert_deliveries d ON d.tenant_id = $1 AND d.alert_id = $2
                   AND d.alert_event_id = opening.id AND d.status = 'delivered'
               JOIN app.alert_routes r ON r.tenant_id = $1 AND r.id = d.alert_route_id
                   AND r.enabled AND r.route_revision = d.group_route_revision
               WHERE e.tenant_id = $1 AND e.alert_id = $2 AND e.id = ANY($3)"#,
            self.tenant,
            alert,
            recoveries,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(rows.into_iter().map(|row| ((row.id, row.route_id), row.route_revision)).collect())
    }

    async fn active_delivery_count(&mut self) -> Result<usize, Error> {
        // Count currently active deliveries for this tenant so single-alert fan-out cannot overshoot the cap.
        let active_now = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!"
                   FROM app.alert_deliveries
                   WHERE tenant_id = $1 AND status IN ('pending', 'retrying')"#,
            self.tenant,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(usize::try_from(active_now.max(0)).unwrap_or(usize::MAX))
    }

    // Both Stage 1 and a late opening success use the same queue and overflow accounting.
    async fn insert_planned_deliveries(
        &mut self,
        alert_id: &Id,
        planned: Vec<PlannedDelivery>,
        max_attempts_i32: i32,
        now: i64,
        outcome: &mut AlertFanoutOutcome,
    ) -> Result<(), Error> {
        let alert_uuid = convert::uuid(alert_id)?;
        let mut overflow_per_route: BTreeMap<Uuid, i32> = BTreeMap::new();
        let mut total_new_overflows: i32 = 0;

        for item in planned {
            self.held.require_exclusive(Place::AlertDelivery, item.delivery_uuid)?;
            let inserted = if item.overflow {
                sqlx::query!(
                    "INSERT INTO app.alert_deliveries (
                             id, tenant_id, alert_id, alert_event_id, alert_route_id,
                             status, attempt_count, max_attempts, rate_limit_deferrals,
                             next_attempt_at, lease_until, last_http_status,
                             last_error_code, last_error_summary,
                             created_at, updated_at, completed_at, group_route_revision
                         ) VALUES (
                             $1, $2, $3, $4, $5,
                             'permanent_failure', 0, $6, 0,
                             NULL, NULL, NULL,
                             $7, $8,
                             'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                             'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                             'epoch'::timestamptz + $9::bigint * interval '1 millisecond', $10
                         )
                         ON CONFLICT (tenant_id, alert_event_id, alert_route_id) DO NOTHING",
                    item.delivery_uuid,
                    self.tenant,
                    alert_uuid,
                    item.event_uuid,
                    item.route_uuid,
                    max_attempts_i32,
                    QUEUE_OVERFLOW_ERROR_CODE,
                    QUEUE_OVERFLOW_ERROR_SUMMARY,
                    now,
                    item.required_revision,
                )
                .execute(&mut *self.tx)
                .await?
                .rows_affected()
            } else {
                sqlx::query!(
                    "INSERT INTO app.alert_deliveries (
                             id, tenant_id, alert_id, alert_event_id, alert_route_id,
                             status, attempt_count, max_attempts, rate_limit_deferrals,
                             next_attempt_at, lease_until, last_http_status,
                             last_error_code, last_error_summary,
                             created_at, updated_at, completed_at, group_route_revision
                         ) VALUES (
                             $1, $2, $3, $4, $5,
                             'pending', 0, $6, 0,
                             LEAST(now(), 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'),
                             NULL, NULL,
                             NULL, NULL,
                             'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                             'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                             NULL, $8
                         )
                         ON CONFLICT (tenant_id, alert_event_id, alert_route_id) DO NOTHING",
                    item.delivery_uuid,
                    self.tenant,
                    alert_uuid,
                    item.event_uuid,
                    item.route_uuid,
                    max_attempts_i32,
                    now,
                    item.required_revision,
                )
                .execute(&mut *self.tx)
                .await?
                .rows_affected()
            };

            if inserted == 1 {
                if item.overflow {
                    let entry = overflow_per_route.entry(item.route_uuid).or_insert(0);
                    *entry = entry.saturating_add(1);
                    total_new_overflows = total_new_overflows.saturating_add(1);
                    outcome.overflow_failures.push((alert_id.clone(), item.route_id, item.delivery_id));
                } else {
                    outcome.queued = outcome.queued.saturating_add(1);
                }
            }
        }

        // Update already-locked alert_routes for newly inserted overflow failures (`AL-29.2`, `AL-29.5`).
        for (route_uuid, delta) in overflow_per_route {
            sqlx::query!(
                    "UPDATE app.alert_routes
                     SET last_delivery_status = 'permanent_failure',
                         last_permanent_failure_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         consecutive_failures = LEAST(consecutive_failures::bigint + $4::bigint, 2147483647)::integer,
                         permanent_failure_count = LEAST(permanent_failure_count::bigint + $4::bigint, 2147483647)::integer,
                         last_error_code = $5,
                         last_error_summary = $6,
                         updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    route_uuid,
                    now,
                    i64::from(delta),
                    QUEUE_OVERFLOW_ERROR_CODE,
                    QUEUE_OVERFLOW_ERROR_SUMMARY,
                )
                .execute(&mut *self.tx)
                .await?;
        }

        if total_new_overflows > 0 {
            sqlx::query!(
                    "UPDATE app.alerts
                     SET delivery_permanent_failures = LEAST(delivery_permanent_failures::bigint + $3::bigint, 2147483647)::integer
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    alert_uuid,
                    i64::from(total_new_overflows),
                )
                .execute(&mut *self.tx)
                .await?;
        }
        Ok(())
    }

    /// Stage 1 fan-out (`AL-29.2`, `MT-136.3`): locks the due `app.alerts` row, materializes per-route
    /// `app.alert_deliveries` rows for eligible events (`seq > delivery_watermark_seq AND notify_eligible`),
    /// enforces `queue_limit_per_tenant` without overshoot, records overflow permanent failures visibly, and
    /// advances `delivery_watermark_seq`.
    ///
    /// Lock order: `Tenant (8, S) -> Alert (13, E) -> AlertRoute (13, E, ascending id) -> AlertDelivery (13, E,
    /// ascending id)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn fanout_alert_deliveries(
        &mut self,
        alert_id: &Id,
        now_ms: u64,
        max_attempts: u32,
        queue_limit_per_tenant: usize,
    ) -> Result<AlertFanoutOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let alert_uuid = convert::uuid(alert_id)?;
        let max_attempts_i32 = i32::try_from(max_attempts.clamp(1, 10))
            .map_err(|_| Error::new(ErrorKind::Invalid, "max_attempts out of range"))?;
        let now = convert::ms(now_ms)?;

        // Place 13: Alert (FOR NO KEY UPDATE).
        self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;
        let alert = sqlx::query!(
            r#"SELECT a.kind,
                      a.severity,
                      a.state,
                      a.flapping,
                      a.delivery_watermark_seq,
                      a.last_event_seq,
                      (extract(epoch FROM a.notify_due_at) * 1000)::bigint AS "notify_due_at_ms?",
                      (extract(epoch FROM a.maintenance_silenced_until) * 1000)::bigint AS "maintenance_silenced_until_ms?"
               FROM app.alerts AS a
               WHERE a.tenant_id = $1 AND a.id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            alert_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(alert) = alert else {
            return Ok(AlertFanoutOutcome { skipped_not_due: true, ..AlertFanoutOutcome::default() });
        };

        let Some(notify_due_at_ms) = opt_ms(alert.notify_due_at_ms)? else {
            // Already cleared (e.g., coalesced-away recovery AL-17.2): clear any lingering lease and silence (`AL-21.4`).
            sqlx::query!(
                "UPDATE app.alerts
                 SET lease_until = NULL, maintenance_silenced_until = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                alert_uuid,
            )
            .execute(&mut *self.tx)
            .await?;
            return Ok(AlertFanoutOutcome { skipped_not_due: true, ..AlertFanoutOutcome::default() });
        };

        let silence_applicable = alert.kind == "device_offline" && alert.state != "resolved" && !alert.flapping;
        let maintenance_silenced_until_ms =
            if silence_applicable { opt_ms(alert.maintenance_silenced_until_ms)? } else { None };

        if notify_due_at_ms > now_ms {
            // PostgreSQL `now()` ran slightly ahead of server `Wall`: back off lease by 5 s without advancing watermark.
            // Preserve `maintenance_silenced_until` only while the incident is unresolved and non-flapping (`AL-21.4`).
            let skew_lease = convert::ms(now_ms.saturating_add(FANOUT_CLOCK_SKEW_LEASE_MS))?;
            let clear_silence = !silence_applicable;
            sqlx::query!(
                "UPDATE app.alerts
                 SET lease_until = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                     maintenance_silenced_until = CASE WHEN $4 THEN NULL ELSE maintenance_silenced_until END
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                alert_uuid,
                skew_lease,
                clear_silence,
            )
            .execute(&mut *self.tx)
            .await?;
            return Ok(AlertFanoutOutcome { deferred_clock_skew: true, ..AlertFanoutOutcome::default() });
        }

        // Under `AL-21.4` / `AL-29.2`, when an unresolved, non-flapping `device_offline` alert carries
        // `maintenance_silenced_until`, identify the active episode's latest `opened`/`reopened` event so
        // earlier undrained events (`seq < active_open_seq`) still drain immediately while `active_open_seq`
        // waits until `max(ev.notify_after, maintenance_silenced_until)`.
        let active_open_seq: Option<i64> = if maintenance_silenced_until_ms.is_some() {
            sqlx::query_scalar!(
                "SELECT seq
                 FROM app.alert_events
                 WHERE tenant_id = $1
                   AND alert_id = $2
                   AND event_kind IN ('opened', 'reopened')
                 ORDER BY seq DESC
                 LIMIT 1",
                self.tenant,
                alert_uuid,
            )
            .fetch_optional(&mut *self.tx)
            .await?
        } else {
            None
        };

        // Load up to 65 undrained non-coalesced eligible events WITHOUT filtering on `notify_after <= now_ms`
        // in SQL so strict `seq`-prefix ordering is preserved (`AL-29.2`).
        let events = sqlx::query!(
            r#"SELECT e.id,
                      e.seq,
                      e.event_kind,
                      e.severity,
                      e.suppressed,
                      (extract(epoch FROM e.notify_after) * 1000)::bigint AS "notify_after_ms?"
               FROM app.alert_events AS e
               WHERE e.tenant_id = $1
                 AND e.alert_id = $2
                 AND e.seq > $3
                 AND e.notify_eligible = true
                 AND NOT (
                     $4 = 'device_offline'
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
               LIMIT $5"#,
            self.tenant,
            alert_uuid,
            alert.delivery_watermark_seq,
            alert.kind,
            DELIVERY_FANOUT_EVENTS_PER_PASS + 1,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let cap_usize = usize::try_from(DELIVERY_FANOUT_EVENTS_PER_PASS).unwrap_or(64);
        let mut next_held: Option<(i64, u64)> = None;
        let mut split_idx = events.len();
        for (idx, ev) in events.iter().enumerate() {
            let mut effective_after = opt_ms(ev.notify_after_ms)?;
            if let (Some(open_seq), Some(sil_ms)) = (active_open_seq, maintenance_silenced_until_ms)
                && ev.seq == open_seq
            {
                effective_after = Some(effective_after.map_or(sil_ms, |a| a.max(sil_ms)));
            }
            if let Some(after_ms) = effective_after
                && after_ms > now_ms
            {
                next_held = Some((ev.seq, after_ms));
                split_idx = idx;
                break;
            }
        }

        let has_more_events = next_held.is_none() && events.len() > cap_usize;
        let due_events = if has_more_events { &events[..cap_usize] } else { &events[..split_idx] };

        let mut outcome = AlertFanoutOutcome { has_more_events, ..AlertFanoutOutcome::default() };

        if !due_events.is_empty() {
            // Lock enabled alert routes in ascending id order BEFORE Place::AlertDelivery (`MT-136.3`).
            let routes = sqlx::query!(
                r#"SELECT id, min_severity
                   FROM app.alert_routes
                   WHERE tenant_id = $1 AND enabled = true
                   ORDER BY id ASC
                   FOR NO KEY UPDATE"#,
                self.tenant,
            )
            .fetch_all(&mut *self.tx)
            .await?;

            let mut parsed_routes = Vec::with_capacity(routes.len());
            for route in routes {
                self.held.take(Place::AlertRoute, route.id, Hold::Exclusive)?;
                parsed_routes.push((route.id, convert::id(route.id), parse_severity(&route.min_severity)?));
            }

            if !parsed_routes.is_empty() {
                let mut active_count = self.active_delivery_count().await?;
                // AL-17.2: find all proven receipts for this batch in one bounded lookup.
                let mut receipts = BTreeMap::new();
                if alert.kind == "device_offline" {
                    let recoveries: Vec<_> = due_events
                        .iter()
                        .filter(|e| e.event_kind == "recovered" && !e.suppressed)
                        .map(|e| e.id)
                        .collect();
                    if !recoveries.is_empty() {
                        receipts = self.group_opening_receipts(alert_uuid, &recoveries).await?;
                    }
                }

                let mut planned = Vec::new();
                for event in due_events {
                    let event_id = convert::id(event.id);
                    // AL-17.2, AL-30.2: the group may have changed during the 60-second hold.
                    let severity = if alert.kind == "device_offline"
                        && matches!(
                            parse_event_kind(&event.event_kind)?,
                            AlertEventKind::Opened | AlertEventKind::Reopened
                        ) {
                        parse_severity(&alert.severity)?
                    } else {
                        parse_severity(&event.severity)?
                    };
                    for (route_uuid, route_id, min_sev) in &parsed_routes {
                        // Explicit integer rank comparison (`AL-29.2`), never SQL text ordering.
                        let required_revision = if min_sev.rank() > severity.rank() {
                            let Some(&revision) = receipts.get(&(event.id, *route_uuid)) else { continue };
                            Some(revision)
                        } else {
                            None
                        };
                        let delivery_id = alert_delivery_id(&self.tenant_id, &event_id, route_id);
                        let delivery_uuid = convert::uuid(&delivery_id)?;
                        let overflow = active_count >= queue_limit_per_tenant;
                        if !overflow {
                            active_count = active_count.saturating_add(1);
                        }
                        planned.push(PlannedDelivery {
                            delivery_uuid,
                            delivery_id,
                            event_uuid: event.id,
                            route_uuid: *route_uuid,
                            route_id: route_id.clone(),
                            overflow,
                            required_revision,
                        });
                    }
                }

                // Sort by delivery_uuid ascending so Place::AlertDelivery locks follow strict MT-95 key order.
                planned.sort_by_key(|item| item.delivery_uuid);

                for item in &planned {
                    self.held.take(Place::AlertDelivery, item.delivery_uuid, Hold::Exclusive)?;
                }
                self.insert_planned_deliveries(alert_id, planned, max_attempts_i32, now, &mut outcome).await?;
            }
        }

        // Advance `delivery_watermark_seq` and update `notify_due_at` / `maintenance_silenced_until` strictly
        // from the `LIMIT 65` split (`AL-29.2`, `AL-21.4`).
        if has_more_events {
            let max_seq = due_events.last().map_or(alert.delivery_watermark_seq, |row| row.seq);
            let clear_silence = !silence_applicable || active_open_seq.is_none_or(|open_seq| max_seq >= open_seq);
            sqlx::query!(
                "UPDATE app.alerts
                 SET delivery_watermark_seq = GREATEST(delivery_watermark_seq, $3),
                     notify_due_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                     lease_until = NULL,
                     maintenance_silenced_until = CASE WHEN $5 THEN NULL ELSE maintenance_silenced_until END
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                alert_uuid,
                max_seq,
                now,
                clear_silence,
            )
            .execute(&mut *self.tx)
            .await?;
        } else if let Some((next_seq, next_after_ms)) = next_held {
            let wm_target = next_seq.saturating_sub(1);
            let next_after = convert::ms(next_after_ms)?;
            let clear_silence = !silence_applicable || active_open_seq.is_none_or(|open_seq| wm_target >= open_seq);
            sqlx::query!(
                "UPDATE app.alerts
                 SET delivery_watermark_seq = GREATEST(delivery_watermark_seq, $3),
                     notify_due_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                     lease_until = NULL,
                     maintenance_silenced_until = CASE WHEN $5 THEN NULL ELSE maintenance_silenced_until END
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                alert_uuid,
                wm_target,
                next_after,
                clear_silence,
            )
            .execute(&mut *self.tx)
            .await?;
        } else {
            sqlx::query!(
                "UPDATE app.alerts
                 SET delivery_watermark_seq = GREATEST(delivery_watermark_seq, $3),
                     notify_due_at = NULL,
                     lease_until = NULL,
                     maintenance_silenced_until = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                alert_uuid,
                alert.last_event_seq,
            )
            .execute(&mut *self.tx)
            .await?;
        }

        Ok(outcome)
    }

    /// Stage 2 read-only load (`AL-29.2`): fetches the delivery row, immutable event, alert, and target route
    /// inside a `REPEATABLE READ, READ ONLY` transaction so the caller can release the DB connection before
    /// any rate check or network I/O. Returns `None` if missing, already terminal, or tenant is archived.
    ///
    /// # Errors
    ///
    /// A database or stored-format error.
    pub async fn load_alert_delivery_snapshot(
        &mut self,
        delivery_id: &Id,
    ) -> Result<Option<AlertDeliverySnapshot>, Error> {
        let delivery_uuid = convert::uuid(delivery_id)?;
        let row = sqlx::query!(
            r#"SELECT d.id AS delivery_id,
                      d.tenant_id,
                      d.alert_id,
                      d.alert_event_id,
                      d.alert_route_id,
                      d.status,
                      d.attempt_count,
                      d.max_attempts,
                      d.rate_limit_deferrals,
                      (extract(epoch FROM d.next_attempt_at) * 1000)::bigint AS "next_attempt_at_ms?",
                      e.seq AS event_seq,
                      e.event_kind,
                      e.state_after AS event_state_after,
                      e.severity AS event_severity,
                      e.flapping AS event_flapping,
                      e.detail::text AS "event_detail_json!",
                      (extract(epoch FROM e.occurred_at) * 1000)::bigint AS "event_occurred_ms!",
                      a.kind AS alert_kind,
                      a.title AS alert_title,
                      a.severity AS alert_severity,
                      a.detail::text AS "alert_detail_json!",
                      r.channel AS route_channel,
                      r.enabled AS route_enabled,
                      r.route_revision,
                      d.group_route_revision,
                      r.config::text AS "route_config_json!",
                      r.secret_sealed AS route_secret_sealed,
                      r.secret_key_version AS route_secret_key_version
               FROM app.alert_deliveries AS d
               JOIN app.tenants AS t ON t.id = d.tenant_id
               JOIN app.alert_events AS e
                 ON e.tenant_id = d.tenant_id AND e.alert_id = d.alert_id AND e.id = d.alert_event_id
               JOIN app.alerts AS a
                 ON a.tenant_id = d.tenant_id AND a.id = d.alert_id
               JOIN app.alert_routes AS r
                 ON r.tenant_id = d.tenant_id AND r.id = d.alert_route_id
               WHERE d.tenant_id = $1
                 AND d.id = $2
                 AND t.archived_at IS NULL"#,
            self.tenant,
            delivery_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let status = parse_delivery_status(&row.status)?;
        if !status.is_active() {
            return Ok(None);
        }

        let route_secret_sealed = match (row.route_secret_sealed, row.route_secret_key_version) {
            (Some(bytes), Some(ver)) => {
                let key_version = u32::try_from(ver)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "stored sealing key version is invalid"))?;
                Some(Sealed { key_version, bytes })
            }
            (None, None) => None,
            _ => return Err(Error::new(ErrorKind::Invalid, "inconsistent route secret columns")),
        };

        Ok(Some(AlertDeliverySnapshot {
            delivery_id: convert::id(row.delivery_id),
            tenant_id: convert::id(row.tenant_id),
            alert_id: convert::id(row.alert_id),
            alert_event_id: convert::id(row.alert_event_id),
            alert_route_id: convert::id(row.alert_route_id),
            status,
            attempt_count: u32_from_i32(row.attempt_count)?,
            max_attempts: u32_from_i32(row.max_attempts)?,
            rate_limit_deferrals: u32_from_i32(row.rate_limit_deferrals)?,
            next_attempt_at_ms: opt_ms(row.next_attempt_at_ms)?,
            event_seq: convert::unsigned(row.event_seq)?,
            event_kind: parse_event_kind(&row.event_kind)?,
            event_state_after: parse_state(&row.event_state_after)?,
            event_severity: parse_severity(&row.event_severity)?,
            event_flapping: row.event_flapping,
            event_detail_json: row.event_detail_json,
            event_occurred_ms: convert::unsigned(row.event_occurred_ms)?,
            alert_kind: row.alert_kind,
            alert_title: row.alert_title,
            alert_severity: parse_severity(&row.alert_severity)?,
            alert_detail_json: row.alert_detail_json,
            route_channel: parse_channel(&row.route_channel)?,
            route_enabled: row.route_enabled,
            route_revision: row.route_revision,
            required_route_revision: row.group_route_revision,
            route_config_json: row.route_config_json,
            route_secret_sealed,
        }))
    }

    // AL-29.2. A recovery can pass fan-out while the opening is still being retried.
    // The alert and route locks serialize both orders. Inspect only the adjacent
    // boundary, even if a later reopening has its own hold in progress.
    async fn late_recovery(
        &mut self,
        alert: Uuid,
        route: Uuid,
        opening: &GroupedOpening,
    ) -> Result<Option<PlannedDelivery>, Error> {
        let row = sqlx::query!(
            r#"SELECT boundary.id AS "id!", boundary.severity AS "severity!", r.min_severity
               FROM app.alerts a
               JOIN app.alert_events e ON e.tenant_id = a.tenant_id AND e.alert_id = a.id
               JOIN app.alert_routes r ON r.tenant_id = a.tenant_id AND r.id = $3
               JOIN LATERAL (
                   SELECT id, seq, event_kind, notify_eligible, suppressed, severity
                   FROM app.alert_events
                   WHERE tenant_id = $1 AND alert_id = $2 AND seq > e.seq
                     AND event_kind IN ('opened', 'reopened', 'recovered', 'resolved')
                   ORDER BY seq LIMIT 1
               ) boundary ON boundary.event_kind = 'recovered'
               WHERE a.tenant_id = $1 AND a.id = $2 AND a.kind = 'device_offline'
                 AND e.id = $4 AND e.event_kind IN ('opened', 'reopened')
                 AND boundary.seq <= a.delivery_watermark_seq AND boundary.notify_eligible AND NOT boundary.suppressed
                 AND r.enabled AND r.route_revision = $5
                 AND NOT EXISTS (SELECT 1 FROM app.alert_deliveries d
                     WHERE d.tenant_id = $1 AND d.alert_event_id = boundary.id AND d.alert_route_id = $3)"#,
            self.tenant,
            alert,
            route,
            convert::uuid(&opening.event_id)?,
            opening.route_revision,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(None) };
        if parse_severity(&row.min_severity)?.rank() <= parse_severity(&row.severity)?.rank() {
            return Ok(None);
        }
        let route_id = convert::id(route);
        let delivery_id = alert_delivery_id(&self.tenant_id, &convert::id(row.id), &route_id);
        Ok(Some(PlannedDelivery {
            delivery_uuid: convert::uuid(&delivery_id)?,
            delivery_id,
            event_uuid: row.id,
            route_uuid: route,
            route_id,
            required_revision: Some(opening.route_revision),
            overflow: false,
        }))
    }

    /// Stage 3 guarded outcome commit (`AL-29.2`, `MT-136.3`): acquires all required locks in strict `MT-95`
    /// order (`Tenant (8, S) -> [Alert (13, E)] -> AlertRoute (13, E) -> AlertDelivery (13, E)`) BEFORE any
    /// `UPDATE`, verifies the delivery is still active at the expected `(attempt_count, rate_limit_deferrals)`,
    /// and atomically persists the outcome + route/alert permanent-failure visibility without double-counting.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Check`], or a database error.
    pub async fn commit_alert_delivery_outcome(
        &mut self,
        input: &CommitAlertDeliveryInput,
    ) -> Result<CommitAlertDeliveryOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let alert_uuid = convert::uuid(&input.alert_id)?;
        let route_uuid = convert::uuid(&input.alert_route_id)?;
        let delivery_uuid = convert::uuid(&input.delivery_id)?;
        let now = convert::ms(input.now_ms)?;

        let is_permanent = matches!(input.transition, AlertDeliveryTransition::PermanentFailure { .. });
        let updates_route = matches!(
            input.transition,
            AlertDeliveryTransition::Delivered { .. }
                | AlertDeliveryTransition::RetryAfterFailure { .. }
                | AlertDeliveryTransition::PermanentFailure { .. }
        );

        // Acquire ALL locks strictly in MT-136.3 order BEFORE any UPDATE.
        let opening = match &input.transition {
            AlertDeliveryTransition::Delivered { opening, .. } => opening.as_ref(),
            _ => None,
        };
        if is_permanent || opening.is_some() {
            self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;
            let alert_exists = sqlx::query_scalar!(
                "SELECT id FROM app.alerts WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
                self.tenant,
                alert_uuid,
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            if alert_exists.is_none() {
                return Ok(CommitAlertDeliveryOutcome::StaleOrInactive);
            }
        }

        if updates_route {
            self.held.take(Place::AlertRoute, route_uuid, Hold::Exclusive)?;
            let route_exists = sqlx::query_scalar!(
                "SELECT id FROM app.alert_routes WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
                self.tenant,
                route_uuid,
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            if route_exists.is_none() {
                return Ok(CommitAlertDeliveryOutcome::StaleOrInactive);
            }
        }

        let recovery = match opening {
            Some(proof) => self.late_recovery(alert_uuid, route_uuid, proof).await?,
            None => None,
        };
        // The recovery key is still absent under both parent locks. Reserve its
        // place in ID order without inserting until after the opening guard.
        if let Some(item) = &recovery {
            self.held.take(Place::AlertDelivery, item.delivery_uuid.min(delivery_uuid), Hold::Exclusive)?;
            self.held.take(Place::AlertDelivery, item.delivery_uuid.max(delivery_uuid), Hold::Exclusive)?;
        } else {
            self.held.take(Place::AlertDelivery, delivery_uuid, Hold::Exclusive)?;
        }
        let current = sqlx::query!(
            r#"SELECT alert_id, alert_route_id, alert_event_id, status, attempt_count, max_attempts, rate_limit_deferrals
               FROM app.alert_deliveries
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            delivery_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(current) = current else {
            return Ok(CommitAlertDeliveryOutcome::StaleOrInactive);
        };
        let current_status = parse_delivery_status(&current.status)?;
        let current_attempts = u32_from_i32(current.attempt_count)?;
        let current_max_attempts = u32_from_i32(current.max_attempts)?;
        let current_deferrals = u32_from_i32(current.rate_limit_deferrals)?;

        // Post-lock optimistic guard (`MT-136.3`): expired-lease duplicate worker writes nothing.
        if current.alert_id != alert_uuid
            || current.alert_route_id != route_uuid
            || opening.is_some_and(|proof| proof.event_id != convert::id(current.alert_event_id))
            || !current_status.is_active()
            || current_attempts != input.expected_attempt_count
            || current_deferrals != input.expected_rate_limit_deferrals
        {
            return Ok(CommitAlertDeliveryOutcome::StaleOrInactive);
        }

        match &input.transition {
            AlertDeliveryTransition::Delivered { http_status, .. } => {
                let next_attempts = current_attempts.saturating_add(1).min(current_max_attempts);
                let next_attempts_i32 = i32::try_from(next_attempts).unwrap_or(i32::MAX);
                let http_status_i16 = opt_http_status_i16(*http_status)?;

                sqlx::query!(
                    "UPDATE app.alert_deliveries
                     SET status = 'delivered',
                         group_route_revision = COALESCE($6, group_route_revision),
                         attempt_count = $3,
                         next_attempt_at = NULL,
                         lease_until = NULL,
                         last_http_status = $4,
                         last_error_code = NULL,
                         last_error_summary = NULL,
                         updated_at = 'epoch'::timestamptz + $5::bigint * interval '1 millisecond',
                         completed_at = 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    delivery_uuid,
                    next_attempts_i32,
                    http_status_i16,
                    now,
                    opening.map(|proof| proof.route_revision),
                )
                .execute(&mut *self.tx)
                .await?;

                sqlx::query!(
                    "UPDATE app.alert_routes
                     SET last_delivery_status = 'delivered',
                         last_delivery_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         consecutive_failures = 0,
                         last_error_code = NULL,
                         last_error_summary = NULL,
                         updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    route_uuid,
                    now,
                )
                .execute(&mut *self.tx)
                .await?;

                if let (Some(proof), Some(mut item)) = (opening, recovery) {
                    // This transaction already freed the opening's slot.
                    item.overflow = self.active_delivery_count().await? >= proof.queue_limit;
                    let max_attempts = i32::try_from(proof.max_attempts.clamp(1, 10))
                        .map_err(|_| Error::new(ErrorKind::Invalid, "max_attempts out of range"))?;
                    let mut result = AlertFanoutOutcome::default();
                    let delivery_id = item.delivery_id.clone();
                    self.insert_planned_deliveries(&input.alert_id, vec![item], max_attempts, now, &mut result).await?;
                    if result.queued > 0 || !result.overflow_failures.is_empty() {
                        return Ok(CommitAlertDeliveryOutcome::AppliedWithRecovery {
                            delivery_id,
                            overflow: !result.overflow_failures.is_empty(),
                        });
                    }
                }
                Ok(CommitAlertDeliveryOutcome::Applied { attempt_count: next_attempts })
            }

            AlertDeliveryTransition::RetryAfterFailure { http_status, error_code, error_summary, delay_ms } => {
                let next_attempts = current_attempts.saturating_add(1).min(current_max_attempts);
                let next_attempts_i32 = i32::try_from(next_attempts).unwrap_or(i32::MAX);
                let http_status_i16 = opt_http_status_i16(*http_status)?;
                let delay_i64 = convert::ms((*delay_ms).max(1))?;
                let target_ms = convert::ms(input.now_ms.saturating_add((*delay_ms).max(1)))?;

                // GREATEST(now() + delay, wall_target) defeats PG/Wall clock skew (`AL-29.4`).
                sqlx::query!(
                    "UPDATE app.alert_deliveries
                     SET status = 'retrying',
                         attempt_count = $3,
                         next_attempt_at = GREATEST(
                             now() + ($4::bigint * interval '1 millisecond'),
                             'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
                         ),
                         lease_until = NULL,
                         last_http_status = $6,
                         last_error_code = $7,
                         last_error_summary = $8,
                         updated_at = 'epoch'::timestamptz + $9::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    delivery_uuid,
                    next_attempts_i32,
                    delay_i64,
                    target_ms,
                    http_status_i16,
                    *error_code,
                    *error_summary,
                    now,
                )
                .execute(&mut *self.tx)
                .await?;

                sqlx::query!(
                    "UPDATE app.alert_routes
                     SET last_delivery_status = 'retrying',
                         consecutive_failures = LEAST(consecutive_failures::bigint + 1, 2147483647)::integer,
                         last_error_code = $3,
                         last_error_summary = $4,
                         updated_at = 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    route_uuid,
                    *error_code,
                    *error_summary,
                    now,
                )
                .execute(&mut *self.tx)
                .await?;

                Ok(CommitAlertDeliveryOutcome::Applied { attempt_count: next_attempts })
            }

            AlertDeliveryTransition::RateLimitedDeferral { delay_ms } => {
                let effective_delay = (*delay_ms).max(1_000);
                let delay_i64 = convert::ms(effective_delay)?;
                let target_ms = convert::ms(input.now_ms.saturating_add(effective_delay))?;

                sqlx::query!(
                    "UPDATE app.alert_deliveries
                     SET status = 'retrying',
                         rate_limit_deferrals = LEAST(rate_limit_deferrals::bigint + 1, 2147483647)::integer,
                         next_attempt_at = GREATEST(
                             now() + ($3::bigint * interval '1 millisecond'),
                             'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
                         ),
                         lease_until = NULL,
                         updated_at = 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    delivery_uuid,
                    delay_i64,
                    target_ms,
                    now,
                )
                .execute(&mut *self.tx)
                .await?;

                Ok(CommitAlertDeliveryOutcome::Applied { attempt_count: current_attempts })
            }

            AlertDeliveryTransition::PermanentFailure {
                http_status,
                error_code,
                error_summary,
                consume_attempt,
                increment_rate_deferral,
            } => {
                let next_attempts = if *consume_attempt {
                    current_attempts.saturating_add(1).min(current_max_attempts)
                } else {
                    current_attempts
                };
                let next_attempts_i32 = i32::try_from(next_attempts).unwrap_or(i32::MAX);
                let deferral_delta: i64 = i64::from(*increment_rate_deferral);
                let http_status_i16 = opt_http_status_i16(*http_status)?;

                sqlx::query!(
                    "UPDATE app.alert_deliveries
                     SET status = 'permanent_failure',
                         attempt_count = $3,
                         rate_limit_deferrals = LEAST(rate_limit_deferrals::bigint + $4::bigint, 2147483647)::integer,
                         next_attempt_at = NULL,
                         lease_until = NULL,
                         last_http_status = $5,
                         last_error_code = $6,
                         last_error_summary = $7,
                         updated_at = 'epoch'::timestamptz + $8::bigint * interval '1 millisecond',
                         completed_at = 'epoch'::timestamptz + $8::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    delivery_uuid,
                    next_attempts_i32,
                    deferral_delta,
                    http_status_i16,
                    *error_code,
                    *error_summary,
                    now,
                )
                .execute(&mut *self.tx)
                .await?;

                sqlx::query!(
                    "UPDATE app.alert_routes
                     SET last_delivery_status = 'permanent_failure',
                         last_permanent_failure_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         consecutive_failures = LEAST(consecutive_failures::bigint + 1, 2147483647)::integer,
                         permanent_failure_count = LEAST(permanent_failure_count::bigint + 1, 2147483647)::integer,
                         last_error_code = $4,
                         last_error_summary = $5,
                         updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    route_uuid,
                    now,
                    *error_code,
                    *error_summary,
                )
                .execute(&mut *self.tx)
                .await?;

                sqlx::query!(
                    "UPDATE app.alerts
                     SET delivery_permanent_failures = LEAST(delivery_permanent_failures::bigint + 1, 2147483647)::integer
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    alert_uuid,
                )
                .execute(&mut *self.tx)
                .await?;

                Ok(CommitAlertDeliveryOutcome::Applied { attempt_count: next_attempts })
            }

            AlertDeliveryTransition::Cancelled => {
                sqlx::query!(
                    "UPDATE app.alert_deliveries
                     SET status = 'cancelled',
                         next_attempt_at = NULL,
                         lease_until = NULL,
                         updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         completed_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    delivery_uuid,
                    now,
                )
                .execute(&mut *self.tx)
                .await?;

                Ok(CommitAlertDeliveryOutcome::Applied { attempt_count: current_attempts })
            }
        }
    }

    /// Lists delivery attempts for one alert (`created_at DESC, id DESC`, bounded by [`ALERT_DELIVERIES_PAGE_MAX`]).
    ///
    /// # Errors
    ///
    /// A database or stored-format error.
    pub async fn list_alert_deliveries(
        &mut self,
        alert_id: &Id,
        limit: u32,
    ) -> Result<Vec<AlertDeliveryRecord>, Error> {
        let alert_uuid = convert::uuid(alert_id)?;
        let capped = i64::from(limit.clamp(1, ALERT_DELIVERIES_PAGE_MAX));
        let rows = sqlx::query!(
            r#"SELECT id,
                      tenant_id,
                      alert_id,
                      alert_event_id,
                      alert_route_id,
                      status,
                      attempt_count,
                      max_attempts,
                      rate_limit_deferrals,
                      (extract(epoch FROM next_attempt_at) * 1000)::bigint AS "next_attempt_at_ms?",
                      last_http_status,
                      last_error_code,
                      last_error_summary,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!",
                      (extract(epoch FROM completed_at) * 1000)::bigint AS "completed_ms?"
               FROM app.alert_deliveries
               WHERE tenant_id = $1 AND alert_id = $2
               ORDER BY created_at DESC, id DESC
               LIMIT $3"#,
            self.tenant,
            alert_uuid,
            capped,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(AlertDeliveryRecord {
                id: convert::id(row.id),
                tenant_id: convert::id(row.tenant_id),
                alert_id: convert::id(row.alert_id),
                alert_event_id: convert::id(row.alert_event_id),
                alert_route_id: convert::id(row.alert_route_id),
                status: parse_delivery_status(&row.status)?,
                attempt_count: u32_from_i32(row.attempt_count)?,
                max_attempts: u32_from_i32(row.max_attempts)?,
                rate_limit_deferrals: u32_from_i32(row.rate_limit_deferrals)?,
                next_attempt_at_ms: opt_ms(row.next_attempt_at_ms)?,
                last_http_status: opt_http_status(row.last_http_status)?,
                last_error_code: row.last_error_code,
                last_error_summary: row.last_error_summary,
                created_ms: convert::unsigned(row.created_ms)?,
                updated_ms: convert::unsigned(row.updated_ms)?,
                completed_ms: opt_ms(row.completed_ms)?,
            });
        }
        Ok(out)
    }

    /// Lists delivery attempts for one alert joined with route metadata (`AL-33`, `MT-138`), verifying that
    /// `alert_id` exists in the tenant (`Ok(None)` -> `404`) and fetching `limit + 1` rows to compute `truncated`.
    ///
    /// # Errors
    ///
    /// A database or stored-format error.
    pub async fn list_alert_deliveries_for_alert(
        &mut self,
        alert_id: &Id,
        limit: u32,
    ) -> Result<Option<AlertDeliveriesPage>, Error> {
        let alert_uuid = convert::uuid(alert_id)?;
        let exists = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM app.alerts WHERE tenant_id = $1 AND id = $2
               ) AS "exists!""#,
            self.tenant,
            alert_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if !exists {
            return Ok(None);
        }
        let capped = limit.clamp(1, ALERT_DELIVERIES_PAGE_MAX);
        let fetch_limit = i64::from(capped) + 1;
        let rows = sqlx::query!(
            r#"SELECT d.id,
                      d.tenant_id,
                      d.alert_id,
                      d.alert_event_id,
                      d.alert_route_id,
                      r.name AS route_name,
                      r.channel AS route_channel,
                      d.status,
                      d.attempt_count,
                      d.max_attempts,
                      d.rate_limit_deferrals,
                      (extract(epoch FROM d.next_attempt_at) * 1000)::bigint AS "next_attempt_at_ms?",
                      d.last_http_status,
                      d.last_error_code,
                      d.last_error_summary,
                      (extract(epoch FROM d.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM d.updated_at) * 1000)::bigint AS "updated_ms!",
                      (extract(epoch FROM d.completed_at) * 1000)::bigint AS "completed_ms?"
               FROM app.alert_deliveries AS d
               JOIN app.alert_routes AS r
                 ON r.tenant_id = d.tenant_id AND r.id = d.alert_route_id
               WHERE d.tenant_id = $1 AND d.alert_id = $2
               ORDER BY d.created_at DESC, d.id DESC
               LIMIT $3"#,
            self.tenant,
            alert_uuid,
            fetch_limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let cap_usize = usize::try_from(capped).unwrap_or(usize::MAX);
        let truncated = rows.len() > cap_usize;
        let mut deliveries = Vec::with_capacity(rows.len().min(cap_usize));
        for row in rows.into_iter().take(cap_usize) {
            deliveries.push(AlertDeliveryWithRoute {
                delivery: AlertDeliveryRecord {
                    id: convert::id(row.id),
                    tenant_id: convert::id(row.tenant_id),
                    alert_id: convert::id(row.alert_id),
                    alert_event_id: convert::id(row.alert_event_id),
                    alert_route_id: convert::id(row.alert_route_id),
                    status: parse_delivery_status(&row.status)?,
                    attempt_count: u32_from_i32(row.attempt_count)?,
                    max_attempts: u32_from_i32(row.max_attempts)?,
                    rate_limit_deferrals: u32_from_i32(row.rate_limit_deferrals)?,
                    next_attempt_at_ms: opt_ms(row.next_attempt_at_ms)?,
                    last_http_status: opt_http_status(row.last_http_status)?,
                    last_error_code: row.last_error_code,
                    last_error_summary: row.last_error_summary,
                    created_ms: convert::unsigned(row.created_ms)?,
                    updated_ms: convert::unsigned(row.updated_ms)?,
                    completed_ms: opt_ms(row.completed_ms)?,
                },
                route_name: row.route_name,
                channel: parse_channel(&row.route_channel)?,
            });
        }
        Ok(Some(AlertDeliveriesPage { deliveries, truncated }))
    }

    /// Reads delivery health summary for one `app.alert_routes` row (`MT-135.1`, `AL-29.5`).
    ///
    /// # Errors
    ///
    /// A database or stored-format error.
    pub async fn get_alert_route_health(&mut self, route_id: &Id) -> Result<Option<AlertRouteHealth>, Error> {
        let route_uuid = convert::uuid(route_id)?;
        let row = sqlx::query!(
            r#"SELECT id,
                      name,
                      channel,
                      min_severity,
                      enabled,
                      last_delivery_status,
                      (extract(epoch FROM last_delivery_at) * 1000)::bigint AS "last_delivery_at_ms?",
                      (extract(epoch FROM last_permanent_failure_at) * 1000)::bigint AS "last_permanent_failure_at_ms?",
                      consecutive_failures,
                      permanent_failure_count,
                      last_error_code,
                      last_error_summary
               FROM app.alert_routes
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            route_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(AlertRouteHealth {
            route_id: convert::id(row.id),
            name: row.name,
            channel: parse_channel(&row.channel)?,
            min_severity: parse_severity(&row.min_severity)?,
            enabled: row.enabled,
            last_delivery_status: row.last_delivery_status,
            last_delivery_at_ms: opt_ms(row.last_delivery_at_ms)?,
            last_permanent_failure_at_ms: opt_ms(row.last_permanent_failure_at_ms)?,
            consecutive_failures: u32_from_i32(row.consecutive_failures)?,
            permanent_failure_count: u32_from_i32(row.permanent_failure_count)?,
            last_error_code: row.last_error_code,
            last_error_summary: row.last_error_summary,
        }))
    }

    /// Reads the persisted `delivery_permanent_failures` counter on one `app.alerts` row (`AL-29.5`).
    ///
    /// # Errors
    ///
    /// A database or stored-format error.
    pub async fn alert_permanent_failure_count(&mut self, alert_id: &Id) -> Result<Option<u32>, Error> {
        let alert_uuid = convert::uuid(alert_id)?;
        let row = sqlx::query_scalar!(
            "SELECT delivery_permanent_failures FROM app.alerts WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            alert_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(u32_from_i32).transpose()
    }
}
