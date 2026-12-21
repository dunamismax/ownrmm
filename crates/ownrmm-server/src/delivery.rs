//! Bounded outbound alert delivery worker, rate limiter, versioned webhook payload builder/signer,
//! and synchronous test-send entry point (`P2.6d`; `docs/spec/alerting.md`, `AL-22` to `AL-30`;
//! `docs/spec/multi-tenancy.md`, `MT-23`, `MT-95`, `MT-135` to `MT-137`; `TM-34`, `TM-38`, `TM-56`).
//!
//! Runs in `ServerMode::Active` only (never started in `ServerMode::Candidate`, `TM-56`).
//! Separates database transactions from outbound network I/O completely (`MT-23`):
//! - Stage 1 (`app.x_due_alert_delivery`): sequential fan-out into `app.alert_deliveries` enforcing
//!   `delivery_queue_per_tenant` with visible `queue_overflow` permanent failures.
//! - Stage 2 (`app.x_due_alert_delivery_attempts`): bounded in-memory queue (`delivery_in_flight_queue_max`)
//!   with deduplicated in-flight IDs and fair per-tenant concurrency (`2` of `8` global slots) loading
//!   read-only snapshots and dropping the DB connection before any rate check or network I/O.
//! - Stage 3: guarded `MT-136.3` outcome commit updating `app.alert_deliveries`, `app.alert_routes`, and
//!   `app.alerts.delivery_permanent_failures` with zero double-counting on expired-lease duplicates.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use ownrmm_db::credentials::{Sealed, SealedPlace, SealingKeys};
use ownrmm_db::cross_tenant::{self, Claimed};
use ownrmm_db::{
    AlertDeliverySnapshot, AlertDeliveryTransition, AlertRouteTestTarget, CommitAlertDeliveryInput,
    CommitAlertDeliveryOutcome, Hold, TenantScope,
};
use ownrmm_proto::alert::{AlertChannel, AlertEventKind, AlertSeverity, delivery_backoff_ms};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value as JsonValue};
use sha2::Sha256;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;

use crate::discord::{DiscordPrepareError, prepare_real_discord_request, prepare_test_discord_request};
use crate::entropy::Clock;
use crate::log::Value as Logged;
#[cfg(test)]
use crate::outbound::OutboundErrorKind;
use crate::outbound::{OutboundClient, OutboundError, OutboundHeader, OutboundHttpRequest, OutboundMethod};
use crate::ratelimit::Rule;
use crate::state::{AppState, Shared};

/// Default periodic sweep cadence for Stage 1 and Stage 2 delivery passes (`AL-29.2`).
pub const DEFAULT_DELIVERY_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Default `app.x_due_alert_delivery` batch limit (`AL-29.2`).
pub const DEFAULT_DELIVERY_FANOUT_BATCH_LIMIT: u32 = 100;

/// Default max Stage 1 batches per pass before yielding (`AL-29.2`).
pub const DEFAULT_DELIVERY_FANOUT_MAX_BATCHES_PER_PASS: usize = 25;

/// Default durable pending/retrying delivery queue cap per tenant (`AL-29.2`).
pub const DEFAULT_DELIVERY_QUEUE_PER_TENANT: usize = 1_000;

/// Default `app.x_due_alert_delivery_attempts` claim limit (`AL-29.2`).
pub const DEFAULT_DELIVERY_DISPATCH_BATCH_LIMIT: u32 = 64;

/// Default bounded in-memory dispatch queue size (`AL-29.2`).
pub const DEFAULT_DELIVERY_IN_FLIGHT_QUEUE_MAX: usize = 256;

/// Default maximum global concurrent outbound sends (`AL-29.2`).
pub const DEFAULT_DELIVERY_MAX_CONCURRENCY: usize = 8;

/// Default maximum concurrent outbound sends per tenant (`AL-29.2`).
pub const DEFAULT_DELIVERY_MAX_CONCURRENCY_PER_TENANT: usize = 2;

/// Default global outbound send rate (`60` sends per `60 s`, `AL-29.3`).
pub const DEFAULT_DELIVERY_GLOBAL_RATE: Rule = Rule { limit: 60, window_ms: 60_000 };

/// Default per-tenant outbound send rate (`20` sends per `60 s`, `AL-29.3`).
pub const DEFAULT_DELIVERY_TENANT_RATE: Rule = Rule { limit: 20, window_ms: 60_000 };

/// Default maximum rate-limit deferrals before transitioning to `rate_limit_exhausted` (`AL-29.3`).
pub const DEFAULT_DELIVERY_MAX_RATE_DEFERRALS: u32 = 20;

/// Default maximum total attempts per delivery (`1` initial + `4` retries, `AL-29.4`).
pub const DEFAULT_DELIVERY_MAX_ATTEMPTS: u32 = 5;

/// Default initial retry backoff (`10 s`, `AL-29.4`).
pub const DEFAULT_DELIVERY_RETRY_BASE_BACKOFF: Duration = Duration::from_secs(10);

/// Default maximum retry backoff cap (`300 s`, `AL-29.4`).
pub const DEFAULT_DELIVERY_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(300);

/// Default per-tenant synchronous test-send rate (`10` per `60 s`, `AL-29.6`).
pub const DEFAULT_OUTBOUND_TEST_SEND_RATE: Rule = Rule { limit: 10, window_ms: 60_000 };

/// Default maximum global concurrent synchronous test-sends (`4`, `AL-29.6`).
pub const DEFAULT_OUTBOUND_TEST_SEND_CONCURRENCY: usize = 4;

/// Closed error codes emitted by delivery orchestration outside [`OutboundErrorKind`] (`AL-28`, `AL-29.4`).
const CODE_INVALID_ROUTE_CONFIG: &str = "invalid_route_config";
const SUMMARY_INVALID_ROUTE_CONFIG: &str = "alert route configuration is invalid";
const CODE_ROUTE_SECRET_UNREADABLE: &str = "route_secret_unreadable";
const SUMMARY_ROUTE_SECRET_UNREADABLE: &str = "alert route secret could not be decrypted";
const CODE_UNSUPPORTED_CHANNEL: &str = "unsupported_channel";
const SUMMARY_UNSUPPORTED_CHANNEL: &str = "alert channel adapter is not enabled";
const CODE_RATE_LIMIT_EXHAUSTED: &str = "rate_limit_exhausted";
const SUMMARY_RATE_LIMIT_EXHAUSTED: &str = "outbound delivery rate limit deferral budget exhausted";
const CODE_TEST_SEND_RATE_LIMITED: &str = "rate_limited";
const SUMMARY_TEST_SEND_RATE_LIMITED: &str = "outbound test-send rate limit exceeded";
const CODE_TEST_SEND_BUSY: &str = "test_send_busy";
const SUMMARY_TEST_SEND_BUSY: &str = "outbound test-send concurrency limit reached";

/// Zeroizing buffer holding a decrypted route secret in memory (`TM-34`, `AL-30.1`, `AL-37.2`).
pub(crate) struct ZeroizingSecret(Vec<u8>);

impl ZeroizingSecret {
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        self.0.fill(0);
        self.0.clear();
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted secret {} B>", self.0.len())
    }
}

/// Fixed-window monotonic counter used inside [`DeliveryRateLimiter`] (`AL-29.3`).
#[derive(Debug, Clone, Copy)]
struct WindowState {
    started_ms: u64,
    used: u32,
}

impl WindowState {
    fn new(now_ms: u64) -> Self {
        Self { started_ms: now_ms, used: 0 }
    }

    fn retry_after(&self, rule: Rule, now_ms: u64) -> Option<Duration> {
        let elapsed_ms = now_ms.saturating_sub(self.started_ms);
        if elapsed_ms >= rule.window_ms {
            return None;
        }
        if self.used >= rule.limit {
            let remaining_ms = rule.window_ms.saturating_sub(elapsed_ms).max(1_000);
            Some(Duration::from_millis(remaining_ms))
        } else {
            None
        }
    }

    fn consume(&mut self, rule: Rule, now_ms: u64) {
        if now_ms.saturating_sub(self.started_ms) >= rule.window_ms {
            self.started_ms = now_ms;
            self.used = 1;
        } else {
            self.used = self.used.saturating_add(1);
        }
    }
}

#[derive(Debug)]
struct AtomicRateTables {
    global: Option<WindowState>,
    tenants: HashMap<Id, WindowState>,
    overflow: Option<WindowState>,
}

/// Atomic global + per-tenant outbound send rate limiter (`AL-29.3`).
///
/// Both global and per-tenant windows are evaluated and incremented under one mutex: a send is admitted
/// iff both have room, so rejection by one limiter never burns a token in the other.
#[derive(Debug)]
pub struct DeliveryRateLimiter {
    global_rule: Rule,
    tenant_rule: Rule,
    max_tenants: usize,
    tables: Mutex<AtomicRateTables>,
}

impl DeliveryRateLimiter {
    /// Creates an atomic global + per-tenant outbound send limiter.
    #[must_use]
    pub fn new(global_rule: Rule, tenant_rule: Rule, max_tenants: usize) -> Self {
        Self {
            global_rule,
            tenant_rule,
            max_tenants: max_tenants.max(1),
            tables: Mutex::new(AtomicRateTables { global: None, tenants: HashMap::new(), overflow: None }),
        }
    }

    /// Atomically checks both global and per-tenant windows. Returns `Ok(())` when both admit (consuming one
    /// token in each), or `Err(retry_after)` (`>= 1 s`) without consuming either token.
    ///
    /// # Errors
    ///
    /// Retry delay `>= 1 s` when either the global or per-tenant send rate is exhausted.
    pub fn check_and_admit(&self, tenant_id: &Id, now_ms: u64) -> Result<(), Duration> {
        let mut tables = self.tables.lock().unwrap_or_else(PoisonError::into_inner);

        let global_wait = tables.global.and_then(|w| w.retry_after(self.global_rule, now_ms));

        // Evict expired tenant entries if full before checking overflow bucket.
        if !tables.tenants.contains_key(tenant_id) && tables.tenants.len() >= self.max_tenants {
            let window_ms = self.tenant_rule.window_ms;
            tables.tenants.retain(|_, state| now_ms.saturating_sub(state.started_ms) < window_ms);
        }

        let use_overflow = !tables.tenants.contains_key(tenant_id) && tables.tenants.len() >= self.max_tenants;
        let tenant_wait = if use_overflow {
            tables.overflow.and_then(|w| w.retry_after(self.tenant_rule, now_ms))
        } else {
            tables.tenants.get(tenant_id).and_then(|w| w.retry_after(self.tenant_rule, now_ms))
        };

        if global_wait.is_some() || tenant_wait.is_some() {
            let wait = match (global_wait, tenant_wait) {
                (Some(a), Some(b)) => a.max(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => Duration::from_secs(1),
            };
            return Err(wait.max(Duration::from_secs(1)));
        }

        // Both have room — consume atomically!
        match &mut tables.global {
            Some(w) => w.consume(self.global_rule, now_ms),
            None => {
                let mut w = WindowState::new(now_ms);
                w.consume(self.global_rule, now_ms);
                tables.global = Some(w);
            }
        }
        if use_overflow {
            match &mut tables.overflow {
                Some(w) => w.consume(self.tenant_rule, now_ms),
                None => {
                    let mut w = WindowState::new(now_ms);
                    w.consume(self.tenant_rule, now_ms);
                    tables.overflow = Some(w);
                }
            }
        } else {
            tables
                .tenants
                .entry(tenant_id.clone())
                .or_insert_with(|| WindowState::new(now_ms))
                .consume(self.tenant_rule, now_ms);
        }

        Ok(())
    }
}

/// Bounded per-tenant rate limiter for synchronous test-send calls (`AL-29.6`).
#[derive(Debug)]
struct TestSendRateLimiter {
    rule: Rule,
    max_tenants: usize,
    tenants: Mutex<(HashMap<Id, WindowState>, Option<WindowState>)>,
}

impl TestSendRateLimiter {
    fn new(rule: Rule, max_tenants: usize) -> Self {
        Self { rule, max_tenants: max_tenants.max(1), tenants: Mutex::new((HashMap::new(), None)) }
    }

    fn check(&self, tenant_id: &Id, now_ms: u64) -> Result<(), Duration> {
        let mut guard = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let (map, overflow) = &mut *guard;
        if !map.contains_key(tenant_id) && map.len() >= self.max_tenants {
            let window_ms = self.rule.window_ms;
            map.retain(|_, state| now_ms.saturating_sub(state.started_ms) < window_ms);
        }
        if !map.contains_key(tenant_id) && map.len() >= self.max_tenants {
            if let Some(wait) = overflow.and_then(|w| w.retry_after(self.rule, now_ms)) {
                return Err(wait);
            }
            match overflow {
                Some(w) => w.consume(self.rule, now_ms),
                None => {
                    let mut w = WindowState::new(now_ms);
                    w.consume(self.rule, now_ms);
                    *overflow = Some(w);
                }
            }
            return Ok(());
        }
        if let Some(wait) = map.get(tenant_id).and_then(|w| w.retry_after(self.rule, now_ms)) {
            return Err(wait);
        }
        map.entry(tenant_id.clone()).or_insert_with(|| WindowState::new(now_ms)).consume(self.rule, now_ms);
        Ok(())
    }
}

/// Redacted result of a synchronous test-send (`AL-28`, `AL-29.6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestSendOutcome {
    /// Receiver accepted the test notification (`200..=299`).
    Delivered {
        /// HTTP status code returned by the receiver.
        http_status: u16,
    },
    /// Test-send failed or was refused by outbound security policy, rate limits, or receiver.
    Failed {
        /// Closed fixed error code (`AL-28`).
        error_code: &'static str,
        /// Static redacted diagnostic summary (`AL-28`).
        error_summary: &'static str,
        /// Optional HTTP status code returned by the receiver.
        http_status: Option<u16>,
    },
}

/// Admission and outcome of a synchronous test-send on `POST .../alert-routes/{route_id}/test` (`AL-34.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestSendAdmission {
    /// Global test-send concurrency slots are saturated (`503 unavailable`, zero rate tokens burned).
    Busy,
    /// Per-tenant test-send rate limit exceeded (`429 rate_limited` with `Retry-After`).
    RateLimited {
        /// Seconds until the tenant may retry (`>= 1`).
        retry_after_s: u64,
    },
    /// Test-send was admitted and completed with a redacted [`TestSendOutcome`].
    Allowed(TestSendOutcome),
}

fn retry_after_seconds(wait: Duration) -> u64 {
    let secs = wait.as_secs();
    let rounded = if wait.subsec_nanos() > 0 { secs.saturating_add(1) } else { secs };
    rounded.max(1)
}
/// Converts an [`OutboundError`] into a redacted [`TestSendOutcome`].
impl TestSendOutcome {
    #[must_use]
    pub const fn from_outbound_error(err: OutboundError) -> Self {
        Self::Failed { error_code: err.code(), error_summary: err.summary(), http_status: err.http_status }
    }
}

/// Summary of one Stage 1 + Stage 2 delivery sweep pass (useful for logs and deterministic tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeliverySweepReport {
    /// Alerts claimed in Stage 1 (`x_due_alert_delivery`).
    pub alerts_claimed: u64,
    /// Pending deliveries queued in Stage 1.
    pub deliveries_queued: u64,
    /// Queue-overflow permanent failures recorded in Stage 1.
    pub queue_overflows: u64,
    /// Delivery attempts claimed in Stage 2 (`x_due_alert_delivery_attempts`).
    pub attempts_claimed: u64,
    /// Deliveries completed cleanly (`delivered`).
    pub delivered: u64,
    /// Deliveries scheduled for retry after transient failure.
    pub retried: u64,
    /// Deliveries deferred due to send rate limit.
    pub rate_deferred: u64,
    /// Deliveries that transitioned to `permanent_failure` in Stage 3.
    pub permanent_failures: u64,
    /// Deliveries cancelled (disabled route).
    pub cancelled: u64,
}

#[derive(Debug, Default)]
struct DispatchBookkeeping {
    queued: VecDeque<Claimed>,
    queued_ids: HashSet<Id>,
    in_flight_ids: HashSet<Id>,
    tenant_active: HashMap<Id, usize>,
}

/// Process-wide coordinator for constrained outbound alert delivery and synchronous test-sends (`AL-22`, `AL-29`).
pub struct AlertDeliveryCoordinator {
    fanout_notify: Notify,
    dispatch_notify: Notify,
    outbound: Mutex<Arc<OutboundClient>>,
    rate_limiter: DeliveryRateLimiter,
    test_send_rate: TestSendRateLimiter,
    test_send_slots: Arc<Semaphore>,
    bookkeeping: Mutex<DispatchBookkeeping>,
    sweeps_completed: AtomicU64,
    #[cfg(test)]
    pause_worker: watch::Sender<bool>,
}

impl fmt::Debug for AlertDeliveryCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertDeliveryCoordinator")
            .field("sweeps_completed", &self.sweeps_completed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl AlertDeliveryCoordinator {
    /// Creates a new delivery coordinator sharing one [`OutboundClient`].
    #[must_use]
    pub fn new(
        outbound: Arc<OutboundClient>,
        global_rate: Rule,
        tenant_rate: Rule,
        limiter_keys: usize,
        test_send_rate: Rule,
        test_send_concurrency: usize,
    ) -> Arc<Self> {
        #[cfg(test)]
        let (pause_worker, _) = watch::channel(false);
        Arc::new(Self {
            fanout_notify: Notify::new(),
            dispatch_notify: Notify::new(),
            outbound: Mutex::new(outbound),
            rate_limiter: DeliveryRateLimiter::new(global_rate, tenant_rate, limiter_keys),
            test_send_rate: TestSendRateLimiter::new(test_send_rate, limiter_keys),
            test_send_slots: Arc::new(Semaphore::new(test_send_concurrency.max(1))),
            bookkeeping: Mutex::new(DispatchBookkeeping::default()),
            sweeps_completed: AtomicU64::new(0),
            #[cfg(test)]
            pause_worker,
        })
    }

    /// Returns the shared constrained [`OutboundClient`] used by both real delivery and test-send (`AL-22`).
    #[must_use]
    pub fn outbound(&self) -> Arc<OutboundClient> {
        Arc::clone(&self.outbound.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Wakes Stage 1 fan-out (`x_due_alert_delivery`) non-blockingly (`AL-29.2`).
    pub fn request_fanout(&self) {
        self.fanout_notify.notify_one();
    }

    /// Wakes Stage 2 dispatch (`x_due_alert_delivery_attempts`) non-blockingly (`AL-29.2`).
    pub fn request_dispatch(&self) {
        self.dispatch_notify.notify_one();
    }

    /// Number of completed background sweep iterations.
    #[must_use]
    pub fn sweeps_completed(&self) -> u64 {
        self.sweeps_completed.load(Ordering::Acquire)
    }

    /// Test-only helper to hold the background worker paused while staging fixtures.
    #[cfg(test)]
    pub(crate) fn set_paused(&self, paused: bool) {
        let _ = self.pause_worker.send_replace(paused);
    }

    /// Test-only helper to swap the shared [`OutboundClient`] (with stub resolver / test CA / spy dialer)
    /// so both real-delivery and test-send integration tests run through the exact same coordinator.
    #[cfg(test)]
    pub(crate) fn set_outbound(&self, client: Arc<OutboundClient>) {
        *self.outbound.lock().unwrap_or_else(PoisonError::into_inner) = client;
    }

    /// Synchronous test-send for an HTTPS JSON webhook destination (`AL-22`, `AL-29.6`, `AL-30`).
    ///
    /// Executes through the **exact same** [`OutboundClient`] as real delivery, enforces per-tenant
    /// test-send rate limits and global concurrency, writes zero retry rows, and returns strictly redacted
    /// diagnostics.
    pub async fn test_send_webhook(
        &self,
        tenant_id: &Id,
        url: &str,
        signing_secret: Option<&[u8]>,
        clock: &Clock,
        now_ms: u64,
    ) -> TestSendOutcome {
        let body = build_test_webhook_body(tenant_id, now_ms);
        let mut headers = vec![OutboundHeader::plain("Content-Type", "application/json")];
        if let Some(secret) = signing_secret
            && !secret.is_empty()
        {
            headers.push(OutboundHeader::secret("X-OwnRMM-Signature-256", sign_webhook_payload(secret, &body)));
        }
        let req = OutboundHttpRequest {
            method: OutboundMethod::Post,
            url: url.to_owned(),
            headers,
            body,
            max_response_body_bytes: None,
        };
        self.test_send_http(tenant_id, &req, clock).await
    }

    /// Synchronous test-send for a persisted [`AlertRouteTestTarget`] (`AL-22`, `AL-34.2`).
    ///
    /// Checks global concurrency (`outbound_test_send_concurrency`) BEFORE consuming a per-tenant rate token
    /// (`outbound_test_send_rate`) so `503` never burns rate budget, and applies both checks uniformly to
    /// unsupported channels so `audit_events` cannot be flooded.
    pub async fn test_send_route(
        &self,
        tenant_id: &Id,
        target: &AlertRouteTestTarget,
        sealing_keys: &SealingKeys,
        clock: &Clock,
        now_ms: u64,
    ) -> TestSendAdmission {
        let Ok(_permit) = self.test_send_slots.try_acquire() else {
            return TestSendAdmission::Busy;
        };
        if let Err(wait) = self.test_send_rate.check(tenant_id, clock.monotonic_ms()) {
            return TestSendAdmission::RateLimited { retry_after_s: retry_after_seconds(wait) };
        }
        let outcome = match target.channel {
            AlertChannel::Webhook => {
                let Ok(url) = parse_webhook_url_from_config(&target.config_json) else {
                    return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                        error_code: CODE_INVALID_ROUTE_CONFIG,
                        error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                        http_status: None,
                    });
                };
                let signing_secret = match &target.secret_sealed {
                    Some(sealed) => match open_webhook_signing_secret(sealing_keys, &target.id, sealed) {
                        Ok(secret) => Some(secret),
                        Err(()) => {
                            return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                                error_code: CODE_ROUTE_SECRET_UNREADABLE,
                                error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                                http_status: None,
                            });
                        }
                    },
                    None => None,
                };
                let body = build_test_webhook_body(tenant_id, now_ms);
                let mut headers = vec![OutboundHeader::plain("Content-Type", "application/json")];
                if let Some(secret) = signing_secret {
                    headers.push(OutboundHeader::secret(
                        "X-OwnRMM-Signature-256",
                        sign_webhook_payload(secret.as_bytes(), &body),
                    ));
                }
                let req = OutboundHttpRequest {
                    method: OutboundMethod::Post,
                    url,
                    headers,
                    body,
                    max_response_body_bytes: None,
                };
                match self.outbound().send_http(&req).await {
                    Ok(resp) => TestSendOutcome::Delivered { http_status: resp.status },
                    Err(err) => TestSendOutcome::from_outbound_error(err),
                }
            }
            AlertChannel::Discord => {
                let req = match prepare_test_discord_request(tenant_id, target, sealing_keys, now_ms) {
                    Ok(req) => req,
                    Err(DiscordPrepareError::InvalidConfig) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            http_status: None,
                        });
                    }
                    Err(DiscordPrepareError::SecretUnreadable) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            http_status: None,
                        });
                    }
                    Err(DiscordPrepareError::Outbound(err)) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::from_outbound_error(err));
                    }
                };
                match self.outbound().send_http(&req).await {
                    Ok(resp) => TestSendOutcome::Delivered { http_status: resp.status },
                    Err(err) => TestSendOutcome::from_outbound_error(err),
                }
            }
            AlertChannel::Smtp | AlertChannel::Slack | AlertChannel::Ntfy | AlertChannel::Pushover => {
                TestSendOutcome::Failed {
                    error_code: CODE_UNSUPPORTED_CHANNEL,
                    error_summary: SUMMARY_UNSUPPORTED_CHANNEL,
                    http_status: None,
                }
            }
        };
        TestSendAdmission::Allowed(outcome)
    }

    /// Synchronous test-send for any explicit [`OutboundHttpRequest`] (`AL-22`, `AL-29.6`).
    pub async fn test_send_http(&self, tenant_id: &Id, req: &OutboundHttpRequest, clock: &Clock) -> TestSendOutcome {
        let Ok(_permit) = self.test_send_slots.try_acquire() else {
            return TestSendOutcome::Failed {
                error_code: CODE_TEST_SEND_BUSY,
                error_summary: SUMMARY_TEST_SEND_BUSY,
                http_status: None,
            };
        };
        let now_ms = clock.monotonic_ms();
        if self.test_send_rate.check(tenant_id, now_ms).is_err() {
            return TestSendOutcome::Failed {
                error_code: CODE_TEST_SEND_RATE_LIMITED,
                error_summary: SUMMARY_TEST_SEND_RATE_LIMITED,
                http_status: None,
            };
        }
        let client = self.outbound();
        match client.send_http(req).await {
            Ok(resp) => TestSendOutcome::Delivered { http_status: resp.status },
            Err(err) => TestSendOutcome::from_outbound_error(err),
        }
    }
}

/// Parses `alert_routes.config` for `channel = 'webhook'` using `ownrmm_proto::json` (`AL-30.1`).
fn parse_webhook_url_from_config(config_json: &str) -> Result<String, ()> {
    let parsed = json::parse(config_json.as_bytes(), 16 * 1024).map_err(|_| ())?;
    let JsonValue::Object(map) = parsed else {
        return Err(());
    };
    let Some(JsonValue::Str(url)) = map.get("url") else {
        return Err(());
    };
    if url.is_empty() {
        return Err(());
    }
    Ok(url.clone())
}

/// Decrypts `alert_routes.secret_sealed` (`SealedPlace::AlertRouteSecret`) and extracts `"signing_secret"`
/// into a [`ZeroizingSecret`] (`AL-30.1`, `AL-31.1`, `TM-34`).
///
/// Fails closed (`Err(())` -> `route_secret_unreadable`) whenever `secret_sealed IS NOT NULL` and the
/// decrypted JSON is missing `"signing_secret"`, sets it to `null`, or holds an empty/non-string value —
/// never silently downgrading a signed webhook to unsigned.
fn open_webhook_signing_secret(
    sealing_keys: &SealingKeys,
    route_id: &Id,
    sealed: &Sealed,
) -> Result<ZeroizingSecret, ()> {
    let mut plaintext = sealing_keys.open(SealedPlace::AlertRouteSecret, route_id, sealed).map_err(|_| ())?;
    let parsed = json::parse(&plaintext, 8 * 1024);
    plaintext.fill(0);
    let mut parsed = parsed.map_err(|_| ())?;
    let JsonValue::Object(ref mut map) = parsed else {
        return Err(());
    };
    match map.remove("signing_secret") {
        Some(JsonValue::Str(secret)) if !secret.is_empty() => Ok(ZeroizingSecret::from_bytes(secret.into_bytes())),
        _ => Err(()),
    }
}

/// Computes `sha256=<64 lowercase hex>` HMAC-SHA256 signature over exact UTF-8 webhook body bytes (`AL-30.2`).
#[must_use]
pub fn sign_webhook_payload(secret: &[u8], body: &[u8]) -> String {
    type HmacSha256 = Hmac<Sha256>;
    #[expect(clippy::expect_used, reason = "HMAC-SHA256 accepts keys of any length")]
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256=");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn parse_stored_detail_object(raw: &str) -> BTreeMap<String, JsonValue> {
    match json::parse(raw.as_bytes(), 64 * 1024) {
        Ok(JsonValue::Object(map)) => map,
        _ => BTreeMap::new(),
    }
}

/// Effective severity and detail map selected from [`AlertDeliverySnapshot`] under `AL-30.2` / `AL-17.2`.
pub(crate) struct ResolvedSnapshotView {
    pub(crate) severity: AlertSeverity,
    pub(crate) detail: BTreeMap<String, JsonValue>,
}

/// Resolves snapshot-vs-coalescing `severity` and `detail` once for all channel adapters (`AL-30.2`, `AL-17.2`).
pub(crate) fn resolve_snapshot_view(snap: &AlertDeliverySnapshot) -> ResolvedSnapshotView {
    let use_live_site_coalesced = snap.alert_kind == "device_offline"
        && matches!(snap.event_kind, AlertEventKind::Opened | AlertEventKind::Reopened);
    let severity = if use_live_site_coalesced { snap.alert_severity } else { snap.event_severity };
    let detail = if use_live_site_coalesced {
        parse_stored_detail_object(&snap.alert_detail_json)
    } else {
        let ev = parse_stored_detail_object(&snap.event_detail_json);
        if ev.is_empty() { parse_stored_detail_object(&snap.alert_detail_json) } else { ev }
    };
    ResolvedSnapshotView { severity, detail }
}

/// Builds the deterministic versioned `v: 1` webhook JSON payload for a real alert event (`AL-30.2`).
///
/// Obeys `AL-4.3` (retried events preserve their immutable `event_id`, `event_seq`, `event_kind`, `state`,
/// `flapping`, and `occurred_ms`) and `AL-17.2` (coalesced `device_offline` `opened`/`reopened` sends live
/// `title`, `severity`, and `detail` from `app.alerts`).
#[must_use]
pub fn build_real_webhook_body(snap: &AlertDeliverySnapshot) -> Vec<u8> {
    let view = resolve_snapshot_view(snap);

    let mut obj = BTreeMap::new();
    obj.insert("detail".to_owned(), JsonValue::Object(view.detail));
    obj.insert("event_id".to_owned(), JsonValue::Str(snap.alert_event_id.as_str().to_owned()));
    obj.insert("event_kind".to_owned(), JsonValue::Str(snap.event_kind.as_str().to_owned()));
    obj.insert("event_seq".to_owned(), JsonValue::Int(i64::try_from(snap.event_seq).unwrap_or(i64::MAX)));
    obj.insert("flapping".to_owned(), JsonValue::Bool(snap.event_flapping));
    obj.insert("incident_id".to_owned(), JsonValue::Str(snap.alert_id.as_str().to_owned()));
    obj.insert("kind".to_owned(), JsonValue::Str(snap.alert_kind.clone()));
    obj.insert("occurred_ms".to_owned(), JsonValue::Int(i64::try_from(snap.event_occurred_ms).unwrap_or(i64::MAX)));
    obj.insert("severity".to_owned(), JsonValue::Str(view.severity.as_str().to_owned()));
    obj.insert("state".to_owned(), JsonValue::Str(snap.event_state_after.as_str().to_owned()));
    obj.insert("tenant_id".to_owned(), JsonValue::Str(snap.tenant_id.as_str().to_owned()));
    obj.insert("test".to_owned(), JsonValue::Bool(false));
    obj.insert("title".to_owned(), JsonValue::Str(snap.alert_title.clone()));
    obj.insert("v".to_owned(), JsonValue::Int(1));

    json::to_canonical(&JsonValue::Object(obj))
}

/// Builds the deterministic versioned `v: 1` webhook JSON payload for synchronous test-send (`AL-30.2`).
#[must_use]
pub fn build_test_webhook_body(tenant_id: &Id, now_ms: u64) -> Vec<u8> {
    let zero_id = Id::from_bytes([0u8; 16]);
    let mut obj = BTreeMap::new();
    obj.insert("detail".to_owned(), JsonValue::Object(BTreeMap::new()));
    obj.insert("event_id".to_owned(), JsonValue::Str(zero_id.as_str().to_owned()));
    obj.insert("event_kind".to_owned(), JsonValue::Str("test".to_owned()));
    obj.insert("event_seq".to_owned(), JsonValue::Int(0));
    obj.insert("flapping".to_owned(), JsonValue::Bool(false));
    obj.insert("incident_id".to_owned(), JsonValue::Str(zero_id.as_str().to_owned()));
    obj.insert("kind".to_owned(), JsonValue::Str("test".to_owned()));
    obj.insert("occurred_ms".to_owned(), JsonValue::Int(i64::try_from(now_ms).unwrap_or(i64::MAX)));
    obj.insert("severity".to_owned(), JsonValue::Str(AlertSeverity::Info.as_str().to_owned()));
    obj.insert("state".to_owned(), JsonValue::Str("open".to_owned()));
    obj.insert("tenant_id".to_owned(), JsonValue::Str(tenant_id.as_str().to_owned()));
    obj.insert("test".to_owned(), JsonValue::Bool(true));
    obj.insert("title".to_owned(), JsonValue::Str("OwnRMM test notification".to_owned()));
    obj.insert("v".to_owned(), JsonValue::Int(1));

    json::to_canonical(&JsonValue::Object(obj))
}

struct PermanentFailureLog<'a> {
    tenant_id: &'a Id,
    alert_id: &'a Id,
    route_id: &'a Id,
    delivery_id: &'a Id,
    error_code: &'a str,
    attempts: u32,
    http_status: Option<u16>,
}

fn log_permanent_failure(state: &Shared, entry: PermanentFailureLog<'_>) {
    // AL-28 / AL-29.5: strictly non-secret fixed fields & UUIDs only — zero URLs, hosts, IPs, secrets, or endpoint text.
    match entry.http_status {
        Some(status) => state.log.warn(
            "alert_delivery_permanent_failure",
            &[
                ("tenant_id", Logged::Text(entry.tenant_id.as_str())),
                ("alert_id", Logged::Text(entry.alert_id.as_str())),
                ("route_id", Logged::Text(entry.route_id.as_str())),
                ("delivery_id", Logged::Text(entry.delivery_id.as_str())),
                ("error_code", Logged::Text(entry.error_code)),
                ("attempts", Logged::Number(u64::from(entry.attempts))),
                ("http_status", Logged::Number(u64::from(status))),
            ],
        ),
        None => state.log.warn(
            "alert_delivery_permanent_failure",
            &[
                ("tenant_id", Logged::Text(entry.tenant_id.as_str())),
                ("alert_id", Logged::Text(entry.alert_id.as_str())),
                ("route_id", Logged::Text(entry.route_id.as_str())),
                ("delivery_id", Logged::Text(entry.delivery_id.as_str())),
                ("error_code", Logged::Text(entry.error_code)),
                ("attempts", Logged::Number(u64::from(entry.attempts))),
            ],
        ),
    }
}

/// Runs Stage 1 fan-out (`app.x_due_alert_delivery`) sequentially up to `delivery_fanout_max_batches_per_pass`
/// (`AL-29.2`, `MT-136.3`).
pub(crate) async fn run_fanout_pass(state: &Shared, stop: &watch::Receiver<bool>) -> (u64, u64, u64) {
    let mut alerts_claimed: u64 = 0;
    let mut deliveries_queued: u64 = 0;
    let mut queue_overflows: u64 = 0;
    let batch_limit = state.bounds.delivery_fanout_batch_limit.clamp(1, 500);
    let max_batches = state.bounds.delivery_fanout_max_batches_per_pass.max(1);

    for _ in 0..max_batches {
        if *stop.borrow() {
            break;
        }
        let claimed = match cross_tenant::due_alert_delivery(&state.db, batch_limit).await {
            Ok(rows) => rows,
            Err(err) => {
                state.log.warn("alert_delivery_fanout_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                break;
            }
        };
        if claimed.is_empty() {
            break;
        }
        let batch_len = claimed.len();
        alerts_claimed = alerts_claimed.saturating_add(u64::try_from(batch_len).unwrap_or(u64::MAX));
        let mut any_more_events = false;

        for item in &claimed {
            if *stop.borrow() {
                break;
            }
            let Ok(scope) = TenantScope::for_claimed(item) else {
                continue;
            };
            let Ok(mut tx) = scope.begin(&state.db).await else {
                state.log.warn("alert_delivery_fanout_failed", &[("stage", Logged::Text("begin"))]);
                continue;
            };
            match tx.lock_tenant(Hold::Shared).await {
                Ok(Some(false)) => {}
                Ok(Some(true) | None) => {
                    let _ = tx.rollback().await;
                    continue;
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    state
                        .log
                        .warn("alert_delivery_fanout_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                    continue;
                }
            }
            let now_ms = state.wall.now_ms();
            let res = tx
                .fanout_alert_deliveries(
                    &item.id,
                    now_ms,
                    state.bounds.delivery_max_attempts,
                    state.bounds.delivery_queue_per_tenant,
                )
                .await;
            match res {
                Ok(out) => {
                    if let Err(err) = tx.commit().await {
                        state.log.warn(
                            "alert_delivery_fanout_failed",
                            &[("kind", Logged::Text(&format!("{:?}", err.kind())))],
                        );
                        continue;
                    }
                    deliveries_queued = deliveries_queued.saturating_add(u64::from(out.queued));
                    queue_overflows =
                        queue_overflows.saturating_add(u64::try_from(out.overflow_failures.len()).unwrap_or(u64::MAX));
                    any_more_events |= out.has_more_events;
                    for (alert_id, route_id, delivery_id) in &out.overflow_failures {
                        log_permanent_failure(
                            state,
                            PermanentFailureLog {
                                tenant_id: &item.tenant,
                                alert_id,
                                route_id,
                                delivery_id,
                                error_code: ownrmm_db::QUEUE_OVERFLOW_ERROR_CODE,
                                attempts: 0,
                                http_status: None,
                            },
                        );
                    }
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    state
                        .log
                        .warn("alert_delivery_fanout_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                }
            }
        }

        if deliveries_queued > 0 {
            state.delivery.request_dispatch();
        }
        if !any_more_events && batch_len < usize::try_from(batch_limit).unwrap_or(usize::MAX) {
            break;
        }
    }

    (alerts_claimed, deliveries_queued, queue_overflows)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerOutcome {
    Delivered,
    Retried,
    RateDeferred,
    PermanentFailure,
    Cancelled,
    Skipped,
}

async fn process_one_delivery(state: AppState, claimed: Claimed, mut stop: watch::Receiver<bool>) -> WorkerOutcome {
    // Stage 2: short read-only snapshot transaction — release DB connection BEFORE any rate check or network I/O!
    let snapshot = {
        let Ok(scope) = TenantScope::for_claimed(&claimed) else {
            return WorkerOutcome::Skipped;
        };
        let Ok(mut tx) = scope.begin_read(&state.0.db).await else {
            state.0.log.warn("alert_delivery_load_failed", &[("stage", Logged::Text("begin_read"))]);
            return WorkerOutcome::Skipped;
        };
        let loaded = tx.load_alert_delivery_snapshot(&claimed.id).await;
        let _ = tx.commit().await;
        match loaded {
            Ok(Some(snap)) => snap,
            Ok(None) => return WorkerOutcome::Skipped,
            Err(err) => {
                state.0.log.warn("alert_delivery_load_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return WorkerOutcome::Skipped;
            }
        }
    };

    // Route disabled while queued -> cancel cleanly without touching route health (`AL-29.2`).
    if !snapshot.route_enabled {
        return commit_transition(&state.0, &snapshot, AlertDeliveryTransition::Cancelled).await;
    }

    // Channel dispatch preparation (`AL-30`).
    let request = match snapshot.route_channel {
        AlertChannel::Webhook => {
            let Ok(url) = parse_webhook_url_from_config(&snapshot.route_config_json) else {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: None,
                        error_code: CODE_INVALID_ROUTE_CONFIG,
                        error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            };
            let signing_secret = match &snapshot.route_secret_sealed {
                Some(sealed) => {
                    match open_webhook_signing_secret(&state.0.sealing_keys, &snapshot.alert_route_id, sealed) {
                        Ok(secret) => Some(secret),
                        Err(()) => {
                            return commit_transition(
                                &state.0,
                                &snapshot,
                                AlertDeliveryTransition::PermanentFailure {
                                    http_status: None,
                                    error_code: CODE_ROUTE_SECRET_UNREADABLE,
                                    error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                                    consume_attempt: true,
                                    increment_rate_deferral: false,
                                },
                            )
                            .await;
                        }
                    }
                }
                None => None,
            };
            let body = build_real_webhook_body(&snapshot);
            let mut headers = vec![OutboundHeader::plain("Content-Type", "application/json")];
            if let Some(secret) = signing_secret {
                headers.push(OutboundHeader::secret(
                    "X-OwnRMM-Signature-256",
                    sign_webhook_payload(secret.as_bytes(), &body),
                ));
            }
            OutboundHttpRequest { method: OutboundMethod::Post, url, headers, body, max_response_body_bytes: None }
        }
        AlertChannel::Discord => match prepare_real_discord_request(&snapshot, &state.0.sealing_keys) {
            Ok(req) => req,
            Err(DiscordPrepareError::InvalidConfig) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: None,
                        error_code: CODE_INVALID_ROUTE_CONFIG,
                        error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
            Err(DiscordPrepareError::SecretUnreadable) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: None,
                        error_code: CODE_ROUTE_SECRET_UNREADABLE,
                        error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
            Err(DiscordPrepareError::Outbound(err)) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: err.http_status,
                        error_code: err.code(),
                        error_summary: err.summary(),
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
        },
        AlertChannel::Smtp | AlertChannel::Slack | AlertChannel::Ntfy | AlertChannel::Pushover => {
            return commit_transition(
                &state.0,
                &snapshot,
                AlertDeliveryTransition::PermanentFailure {
                    http_status: None,
                    error_code: CODE_UNSUPPORTED_CHANNEL,
                    error_summary: SUMMARY_UNSUPPORTED_CHANNEL,
                    consume_attempt: true,
                    increment_rate_deferral: false,
                },
            )
            .await;
        }
    };

    // Atomic global + per-tenant rate check BEFORE network I/O (`AL-29.3`).
    if let Err(retry_after) =
        state.0.delivery.rate_limiter.check_and_admit(&snapshot.tenant_id, state.0.clock.monotonic_ms())
    {
        let next_deferrals = snapshot.rate_limit_deferrals.saturating_add(1);
        let transition = if next_deferrals >= state.0.bounds.delivery_max_rate_deferrals.max(1) {
            AlertDeliveryTransition::PermanentFailure {
                http_status: None,
                error_code: CODE_RATE_LIMIT_EXHAUSTED,
                error_summary: SUMMARY_RATE_LIMIT_EXHAUSTED,
                consume_attempt: false,
                increment_rate_deferral: true,
            }
        } else {
            let delay_ms = u64::try_from(retry_after.as_millis()).unwrap_or(60_000).max(1_000);
            AlertDeliveryTransition::RateLimitedDeferral { delay_ms }
        };
        return commit_transition(&state.0, &snapshot, transition).await;
    }

    // Execute constrained outbound HTTP/TLS request with ZERO DB connections held (`MT-23`),
    // cancelled promptly on shutdown (`AL-29.1`).
    let client = state.0.delivery.outbound();
    let send_result = tokio::select! {
        biased;
        _ = stop.changed() => {
            if *stop.borrow() {
                return WorkerOutcome::Skipped;
            }
            client.send_http(&request).await
        }
        res = client.send_http(&request) => res,
    };

    let transition = match send_result {
        Ok(resp) => AlertDeliveryTransition::Delivered { http_status: Some(resp.status) },
        Err(err) => classify_delivery_failure(&state.0, &snapshot, err),
    };

    commit_transition(&state.0, &snapshot, transition).await
}

fn classify_delivery_failure(
    state: &Shared,
    snapshot: &AlertDeliverySnapshot,
    err: OutboundError,
) -> AlertDeliveryTransition {
    let next_attempt = snapshot.attempt_count.saturating_add(1);
    if err.is_retryable() && next_attempt < snapshot.max_attempts {
        let base_ms = u64::try_from(state.bounds.delivery_retry_base_backoff.as_millis()).unwrap_or(10_000).max(1);
        let max_ms = u64::try_from(state.bounds.delivery_retry_max_backoff.as_millis()).unwrap_or(300_000).max(base_ms);
        let delay_ms = delivery_backoff_ms(&snapshot.delivery_id, next_attempt, base_ms, max_ms, err.retry_after_ms);
        AlertDeliveryTransition::RetryAfterFailure {
            http_status: err.http_status,
            error_code: err.code(),
            error_summary: err.summary(),
            delay_ms,
        }
    } else {
        AlertDeliveryTransition::PermanentFailure {
            http_status: err.http_status,
            error_code: err.code(),
            error_summary: err.summary(),
            consume_attempt: true,
            increment_rate_deferral: false,
        }
    }
}

async fn commit_transition(
    state: &Shared,
    snapshot: &AlertDeliverySnapshot,
    transition: AlertDeliveryTransition,
) -> WorkerOutcome {
    let claimed = Claimed { tenant: snapshot.tenant_id.clone(), id: snapshot.delivery_id.clone() };
    let Ok(scope) = TenantScope::for_claimed(&claimed) else {
        return WorkerOutcome::Skipped;
    };
    let Ok(mut tx) = scope.begin(&state.db).await else {
        state.log.warn("alert_delivery_commit_failed", &[("stage", Logged::Text("begin"))]);
        return WorkerOutcome::Skipped;
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true) | None) => {
            let _ = tx.rollback().await;
            return WorkerOutcome::Skipped;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.warn("alert_delivery_commit_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return WorkerOutcome::Skipped;
        }
    }

    let now_ms = state.wall.now_ms();
    let perm_log_meta = match &transition {
        AlertDeliveryTransition::PermanentFailure { http_status, error_code, .. } => Some((*error_code, *http_status)),
        _ => None,
    };
    let expected_outcome = match &transition {
        AlertDeliveryTransition::Delivered { .. } => WorkerOutcome::Delivered,
        AlertDeliveryTransition::RetryAfterFailure { .. } => WorkerOutcome::Retried,
        AlertDeliveryTransition::RateLimitedDeferral { .. } => WorkerOutcome::RateDeferred,
        AlertDeliveryTransition::PermanentFailure { .. } => WorkerOutcome::PermanentFailure,
        AlertDeliveryTransition::Cancelled => WorkerOutcome::Cancelled,
    };

    let input = CommitAlertDeliveryInput {
        delivery_id: snapshot.delivery_id.clone(),
        alert_id: snapshot.alert_id.clone(),
        alert_route_id: snapshot.alert_route_id.clone(),
        expected_attempt_count: snapshot.attempt_count,
        expected_rate_limit_deferrals: snapshot.rate_limit_deferrals,
        now_ms,
        transition,
    };

    match tx.commit_alert_delivery_outcome(&input).await {
        Ok(CommitAlertDeliveryOutcome::Applied { attempt_count }) => {
            if let Err(err) = tx.commit().await {
                state.log.warn("alert_delivery_commit_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return WorkerOutcome::Skipped;
            }
            if let Some((error_code, http_status)) = perm_log_meta {
                log_permanent_failure(
                    state,
                    PermanentFailureLog {
                        tenant_id: &snapshot.tenant_id,
                        alert_id: &snapshot.alert_id,
                        route_id: &snapshot.alert_route_id,
                        delivery_id: &snapshot.delivery_id,
                        error_code,
                        attempts: attempt_count,
                        http_status,
                    },
                );
            }
            expected_outcome
        }
        Ok(CommitAlertDeliveryOutcome::StaleOrInactive) => {
            let _ = tx.rollback().await;
            WorkerOutcome::Skipped
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.warn("alert_delivery_commit_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            WorkerOutcome::Skipped
        }
    }
}

/// Runs one complete Stage 1 + Stage 2 + Stage 3 delivery sweep pass (`AL-29`).
///
/// Claims at most `min(delivery_dispatch_batch_limit, free_queue_slots)` due delivery attempts, dispatches
/// them concurrently with fair per-tenant concurrency (`delivery_max_concurrency_per_tenant` out of
/// `delivery_max_concurrency` global slots), and waits for the batch's in-flight sends to finish.
pub(crate) async fn run_delivery_sweep_once(state: &AppState, stop: &watch::Receiver<bool>) -> DeliverySweepReport {
    let mut report = DeliverySweepReport::default();
    if *stop.borrow() {
        return report;
    }

    let (alerts_claimed, deliveries_queued, queue_overflows) = run_fanout_pass(&state.0, stop).await;
    report.alerts_claimed = alerts_claimed;
    report.deliveries_queued = deliveries_queued;
    report.queue_overflows = queue_overflows;

    if *stop.borrow() {
        return report;
    }

    let queue_cap = state.0.bounds.delivery_in_flight_queue_max.max(1);
    let max_global = state.0.bounds.delivery_max_concurrency.max(1);
    let max_per_tenant = state.0.bounds.delivery_max_concurrency_per_tenant.clamp(1, max_global);
    let claim_cap = state.0.bounds.delivery_dispatch_batch_limit.clamp(1, 500);

    // Claim only as many due attempts as fit in the bounded in-memory dispatch queue (`AL-29.2`).
    let free_slots = {
        let bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
        queue_cap.saturating_sub(bk.queued.len().saturating_add(bk.in_flight_ids.len()))
    };
    if free_slots > 0 {
        let want = u32::try_from(free_slots.min(usize::try_from(claim_cap).unwrap_or(usize::MAX))).unwrap_or(claim_cap);
        match cross_tenant::due_alert_delivery_attempts(&state.0.db, want).await {
            Ok(claimed) => {
                report.attempts_claimed = u64::try_from(claimed.len()).unwrap_or(u64::MAX);
                let mut bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
                for item in claimed {
                    if bk.in_flight_ids.contains(&item.id) || bk.queued_ids.contains(&item.id) {
                        continue;
                    }
                    bk.queued_ids.insert(item.id.clone());
                    bk.queued.push_back(item);
                }
            }
            Err(err) => {
                state
                    .0
                    .log
                    .warn("alert_delivery_claim_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            }
        }
    }

    // Drain queued deliveries with fair per-tenant concurrency (non-blocking scan over queued items so one
    // slow tenant can hold at most `max_per_tenant` of `max_global` slots, `AL-29.2`).
    let mut workers: JoinSet<(Claimed, WorkerOutcome)> = JoinSet::new();

    loop {
        while workers.len() < max_global && !*stop.borrow() {
            let next_item = {
                let mut bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
                let mut chosen_idx = None;
                for (idx, item) in bk.queued.iter().enumerate() {
                    let active = bk.tenant_active.get(&item.tenant).copied().unwrap_or(0);
                    if active < max_per_tenant {
                        chosen_idx = Some(idx);
                        break;
                    }
                }
                if let Some(idx) = chosen_idx {
                    if let Some(item) = bk.queued.remove(idx) {
                        bk.queued_ids.remove(&item.id);
                        bk.in_flight_ids.insert(item.id.clone());
                        *bk.tenant_active.entry(item.tenant.clone()).or_insert(0) += 1;
                        Some(item)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            let Some(item) = next_item else {
                break;
            };
            let st = state.clone();
            let stop_rx = stop.clone();
            workers.spawn(async move {
                let out = process_one_delivery(st, item.clone(), stop_rx).await;
                (item, out)
            });
        }

        let Some(joined) = workers.join_next().await else {
            break;
        };
        if let Ok((item, outcome)) = joined {
            let mut bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
            bk.in_flight_ids.remove(&item.id);
            if let Some(count) = bk.tenant_active.get_mut(&item.tenant) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    bk.tenant_active.remove(&item.tenant);
                }
            }
            match outcome {
                WorkerOutcome::Delivered => report.delivered = report.delivered.saturating_add(1),
                WorkerOutcome::Retried => report.retried = report.retried.saturating_add(1),
                WorkerOutcome::RateDeferred => report.rate_deferred = report.rate_deferred.saturating_add(1),
                WorkerOutcome::PermanentFailure => {
                    report.permanent_failures = report.permanent_failures.saturating_add(1)
                }
                WorkerOutcome::Cancelled => report.cancelled = report.cancelled.saturating_add(1),
                WorkerOutcome::Skipped => {}
            }
        }
    }

    // On shutdown, drop any unstarted queued items so their leases can recover cleanly on next start.
    if *stop.borrow() {
        let mut bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
        bk.queued.clear();
        bk.queued_ids.clear();
    }

    state.0.delivery.sweeps_completed.fetch_add(1, Ordering::Release);
    report
}

/// Active-mode periodic background delivery loop (`AL-29.1`, `TM-56`).
pub(crate) async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let interval = state.0.bounds.delivery_sweep_interval;
    #[cfg(test)]
    let mut pause_rx = state.0.delivery.pause_worker.subscribe();

    loop {
        if *stop.borrow() {
            return;
        }
        #[cfg(test)]
        while *pause_rx.borrow() {
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                }
                res = pause_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
            }
        }
        if *stop.borrow() {
            return;
        }

        // Wait for the periodic cadence or an explicit wakeup before hitting the DB pool
        // (preserves `docs/security.md` §6 "The pool opens no connection when the server starts"
        // and keeps shutdown fast when PostgreSQL is unavailable).
        let sleep = tokio::time::sleep(interval);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            () = state.0.delivery.fanout_notify.notified() => {}
            () = state.0.delivery.dispatch_notify.notified() => {}
            () = &mut sleep => {}
        }

        if *stop.borrow() {
            return;
        }
        #[cfg(test)]
        if *pause_rx.borrow() {
            continue;
        }

        let stop_for_pass = stop.clone();
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            _report = run_delivery_sweep_once(&state, &stop_for_pass) => {}
        }
    }
}

/// Helper re-exported for tests validating error-code vocabulary coverage (`AL-28`).
#[cfg(test)]
pub(crate) fn is_valid_error_code_syntax(code: &str) -> bool {
    let bytes = code.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Helper for tests asserting every [`OutboundErrorKind`] code satisfies the DB regex (`MT-135`).
#[cfg(test)]
pub(crate) const ALL_OUTBOUND_ERROR_KINDS: [OutboundErrorKind; 20] = [
    OutboundErrorKind::InvalidDestination,
    OutboundErrorKind::CredentialsInUrl,
    OutboundErrorKind::DestinationBlocked,
    OutboundErrorKind::DnsFailed,
    OutboundErrorKind::ConnectFailed,
    OutboundErrorKind::ConnectTimeout,
    OutboundErrorKind::TlsCertificateInvalid,
    OutboundErrorKind::TlsHandshakeFailed,
    OutboundErrorKind::RequestPayloadTooLarge,
    OutboundErrorKind::RequestWriteFailed,
    OutboundErrorKind::ReadTimeout,
    OutboundErrorKind::TotalTimeout,
    OutboundErrorKind::RedirectRefused,
    OutboundErrorKind::ResponseHeadersTooLarge,
    OutboundErrorKind::ResponsePayloadTooLarge,
    OutboundErrorKind::HttpProtocolError,
    OutboundErrorKind::HttpTimeout,
    OutboundErrorKind::HttpRateLimited,
    OutboundErrorKind::HttpClientError,
    OutboundErrorKind::HttpServerError,
];
