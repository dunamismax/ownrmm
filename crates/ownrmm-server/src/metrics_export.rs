//! Dedicated loopback-only Prometheus `/metrics` listener and pure-Rust text exposition (`0.0.4`)
//! (`P6.3b`, `MT-315`–`MT-317`, `TM-34`, `TM-47`, `TM-48`, `TM-56`).
//!
//! Runs strictly on its own loopback TCP listener in `ServerMode::Active`, completely separate from
//! `agent_routes` and `operator_routes` (never proxied by Caddy, never bound in `ServerMode::Candidate`).
//! Emits ONLY closed-set static enum labels (`state` in `{"active","idle","max"}`, `listener` in
//! `{"agent","operator"}`) and zero endpoint, tenant, operator, IP, or secret values.

use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{ALLOW, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER, TRANSFER_ENCODING};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::Response;
use ownrmm_db::{PoolStats, ServiceQueueMetrics, cross_tenant};

use crate::headers;
use crate::listener::Connection;
use crate::log::Value;
use crate::room::Stage;
use crate::state::{AppState, Listener};

/// Content type for Prometheus text exposition format `0.0.4`.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
const PLAIN_TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
const CONCURRENCY_ACQUIRE_WAIT: Duration = Duration::from_millis(100);

/// Complete non-secret snapshot rendered into Prometheus text format `0.0.4` (`MT-316`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MetricsSnapshot {
    /// Whether the live bounded database probe succeeded (`1` or `0`).
    pub database_up: bool,
    /// Elapsed monotonic seconds of the live database probe for this scrape.
    pub database_probe_duration_seconds: f64,
    /// Instantaneous pool connection counts sampled before starting the probe query.
    pub pool: PoolStats,
    /// Live agent connections (`max(agent_listener_open_connections, channels.active_count())`).
    pub agent_connections_active: usize,
    /// Configured maximum agent listener connections (`bounds.agent_connections.max(1)`).
    pub agent_connections_max: usize,
    /// Cumulative stage room displacements on the agent listener (`Headers + Body + Upgrade`).
    pub stage_full_agent: u64,
    /// Cumulative stage room displacements on the operator listener (`Headers + Body + Upgrade`).
    pub stage_full_operator: u64,
    /// Unix epoch seconds of the most recent successful `app.x_roll_partitions()` call (`0` if none yet).
    pub partition_roll_last_success_timestamp_seconds: u64,
    /// Monotonic age in seconds since the last successful partition roll (or server start).
    pub partition_roll_age_seconds: f64,
    /// Cumulative failed partition-roll / daily maintenance attempts since process start.
    pub partition_roll_failures_total: u64,
    /// Unix epoch seconds of the most recent successful `app.x_purge_stale_auth_data` call (`0` if none yet).
    pub stale_auth_purge_last_success_timestamp_seconds: u64,
    /// Cumulative failed `app.x_purge_stale_auth_data` attempts since process start.
    pub stale_auth_purge_failures_total: u64,
    /// Database-derived queue metrics, present if and only if `database_up == true`.
    pub queues: Option<ServiceQueueMetrics>,
}

fn clamp_non_negative(value: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 { 0.0 } else { value }
}

fn format_seconds(value: f64) -> String {
    let clamped = clamp_non_negative(value);
    if clamped == 0.0 { "0".to_owned() } else { format!("{clamped:.6}") }
}

fn format_ratio(active: usize, max: usize) -> String {
    if max == 0 {
        return "0".to_owned();
    }
    #[expect(clippy::cast_precision_loss, reason = "connection counts fit well within f64 mantissa")]
    let ratio = clamp_non_negative(active as f64 / max as f64);
    if ratio == 0.0 { "0".to_owned() } else { format!("{ratio:.6}") }
}

/// Renders a [`MetricsSnapshot`] deterministically into Prometheus text exposition format `0.0.4` (`MT-316`).
#[must_use]
pub fn render_metrics(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(2_048);

    let _ = writeln!(out, "# HELP ownrmm_up Whether the OwnRMM active server process is serving.");
    let _ = writeln!(out, "# TYPE ownrmm_up gauge");
    let _ = writeln!(out, "ownrmm_up 1");

    let _ = writeln!(out, "# HELP ownrmm_database_up Whether the bounded live PostgreSQL probe succeeded.");
    let _ = writeln!(out, "# TYPE ownrmm_database_up gauge");
    let _ = writeln!(out, "ownrmm_database_up {}", u8::from(snapshot.database_up));

    let _ =
        writeln!(out, "# HELP ownrmm_database_probe_duration_seconds Duration of the live database probe in seconds.");
    let _ = writeln!(out, "# TYPE ownrmm_database_probe_duration_seconds gauge");
    let _ = writeln!(
        out,
        "ownrmm_database_probe_duration_seconds {}",
        format_seconds(snapshot.database_probe_duration_seconds)
    );

    let _ = writeln!(out, "# HELP ownrmm_database_pool_connections PostgreSQL connection pool counts by state.");
    let _ = writeln!(out, "# TYPE ownrmm_database_pool_connections gauge");
    let _ = writeln!(out, "ownrmm_database_pool_connections{{state=\"active\"}} {}", snapshot.pool.active);
    let _ = writeln!(out, "ownrmm_database_pool_connections{{state=\"idle\"}} {}", snapshot.pool.idle);
    let _ = writeln!(out, "ownrmm_database_pool_connections{{state=\"max\"}} {}", snapshot.pool.max);

    let _ = writeln!(out, "# HELP ownrmm_agent_connections_active Current open connections on the agent listener.");
    let _ = writeln!(out, "# TYPE ownrmm_agent_connections_active gauge");
    let _ = writeln!(out, "ownrmm_agent_connections_active {}", snapshot.agent_connections_active);

    let _ =
        writeln!(out, "# HELP ownrmm_agent_connections_max Configured maximum open connections on the agent listener.");
    let _ = writeln!(out, "# TYPE ownrmm_agent_connections_max gauge");
    let _ = writeln!(out, "ownrmm_agent_connections_max {}", snapshot.agent_connections_max);

    let _ = writeln!(
        out,
        "# HELP ownrmm_agent_connection_budget_ratio Ratio of active to maximum agent listener connections."
    );
    let _ = writeln!(out, "# TYPE ownrmm_agent_connection_budget_ratio gauge");
    let _ = writeln!(
        out,
        "ownrmm_agent_connection_budget_ratio {}",
        format_ratio(snapshot.agent_connections_active, snapshot.agent_connections_max)
    );

    let _ = writeln!(
        out,
        "# HELP ownrmm_stage_full_total Total stage room displacements across headers, body, and upgrade stages."
    );
    let _ = writeln!(out, "# TYPE ownrmm_stage_full_total counter");
    let _ = writeln!(out, "ownrmm_stage_full_total{{listener=\"agent\"}} {}", snapshot.stage_full_agent);
    let _ = writeln!(out, "ownrmm_stage_full_total{{listener=\"operator\"}} {}", snapshot.stage_full_operator);

    if let Some(queues) = snapshot.queues {
        let _ = writeln!(out, "# HELP ownrmm_job_queue_depth Total jobs currently in state queued.");
        let _ = writeln!(out, "# TYPE ownrmm_job_queue_depth gauge");
        let _ = writeln!(out, "ownrmm_job_queue_depth {}", queues.job_queue_depth);

        let _ = writeln!(
            out,
            "# HELP ownrmm_job_queue_oldest_age_seconds Overdue lag in seconds across stalled or expired queued jobs."
        );
        let _ = writeln!(out, "# TYPE ownrmm_job_queue_oldest_age_seconds gauge");
        let _ = writeln!(
            out,
            "ownrmm_job_queue_oldest_age_seconds {}",
            format_seconds(queues.job_queue_oldest_age_seconds)
        );

        let _ = writeln!(
            out,
            "# HELP ownrmm_alert_delivery_queue_depth Total alert deliveries currently pending or retrying."
        );
        let _ = writeln!(out, "# TYPE ownrmm_alert_delivery_queue_depth gauge");
        let _ = writeln!(out, "ownrmm_alert_delivery_queue_depth {}", queues.alert_delivery_queue_depth);

        let _ = writeln!(
            out,
            "# HELP ownrmm_alert_delivery_oldest_age_seconds Overdue lag in seconds for due pending or retrying alert deliveries."
        );
        let _ = writeln!(out, "# TYPE ownrmm_alert_delivery_oldest_age_seconds gauge");
        let _ = writeln!(
            out,
            "ownrmm_alert_delivery_oldest_age_seconds {}",
            format_seconds(queues.alert_delivery_oldest_age_seconds)
        );
    }

    let _ = writeln!(
        out,
        "# HELP ownrmm_partition_roll_last_success_timestamp_seconds Unix epoch seconds of the last successful partition roll."
    );
    let _ = writeln!(out, "# TYPE ownrmm_partition_roll_last_success_timestamp_seconds gauge");
    let _ = writeln!(
        out,
        "ownrmm_partition_roll_last_success_timestamp_seconds {}",
        snapshot.partition_roll_last_success_timestamp_seconds
    );

    let _ = writeln!(
        out,
        "# HELP ownrmm_partition_roll_age_seconds Monotonic seconds elapsed since the last successful partition roll."
    );
    let _ = writeln!(out, "# TYPE ownrmm_partition_roll_age_seconds gauge");
    let _ = writeln!(out, "ownrmm_partition_roll_age_seconds {}", format_seconds(snapshot.partition_roll_age_seconds));

    let _ = writeln!(
        out,
        "# HELP ownrmm_partition_roll_failures_total Total failed partition-roll maintenance attempts since startup."
    );
    let _ = writeln!(out, "# TYPE ownrmm_partition_roll_failures_total counter");
    let _ = writeln!(out, "ownrmm_partition_roll_failures_total {}", snapshot.partition_roll_failures_total);

    let _ = writeln!(
        out,
        "# HELP ownrmm_stale_auth_purge_last_success_timestamp_seconds Unix epoch seconds of the last successful stale-auth purge."
    );
    let _ = writeln!(out, "# TYPE ownrmm_stale_auth_purge_last_success_timestamp_seconds gauge");
    let _ = writeln!(
        out,
        "ownrmm_stale_auth_purge_last_success_timestamp_seconds {}",
        snapshot.stale_auth_purge_last_success_timestamp_seconds
    );

    let _ = writeln!(
        out,
        "# HELP ownrmm_stale_auth_purge_failures_total Total failed stale-auth purge attempts since startup."
    );
    let _ = writeln!(out, "# TYPE ownrmm_stale_auth_purge_failures_total counter");
    let _ = writeln!(out, "ownrmm_stale_auth_purge_failures_total {}", snapshot.stale_auth_purge_failures_total);

    out
}

fn plain_response(
    status: StatusCode,
    body: &'static str,
    extra: Option<(axum::http::header::HeaderName, &'static str)>,
) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    let h = response.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(PLAIN_TEXT_CONTENT_TYPE));
    h.insert(CONNECTION, HeaderValue::from_static("close"));
    if let Some((name, value)) = extra {
        h.insert(name, HeaderValue::from_static(value));
    }
    headers::apply(&mut response);
    response
}

fn declares_non_zero_body(request: &Request) -> bool {
    if request.headers().contains_key(TRANSFER_ENCODING) {
        return true;
    }
    for value in request.headers().get_all(CONTENT_LENGTH) {
        let Ok(text) = value.to_str() else {
            return true;
        };
        if text.trim() != "0" {
            return true;
        }
    }
    false
}

/// Builds the standalone fallback-only router for the loopback metrics listener (`MT-315`).
pub fn router(state: AppState) -> Router {
    Router::new().fallback(handle_metrics).with_state(state)
}

async fn handle_metrics(State(state): State<AppState>, request: Request) -> Response {
    let shared = &state.0;
    // Enforce total handler + response write deadline on the connection (`MT-315.4`, `PR-211`).
    let _answer_deadline = request
        .extensions()
        .get::<Connection>()
        .map(|conn| conn.answer_within(shared.bounds.metrics_request_timeout, shared.bounds.metrics_request_timeout));

    // Precedence per MT-315.4:
    // 1. Non-zero declared body -> 413 Payload Too Large (before reading body).
    if declares_non_zero_body(&request) {
        return plain_response(StatusCode::PAYLOAD_TOO_LARGE, "payload too large\n", None);
    }

    // 2. Any path other than `/metrics` -> 404 Not Found.
    if request.uri().path() != "/metrics" {
        return plain_response(StatusCode::NOT_FOUND, "not found\n", None);
    }

    // 3. Any method other than GET or HEAD -> 405 Method Not Allowed with Allow: GET, HEAD.
    let is_head = match *request.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => {
            return plain_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n", Some((ALLOW, "GET, HEAD")));
        }
    };

    // 4. Any query string (including `/metrics?`) -> 400 Bad Request.
    if request.uri().query().is_some() {
        return plain_response(StatusCode::BAD_REQUEST, "bad request\n", None);
    }

    // 5. Bounded scrape concurrency gate (`metrics_concurrency = 2`, wait <= 100 ms).
    let Ok(Ok(_permit)) =
        tokio::time::timeout(CONCURRENCY_ACQUIRE_WAIT, shared.metrics_slots.clone().acquire_owned()).await
    else {
        return plain_response(StatusCode::SERVICE_UNAVAILABLE, "service unavailable\n", Some((RETRY_AFTER, "1")));
    };

    // Sample pool connection counts BEFORE opening the scrape's own probe transaction (`MT-316.3`).
    let pool = shared.db.pool_stats();
    let probe_started = Instant::now();
    let probe_timeout = shared.bounds.metrics_probe_timeout.min(shared.bounds.metrics_request_timeout);
    let probe_result = cross_tenant::service_queue_metrics(&shared.db, probe_timeout).await;
    let probe_duration_s = probe_started.elapsed().as_secs_f64();

    let (database_up, queues) = match probe_result {
        Ok(queues) => (true, Some(queues)),
        Err(error) => {
            let kind = format!("{:?}", error.kind());
            shared.log.warn("metrics_database_probe_failed", &[("kind", Value::Text(&kind))]);
            (false, None)
        }
    };

    let stage_full = |listener: Listener| -> u64 {
        state
            .room(Stage::Headers, listener)
            .total_gave_way()
            .saturating_add(state.room(Stage::Body, listener).total_gave_way())
            .saturating_add(state.room(Stage::Upgrade, listener).total_gave_way())
    };

    let agent_open = shared.agent_open_connections.load(Ordering::Relaxed);
    let agent_active = agent_open.max(shared.channels.active_count());
    let agent_max = shared.bounds.agent_connections.max(1);

    let snapshot = MetricsSnapshot {
        database_up,
        database_probe_duration_seconds: probe_duration_s,
        pool,
        agent_connections_active: agent_active,
        agent_connections_max: agent_max,
        stage_full_agent: stage_full(Listener::Agent),
        stage_full_operator: stage_full(Listener::Operator),
        partition_roll_last_success_timestamp_seconds: shared
            .metrics_maintenance
            .partition_roll_last_success_timestamp_seconds(),
        partition_roll_age_seconds: shared.metrics_maintenance.partition_roll_age_seconds(&shared.clock),
        partition_roll_failures_total: shared.metrics_maintenance.partition_roll_failures_total(),
        stale_auth_purge_last_success_timestamp_seconds: shared
            .metrics_maintenance
            .stale_auth_purge_last_success_timestamp_seconds(),
        stale_auth_purge_failures_total: shared.metrics_maintenance.stale_auth_purge_failures_total(),
        queues,
    };

    let body = render_metrics(&snapshot);
    let mut response = if is_head { Response::new(Body::empty()) } else { Response::new(Body::from(body)) };
    *response.status_mut() = StatusCode::OK;
    let h = response.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE));
    h.insert(CONNECTION, HeaderValue::from_static("close"));
    headers::apply(&mut response);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(database_up: bool) -> MetricsSnapshot {
        MetricsSnapshot {
            database_up,
            database_probe_duration_seconds: 0.002_5,
            pool: PoolStats { active: 1, idle: 3, max: 10 },
            agent_connections_active: 42,
            agent_connections_max: 8_192,
            stage_full_agent: 3,
            stage_full_operator: 1,
            partition_roll_last_success_timestamp_seconds: 1_800_000_000,
            partition_roll_age_seconds: 120.5,
            partition_roll_failures_total: 2,
            stale_auth_purge_last_success_timestamp_seconds: 1_800_000_100,
            stale_auth_purge_failures_total: 1,
            queues: database_up.then_some(ServiceQueueMetrics {
                job_queue_depth: 5,
                job_queue_oldest_age_seconds: 12.25,
                alert_delivery_queue_depth: 2,
                alert_delivery_oldest_age_seconds: 3.5,
            }),
        }
    }

    #[test]
    fn mt_316_render_metrics_emits_valid_prometheus_text_and_closed_label_set() {
        let up = render_metrics(&sample_snapshot(true));
        assert!(up.ends_with('\n'));
        assert!(up.contains("ownrmm_up 1\n"));
        assert!(up.contains("ownrmm_database_up 1\n"));
        assert!(up.contains("ownrmm_database_pool_connections{state=\"active\"} 1\n"));
        assert!(up.contains("ownrmm_database_pool_connections{state=\"idle\"} 3\n"));
        assert!(up.contains("ownrmm_database_pool_connections{state=\"max\"} 10\n"));
        assert!(up.contains("ownrmm_agent_connections_active 42\n"));
        assert!(up.contains("ownrmm_agent_connections_max 8192\n"));
        assert!(up.contains("ownrmm_stage_full_total{listener=\"agent\"} 3\n"));
        assert!(up.contains("ownrmm_stage_full_total{listener=\"operator\"} 1\n"));
        assert!(up.contains("ownrmm_job_queue_depth 5\n"));
        assert!(up.contains("ownrmm_job_queue_oldest_age_seconds 12.250000\n"));
        assert!(up.contains("ownrmm_alert_delivery_queue_depth 2\n"));
        assert!(up.contains("ownrmm_alert_delivery_oldest_age_seconds 3.500000\n"));
        assert!(up.contains("ownrmm_partition_roll_last_success_timestamp_seconds 1800000000\n"));
        assert!(up.contains("ownrmm_partition_roll_age_seconds 120.500000\n"));
        assert!(up.contains("ownrmm_partition_roll_failures_total 2\n"));
        assert!(up.contains("ownrmm_stale_auth_purge_last_success_timestamp_seconds 1800000100\n"));
        assert!(up.contains("ownrmm_stale_auth_purge_failures_total 1\n"));

        // When database_up == false, the four DB-derived queue families are omitted completely.
        let down = render_metrics(&sample_snapshot(false));
        assert!(down.contains("ownrmm_database_up 0\n"));
        assert!(!down.contains("ownrmm_job_queue_depth"));
        assert!(!down.contains("ownrmm_job_queue_oldest_age_seconds"));
        assert!(!down.contains("ownrmm_alert_delivery_queue_depth"));
        assert!(!down.contains("ownrmm_alert_delivery_oldest_age_seconds"));
    }

    #[test]
    fn mt_316_render_metrics_clamps_non_finite_and_negative_zero_floats() {
        let mut snap = sample_snapshot(true);
        snap.database_probe_duration_seconds = f64::NAN;
        snap.partition_roll_age_seconds = -0.0;
        snap.queues = Some(ServiceQueueMetrics {
            job_queue_depth: 0,
            job_queue_oldest_age_seconds: f64::INFINITY,
            alert_delivery_queue_depth: 0,
            alert_delivery_oldest_age_seconds: -5.0,
        });
        let rendered = render_metrics(&snap);
        assert!(!rendered.contains("NaN") && !rendered.contains("inf") && !rendered.contains("-0"));
        assert!(rendered.contains("ownrmm_database_probe_duration_seconds 0\n"));
        assert!(rendered.contains("ownrmm_partition_roll_age_seconds 0\n"));
        assert!(rendered.contains("ownrmm_job_queue_oldest_age_seconds 0\n"));
        assert!(rendered.contains("ownrmm_alert_delivery_oldest_age_seconds 0\n"));
    }
}
