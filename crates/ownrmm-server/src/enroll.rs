//! Device enrollment on the agent listener: `POST /v1/agent/enroll` (`docs/spec/protocol.md`, PR-27 to PR-40,
//! PR-125, PR-159, PR-162; `docs/spec/multi-tenancy.md`, MT-38, MT-101, MT-104 to MT-106).
//!
//! This route lives on the agent listener alone (`Access::Open`, never on the operator listener, D-16). It
//! checks the client address's refusal lockout and enrollment request rate limit **before** reading a byte of
//! the body (PR-32, PR-159), reads at most `agent_body_bytes` (8 KiB) under the listener's body deadline and
//! room (PR-39), verifies the Ed25519 self-signed proof and `audience` strictly through `ownrmm-proto`
//! (PR-33), bounds concurrent database admissions to four server-wide (protocol section 16), and delegates
//! the ordered PR-35 to PR-37 and PR-159 checks under the tenant and token locks to `ownrmm-db`.

use std::sync::atomic::Ordering;

use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{AdmissionOutcome, EnrollmentAdmission, Hold, TenantScope};
use ownrmm_proto::enroll::{EnrollError, EnrollResponse, verify_enroll_request};

use crate::client::ClientKey;
use crate::entropy::new_id;
use crate::guard;
use crate::log::Value as Logged;
use crate::ratelimit::Decision;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};

/// Test-only synchronization hook points for proving enrollment races against revocation and archive
/// (`MT-97`, `PR-35`, `P1.3f`).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnrollHookPoint {
    /// Immediately after `TenantScope::for_enrollment_token` returns `Some(scope)`, before opening the
    /// tenant transaction or locking `Tenant(Shared)` (proves an enrollment lookup predating archive).
    TokenLookup,
    /// Immediately after `tx.lock_tenant(Hold::Shared)` confirms the tenant is active, before locking the
    /// enrollment token row.
    TenantLock,
    /// Immediately after `tx.lock_enrollment_token_by_hash` locks the token row, before
    /// `tx.complete_enrollment`.
    TokenLock,
}

#[cfg(test)]
pub(crate) type EnrollHook = std::sync::Arc<
    dyn Fn(EnrollHookPoint) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

#[cfg(test)]
async fn fire_hook(state: &Shared, point: EnrollHookPoint) {
    let hook = state.enroll_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    if let Some(hook) = hook {
        hook(point).await;
    }
}

#[cfg(not(test))]
async fn fire_hook(_state: &Shared, _point: ()) {}

#[cfg(test)]
const HOOK_AFTER_LOOKUP: EnrollHookPoint = EnrollHookPoint::TokenLookup;
#[cfg(not(test))]
const HOOK_AFTER_LOOKUP: () = ();

#[cfg(test)]
const HOOK_AFTER_TENANT_LOCK: EnrollHookPoint = EnrollHookPoint::TenantLock;
#[cfg(not(test))]
const HOOK_AFTER_TENANT_LOCK: () = ();

#[cfg(test)]
const HOOK_AFTER_TOKEN_LOCK: EnrollHookPoint = EnrollHookPoint::TokenLock;
#[cfg(not(test))]
const HOOK_AFTER_TOKEN_LOCK: () = ();

/// How often, at most, the log summarises enrollment refusals that wrote no audit entry (PR-125).
const REFUSAL_LOG_EVERY_MS: u64 = 10_000;

/// Categories of `403 enrollment_refused` that write no audit entry and are counted and logged periodically
/// instead (PR-125, PR-159).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnauditedRefusal {
    /// Proof syntax, token format, Ed25519 signature, `token_sha256` or `audience` failed (PR-33).
    MalformedProof = 0,
    /// Token digest matched no token in any active tenant (unknown token or archived tenant, PR-34, MT-38).
    UnknownOrArchived = 1,
    /// Refusal on an existing token inside PR-125's 60-second per-token audit cooldown.
    CooldownSuppressed = 2,
}

fn note_unaudited_refusal(state: &Shared, kind: UnauditedRefusal) {
    let index = kind as usize;
    if let Some(counter) = state.enroll_refusals_unaudited.get(index) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
    let now = state.clock.monotonic_ms().max(1);
    let last = state.enroll_refusals_logged_ms.load(Ordering::Relaxed);
    let due = last == 0 || now.saturating_sub(last) >= REFUSAL_LOG_EVERY_MS;
    if due && state.enroll_refusals_logged_ms.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        let take = |idx: usize| {
            state.enroll_refusals_unaudited.get(idx).map_or(0, |counter| counter.swap(0, Ordering::Relaxed))
        };
        state.log.warn(
            "enrollment_refusals_counted",
            &[
                ("malformed_proof", Logged::Number(take(0))),
                ("unknown_or_archived", Logged::Number(take(1))),
                ("cooldown_suppressed", Logged::Number(take(2))),
            ],
        );
    }
}

fn record_unaudited_refusal(state: &Shared, client: ClientKey, kind: UnauditedRefusal) {
    state.enroll_refusals.record(client, state.clock.monotonic_ms());
    note_unaudited_refusal(state, kind);
}

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Agent))
}

/// `POST /v1/agent/enroll`: admits a new device (PR-37) or returns the existing `device_id` on an active
/// same-token repeat (PR-35).
pub async fn enroll(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    request_body: Body,
) -> Response {
    answer(try_enroll(&state.0, client, request_body).await)
}

async fn try_enroll(state: &Shared, client: ClientKey, request_body: Body) -> Result<Response, Refusal> {
    let now_mono = state.clock.monotonic_ms();

    // PR-159: check an active refusal lockout BEFORE spending `ENROLL_REQUESTS` and BEFORE reading the body
    // so `retry-after` reflects the 10-full-minute lockout.
    if let Decision::Limited { retry_after_s } = state.enroll_refusals.peek(client, now_mono) {
        return Err(Refusal::RateLimited { retry_after_s });
    }
    // PR-32: enforce the enrollment request rate limit BEFORE reading the body.
    if let Decision::Limited { retry_after_s } = state.enroll_requests.check(client, now_mono) {
        return Err(Refusal::RateLimited { retry_after_s });
    }

    // PR-30, PR-39: bounded body read under the listener's body room and 10 s deadline. `408 timeout`,
    // `413 too_large`, `503 unavailable` and `400 bad_request` return early without counting towards
    // `enroll_refusals` or PR-125.
    let bytes = guard::read_body(request_body, state.bounds.agent_body_bytes).await?;

    // PR-33, PR-39: strict envelope/signature/token_sha256/audience verification via `ownrmm-proto`.
    let verified = match verify_enroll_request(&bytes, &state.agent_origin) {
        Ok(verified) => verified,
        Err(EnrollError::TooLarge) => return Err(Refusal::TooLarge),
        Err(EnrollError::BadRequest) => return Err(Refusal::BadRequest),
        Err(EnrollError::Refused) => {
            record_unaudited_refusal(state, client, UnauditedRefusal::MalformedProof);
            return Err(Refusal::EnrollmentRefused);
        }
    };
    // PostgreSQL `text` rejects NUL bytes (SQLSTATE 22021). Refuse uniformly before any DB lookup so a NUL in
    // `hostname` cannot turn a live token into a `500 internal` oracle (PR-39).
    if verified.payload.hostname.contains('\0') {
        record_unaudited_refusal(state, client, UnauditedRefusal::MalformedProof);
        return Err(Refusal::EnrollmentRefused);
    }

    // Generate the candidate device identifier before acquiring a database admission slot or transaction.
    let device_id = new_id().map_err(|_| Refusal::Internal)?;

    // Protocol section 16 / MT-104: at most 4 enrollments/handshakes in their database step server-wide.
    let _permit = match tokio::time::timeout(state.bounds.agent_db_wait, state.agent_db_slots.acquire()).await {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) | Err(_) => return Err(Refusal::Unavailable),
    };

    // PR-34, MT-38: pre-tenant lookup by token SHA-256 (skips archived tenants).
    let token_sha256 = verified.token.sha256().0;
    let Some(scope) = TenantScope::for_enrollment_token(&state.db, &token_sha256)
        .await
        .map_err(|error| database_refusal(state, &error))?
    else {
        record_unaudited_refusal(state, client, UnauditedRefusal::UnknownOrArchived);
        return Err(Refusal::EnrollmentRefused);
    };
    fire_hook(state, HOOK_AFTER_LOOKUP).await;

    // MT-105: tenant (8, shared; recheck active) -> token (10, exclusive) -> complete_enrollment (11, 14).
    let mut tx = scope.begin(&state.db).await.map_err(|error| database_refusal(state, &error))?;
    if tx.lock_tenant(Hold::Shared).await.map_err(|error| database_refusal(state, &error))? != Some(false) {
        let _ = tx.rollback().await;
        record_unaudited_refusal(state, client, UnauditedRefusal::UnknownOrArchived);
        return Err(Refusal::EnrollmentRefused);
    }
    fire_hook(state, HOOK_AFTER_TENANT_LOCK).await;
    let Some(locked_token) =
        tx.lock_enrollment_token_by_hash(&token_sha256).await.map_err(|error| database_refusal(state, &error))?
    else {
        let _ = tx.rollback().await;
        record_unaudited_refusal(state, client, UnauditedRefusal::UnknownOrArchived);
        return Err(Refusal::EnrollmentRefused);
    };
    fire_hook(state, HOOK_AFTER_TOKEN_LOCK).await;

    // Read wall clock after locking the tenant and token rows (MT-95, PR-15).
    let now_ms = state.wall.now_ms();
    let admission = EnrollmentAdmission {
        device_id,
        public_key: verified.public_key.to_bytes(),
        hostname: verified.payload.hostname,
        os_family: verified.payload.os_family,
        arch: verified.payload.arch,
        agent_version: verified.payload.agent_version.to_string(),
        now_ms,
        client_short: client.short(),
        max_devices: state.bounds.devices_per_tenant,
    };
    let outcome =
        tx.complete_enrollment(&locked_token, &admission).await.map_err(|error| database_refusal(state, &error))?;
    match outcome {
        AdmissionOutcome::Admitted { device_id, .. } => {
            tx.commit().await.map_err(|error| database_refusal(state, &error))?;
            let reply = EnrollResponse { device_id, server_time_ms: now_ms };
            let encoded = reply.encode().map_err(|_| Refusal::Internal)?;
            Ok(respond::json(StatusCode::OK, Some(encoded)))
        }
        AdmissionOutcome::Repeated { device_id, .. } => {
            let _ = tx.rollback().await;
            let reply = EnrollResponse { device_id, server_time_ms: now_ms };
            let encoded = reply.encode().map_err(|_| Refusal::Internal)?;
            Ok(respond::json(StatusCode::OK, Some(encoded)))
        }
        AdmissionOutcome::Refused { audited, .. } => {
            if audited {
                tx.commit().await.map_err(|error| database_refusal(state, &error))?;
                state.enroll_refusals.record(client, state.clock.monotonic_ms());
            } else {
                let _ = tx.rollback().await;
                record_unaudited_refusal(state, client, UnauditedRefusal::CooldownSuppressed);
            }
            Err(Refusal::EnrollmentRefused)
        }
    }
}
