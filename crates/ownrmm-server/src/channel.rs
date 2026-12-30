//! Authenticated agent WebSocket channel: `GET /v1/agent/channel` (`docs/spec/protocol.md`, PR-9 to PR-26,
//! PR-42 to PR-69, PR-106, PR-110 to PR-127, PR-134, PR-140, PR-149, PR-160 to PR-162;
//! `docs/spec/multi-tenancy.md`, MT-7, MT-39, MT-40, MT-95, MT-97, MT-101, MT-104 to MT-106).
//!
//! Upgrades strictly through [`crate::listener::Connection::upgrade`] so the connection stays inside the
//! listener's connection bound, upgrade room, and graceful shutdown. [`Pending::established`] is called only
//! after `welcome` has been written and flushed (`AGENTS.md` section 8).

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{CONNECTION, HeaderMap, HeaderName, HeaderValue, UPGRADE};
use axum::http::{Method, StatusCode};
use axum::response::Response;
use ownrmm_db::TakenRequests;
use ownrmm_db::{
    CLAIM_UNREADABLE_MAX_PASSES, ClaimedOffer, CommitBackupReportInput, CommitBackupReportOutcome,
    CommitInventoryInput, CommitInventoryOutcome, CommitPatchReportInput, CommitPatchReportOutcome,
    CommitPolicyReportInput, CommitPolicyReportOutcome, CommitTrustReportOutcome, CommitUpdateStatusOutcome,
    ConfirmUninstallInput, ConfirmUninstallOutcome, DEVICE_MAX_ACTIVE_JOBS, DevicePolicyDeliveryState,
    DuplicateIdentityEvent, DuplicateTrigger, ErrorKind, HANDSHAKE_FAILURE_AUDIT_COOLDOWN_MS, HandshakeDevice,
    HandshakeFailureReason, Hold, JobAckOutcome, JobOutputOutcome, JobResultOutcome, JobStatusOutcome,
    JournalIdOutcome, RECONNECT_PAGE, ReconnectCursor, ReconnectRemindersPage, ReconnectSentOffers,
    RecordHelloPolicyOutcome, RecordPolicyAckOutcome, RecordRemoteAccessObservationInput,
    RecordRemoteAccessObservationOutcome, SectionCheck, StartGrantOutcome, TenantScope, UpdateNews, WithdrawalAnswer,
};
use ownrmm_policy::DeviceProfile;
use ownrmm_proto::api::{JobOutputPiece, TrustChangeState};
use ownrmm_proto::backup::{BackupAckStatus, BackupRejectReason, BackupReport, BackupReportAck};
use ownrmm_proto::channel::{
    AgentFrame, Auth, Bye, ByeReason, Challenge, ErrorFrame, FrameError, Framed, HandshakeError, HandshakeExpectation,
    HeartbeatAck, Hello, PROTOCOL_V1, PolicyAck, PolicyRefusal, SUBPROTOCOL_V1, SeqCheck, ServerFrame, UpdateState,
    UpdateStatus, Welcome, close, decode_agent_frame,
};
use ownrmm_proto::encoding::{FixedBytes, Id, Sha256Hex, Version, b64_encode};
use ownrmm_proto::enroll::ErrorBody;
use ownrmm_proto::event_log::{EventLogReport, EventLogReportAck, EventLogReportAckStatus, EventLogReportRejectReason};
use ownrmm_proto::install::{INSTALL_FEATURE, InstallOffer};
use ownrmm_proto::intent::protection::EXCEPTIONS_BYTES;
use ownrmm_proto::intent::{
    PROTECTION_FLOOR_FEATURE, SIGNED_MODE_FEATURE, TrustAck, TrustChangeFrame, TrustExceptions, TrustKeys,
    TrustReportFrame, TrustWithdraw, stored_trust_change, stored_withdrawal,
};
use ownrmm_proto::inventory::{
    AssemblyOutcome, CompletedSection, DAILY_SERVICES_FEATURE, INVENTORY_FEATURE, InventoryAck, InventoryAckStatus,
    InventoryChunk, InventoryDailyServices, InventoryRejectReason, InventorySection, InventorySectionData,
    SectionAssembler,
};
use ownrmm_proto::job::{
    AckReason, JobAck, JobOffer, JobOutput, JobOutputAck, JobRef, JobResult, JobStatus, Reminder, SIGNED_JOB_FEATURE,
    START_GRANT_FEATURE, SignedOffer, StartRequest,
};
use ownrmm_proto::json;
use ownrmm_proto::limits::{EffectiveLimits, HANDSHAKE_FRAME_BYTES};
use ownrmm_proto::patch::{PatchAckStatus, PatchRejectReason, PatchReport, PatchReportAck};
use ownrmm_proto::policy::DEFENDER_FAMILY;
use ownrmm_proto::policy_report::{
    PolicyReport, PolicyReportAck, PolicyReportAckStatus, PolicyReportRejectReason, policy_hello_fingerprint,
};
use ownrmm_proto::remote_access::{
    RemoteAccessReport, RemoteAccessReportAck, RemoteAccessReportAckStatus, RemoteAccessReportRejectReason,
};
use ownrmm_proto::restart::{RESTART_FEATURE, RestartOffer};
use ownrmm_proto::sign::{KeyFamily, PublicKey};
use ownrmm_proto::uninstall::{
    AgentUninstall, AgentUninstallAck, AgentUninstallReport, UNINSTALL_FEATURE, UninstallAckStatus,
    UninstallRejectReason,
};
use ownrmm_proto::update::UPDATE_FEATURE;
use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc};
use tokio::time::Instant;

use crate::backups::{BackupMonitorEvalTrigger, evaluate_backup_monitor_in_tx};
use crate::client::ClientKey;
use crate::entropy::{new_id, random_bytes};
use crate::listener::{Connection, Pending, Stream};
use crate::log::Value as Logged;
use crate::monitor_worker::{
    DefenderHelloFallback, EventLogReportEvalOutcome, MonitorCommitResult, MonitorWorkerError, ServicesResult,
    evaluate_accounts_inventory, evaluate_daily_services, evaluate_defender_policy_report, evaluate_event_log_report,
    evaluate_readiness_inventory, evaluate_services_inventory,
};
use crate::policy;
use crate::ratelimit::{Decision, FrameRateLimiter};
use crate::registry::{
    BackoffStatus, ChannelRegistry, ChannelSignal, ControlSignal, PolicySendReservation, QueuedFrame,
};
use crate::remote_access::{RemoteAccessEvalTrigger, evaluate_unapproved_remote_access_in_tx};
use crate::respond::{self, Refusal};
use crate::scheduler;
use crate::signed_mode::wants_list;
use crate::signing::list_to_send;
use crate::state::{AppState, Listener, Shared};
use crate::terminal_registry::Withdrawal;
use crate::terminals::{Moment, TerminalLink};
use crate::trust_changes::{carried_out_entry, refused_entry};
use crate::ws::{EarlyFrame, ServerWs, WsError, WsEvent, compute_accept_key, validate_client_key};

const SEC_WEBSOCKET_KEY: HeaderName = HeaderName::from_static("sec-websocket-key");
const SEC_WEBSOCKET_VERSION: HeaderName = HeaderName::from_static("sec-websocket-version");
const SEC_WEBSOCKET_PROTOCOL: HeaderName = HeaderName::from_static("sec-websocket-protocol");
const SEC_WEBSOCKET_ACCEPT: HeaderName = HeaderName::from_static("sec-websocket-accept");

/// How often, at most, the log summarises unaudited handshake failures (PR-125, PR-127, PR-161).
const HANDSHAKE_LOG_EVERY_MS: u64 = 10_000;

/// Maximum time spent flushing a final close frame on error or shutdown.
const CLOSE_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// Retry-after seconds advertised in `bye { reason: "rate_limited" }` (PR-106, PR-107).
const RATE_LIMIT_BYE_RETRY_S: u32 = 60;

/// Rolling window for the per-connection `error` frame cap (protocol section 16: 10 a minute).
const ERROR_WINDOW_MS: u64 = 60_000;

/// Supported WebSocket subprotocols, newest first (PR-42).
const SUPPORTED_PROTOCOLS: [(&str, u32); 1] = [(SUBPROTOCOL_V1, PROTOCOL_V1)];

/// Categories of handshake failures that write no audit entry and are counted and logged periodically
/// instead (PR-125, PR-127, PR-161).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnauditedHandshakeFailure {
    UnknownDevice = 0,
    ArchivedTenant = 1,
    CooldownSuppressed = 2,
}

fn note_unaudited_handshake_failure(state: &Shared, kind: UnauditedHandshakeFailure) {
    let index = kind as usize;
    if let Some(counter) = state.handshake_failures_unaudited.get(index) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
    let now = state.clock.monotonic_ms().max(1);
    let last = state.handshake_failures_logged_ms.load(Ordering::Relaxed);
    let due = last == 0 || now.saturating_sub(last) >= HANDSHAKE_LOG_EVERY_MS;
    if due
        && state.handshake_failures_logged_ms.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        let take = |idx: usize| {
            state.handshake_failures_unaudited.get(idx).map_or(0, |counter| counter.swap(0, Ordering::Relaxed))
        };
        state.log.warn(
            "handshake_failures_counted",
            &[
                ("unknown_device", Logged::Number(take(0))),
                ("archived_tenant", Logged::Number(take(1))),
                ("cooldown_suppressed", Logged::Number(take(2))),
            ],
        );
    }
}

/// Exact single-occurrence header reader (returns `None` if absent, non-UTF8, or repeated).
fn single_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}

fn has_connection_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|token| token.trim().eq_ignore_ascii_case("upgrade")))
}

/// Selects the newest protocol version supported by both peers from `Sec-WebSocket-Protocol` (PR-42).
fn negotiate_subprotocol(headers: &HeaderMap) -> Option<(&'static str, u32)> {
    let mut offered = Vec::new();
    for value in headers.get_all(&SEC_WEBSOCKET_PROTOCOL) {
        let Ok(text) = value.to_str() else {
            return None;
        };
        for token in text.split(',') {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                offered.push(trimmed);
            }
        }
    }
    SUPPORTED_PROTOCOLS.into_iter().find(|(supported, _)| offered.contains(supported))
}

fn unsupported_protocol_response() -> Response {
    let body = ErrorBody {
        error: ErrorBody::UNSUPPORTED_PROTOCOL.to_owned(),
        supported: Some(SUPPORTED_PROTOCOLS.iter().map(|(name, _)| (*name).to_owned()).collect()),
    }
    .encode()
    .ok();
    respond::json(StatusCode::BAD_REQUEST, body)
}

/// `GET /v1/agent/channel`: upgrades to the authenticated agent WebSocket channel (PR-42, PR-162).
pub async fn upgrade(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    Extension(connection): Extension<Connection>,
    mut request: Request,
) -> Response {
    let shared = &state.0;

    // RFC 6455 §4.1 / PR-162: WebSocket upgrade is strictly GET (`HEAD` must return 405, not 400 or 101).
    if request.method() != Method::GET {
        return Refusal::MethodNotAllowed.response(Listener::Agent);
    }

    // Protocol section 16: 600 channel upgrades a minute per client address, checked before upgrading.
    if let Decision::Limited { retry_after_s } = shared.channel_upgrades.check(client, shared.clock.monotonic_ms()) {
        return Refusal::RateLimited { retry_after_s }.response(Listener::Agent);
    }

    // Validate RFC 6455 HTTP/1.1 upgrade headers strictly before checking subprotocol.
    let upgrade_ok =
        single_str(request.headers(), &UPGRADE).is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let version_ok = single_str(request.headers(), &SEC_WEBSOCKET_VERSION).is_some_and(|v| v.trim() == "13");
    let client_key =
        single_str(request.headers(), &SEC_WEBSOCKET_KEY).map(str::trim).filter(|k| validate_client_key(k));
    if !upgrade_ok || !has_connection_upgrade(request.headers()) || !version_ok {
        return Refusal::BadRequest.response(Listener::Agent);
    }
    let Some(client_key) = client_key else {
        return Refusal::BadRequest.response(Listener::Agent);
    };
    let accept_key = compute_accept_key(client_key);

    // PR-42: negotiate the newest protocol version both speak, else 400 `unsupported_protocol`.
    let Some((subprotocol, protocol_version)) = negotiate_subprotocol(request.headers()) else {
        return unsupported_protocol_response();
    };

    let state_for_task = state.clone();
    if let Err(refusal) = connection.upgrade(&mut request, move |stream, pending| async move {
        run_channel(state_for_task, client, protocol_version, stream, pending).await;
    }) {
        return refusal.response(Listener::Agent);
    }

    // PR-126: never emit `Sec-WebSocket-Extensions` (no extensions / no compression negotiated).
    let Ok(accept_header) = HeaderValue::from_str(&accept_key) else {
        return Refusal::Internal.response(Listener::Agent);
    };
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, HeaderValue::from_static("Upgrade"))
        .header(UPGRADE, HeaderValue::from_static("websocket"))
        .header(SEC_WEBSOCKET_ACCEPT, accept_header)
        .header(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(subprotocol))
        .body(Body::empty())
        .unwrap_or_else(|_| Refusal::Internal.response(Listener::Agent))
}

/// RAII guard guaranteeing a connection's registration is removed on any exit, timeout, or drop.
struct RegistrationGuard {
    registry: Arc<ChannelRegistry>,
    tenant_id: Id,
    device_id: Id,
    session_id: Id,
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        self.registry.unregister(&self.tenant_id, &self.device_id, &self.session_id);
    }
}

/// RAII guard guaranteeing an established connection records its disconnect in [`crate::presence::PresenceTracker`]
/// on any exit, cancellation, or drop (`MT-40`).
struct PresenceGuard {
    state: Arc<Shared>,
    device_id: Id,
    session_id: Id,
}

impl Drop for PresenceGuard {
    fn drop(&mut self) {
        self.state.presence.note_disconnected(&self.device_id, &self.session_id, self.state.wall.now_ms());
    }
}

/// RAII guard for a per-address handshake slowdown permit (`HANDSHAKE_FAILURES`), dropping the permit BEFORE
/// checking whether the gate entry is idle.
struct SlowPermit {
    state: Arc<Shared>,
    client: ClientKey,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for SlowPermit {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.state.handshake_failures.release_if_idle(self.client);
    }
}

/// Test-only deterministic synchronization points for proving `PR-134` revocation races without sleeps.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandshakeHookPoint {
    /// After the first read-only lookup saw `revoked = false`, immediately before `ChannelRegistry::register`.
    BeforeRegister,
    /// Immediately after `ChannelRegistry::register`, before the `PR-134` second read.
    AfterRegisterBeforeRecheck,
    /// Immediately after the `PR-134` second read succeeded, right before `welcome` is written.
    AfterRecheckBeforeWelcome,
}

#[cfg(test)]
pub(crate) type HandshakeHook = Arc<
    dyn Fn(HandshakeHookPoint, &Id) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

#[cfg(test)]
async fn fire_hook(state: &Shared, point: HandshakeHookPoint, device_id: &Id) {
    let hook = state.handshake_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    if let Some(hook) = hook {
        hook(point, device_id).await;
    }
}

/// Test-only deterministic synchronization points for proving `P1.4e` cancel-vs-grant and restart races
/// without sleeps (`PR-147`, `PR-153`, `PR-156`).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobHookPoint {
    /// Inside `handle_job_start_request`, right before opening the grant transaction.
    BeforeStartGrantTx,
    /// Inside `handle_job_start_request`, after `request_job_start` committed `Granted` and right before
    /// `job.start_grant` is written on the socket.
    AfterStartGrantCommitBeforeSend,
    /// Inside `replay_after_hello`, right after owed cancels + reminders and before `sent_offers` are written.
    BeforeReconnectOfferSend,
    /// Inside `dispatch_device_jobs`, after `claim_queued_jobs` committed `sent` and before writing offers.
    AfterClaimBeforeOfferSend,
}

#[cfg(test)]
pub(crate) type JobHook =
    Arc<dyn Fn(JobHookPoint, &Id) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitFault {
    /// Actually commit in PostgreSQL, then return `Err(Unavailable)` as if the commit reply was lost.
    CommitThenError,
    /// Roll back in PostgreSQL and return `Err(Unavailable)` as a confirmed failed commit.
    RollbackAndError,
}

#[cfg(test)]
async fn commit_with_fault(
    tx: ownrmm_db::TenantTx,
    slot: &std::sync::Mutex<Option<CommitFault>>,
) -> Result<(), ownrmm_db::ErrorKind> {
    let fault = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
    match fault {
        None => tx.commit().await.map_err(|err| err.kind()),
        Some(CommitFault::CommitThenError) => {
            tx.commit().await.map_err(|err| err.kind())?;
            Err(ownrmm_db::ErrorKind::Unavailable)
        }
        Some(CommitFault::RollbackAndError) => {
            let _ = tx.rollback().await;
            Err(ownrmm_db::ErrorKind::Unavailable)
        }
    }
}

#[cfg(test)]
async fn fire_job_hook(state: &Shared, point: JobHookPoint, id: &Id) {
    let hook = state.job_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    if let Some(hook) = hook {
        hook(point, id).await;
    }
}

/// Executes the full lifecycle of one upgraded agent channel connection inside the listener's own task.
async fn run_channel(state: AppState, client: ClientKey, protocol_version: u32, stream: Stream, pending: Pending) {
    let shared = state.0.clone();
    let mut ws = ServerWs::new(stream, HANDSHAKE_FRAME_BYTES, HANDSHAKE_FRAME_BYTES);
    let handshake_deadline = Instant::now() + shared.bounds.channel_handshake_timeout;

    // Step 1: perform challenge-response handshake within `channel_handshake_timeout` (PR-43, PR-161).
    let Some(auth_ctx) = run_handshake(&shared, client, protocol_version, &mut ws, &pending, handshake_deadline).await
    else {
        ws.finish_close(shared.bounds.channel_close_timeout).await;
        return;
    };

    // Upgrade is now established (welcome has been written and flushed): exit Stage::Upgrade (AGENTS.md §8).
    pending.established();

    // Raise WebSocket frame bounds to negotiated EffectiveLimits (PR-140).
    let max_recv = usize::try_from(auth_ctx.effective_limits.frame_bytes_to_server).unwrap_or(HANDSHAKE_FRAME_BYTES);
    let max_send = usize::try_from(auth_ctx.effective_limits.frame_bytes_to_agent).unwrap_or(HANDSHAKE_FRAME_BYTES);
    ws.set_limits(max_recv, max_send);

    // Step 2: run the established authenticated session loop. Boxed (`SR-002`, `TM-11`) so unauthenticated
    // connections do not allocate the post-auth async state machine before authentication succeeds.
    Box::pin(run_established(&shared, auth_ctx, &mut ws, &pending)).await;

    // The device is unregistered and shown as disconnected by now; only the socket is kept, so that the close
    // frame reaches an agent that was still sending (PR-110, PR-112).
    ws.finish_close(shared.bounds.channel_close_timeout).await;
}

struct AuthenticatedCtx {
    scope: TenantScope,
    device_id: Id,
    session_id: Id,
    generation: u64,
    /// `true` once `devices.agent_removed_at IS NOT NULL`: restricts the channel to `hello` +
    /// `agent.uninstall_report` lost-ack retries only (`PR-186.3`).
    agent_removed: bool,
    outbound_rx: mpsc::Receiver<QueuedFrame>,
    signal: Arc<ChannelSignal>,
    job_wake: Arc<Notify>,
    policy_wake: Arc<Notify>,
    trust_wake: Arc<Notify>,
    /// The terminals of this connection (`RT-56`).
    terminals: Arc<TerminalLink>,
    /// What the device said last on this connection about signed-script mode.
    trust_reported: Option<TrustReportFrame>,
    /// The last `(update.status, rollout_epoch)` of this connection that was stored. Identical repeats at the
    /// same `rollout_epoch` ask the database nothing (`TM-10`, `TM-13`, `UP-34.1`).
    update_stored: Option<(UpdateStatus, u64)>,
    /// The offer of a rollout that this connection has carried and that is not answered yet (`PR-226`).
    offered: Option<(Id, Version)>,
    /// Whether the device is left alone because it could not judge a job yet (`PR-204`, item 2), and not because it was busy.
    waits_to_judge: bool,
    effective_limits: EffectiveLimits,
    _registration: RegistrationGuard,
}

async fn close_with(ws: &mut ServerWs<Stream>, code: u16, reason: &str) {
    let _ = ws.send_close(code, reason, CLOSE_WRITE_TIMEOUT).await;
}

/// Runs the pre-`welcome` Ed25519 challenge-response handshake (`PR-43` to `PR-51`, `PR-126`, `PR-127`,
/// `PR-134`, `PR-149`, `PR-160`, `PR-161`).
async fn run_handshake(
    state: &Arc<Shared>,
    client: ClientKey,
    protocol_version: u32,
    ws: &mut ServerWs<Stream>,
    pending: &Pending,
    deadline: Instant,
) -> Option<AuthenticatedCtx> {
    // PR-127: refuse any data frame that arrived before the server sent `challenge` (draining leading Ping/Pong).
    match ws.check_early_frames(CLOSE_WRITE_TIMEOUT).await {
        EarlyFrame::UnexpectedData => {
            state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
            close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
            return None;
        }
        EarlyFrame::Eof => return None,
        EarlyFrame::None => {}
    }

    // PR-44: server speaks first with `challenge`.
    let Ok(nonce_bytes) = random_bytes::<32>() else {
        close_with(ws, close::GOING_AWAY, "going away").await;
        return None;
    };
    let challenge = Challenge { nonce: FixedBytes(nonce_bytes), server_time_ms: state.wall.now_ms() };
    let Ok(challenge_bytes) = challenge.encode() else {
        close_with(ws, close::GOING_AWAY, "going away").await;
        return None;
    };
    let send_timeout = deadline.saturating_duration_since(Instant::now()).min(state.bounds.channel_write_timeout);
    if send_timeout.is_zero() {
        close_with(ws, close::TIMEOUT, "timeout").await;
        return None;
    }
    if ws.send_text(&challenge_bytes, send_timeout).await.is_err() {
        return None;
    }

    // PR-43, PR-45, PR-127: read exactly one frame (<= 4 KiB) before `deadline`.
    let mut control_frames: u32 = 0;
    let auth_bytes = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
            close_with(ws, close::TIMEOUT, "timeout").await;
            return None;
        }
        let sleep = tokio::time::sleep(remaining);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            () = pending.closing() => {
                close_with(ws, close::GOING_AWAY, "going away").await;
                return None;
            }
            () = &mut sleep => {
                state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
                close_with(ws, close::TIMEOUT, "timeout").await;
                return None;
            }
            event = ws.recv() => match event {
                Ok(WsEvent::Text(bytes)) => break bytes,
                Ok(WsEvent::Ping(payload)) => {
                    control_frames = control_frames.saturating_add(1);
                    if control_frames > state.bounds.channel_handshake_control_frames {
                        state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
                        close_with(ws, close::RATE_LIMITED, "rate limited").await;
                        return None;
                    }
                    // PR-64: answer Ping with Pong without resetting the handshake deadline.
                    let w = deadline.saturating_duration_since(Instant::now()).min(CLOSE_WRITE_TIMEOUT);
                    if w.is_zero() || ws.send_pong(&payload, w).await.is_err() {
                        return None;
                    }
                }
                Ok(WsEvent::Pong(_)) => {
                    control_frames = control_frames.saturating_add(1);
                    if control_frames > state.bounds.channel_handshake_control_frames {
                        state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
                        close_with(ws, close::RATE_LIMITED, "rate limited").await;
                        return None;
                    }
                }
                Ok(WsEvent::Closed { code, .. }) => {
                    if let Some(c) = code {
                        let _ = ws.send_close(c, "", CLOSE_WRITE_TIMEOUT).await;
                    } else {
                        let _ = ws.send_empty_close(CLOSE_WRITE_TIMEOUT).await;
                    }
                    return None;
                }
                Err(WsError::MessageTooLarge) => {
                    state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
                    close_with(ws, close::TOO_LARGE, "too large").await;
                    return None;
                }
                Err(WsError::BinaryNotAllowed | WsError::ProtocolError | WsError::InvalidUtf8) => {
                    state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
                    close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
                    return None;
                }
                Err(WsError::UnexpectedEof | WsError::Io(_) | WsError::WriteTimeout) => return None,
            }
        }
    };

    // PR-127: decode `auth` (must be `t == "auth"` and valid Envelope within 4 KiB).
    let auth = match Auth::decode(&auth_bytes) {
        Ok(auth) => auth,
        Err(ownrmm_proto::DecodeError::TooLarge) => {
            state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
            close_with(ws, close::TOO_LARGE, "too large").await;
            return None;
        }
        Err(_) => {
            state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
            close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
            return None;
        }
    };

    // Box the post-auth DB verification & registration step (`SR-002`, `TM-11`) so connections stalled
    // before sending `auth` do not allocate the DB/transaction future state machine.
    Box::pin(finish_handshake(state, client, protocol_version, &challenge, auth, ws, pending, deadline)).await
}

#[expect(clippy::too_many_arguments, reason = "internal split of run_handshake to box post-auth DB state")]
async fn finish_handshake(
    state: &Arc<Shared>,
    client: ClientKey,
    protocol_version: u32,
    challenge: &Challenge,
    auth: Auth,
    ws: &mut ServerWs<Stream>,
    pending: &Pending,
    deadline: Instant,
) -> Option<AuthenticatedCtx> {
    // Protocol section 16: if this client address exceeded 30 failed handshakes in a minute, slow it to
    // 2 concurrent handshakes for 1 full minute without refusing with 429.
    let _slow_permit = if let Some(gate) = state.handshake_failures.slow_gate(client, state.clock.monotonic_ms()) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            drop(gate);
            state.handshake_failures.release_if_idle(client);
            close_with(ws, close::TIMEOUT, "timeout").await;
            return None;
        }
        let acquire_outcome = {
            let sleep = tokio::time::sleep(remaining);
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                () = pending.closing() => Err(true),
                () = &mut sleep => Err(false),
                acquired = gate.acquire_owned() => Ok(acquired),
            }
        };
        let acquired_permit = match acquire_outcome {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                state.handshake_failures.release_if_idle(client);
                return None;
            }
            Err(closing) => {
                state.handshake_failures.release_if_idle(client);
                if closing {
                    close_with(ws, close::GOING_AWAY, "going away").await;
                } else {
                    close_with(ws, close::TIMEOUT, "timeout").await;
                }
                return None;
            }
        };
        Some(SlowPermit { state: state.clone(), client, permit: Some(acquired_permit) })
    } else {
        None
    };

    // Protocol section 16 / MT-104: at most 4 enrollments/handshakes in their DB step server-wide, waiting
    // up to the remaining handshake time (and capped by `agent_db_wait`).
    let db_wait = deadline.saturating_duration_since(Instant::now()).min(state.bounds.agent_db_wait);
    if db_wait.is_zero() {
        close_with(ws, close::TIMEOUT, "timeout").await;
        return None;
    }
    let db_permit = {
        let sleep = tokio::time::sleep(db_wait);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            () = pending.closing() => {
                close_with(ws, close::GOING_AWAY, "going away").await;
                return None;
            }
            () = &mut sleep => {
                close_with(ws, close::TIMEOUT, "timeout").await;
                return None;
            }
            acquired = state.agent_db_slots.clone().acquire_owned() => match acquired {
                Ok(permit) => permit,
                Err(_) => return None,
            }
        }
    };

    let expectation =
        HandshakeExpectation { nonce: &challenge.nonce, audience: &state.agent_origin, protocol: protocol_version };

    // PR-47, PR-48, MT-39: pre-tenant lookup of `key_id`. Invalid UUID or unknown device verifies against
    // the fixed dummy key and closes `4401` with no audit entry.
    let Ok(claimed_device) = auth.claimed_device() else {
        let _ = auth.verify(&state.handshake_dummy_key, &expectation);
        state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
        note_unaudited_handshake_failure(state, UnauditedHandshakeFailure::UnknownDevice);
        close_with(ws, close::NOT_AUTHENTICATED, "not authenticated").await;
        return None;
    };

    let (scope, device) = lookup_handshake_device(state, &claimed_device, ws).await?;
    let (scope, device) = match (scope, device) {
        (Some(scope), Some(device)) => (scope, device),
        _ => {
            let _ = auth.verify(&state.handshake_dummy_key, &expectation);
            state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
            note_unaudited_handshake_failure(state, UnauditedHandshakeFailure::UnknownDevice);
            close_with(ws, close::NOT_AUTHENTICATED, "not authenticated").await;
            return None;
        }
    };

    // PR-47, PR-48: strict Ed25519 signature and claims verification against the device's stored key.
    let Ok(public_key) = PublicKey::from_bytes(KeyFamily::Device, &device.public_key) else {
        state.log.error("stored_device_key_invalid", &[]);
        close_with(ws, close::GOING_AWAY, "going away").await;
        return None;
    };
    if let Err(err) = auth.verify(&public_key, &expectation) {
        let reason = match err {
            HandshakeError::Signature(_) => HandshakeFailureReason::BadSignature,
            HandshakeError::Payload
            | HandshakeError::Device
            | HandshakeError::Nonce
            | HandshakeError::Audience
            | HandshakeError::Protocol => HandshakeFailureReason::BadClaims,
        };
        state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
        audit_handshake_failure(state, &scope, &device, reason, client).await;
        close_with(ws, close::NOT_AUTHENTICATED, "not authenticated").await;
        return None;
    }

    // PR-49, MT-7, MT-39: only after signature verification passes do we report `4403` for revoked devices
    // or archived tenants.
    if device.revoked || device.tenant_archived {
        state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
        audit_handshake_failure(state, &scope, &device, HandshakeFailureReason::Revoked, client).await;
        close_with(ws, close::REVOKED, "revoked").await;
        return None;
    }

    // PR-127: refuse a second data frame sent before `welcome` (even after a leading control frame).
    match ws.check_early_frames(CLOSE_WRITE_TIMEOUT).await {
        EarlyFrame::UnexpectedData => {
            state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
            close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
            return None;
        }
        EarlyFrame::Eof => return None,
        EarlyFrame::None => {}
    }

    let Ok(session_id) = new_id() else {
        close_with(ws, close::GOING_AWAY, "going away").await;
        return None;
    };
    let tenant_id = scope.tenant().clone();

    #[cfg(test)]
    fire_hook(state, HandshakeHookPoint::BeforeRegister, &device.id).await;

    // PR-51, PR-134, PR-160: register the new connection BEFORE the second revocation check.
    let (outbound_rx, signal, job_wake, mut registered) = state.channels.register(
        scope.clone(),
        device.id.clone(),
        session_id.clone(),
        protocol_version,
        state.wall.now_ms(),
        state.clock.monotonic_ms(),
    );
    let registration = RegistrationGuard {
        registry: state.channels.clone(),
        tenant_id: tenant_id.clone(),
        device_id: device.id.clone(),
        session_id: session_id.clone(),
    };

    #[cfg(test)]
    fire_hook(state, HandshakeHookPoint::AfterRegisterBeforeRecheck, &device.id).await;

    // PR-134: re-read the device's revocation / archive / removal state AFTER registering and BEFORE sending `welcome`.
    let rechecked = match recheck_device_active(state, &scope, &device.id).await {
        Ok(active) => active,
        Err(()) => {
            close_with(ws, close::GOING_AWAY, "going away").await;
            return None;
        }
    };
    let Some(agent_removed) = rechecked else {
        // PR-160: close both this connection and any displaced C1 in its 5-second ping window with `4403`.
        state.channels.revoke_device(&tenant_id, &device.id);
        state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
        audit_handshake_failure(state, &scope, &device, HandshakeFailureReason::Revoked, client).await;
        close_with(ws, close::REVOKED, "revoked").await;
        return None;
    };
    if signal.is_revoked() {
        // PR-160: close both this connection and any displaced C1 in its 5-second ping window with `4403`.
        state.channels.revoke_device(&tenant_id, &device.id);
        state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
        audit_handshake_failure(state, &scope, &device, HandshakeFailureReason::Revoked, client).await;
        close_with(ws, close::REVOKED, "revoked").await;
        return None;
    }

    // PR-149, MT-105, PR-186.3: persist `last_protocol_version` only when it changed and the agent is not
    // already confirmed removed.
    if !agent_removed && device.last_protocol_version != Some(protocol_version) {
        match record_protocol_version_db(state, &scope, &device.id, protocol_version).await {
            ProtocolVersionUpdate::Updated => {}
            ProtocolVersionUpdate::TenantArchived => {
                state.channels.revoke_device(&tenant_id, &device.id);
                note_unaudited_handshake_failure(state, UnauditedHandshakeFailure::ArchivedTenant);
                close_with(ws, close::REVOKED, "revoked").await;
                return None;
            }
            ProtocolVersionUpdate::DbError => {
                close_with(ws, close::GOING_AWAY, "going away").await;
                return None;
            }
        }
    }

    // PR-51, PR-160: if this replacement reached 3+ within 10 minutes, persist durable `duplicate_identity`
    // alert and audit entry before sending `welcome`, and report the commit outcome to displaced `C1`.
    if let Some(disp) = registered.displaced.take()
        && let Some(reporter) = disp.rapid_replace_outcome
    {
        let persisted = persist_duplicate_identity(
            state,
            &scope,
            &device.id,
            DuplicateTrigger::RapidReplace,
            disp.replacements_in_window,
            &session_id,
            &disp.previous_session_id,
        )
        .await;
        reporter.finish(persisted);
    }

    // Release DB admission and slowdown permits before writing `welcome` and entering the session loop.
    drop(db_permit);
    drop(_slow_permit);

    #[cfg(test)]
    fire_hook(state, HandshakeHookPoint::AfterRecheckBeforeWelcome, &device.id).await;

    // PR-127: re-check for any second data frame that arrived during the DB round-trips above.
    match ws.check_early_frames(CLOSE_WRITE_TIMEOUT).await {
        EarlyFrame::UnexpectedData => {
            state.handshake_failures.record_failure(client, state.clock.monotonic_ms());
            close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
            return None;
        }
        EarlyFrame::Eof => return None,
        EarlyFrame::None => {}
    }

    // Check handshake deadline and revocation signal one final time before committing `welcome` to the wire.
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        close_with(ws, close::TIMEOUT, "timeout").await;
        return None;
    }
    if signal.is_revoked() {
        state.channels.revoke_device(&tenant_id, &device.id);
        close_with(ws, close::REVOKED, "revoked").await;
        return None;
    }

    let welcome_limits = state.bounds.welcome_limits();
    let effective_limits = welcome_limits.effective();
    let welcome = Welcome {
        session_id: session_id.clone(),
        server_time_ms: state.wall.now_ms(),
        heartbeat_interval_s: state.bounds.channel_heartbeat_interval_s,
        limits: welcome_limits,
        features: state.channel_features().into_iter().map(str::to_owned).collect(),
    };
    let Ok(welcome_bytes) = welcome.encode() else {
        close_with(ws, close::GOING_AWAY, "going away").await;
        return None;
    };
    let write_budget = deadline.saturating_duration_since(Instant::now()).min(state.bounds.channel_write_timeout);
    if write_budget.is_zero() {
        close_with(ws, close::TIMEOUT, "timeout").await;
        return None;
    }
    if ws.send_text(&welcome_bytes, write_budget).await.is_err() {
        return None;
    }

    Some(AuthenticatedCtx {
        scope,
        device_id: device.id,
        session_id,
        generation: registered.generation,
        agent_removed,
        outbound_rx,
        signal,
        job_wake,
        policy_wake: registered.policy_wake,
        trust_wake: registered.trust_wake,
        terminals: registered.terminals,
        trust_reported: None,
        update_stored: None,
        offered: None,
        waits_to_judge: false,
        effective_limits,
        _registration: registration,
    })
}

async fn lookup_handshake_device(
    state: &Shared,
    device_id: &Id,
    ws: &mut ServerWs<Stream>,
) -> Option<(Option<TenantScope>, Option<HandshakeDevice>)> {
    let scope = match TenantScope::for_device(&state.db, device_id).await {
        Ok(Some(scope)) => scope,
        Ok(None) => return Some((None, None)),
        Err(err) => {
            state.log.error("handshake_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            close_with(ws, close::GOING_AWAY, "going away").await;
            return None;
        }
    };
    let mut tx = match scope.begin_read(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("handshake_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            close_with(ws, close::GOING_AWAY, "going away").await;
            return None;
        }
    };
    let device = match tx.device_for_handshake(device_id).await {
        Ok(device) => {
            let _ = tx.rollback().await;
            device
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("handshake_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            close_with(ws, close::GOING_AWAY, "going away").await;
            return None;
        }
    };
    Some((Some(scope), device))
}

async fn recheck_device_active(state: &Shared, scope: &TenantScope, device_id: &Id) -> Result<Option<bool>, ()> {
    let mut tx = scope.begin_read(&state.db).await.map_err(|err| {
        state.log.error("handshake_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
    })?;
    let res = tx.device_for_handshake(device_id).await;
    let _ = tx.rollback().await;
    match res {
        Ok(Some(dev)) if !dev.revoked && !dev.tenant_archived => Ok(Some(dev.agent_removed)),
        Ok(_) => Ok(None),
        Err(err) => {
            state.log.error("handshake_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            Err(())
        }
    }
}

enum ProtocolVersionUpdate {
    Updated,
    TenantArchived,
    DbError,
}

async fn record_protocol_version_db(
    state: &Shared,
    scope: &TenantScope,
    device_id: &Id,
    version: u32,
) -> ProtocolVersionUpdate {
    if scope.is_read_only() {
        return ProtocolVersionUpdate::TenantArchived;
    }
    let Ok(mut tx) = scope.begin(&state.db).await else {
        return ProtocolVersionUpdate::DbError;
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return ProtocolVersionUpdate::TenantArchived;
        }
        Err(_) => {
            let _ = tx.rollback().await;
            return ProtocolVersionUpdate::DbError;
        }
    }
    if tx.record_protocol_version(device_id, version).await.is_err() {
        let _ = tx.rollback().await;
        return ProtocolVersionUpdate::DbError;
    }
    match tx.commit().await {
        Ok(()) => ProtocolVersionUpdate::Updated,
        Err(_) => ProtocolVersionUpdate::DbError,
    }
}

/// PR-127, PR-161, MT-105: audits `device.handshake_failed` at most once per hour for a known device in an
/// active tenant. Uses the read-only lookup's timestamp to skip opening a write transaction during cooldown.
async fn audit_handshake_failure(
    state: &Shared,
    scope: &TenantScope,
    device: &HandshakeDevice,
    reason: HandshakeFailureReason,
    client: ClientKey,
) {
    if device.tenant_archived || scope.is_read_only() {
        note_unaudited_handshake_failure(state, UnauditedHandshakeFailure::ArchivedTenant);
        return;
    }
    let now_ms = state.wall.now_ms();
    let due = device
        .last_handshake_failure_audit_ms
        .is_none_or(|last| last.checked_add(HANDSHAKE_FAILURE_AUDIT_COOLDOWN_MS).is_some_and(|at| now_ms >= at));
    if !due {
        note_unaudited_handshake_failure(state, UnauditedHandshakeFailure::CooldownSuppressed);
        return;
    }
    let Ok(mut tx) = scope.begin(&state.db).await else {
        return;
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            note_unaudited_handshake_failure(state, UnauditedHandshakeFailure::ArchivedTenant);
            return;
        }
        Err(_) => {
            let _ = tx.rollback().await;
            return;
        }
    }
    let committed_now = state.wall.now_ms();
    match tx.record_handshake_failure_audit(&device.id, reason, &client.short(), committed_now).await {
        Ok(true) => {
            let _ = tx.commit().await;
        }
        Ok(false) => {
            let _ = tx.rollback().await;
            note_unaudited_handshake_failure(state, UnauditedHandshakeFailure::CooldownSuppressed);
        }
        Err(_) => {
            let _ = tx.rollback().await;
        }
    }
}

/// PR-51, PR-160, MT-105: durably upserts the `duplicate_identity` alert and writes its audit entry when due.
/// Returns `true` iff the transaction committed durably.
async fn persist_duplicate_identity(
    state: &Shared,
    scope: &TenantScope,
    device_id: &Id,
    trigger: DuplicateTrigger,
    replacements_in_window: u32,
    new_session_id: &Id,
    previous_session_id: &Id,
) -> bool {
    if scope.is_read_only() {
        return false;
    }
    #[cfg(test)]
    if trigger == DuplicateTrigger::RapidReplace
        && state.fail_next_rapid_replace.swap(false, std::sync::atomic::Ordering::AcqRel)
    {
        return false;
    }
    let Ok(alert_id) = new_id() else {
        return false;
    };
    let Ok(mut tx) = scope.begin(&state.db).await else {
        return false;
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        _ => {
            let _ = tx.rollback().await;
            return false;
        }
    }
    let event = DuplicateIdentityEvent {
        alert_id,
        device_id: device_id.clone(),
        trigger,
        replacements_in_window,
        new_session_id: new_session_id.clone(),
        previous_session_id: previous_session_id.clone(),
        now_ms: state.wall.now_ms(),
    };
    match tx.record_duplicate_identity(&event).await {
        Ok(Some(recorded)) => {
            // AL-29.2: a new alert does not wait for the delivery sweep.
            if tx.commit().await.is_ok() {
                if recorded.opened {
                    state.delivery.request_fanout();
                }
                true
            } else {
                false
            }
        }
        Ok(None) | Err(_) => {
            let _ = tx.rollback().await;
            false
        }
    }
}

/// Encodes and sends one server frame on an established connection.
pub(crate) async fn send_server_frame(
    ws: &mut ServerWs<Stream>,
    limits: &EffectiveLimits,
    send_seq: &mut u64,
    re: Option<u64>,
    frame: ServerFrame,
    timeout: Duration,
) -> Result<(), WsError> {
    let seq = *send_seq;
    let Ok(encoded) = Framed { seq, re, frame }.encode(limits) else {
        return Err(WsError::ProtocolError);
    };
    ws.send_text(&encoded, timeout).await?;
    *send_seq = send_seq.saturating_add(1);
    Ok(())
}

/// Sends `bye` (PR-106) and then the matching WebSocket Close frame (PR-118).
async fn send_bye_and_close(
    ws: &mut ServerWs<Stream>,
    limits: &EffectiveLimits,
    send_seq: &mut u64,
    reason: ByeReason,
    retry_after_s: u32,
    code: u16,
    close_reason: &str,
) {
    if send_server_frame(
        ws,
        limits,
        send_seq,
        None,
        ServerFrame::Bye(Bye { reason, retry_after_s }),
        CLOSE_WRITE_TIMEOUT,
    )
    .await
    .is_ok()
    {
        close_with(ws, code, close_reason).await;
    }
}

/// Runs the established authenticated session loop (`PR-54` to `PR-69`, `PR-106`, `PR-115` to `PR-122`,
/// `PR-149`, `PR-160`).
async fn run_established(state: &Arc<Shared>, mut ctx: AuthenticatedCtx, ws: &mut ServerWs<Stream>, pending: &Pending) {
    // MT-40: record connected presence only if this connection has not already been displaced or revoked during
    // handshake, and declare `_presence` inside `run_established` so it drops strictly BEFORE `ctx._registration`
    // (`note_disconnected` always completes before `channels.unregister`).
    let _presence = if ctx.signal.current().is_none() && !ctx.agent_removed {
        state.presence.note_connected(
            ctx.scope.tenant().clone(),
            ctx.device_id.clone(),
            ctx.session_id.clone(),
            ctx.generation,
            state.wall.now_ms(),
        );
        Some(PresenceGuard {
            state: state.clone(),
            device_id: ctx.device_id.clone(),
            session_id: ctx.session_id.clone(),
        })
    } else {
        None
    };

    let mut send_seq: u64 = 1;
    let mut recv_seq = SeqCheck::new();
    let mut frame_rate = FrameRateLimiter::new(
        state.bounds.channel_frames_per_second,
        state.bounds.channel_frames_burst,
        state.clock.monotonic_ms(),
    );
    let mut control_rate =
        FrameRateLimiter::per_minute(state.bounds.channel_control_frames_per_minute, state.clock.monotonic_ms());
    let mut errors_sent: VecDeque<u64> = VecDeque::new();
    let mut hello_received = false;
    let mut negotiated_features: BTreeSet<String> = BTreeSet::new();
    let mut last_journal_id: Option<Id> = None;
    let mut last_hello_mono_ms: Option<u64> = None;
    let mut last_heartbeat_mono_ms: Option<u64> = None;
    let mut last_reported_policy_sha256: Option<Sha256Hex> = None;
    let mut last_compiled_policy_sha256: Option<Sha256Hex> = None;
    let mut policy_retry_deadline: Option<Instant> = None;
    let mut trust = TrustOnItsWay::default();
    let mut last_hello_fallback: Option<DefenderHelloFallback> = None;
    let mut assembler = SectionAssembler::new();
    let mut assembly_permit: Option<OwnedSemaphorePermit> = None;
    let mut assembly_active_key: Option<(InventorySection, u64)> = None;
    let mut assembly_deadline: Option<Instant> = None;

    let half_heartbeat_ms = u64::from(state.bounds.channel_heartbeat_interval_s).saturating_mul(500);
    let hello_min_interval_ms = u64::try_from(state.bounds.channel_hello_min_interval.as_millis()).unwrap_or(u64::MAX);
    let max_errors_per_minute = usize::try_from(state.bounds.channel_errors_per_minute).unwrap_or(10);
    let assembly_timeout_ms = u64::try_from(state.bounds.inventory_assembly_timeout.as_millis()).unwrap_or(u64::MAX);

    let hello_deadline = Instant::now() + state.bounds.channel_hello_timeout;
    let mut silence_deadline = Instant::now() + state.bounds.channel_silence_timeout;

    loop {
        let now_inst = Instant::now();
        let base_deadline = if hello_received { silence_deadline } else { hello_deadline.min(silence_deadline) };
        let backoff_deadline =
            if !ctx.agent_removed && hello_received && negotiated_features.contains(START_GRANT_FEATURE) {
                match state.channels.poll_job_backoff(&ctx.device_id, &ctx.session_id, now_inst) {
                    BackoffStatus::None => None,
                    BackoffStatus::Pending(deadline) => Some(deadline),
                    BackoffStatus::ExpiredNow => {
                        ctx.job_wake.notify_one();
                        None
                    }
                }
            } else {
                None
            };
        let mut active_deadline = match assembly_deadline {
            Some(ad) => base_deadline.min(ad),
            None => base_deadline,
        };
        if let Some(bd) = backoff_deadline {
            active_deadline = active_deadline.min(bd);
        }
        if let Some(pd) = policy_retry_deadline {
            active_deadline = active_deadline.min(pd);
        }
        if let Some(retry) = trust.next_retry() {
            active_deadline = active_deadline.min(retry);
        }
        let timer = tokio::time::sleep_until(active_deadline);
        tokio::pin!(timer);

        tokio::select! {
            biased;
            signal = ctx.signal.wait_any() => match signal {
                ControlSignal::Revoked => {
                    close_with(ws, close::REVOKED, "revoked").await;
                    return;
                }
                ControlSignal::Displaced { new_session_id, replacements_in_window, rapid_replace_outcome } => {
                    assembler.clear();
                    drop(assembly_permit.take());
                    run_displaced_probe(
                        state,
                        &ctx,
                        ws,
                        pending,
                        &mut send_seq,
                        &new_session_id,
                        replacements_in_window,
                        rapid_replace_outcome,
                    )
                    .await;
                    return;
                }
                ControlSignal::QueueOverflow => {
                    // PR-115: outbound queue full -> send `bye(rate_limited)` and close `4429`.
                    send_bye_and_close(
                        ws,
                        &ctx.effective_limits,
                        &mut send_seq,
                        ByeReason::RateLimited,
                        RATE_LIMIT_BYE_RETRY_S,
                        close::RATE_LIMITED,
                        "rate limited",
                    )
                    .await;
                    return;
                }
            },
            () = pending.closing() => {
                // PR-106, PR-118: graceful shutdown sends `bye(restart)` + close code `1012`.
                send_bye_and_close(
                    ws,
                    &ctx.effective_limits,
                    &mut send_seq,
                    ByeReason::Restart,
                    0,
                    close::SERVICE_RESTART,
                    "service restart",
                )
                .await;
                return;
            }
            outbound = ctx.outbound_rx.recv() => {
                if let Some(queued) = outbound {
                    let feature_ok = queued
                        .frame
                        .feature()
                        .is_none_or(|feature| negotiated_features.contains(feature))
                        && (!matches!(queued.frame, ServerFrame::JobOffer(JobOffer::Full(_)))
                            || negotiated_features.contains(START_GRANT_FEATURE));
                    if !ctx.agent_removed && feature_ok {
                        let uninstall_req_id = match &queued.frame {
                            ServerFrame::AgentUninstall(cmd) => Some(cmd.request_id.clone()),
                            _ => None,
                        };
                        if send_server_frame(
                            ws,
                            &ctx.effective_limits,
                            &mut send_seq,
                            queued.re,
                            queued.frame,
                            state.bounds.channel_write_timeout,
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                        if queued.offer.is_some() {
                            // The same words as before are news now (`UP-34`, item 3).
                            ctx.update_stored = None;
                            ctx.offered = queued.offer;
                        }
                        if let Some(req_id) = uninstall_req_id {
                            mark_uninstall_request_dispatched_best_effort(
                                state,
                                &ctx.scope,
                                &ctx.device_id,
                                &req_id,
                            )
                            .await;
                        }
                    }
                }
            }
            () = ctx.terminals.ready(state) => {
                if ctx.terminals.write_next(state, ws, &ctx.effective_limits, &mut send_seq).await.is_err() {
                    return;
                }
            }
            () = ctx.job_wake.notified(), if !ctx.agent_removed && hello_received && negotiated_features.contains(START_GRANT_FEATURE) && !state.scheduler.is_quarantined() => {
                match dispatch_device_jobs(state, &ctx, ws, pending, &mut send_seq, &negotiated_features).await {
                    JobStep::Continue => {}
                    JobStep::CloseRevoked => {
                        close_with(ws, close::REVOKED, "revoked").await;
                        return;
                    }
                    JobStep::CloseGoingAway => {
                        close_with(ws, close::GOING_AWAY, "going away").await;
                        return;
                    }
                    JobStep::Closed => return,
                }
            }
            () = ctx.policy_wake.notified(), if !ctx.agent_removed && hello_received => {
                match deliver_policy_if_due(
                    state,
                    &ctx,
                    ws,
                    &mut send_seq,
                    &mut last_compiled_policy_sha256,
                    &mut policy_retry_deadline,
                    negotiated_features.contains(PROTECTION_FLOOR_FEATURE),
                    &mut trust,
                )
                .await
                {
                    JobStep::Continue => {}
                    JobStep::CloseRevoked => {
                        close_with(ws, close::REVOKED, "revoked").await;
                        return;
                    }
                    JobStep::CloseGoingAway => {
                        close_with(ws, close::GOING_AWAY, "going away").await;
                        return;
                    }
                    JobStep::Closed => return,
                }
            }
            () = ctx.trust_wake.notified(), if !ctx.agent_removed && hello_received && negotiated_features.contains(SIGNED_MODE_FEATURE) => {
                let pf_negotiated = negotiated_features.contains(PROTECTION_FLOOR_FEATURE);
                match deliver_trust_if_due(state, &ctx, ws, &mut send_seq, pf_negotiated, &mut trust).await {
                    JobStep::Continue => {
                        if !trust.gates_policy() && std::mem::take(&mut trust.policy_deferred) {
                            ctx.policy_wake.notify_one();
                        }
                    }
                    JobStep::CloseRevoked => {
                        close_with(ws, close::REVOKED, "revoked").await;
                        return;
                    }
                    JobStep::CloseGoingAway => {
                        close_with(ws, close::GOING_AWAY, "going away").await;
                        return;
                    }
                    JobStep::Closed => return,
                }
            }
            () = &mut timer => {
                let now_inst = Instant::now();
                if now_inst >= base_deadline {
                    // PR-58 (missing hello) or PR-63 (connection silent for 2.5 heartbeat intervals).
                    close_with(ws, close::TIMEOUT, "timeout").await;
                    return;
                }
                // IN-9, PR-165: fixed 30-second assembly deadline expired; drop partial buffer and release
                // the global assembly slot even if the agent went silent.
                if assembly_deadline.is_some_and(|ad| now_inst >= ad) {
                    assembler.clear();
                    assembly_permit = None;
                    assembly_active_key = None;
                    assembly_deadline = None;
                }
                // PR-76, PR-145: busy or journal_full 5-minute retry backoff expired; clear and wake dispatch.
                if backoff_deadline.is_some_and(|bd| now_inst >= bd)
                    && matches!(
                        state.channels.poll_job_backoff(&ctx.device_id, &ctx.session_id, now_inst),
                        BackoffStatus::ExpiredNow
                    )
                {
                    ctx.job_wake.notify_one();
                }
                // PR-95, PR-175: deferred `policy.set` rate-limit retry timer elapsed; wake policy delivery.
                if policy_retry_deadline.is_some_and(|pd| now_inst >= pd) {
                    policy_retry_deadline = None;
                    if !ctx.agent_removed && hello_received {
                        ctx.policy_wake.notify_one();
                    }
                }
                // PR-201, PR-207: what the PC could not take for a reason that can pass, or never answered, is offered again.
                if trust.retry(now_inst) {
                    ctx.trust_wake.notify_one();
                }
                continue;
            }
            event = ws.recv() => match event {
                Ok(WsEvent::Ping(payload)) => {
                    // PR-64, TM-10: bound Ping/Pong control frames; Ping does NOT reset `hello_deadline` or `silence_deadline`.
                    let now_mono = state.clock.monotonic_ms();
                    if !control_rate.admit(now_mono) {
                        send_bye_and_close(
                            ws,
                            &ctx.effective_limits,
                            &mut send_seq,
                            ByeReason::RateLimited,
                            RATE_LIMIT_BYE_RETRY_S,
                            close::RATE_LIMITED,
                            "rate limited",
                        )
                        .await;
                        return;
                    }
                    ctx.terminals.note_read(now_mono);
                    if ws.send_pong(&payload, state.bounds.channel_write_timeout).await.is_err() {
                        return;
                    }
                }
                Ok(WsEvent::Pong(payload)) => {
                    // PR-64, TM-10: Pong does not count as a frame for PR-63, but is bounded against control floods.
                    let now_mono = state.clock.monotonic_ms();
                    if !control_rate.admit(now_mono) {
                        send_bye_and_close(
                            ws,
                            &ctx.effective_limits,
                            &mut send_seq,
                            ByeReason::RateLimited,
                            RATE_LIMIT_BYE_RETRY_S,
                            close::RATE_LIMITED,
                            "rate limited",
                        )
                        .await;
                        return;
                    }
                    ctx.terminals.on_pong(&payload, now_mono);
                }
                Ok(WsEvent::Closed { code, .. }) => {
                    if let Some(c) = code {
                        let _ = ws.send_close(c, "", CLOSE_WRITE_TIMEOUT).await;
                    } else {
                        let _ = ws.send_empty_close(CLOSE_WRITE_TIMEOUT).await;
                    }
                    return;
                }
                Ok(WsEvent::Text(bytes)) => {
                    // PR-63: any received protocol frame resets the silence timer.
                    silence_deadline = Instant::now() + state.bounds.channel_silence_timeout;
                    let now_mono = state.clock.monotonic_ms();
                    ctx.terminals.note_read(now_mono);

                    // Protocol section 16: per-connection frame rate limit (20/s sustained, 64 burst -> 4429).
                    if !frame_rate.admit(now_mono) {
                        send_bye_and_close(
                            ws,
                            &ctx.effective_limits,
                            &mut send_seq,
                            ByeReason::RateLimited,
                            RATE_LIMIT_BYE_RETRY_S,
                            close::RATE_LIMITED,
                            "rate limited",
                        )
                        .await;
                        return;
                    }

                    let framed = match decode_agent_frame(&bytes, &ctx.effective_limits) {
                        Ok(framed) => {
                            if recv_seq.accept(framed.seq).is_err() {
                                close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
                                return;
                            }
                            framed
                        }
                        Err(FrameError::TooLarge) => {
                            close_with(ws, close::TOO_LARGE, "too large").await;
                            return;
                        }
                        Err(FrameError::Protocol | FrameError::OfferRefused { .. }) => {
                            close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
                            return;
                        }
                        Err(FrameError::UnknownType { seq }) => {
                            if recv_seq.accept(seq).is_err() {
                                close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
                                return;
                            }
                            if !send_error_bounded(
                                ws,
                                &ctx.effective_limits,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                seq,
                                ErrorFrame::UNKNOWN_TYPE,
                                "unknown frame type",
                                state.bounds.channel_write_timeout,
                            )
                            .await
                            {
                                return;
                            }
                            continue;
                        }
                        Err(FrameError::Invalid { seq }) => {
                            if recv_seq.accept(seq).is_err() {
                                close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
                                return;
                            }
                            if !send_error_bounded(
                                ws,
                                &ctx.effective_limits,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                seq,
                                ErrorFrame::INVALID,
                                "invalid frame",
                                state.bounds.channel_write_timeout,
                            )
                            .await
                            {
                                return;
                            }
                            continue;
                        }
                    };

                    let now_wall = state.wall.now_ms();
                    // PR-63 has already reset the silence timer. MT-109 defers both presence
                    // updates for a marked reading until we know this is an ordinary upload.
                    let daily_reading = if let AgentFrame::InventoryDailyServices(daily) = &framed.frame {
                        Some((daily.cycle_ms, now_wall))
                    } else {
                        state.channels.touch_seen(&ctx.device_id, &ctx.session_id, now_wall);
                        if !ctx.agent_removed {
                            state.presence.note_seen(&ctx.device_id, &ctx.session_id, now_wall);
                        }
                        None
                    };

                    // PR-117: an `error` frame is never answered with an `error` frame.
                    if matches!(framed.frame, AgentFrame::Error(_)) {
                        // One that names a `terminal.open` refuses it (`RT-15`).
                        ctx.terminals.on_frame(framed.re, &framed.frame, Moment::now(state));
                        continue;
                    }

                    // PR-58: the first frame after `welcome` must be `hello`.
                    if !hello_received {
                        if let AgentFrame::Hello(hello) = framed.frame {
                            match handle_hello(
                                state,
                                &mut ctx,
                                ws,
                                pending,
                                &mut send_seq,
                                &hello,
                                &mut negotiated_features,
                                &mut last_journal_id,
                                &mut last_reported_policy_sha256,
                                &mut last_compiled_policy_sha256,
                                &mut policy_retry_deadline,
                                &mut trust,
                                now_wall,
                            )
                            .await
                            {
                                JobStep::Continue => {
                                    hello_received = true;
                                    last_hello_mono_ms = Some(now_mono);
                                    last_hello_fallback = Some(DefenderHelloFallback {
                                        profile: DeviceProfile::from_hello(&hello.os, &hello.capabilities),
                                        boot_time_ms: (hello.boot_time_ms > 0).then_some(hello.boot_time_ms),
                                    });
                                }
                                JobStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                JobStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                                JobStep::Closed => return,
                            }
                        } else if !send_error_bounded(
                            ws,
                            &ctx.effective_limits,
                            &mut send_seq,
                            &mut errors_sent,
                            max_errors_per_minute,
                            now_mono,
                            framed.seq,
                            ErrorFrame::NOT_ALLOWED,
                            "hello must arrive first",
                            state.bounds.channel_write_timeout,
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    }

                    // PR-122, PR-149, PR-167: refuse any frame belonging to a feature not negotiated by both sides.
                    if let Some(feature) = framed.frame.feature()
                        && !negotiated_features.contains(feature)
                    {
                        if !send_error_bounded(
                            ws,
                            &ctx.effective_limits,
                            &mut send_seq,
                            &mut errors_sent,
                            max_errors_per_minute,
                            now_mono,
                            framed.seq,
                            ErrorFrame::NOT_ALLOWED,
                            "feature not negotiated",
                            state.bounds.channel_write_timeout,
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    }

                    // PR-186.3: while `devices.agent_removed_at IS NOT NULL`, only `hello` and
                    // `agent.uninstall_report` (lost-ack retries) are permitted; every other frame answers
                    // `error` `not_allowed` without mutating DB, metrics, inventory, or monitor state.
                    if ctx.agent_removed
                        && !matches!(framed.frame, AgentFrame::Hello(_) | AgentFrame::AgentUninstallReport(_))
                    {
                        if !send_error_bounded(
                            ws,
                            &ctx.effective_limits,
                            &mut send_seq,
                            &mut errors_sent,
                            max_errors_per_minute,
                            now_mono,
                            framed.seq,
                            ErrorFrame::NOT_ALLOWED,
                            "agent already removed",
                            state.bounds.channel_write_timeout,
                        )
                        .await
                        {
                            return;
                        }
                        continue;
                    }

                    match framed.frame {
                        AgentFrame::Hello(hello) => {
                            // PR-69: subsequent `hello` frames allowed at most once per minute.
                            if last_hello_mono_ms
                                .is_some_and(|prev| now_mono.saturating_sub(prev) < hello_min_interval_ms)
                            {
                                if !send_error_bounded(
                                    ws,
                                    &ctx.effective_limits,
                                    &mut send_seq,
                                    &mut errors_sent,
                                    max_errors_per_minute,
                                    now_mono,
                                    framed.seq,
                                    ErrorFrame::INVALID,
                                    "hello too frequent",
                                    state.bounds.channel_write_timeout,
                                )
                                .await
                                {
                                    return;
                                }
                            } else {
                                match handle_hello(
                                    state,
                                    &mut ctx,
                                    ws,
                                    pending,
                                    &mut send_seq,
                                    &hello,
                                    &mut negotiated_features,
                                    &mut last_journal_id,
                                    &mut last_reported_policy_sha256,
                                    &mut last_compiled_policy_sha256,
                                    &mut policy_retry_deadline,
                                    &mut trust,
                                    now_wall,
                                )
                                .await
                                {
                                    JobStep::Continue => {
                                        if !negotiated_features.contains(INVENTORY_FEATURE) {
                                            assembler.clear();
                                            assembly_permit = None;
                                            assembly_active_key = None;
                                            assembly_deadline = None;
                                        }
                                        last_hello_mono_ms = Some(now_mono);
                                        last_hello_fallback = Some(DefenderHelloFallback {
                                            profile: DeviceProfile::from_hello(&hello.os, &hello.capabilities),
                                            boot_time_ms: (hello.boot_time_ms > 0).then_some(hello.boot_time_ms),
                                        });
                                    }
                                    JobStep::CloseRevoked => {
                                        close_with(ws, close::REVOKED, "revoked").await;
                                        return;
                                    }
                                    JobStep::CloseGoingAway => {
                                        close_with(ws, close::GOING_AWAY, "going away").await;
                                        return;
                                    }
                                    JobStep::Closed => return,
                                }
                            }
                        }
                        AgentFrame::Heartbeat(hb) => {
                            // PR-59: a heartbeat less than half an interval after the previous one is invalid.
                            if last_heartbeat_mono_ms
                                .is_some_and(|prev| now_mono.saturating_sub(prev) < half_heartbeat_ms)
                            {
                                if !send_error_bounded(
                                    ws,
                                    &ctx.effective_limits,
                                    &mut send_seq,
                                    &mut errors_sent,
                                    max_errors_per_minute,
                                    now_mono,
                                    framed.seq,
                                    ErrorFrame::INVALID,
                                    "heartbeat too frequent",
                                    state.bounds.channel_write_timeout,
                                )
                                .await
                                {
                                    return;
                                }
                            } else {
                                last_heartbeat_mono_ms = Some(now_mono);
                                let sampled_ms = state.wall.now_ms();
                                // P2.6b, MT-124, PR-60: enqueue bounded metric sample asynchronously before
                                // sending `heartbeat.ack` without touching PostgreSQL on the WebSocket path
                                // or coupling device liveness to metric persistence (`x_insert_metric_samples`
                                // skips revoked devices and archived tenants via `skipped_inactive`).
                                let _ = state.metrics_ingest.enqueue_heartbeat(
                                    ctx.scope.tenant().clone(),
                                    ctx.device_id.clone(),
                                    sampled_ms,
                                    &hb,
                                    now_mono,
                                    &state.log,
                                );
                                // P2.6c, AL-10, AL-15, PR-60, PR-61, PR-63: enqueue bounded heartbeat monitor
                                // evaluations (`disk_space` + canonical `pending_reboot`) asynchronously in O(1)
                                // off the WebSocket path so monitor persistence never stalls `heartbeat.ack` or
                                // couples to device liveness.
                                let _ = state.heartbeat_monitors.enqueue_heartbeat(
                                    ctx.scope.tenant().clone(),
                                    ctx.device_id.clone(),
                                    sampled_ms,
                                    &hb.disks,
                                    hb.pending_reboot,
                                    now_mono,
                                    &state.log,
                                );
                                // PR-61: reply with `heartbeat.ack` carrying `re` and `server_time_ms`.
                                if send_server_frame(
                                    ws,
                                    &ctx.effective_limits,
                                    &mut send_seq,
                                    Some(framed.seq),
                                    ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: sampled_ms }),
                                    state.bounds.channel_write_timeout,
                                )
                                .await
                                .is_err()
                                {
                                    return;
                                }
                                // PR-95, PR-175 item 3: update `reported_policy_sha256` if changed and deliver
                                // `policy.set` if the agent's reported hash differs from the compiled policy.
                                match handle_heartbeat_policy(
                                    state,
                                    &ctx,
                                    ws,
                                    &mut send_seq,
                                    hb.policy_sha256,
                                    &mut last_reported_policy_sha256,
                                    &mut last_compiled_policy_sha256,
                                    &mut policy_retry_deadline,
                                    negotiated_features.contains(PROTECTION_FLOOR_FEATURE),
                                    &mut trust,
                                )
                                .await
                                {
                                    JobStep::Continue => {}
                                    JobStep::CloseRevoked => {
                                        close_with(ws, close::REVOKED, "revoked").await;
                                        return;
                                    }
                                    JobStep::CloseGoingAway => {
                                        close_with(ws, close::GOING_AWAY, "going away").await;
                                        return;
                                    }
                                    JobStep::Closed => return,
                                }
                            }
                        }
                        AgentFrame::InventoryDailyServices(InventoryDailyServices { chunk, .. })
                        | AgentFrame::InventoryChunk(chunk) => {
                            let step = handle_inventory_chunk(
                                state,
                                &ctx,
                                chunk,
                                daily_reading,
                                &mut assembler,
                                &mut assembly_permit,
                                &mut assembly_active_key,
                                &mut assembly_deadline,
                                now_mono,
                                assembly_timeout_ms,
                            )
                            .await;
                            match step {
                                InventoryStep::Reply(ack) => {
                                    if send_server_frame(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        Some(framed.seq),
                                        ServerFrame::InventoryAck(ack),
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                InventoryStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                InventoryStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            }
                        }
                        AgentFrame::JobAck(ack) => {
                            match handle_job_ack(
                                state,
                                &mut ctx,
                                ws,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                framed.seq,
                                &ack,
                            )
                            .await
                            {
                                JobStep::Continue => {}
                                JobStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                JobStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                                JobStep::Closed => return,
                            }
                        }
                        AgentFrame::JobStartRequest(req) => {
                            match handle_job_start_request(
                                state,
                                &ctx,
                                ws,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                framed.seq,
                                &req,
                            )
                            .await
                            {
                                JobStep::Continue => {}
                                JobStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                JobStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                                JobStep::Closed => return,
                            }
                        }
                        AgentFrame::JobStatus(status) => {
                            match handle_job_status(
                                state,
                                &ctx,
                                ws,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                framed.seq,
                                &status,
                            )
                            .await
                            {
                                JobStep::Continue => {}
                                JobStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                JobStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                                JobStep::Closed => return,
                            }
                        }
                        AgentFrame::JobOutput(output) => {
                            match handle_job_output(
                                state,
                                &ctx,
                                ws,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                framed.seq,
                                &output,
                            )
                            .await
                            {
                                JobStep::Continue => {}
                                JobStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                JobStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                                JobStep::Closed => return,
                            }
                        }
                        AgentFrame::JobResult(result) => {
                            match handle_job_result(
                                state,
                                &ctx,
                                ws,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                &result,
                            )
                            .await
                            {
                                JobStep::Continue => {}
                                JobStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                JobStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                                JobStep::Closed => return,
                            }
                        }
                        AgentFrame::PolicyAck(ack) => {
                            match handle_policy_ack(
                                state,
                                &ctx,
                                ws,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                framed.seq,
                                &ack,
                                &mut last_reported_policy_sha256,
                                &mut last_compiled_policy_sha256,
                                &mut policy_retry_deadline,
                                negotiated_features.contains(PROTECTION_FLOOR_FEATURE),
                                &mut trust,
                            )
                            .await
                            {
                                JobStep::Continue => {}
                                JobStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                JobStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                                JobStep::Closed => return,
                            }
                        }
                        AgentFrame::PolicyReport(report) => {
                            match handle_policy_report(state, &ctx, &report, last_hello_fallback.as_ref()).await {
                                PolicyReportStep::Reply(ack) => {
                                    if send_server_frame(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        Some(framed.seq),
                                        ServerFrame::PolicyReportAck(ack),
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                PolicyReportStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                PolicyReportStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            }
                        }
                        AgentFrame::EventLogReport(report) => {
                            match handle_event_log_report(state, &ctx, &report).await {
                                EventLogReportStep::Reply(ack) => {
                                    if send_server_frame(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        Some(framed.seq),
                                        ServerFrame::EventLogReportAck(ack),
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                EventLogReportStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                EventLogReportStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            }
                        }
                        AgentFrame::AgentUninstallReport(report) => {
                            match handle_uninstall_report(state, &mut ctx, &report).await {
                                UninstallReportStep::ReplyAndCloseNormal(ack) => {
                                    if send_server_frame(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        Some(framed.seq),
                                        ServerFrame::AgentUninstallAck(ack),
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        close_with(ws, close::NORMAL, "normal closure").await;
                                    }
                                    return;
                                }
                                UninstallReportStep::ReplyAndKeepOpen(ack) => {
                                    if send_server_frame(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        Some(framed.seq),
                                        ServerFrame::AgentUninstallAck(ack),
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                UninstallReportStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                UninstallReportStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            }
                        }
                        AgentFrame::RemoteAccessReport(report) => {
                            match handle_remote_access_report(state, &mut ctx, &report).await {
                                RemoteAccessReportStep::Reply(ack) => {
                                    if send_server_frame(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        Some(framed.seq),
                                        ServerFrame::RemoteAccessReportAck(ack),
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                RemoteAccessReportStep::ErrorNotAllowed => {
                                    if !send_error_bounded(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        &mut errors_sent,
                                        max_errors_per_minute,
                                        now_mono,
                                        framed.seq,
                                        ErrorFrame::NOT_ALLOWED,
                                        "agent already removed",
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    {
                                        return;
                                    }
                                }
                                RemoteAccessReportStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                RemoteAccessReportStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            }
                        }
                        AgentFrame::PatchReport(report) => {
                            match handle_patch_report(state, &mut ctx, &report).await {
                                PatchReportStep::Reply(ack) => {
                                    if send_server_frame(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        Some(framed.seq),
                                        ServerFrame::PatchReportAck(ack),
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                PatchReportStep::ErrorNotAllowed => {
                                    if !send_error_bounded(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        &mut errors_sent,
                                        max_errors_per_minute,
                                        now_mono,
                                        framed.seq,
                                        ErrorFrame::NOT_ALLOWED,
                                        "agent already removed",
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    {
                                        return;
                                    }
                                }
                                PatchReportStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                PatchReportStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            }
                        }
                        AgentFrame::BackupReport(report) => {
                            match handle_backup_report(state, &mut ctx, *report).await {
                                BackupReportStep::Reply(ack) => {
                                    if send_server_frame(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        Some(framed.seq),
                                        ServerFrame::BackupReportAck(ack),
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                BackupReportStep::ErrorNotAllowed => {
                                    if !send_error_bounded(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        &mut errors_sent,
                                        max_errors_per_minute,
                                        now_mono,
                                        framed.seq,
                                        ErrorFrame::NOT_ALLOWED,
                                        "agent already removed",
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    {
                                        return;
                                    }
                                }
                                BackupReportStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                BackupReportStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            }
                        }
                        AgentFrame::TrustReport(report) => {
                            match handle_trust_report(state, &mut ctx, &report).await {
                                // Not answered (PR-202). It may show that the PC needs the list.
                                TrustReportStep::Stored => {
                                    trust.heard();
                                    ctx.trust_wake.notify_one();
                                    // PR-204, item 2: what it could not judge before it may judge now, if it says
                                    // something else than before.
                                    let changed = ctx.trust_reported.as_ref() != Some(&*report);
                                    if changed {
                                        trust.says_something_else();
                                    }
                                    ctx.trust_reported = Some(*report);
                                    if changed && std::mem::take(&mut ctx.waits_to_judge) {
                                        state.channels.clear_busy_for_session(&ctx.device_id, &ctx.session_id);
                                        ctx.job_wake.notify_one();
                                    }
                                }
                                TrustReportStep::ErrorNotAllowed => {
                                    if !send_error_bounded(
                                        ws,
                                        &ctx.effective_limits,
                                        &mut send_seq,
                                        &mut errors_sent,
                                        max_errors_per_minute,
                                        now_mono,
                                        framed.seq,
                                        ErrorFrame::NOT_ALLOWED,
                                        "agent already removed",
                                        state.bounds.channel_write_timeout,
                                    )
                                    .await
                                    {
                                        return;
                                    }
                                }
                                TrustReportStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                TrustReportStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            }
                        }
                        AgentFrame::TrustAck(ack) => {
                            let pf_negotiated = negotiated_features.contains(PROTECTION_FLOOR_FEATURE);
                            // An answer to nothing that was sent says nothing, and is not worth a line in the log.
                            let answered = trust.answered(framed.re, &ack, state.bounds.trust_list_retry);
                            if let (Some(carried), Some(reason)) = (&answered, &ack.reason) {
                                let what = match carried {
                                    Carried::List(_) => "key_list_refused",
                                    Carried::Exceptions(_) => "protection_exceptions_refused",
                                    Carried::Change(_) => "trust_change_refused",
                                    Carried::Withdrawal(_) => "signature_withdrawal_refused",
                                };
                                state.log.warn(what, &[("reason", Logged::Text(reason))]);
                            }
                            let stored = match &answered {
                                Some(Carried::Change(serial)) => {
                                    store_change_refusal(state, &ctx, *serial, &ack).await
                                }
                                Some(Carried::Withdrawal(id)) => store_withdrawal_answer(state, &ctx, id, &ack).await,
                                Some(Carried::List(_) | Carried::Exceptions(_)) | None => JobStep::Continue,
                            };
                            if matches!(stored, JobStep::CloseGoingAway) {
                                close_with(ws, close::GOING_AWAY, "going away").await;
                                return;
                            }
                            // Nothing else was looked for while it was on its way. A list that was taken is followed by a
                            // report, and only that says that the PC holds it; under `protection-floor.v1`, advance to
                            // `trust.exceptions` immediately and wake `policy.set` once gating clears (`MT-281`).
                            let look = match &answered {
                                Some(Carried::List(_)) => !ack.accepted || trust.look_again || pf_negotiated,
                                Some(Carried::Exceptions(_)) => {
                                    ctx.policy_wake.notify_one();
                                    true
                                }
                                Some(Carried::Change(_) | Carried::Withdrawal(_)) => true,
                                None => false,
                            };
                            if look {
                                ctx.trust_wake.notify_one();
                            } else if !trust.gates_policy() && std::mem::take(&mut trust.policy_deferred) {
                                ctx.policy_wake.notify_one();
                            }
                        }
                        AgentFrame::UpdateStatus(status) => {
                            let (code, message) = match handle_update_status(state, &mut ctx, &status).await {
                                // PR-212: there is no answer to it.
                                UpdateStatusStep::Taken => continue,
                                UpdateStatusStep::ErrorInvalid => (ErrorFrame::INVALID, "a reason of another form"),
                                UpdateStatusStep::ErrorNotAllowed => (ErrorFrame::NOT_ALLOWED, "agent already removed"),
                                UpdateStatusStep::CloseRevoked => {
                                    close_with(ws, close::REVOKED, "revoked").await;
                                    return;
                                }
                                UpdateStatusStep::CloseGoingAway => {
                                    close_with(ws, close::GOING_AWAY, "going away").await;
                                    return;
                                }
                            };
                            if !send_error_bounded(
                                ws,
                                &ctx.effective_limits,
                                &mut send_seq,
                                &mut errors_sent,
                                max_errors_per_minute,
                                now_mono,
                                framed.seq,
                                code,
                                message,
                                state.bounds.channel_write_timeout,
                            )
                            .await
                            {
                                return;
                            }
                        }
                        AgentFrame::TerminalOpened(_)
                        | AgentFrame::TerminalRefused(_)
                        | AgentFrame::TerminalOutput(_)
                        | AgentFrame::TerminalClosed(_) => {
                            ctx.terminals.on_frame(framed.re, &framed.frame, Moment::now(state));
                        }
                        AgentFrame::Error(_) => {}
                    }
                }
                Err(WsError::MessageTooLarge) => {
                    close_with(ws, close::TOO_LARGE, "too large").await;
                    return;
                }
                Err(WsError::BinaryNotAllowed | WsError::ProtocolError | WsError::InvalidUtf8) => {
                    close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
                    return;
                }
                Err(WsError::UnexpectedEof | WsError::Io(_) | WsError::WriteTimeout) => return,
            }
        }
    }
}

/// Outcome of processing one `inventory.chunk` frame on an established connection (`IN-9`, `PR-163` to
/// `PR-165`, `MT-109`).
enum InventoryStep {
    Reply(InventoryAck),
    CloseRevoked,
    CloseGoingAway,
}

fn rejected_inventory_ack(
    section: InventorySection,
    generation: u64,
    section_sha256: ownrmm_proto::encoding::Sha256Hex,
    reason: InventoryRejectReason,
) -> InventoryAck {
    InventoryAck {
        section,
        generation,
        section_sha256,
        status: InventoryAckStatus::Rejected,
        missing_chunks: Vec::new(),
        accepted_generation: None,
        accepted_sha256: None,
        reason: Some(reason),
    }
}

async fn lookup_inventory_section_state(
    state: &Shared,
    scope: &TenantScope,
    device_id: &Id,
    section: InventorySection,
) -> Result<Option<SectionCheck>, ()> {
    let mut tx = scope.begin_read(&state.db).await.map_err(|err| {
        state.log.error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
    })?;
    let res = tx.inventory_section_state(device_id, section).await;
    let _ = tx.rollback().await;
    res.map_err(|err| {
        state.log.error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
    })
}

fn log_inventory_monitor_error(state: &Shared, event: &'static str, err: &MonitorWorkerError) {
    let kind_label = match err {
        MonitorWorkerError::Database(db_err) => format!("{:?}", db_err.kind()),
        MonitorWorkerError::Config(_) => "Config".to_owned(),
        MonitorWorkerError::Retry => "Retry".to_owned(),
        MonitorWorkerError::Entropy => "Entropy".to_owned(),
        MonitorWorkerError::Encoding => "Encoding".to_owned(),
    };
    state.log.error(event, &[("kind", Logged::Text(&kind_label))]);
}

async fn commit_inventory_db(
    state: &Arc<Shared>,
    scope: &TenantScope,
    device_id: &Id,
    completed: &CompletedSection,
) -> InventoryStep {
    if scope.is_read_only() {
        return InventoryStep::Reply(rejected_inventory_ack(
            completed.section,
            completed.generation,
            completed.section_sha256,
            InventoryRejectReason::ArchivedTenant,
        ));
    }
    let Ok(current_row_id) = new_id() else {
        return InventoryStep::CloseGoingAway;
    };
    let Ok(history_row_id) = new_id() else {
        return InventoryStep::CloseGoingAway;
    };
    let software_pkg_count = match &completed.data {
        InventorySectionData::Software(sw) => sw.packages.value.as_ref().map_or(0, Vec::len),
        _ => 0,
    };
    let mut software_row_ids = Vec::with_capacity(software_pkg_count);
    for _ in 0..software_pkg_count {
        let Ok(row_id) = new_id() else {
            return InventoryStep::CloseGoingAway;
        };
        software_row_ids.push(row_id);
    }

    let received_at_ms = state.wall.now_ms();
    // Evaluate inventory-driven monitors (`AL-11` `service_state`, `AL-13` `unexpected_local_admin`, `AL-16`
    // `secure_boot_2023_missing`) in separate transactions before committing inventory.
    // The acknowledgment follows both (`MT-131.3`, `AL-4.3`). Stale, revoked, archived,
    // `DeviceWallClock`, and non-`Ok`/`NoOpinion` payloads skip cleanly; any transient error closes with `1001`
    // before mutating `device_inventory_current` so the agent retries idempotently on reconnect.
    match completed.section {
        InventorySection::Services => {
            if let Err(err) = evaluate_services_inventory(
                &AppState(Arc::clone(state)),
                scope.tenant(),
                device_id,
                completed,
                received_at_ms,
            )
            .await
            {
                log_inventory_monitor_error(state, "service_state_monitor_eval_failed", &err);
                return InventoryStep::CloseGoingAway;
            }
        }
        InventorySection::Accounts => {
            if let Err(err) = evaluate_accounts_inventory(
                &AppState(Arc::clone(state)),
                scope.tenant(),
                device_id,
                completed,
                received_at_ms,
            )
            .await
            {
                log_inventory_monitor_error(state, "unexpected_local_admin_monitor_eval_failed", &err);
                return InventoryStep::CloseGoingAway;
            }
        }
        InventorySection::Readiness => {
            if let Err(err) = evaluate_readiness_inventory(
                &AppState(Arc::clone(state)),
                scope.tenant(),
                device_id,
                completed,
                received_at_ms,
            )
            .await
            {
                log_inventory_monitor_error(state, "secure_boot_2023_monitor_eval_failed", &err);
                return InventoryStep::CloseGoingAway;
            }
        }
        _ => {}
    }

    let mut tx = match scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return InventoryStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return InventoryStep::Reply(rejected_inventory_ack(
                completed.section,
                completed.generation,
                completed.section_sha256,
                InventoryRejectReason::ArchivedTenant,
            ));
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return InventoryStep::CloseGoingAway;
        }
    }

    let outcome = match tx
        .commit_inventory_section(&CommitInventoryInput {
            current_row_id,
            history_row_id,
            device_id: device_id.clone(),
            completed,
            software_row_ids: &software_row_ids,
            received_at_ms,
            history_limit: state.bounds.inventory_history_per_section,
        })
        .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return InventoryStep::CloseGoingAway;
        }
    };

    match outcome {
        CommitInventoryOutcome::DeviceRevoked => {
            let _ = tx.rollback().await;
            InventoryStep::CloseRevoked
        }
        CommitInventoryOutcome::Stale(stored) => {
            let _ = tx.rollback().await;
            InventoryStep::Reply(InventoryAck {
                section: completed.section,
                generation: completed.generation,
                section_sha256: completed.section_sha256,
                status: InventoryAckStatus::Stale,
                missing_chunks: Vec::new(),
                accepted_generation: Some(stored.generation),
                accepted_sha256: Some(stored.section_sha256),
                reason: None,
            })
        }
        CommitInventoryOutcome::Unchanged => {
            let mut should_fanout = false;
            if matches!(completed.section, InventorySection::Software | InventorySection::Services) {
                let site_id = match tx.device(device_id).await {
                    Ok(Some(dev)) => Some(dev.site),
                    Ok(None) => {
                        let _ = tx.rollback().await;
                        return InventoryStep::CloseRevoked;
                    }
                    Err(err) => {
                        let _ = tx.rollback().await;
                        state
                            .log
                            .error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                        return InventoryStep::CloseGoingAway;
                    }
                };
                match evaluate_unapproved_remote_access_in_tx(
                    &mut tx,
                    scope.tenant(),
                    device_id,
                    site_id,
                    received_at_ms,
                    RemoteAccessEvalTrigger::Inventory {
                        section: completed.section,
                        generation: completed.generation,
                        section_sha256: completed.section_sha256,
                    },
                )
                .await
                {
                    Ok((MonitorCommitResult::Evaluated { event_ids, .. }, _)) => {
                        should_fanout = !event_ids.is_empty();
                    }
                    Ok((MonitorCommitResult::SkippedInactive, _)) => {}
                    Err(err) => {
                        let _ = tx.rollback().await;
                        log_inventory_monitor_error(state, "unapproved_remote_access_monitor_eval_failed", &err);
                        return InventoryStep::CloseGoingAway;
                    }
                }
            }
            if let Err(err) = tx.commit().await {
                state.log.error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return InventoryStep::CloseGoingAway;
            }
            if should_fanout {
                state.delivery.request_fanout();
            }
            InventoryStep::Reply(InventoryAck {
                section: completed.section,
                generation: completed.generation,
                section_sha256: completed.section_sha256,
                status: InventoryAckStatus::Unchanged,
                missing_chunks: Vec::new(),
                accepted_generation: Some(completed.generation),
                accepted_sha256: None,
                reason: None,
            })
        }
        CommitInventoryOutcome::Accepted => {
            let mut should_fanout = false;
            if matches!(completed.section, InventorySection::Software | InventorySection::Services) {
                let site_id = match tx.device(device_id).await {
                    Ok(Some(dev)) => Some(dev.site),
                    Ok(None) => {
                        let _ = tx.rollback().await;
                        return InventoryStep::CloseRevoked;
                    }
                    Err(err) => {
                        let _ = tx.rollback().await;
                        state
                            .log
                            .error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                        return InventoryStep::CloseGoingAway;
                    }
                };
                match evaluate_unapproved_remote_access_in_tx(
                    &mut tx,
                    scope.tenant(),
                    device_id,
                    site_id,
                    received_at_ms,
                    RemoteAccessEvalTrigger::Inventory {
                        section: completed.section,
                        generation: completed.generation,
                        section_sha256: completed.section_sha256,
                    },
                )
                .await
                {
                    Ok((MonitorCommitResult::Evaluated { event_ids, .. }, _)) => {
                        should_fanout = !event_ids.is_empty();
                    }
                    Ok((MonitorCommitResult::SkippedInactive, _)) => {}
                    Err(err) => {
                        let _ = tx.rollback().await;
                        log_inventory_monitor_error(state, "unapproved_remote_access_monitor_eval_failed", &err);
                        return InventoryStep::CloseGoingAway;
                    }
                }
            }
            if let Err(err) = tx.commit().await {
                state.log.error("inventory_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return InventoryStep::CloseGoingAway;
            }
            if should_fanout {
                state.delivery.request_fanout();
            }
            InventoryStep::Reply(InventoryAck {
                section: completed.section,
                generation: completed.generation,
                section_sha256: completed.section_sha256,
                status: InventoryAckStatus::Accepted,
                missing_chunks: Vec::new(),
                accepted_generation: Some(completed.generation),
                accepted_sha256: None,
                reason: None,
            })
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "keeps per-connection assembly state explicit")]
async fn handle_inventory_chunk(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    chunk: InventoryChunk,
    daily_reading: Option<(u64, u64)>,
    assembler: &mut SectionAssembler,
    assembly_permit: &mut Option<OwnedSemaphorePermit>,
    assembly_active_key: &mut Option<(InventorySection, u64)>,
    assembly_deadline: &mut Option<Instant>,
    now_mono: u64,
    assembly_timeout_ms: u64,
) -> InventoryStep {
    if assembler.expire(now_mono, assembly_timeout_ms) {
        *assembly_permit = None;
        *assembly_active_key = None;
        *assembly_deadline = None;
    }

    let check = match lookup_inventory_section_state(state, &ctx.scope, &ctx.device_id, chunk.section).await {
        Ok(Some(check)) => check,
        Ok(None) => {
            assembler.clear();
            *assembly_permit = None;
            *assembly_active_key = None;
            *assembly_deadline = None;
            return InventoryStep::CloseRevoked;
        }
        Err(()) => {
            assembler.clear();
            *assembly_permit = None;
            *assembly_active_key = None;
            *assembly_deadline = None;
            return InventoryStep::CloseGoingAway;
        }
    };

    if check.tenant_archived {
        assembler.clear();
        *assembly_permit = None;
        *assembly_active_key = None;
        *assembly_deadline = None;
        return InventoryStep::Reply(rejected_inventory_ack(
            chunk.section,
            chunk.generation,
            chunk.section_sha256,
            InventoryRejectReason::ArchivedTenant,
        ));
    }
    if check.device_revoked {
        assembler.clear();
        *assembly_permit = None;
        *assembly_active_key = None;
        *assembly_deadline = None;
        return InventoryStep::CloseRevoked;
    }

    // Re-read the monotonic clock after the DB lookup so `SectionAssembler`'s `started_at_ms` stays aligned
    // with `assembly_deadline`, and gate global assembly-slot acquisition on actually needing a new multi-chunk
    // buffer so single-chunk and stale/unchanged frames never touch the 64-slot semaphore (IN-9, PR-165).
    let now_mono = state.clock.monotonic_ms();
    let may_start_assembly = assembly_permit.is_none()
        && chunk.chunk_count > 1
        && check.stored.is_none_or(|stored| chunk.generation > stored.generation);
    let candidate_permit =
        if may_start_assembly { state.inventory_assemblies.clone().try_acquire_owned().ok() } else { None };
    let allow_new_assembly = assembly_permit.is_some() || candidate_permit.is_some();
    let chunk_section = chunk.section;
    let chunk_generation = chunk.generation;
    let daily = daily_reading.and_then(|(cycle_ms, received_ms)| {
        if check.stored.is_some_and(|stored| {
            stored.generation == chunk.generation && stored.section_sha256 == chunk.section_sha256
        }) {
            Some(InventoryDailyServices { chunk: chunk.clone(), cycle_ms })
        } else {
            state.channels.touch_seen(&ctx.device_id, &ctx.session_id, received_ms);
            state.presence.note_seen(&ctx.device_id, &ctx.session_id, received_ms);
            None
        }
    });
    let outcome = assembler.accept_chunk(chunk, check.stored, now_mono, assembly_timeout_ms, allow_new_assembly);

    if assembler.has_in_flight() {
        if assembly_permit.is_none() {
            *assembly_permit = candidate_permit;
        }
        if matches!(&outcome, AssemblyOutcome::Ack(ack) if ack.status == InventoryAckStatus::ChunkReceived)
            && *assembly_active_key != Some((chunk_section, chunk_generation))
        {
            *assembly_active_key = Some((chunk_section, chunk_generation));
            *assembly_deadline = Some(Instant::now() + state.bounds.inventory_assembly_timeout);
        }
    } else {
        drop(candidate_permit);
        *assembly_permit = None;
        *assembly_active_key = None;
        *assembly_deadline = None;
    }

    match outcome {
        AssemblyOutcome::Ack(mut ack) => {
            if let Some(daily) = daily
                && ack.status == InventoryAckStatus::Unchanged
            {
                match evaluate_daily_services(state, &ctx.scope, &ctx.device_id, &ctx.session_id, &daily).await {
                    Ok(ServicesResult::Done) => {}
                    Ok(ServicesResult::Stale(pair)) => {
                        ack.status = InventoryAckStatus::Stale;
                        ack.accepted_generation = Some(pair.generation);
                        ack.accepted_sha256 = Some(pair.section_sha256);
                    }
                    Ok(ServicesResult::Inactive) => return InventoryStep::CloseRevoked,
                    Ok(ServicesResult::Archived) => {
                        return InventoryStep::Reply(rejected_inventory_ack(
                            chunk_section,
                            chunk_generation,
                            ack.section_sha256,
                            InventoryRejectReason::ArchivedTenant,
                        ));
                    }
                    Ok(ServicesResult::Interrupted) => return InventoryStep::CloseGoingAway,
                    Err(err) => {
                        log_inventory_monitor_error(state, "service_state_monitor_eval_failed", &err);
                        return InventoryStep::CloseGoingAway;
                    }
                }
            }
            InventoryStep::Reply(ack)
        }
        AssemblyOutcome::Complete(completed) => {
            commit_inventory_db(state, &ctx.scope, &ctx.device_id, &completed).await
        }
    }
}

/// Outcome of processing one job lifecycle step on an established connection (`P1.4e`).
enum JobStep {
    Continue,
    CloseRevoked,
    CloseGoingAway,
    Closed,
}

/// Processes a `hello` frame: records `journal_id` (`PR-137`), stores negotiated features (`PR-122`,
/// `PR-149`), replays owed cancels -> reminders -> full offers in `PR-156` item 4 order, and wakes
/// queued-job dispatch when `job.start-grant` is in force.
#[expect(clippy::too_many_arguments, reason = "keeps per-connection hello, policy and replay state explicit")]
async fn handle_hello(
    state: &Arc<Shared>,
    ctx: &mut AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    pending: &Pending,
    send_seq: &mut u64,
    hello: &Hello,
    negotiated_features: &mut BTreeSet<String>,
    last_journal_id: &mut Option<Id>,
    last_reported_policy_sha256: &mut Option<Sha256Hex>,
    last_compiled_policy_sha256: &mut Option<Sha256Hex>,
    policy_retry_deadline: &mut Option<Instant>,
    trust: &mut TrustOnItsWay,
    now_wall: u64,
) -> JobStep {
    // PR-137, PR-175 item 1: persist `journal_id`, `policy_schemas`, `reported_policy_sha256`, and
    // `policy_hello_sha256` (compiling `compiled_policies` when schemas changed or missing).
    if ctx.scope.is_read_only() {
        return JobStep::CloseRevoked;
    }
    let Ok(hello_fp) = policy_hello_fingerprint(hello) else {
        return JobStep::CloseGoingAway;
    };
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    }

    // PR-186.3: check whether the device is already confirmed `agent_removed` before mutating anything on
    // `app.devices`, `app.jobs`, or `app.compiled_policies`.
    match tx.device_for_handshake(&ctx.device_id).await {
        Ok(Some(dev)) if dev.revoked || dev.tenant_archived => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Ok(Some(dev)) if dev.agent_removed => {
            let _ = tx.rollback().await;
            ctx.agent_removed = true;
            *negotiated_features = intersect_features(&state.channel_features(), &hello.features);
            state.channels.mark_hello(&ctx.device_id, &ctx.session_id, negotiated_features.clone(), now_wall);
            return JobStep::Continue;
        }
        Ok(Some(_)) => {}
        Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    }

    // MT-114 / MT-95 physical lock order: Tenant (8) -> Device (11) -> Job (12) -> CompiledPolicy (13).
    // Persist hello policy metadata on `app.devices` before `record_journal_id` may lock `app.jobs`.
    let reported_bytes = hello.policy_sha256.map(|h| h.0);
    let policy_hello_outcome =
        match tx.record_hello_policy(&ctx.device_id, &hello.policy_schemas, reported_bytes, hello_fp.0).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let _ = tx.rollback().await;
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
        };
    let needs_compile = match policy_hello_outcome {
        RecordHelloPolicyOutcome::DeviceRevoked => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        RecordHelloPolicyOutcome::Updated { needs_compile, .. } => needs_compile,
    };
    // PR-66, SI-31: an operator signs for the name that the PC has now. A PC that was renamed says so here. So does one that
    // has another version of the agent (MT-180), and what it announced counts whether or not this server does (MT-191).
    let speaks_updates = hello.features.iter().any(|feature| feature == UPDATE_FEATURE);
    let has = |name: &str| hello.features.iter().any(|feature| feature == name);
    let takes = TakenRequests { installs: has(INSTALL_FEATURE), restarts: has(RESTART_FEATURE) };
    let recorded = tx.record_hello_name(&ctx.device_id, &hello.hostname, &hello.agent, speaks_updates, takes).await;
    if let Err(err) = recorded {
        let _ = tx.rollback().await;
        state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
        return JobStep::CloseGoingAway;
    }

    let mut journal_changed = false;
    // AL-29.2: an alert this transaction opened wakes the delivery worker once it has committed.
    let mut limit_alert_opened = false;
    if last_journal_id.as_ref() != Some(&hello.journal_id) {
        let outcome = match tx.record_journal_id(&ctx.device_id, &hello.journal_id, state.wall.now_ms()).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let _ = tx.rollback().await;
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
        };
        match outcome {
            JournalIdOutcome::DeviceRevoked => {
                let _ = tx.rollback().await;
                return JobStep::CloseRevoked;
            }
            JournalIdOutcome::Unchanged | JournalIdOutcome::Initialized => {}
            JournalIdOutcome::Changed { .. } => {
                journal_changed = true;
            }
        }
    }

    // MT-165, item 3: what an earlier agent said about the mode is not true of one that does not speak of it.
    let features = intersect_features(&state.channel_features(), &hello.features);
    if !features.contains(SIGNED_MODE_FEATURE)
        && let Err(err) = tx.forget_trust_report(&ctx.device_id).await
    {
        let _ = tx.rollback().await;
        state.log.error("trust_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
        return JobStep::CloseGoingAway;
    }

    if let Err(err) = tx.rollout_heard_hello(&ctx.device_id, hello.agent.version, speaks_updates).await {
        let _ = tx.rollback().await;
        state.log.error("rollout_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
        return JobStep::CloseGoingAway;
    }

    if needs_compile {
        let now_ms = state.wall.now_ms();
        let cascade = match tx.load_device_policy_cascade(&ctx.device_id).await {
            Ok(cascade) => cascade,
            Err(err) => {
                let _ = tx.rollback().await;
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
        };
        if let Some(cascade) = cascade {
            match policy::compile_from_cascade_with_builtins(&cascade, ctx.scope.tenant(), &state.builtins) {
                Ok(output) => {
                    let Ok(row_id) = new_id() else {
                        let _ = tx.rollback().await;
                        return JobStep::CloseGoingAway;
                    };
                    if let Err(err) = tx
                        .save_compiled_policy(&ownrmm_db::SaveCompiledPolicyInput {
                            row_id,
                            device_id: ctx.device_id.clone(),
                            sha256: output.compiled.sha256.0,
                            document: &output.compiled.canonical_bytes,
                            unsupported_families: &output.unsupported_families,
                            global_policy_version: output.global_policy_version,
                            builtin_policy_version: output.builtin_policy_version,
                            compiled_ms: now_ms,
                        })
                        .await
                    {
                        let _ = tx.rollback().await;
                        state
                            .log
                            .error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                        return JobStep::CloseGoingAway;
                    }
                    // MT-123.2: resolve an open `policy_compile_limit` alert ONLY when `defender` compiled into `families`.
                    let defender_compiled =
                        !output.unsupported_families.iter().any(|f| f == ownrmm_proto::policy::DEFENDER_FAMILY);
                    if defender_compiled
                        && let Err(err) = tx.resolve_policy_compile_limit_alert(&ctx.device_id, now_ms).await
                    {
                        let _ = tx.rollback().await;
                        state
                            .log
                            .error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                        return JobStep::CloseGoingAway;
                    }
                }
                Err(policy::PolicyServiceError::Compile(ref err))
                    if policy::limit_detail_from_compile_error(
                        err,
                        cascade.global.global_policy_version,
                        cascade.global.builtin_policy_version,
                    )
                    .is_some() =>
                {
                    // MT-55, MT-123.1: keep any existing compiled_policies row untouched, do not disconnect the
                    // agent channel, set the 5-minute backoff lease, and upsert one deduplicated alert.
                    if let Some(detail) = policy::limit_detail_from_compile_error(
                        err,
                        cascade.global.global_policy_version,
                        cascade.global.builtin_policy_version,
                    ) {
                        let Ok(alert_id) = new_id() else {
                            let _ = tx.rollback().await;
                            return JobStep::CloseGoingAway;
                        };
                        if let Err(db_err) = tx.set_device_policy_lease(&ctx.device_id).await {
                            let _ = tx.rollback().await;
                            state.log.error(
                                "policy_database_error",
                                &[("kind", Logged::Text(&format!("{:?}", db_err.kind())))],
                            );
                            return JobStep::CloseGoingAway;
                        }
                        if let Err(db_err) = tx.mark_policy_due(&ctx.device_id).await {
                            let _ = tx.rollback().await;
                            state.log.error(
                                "policy_database_error",
                                &[("kind", Logged::Text(&format!("{:?}", db_err.kind())))],
                            );
                            return JobStep::CloseGoingAway;
                        }
                        match tx.record_policy_compile_limit_alert(&alert_id, &ctx.device_id, &detail, now_ms).await {
                            Ok(opened) => limit_alert_opened = opened,
                            Err(db_err) => {
                                let _ = tx.rollback().await;
                                state.log.error(
                                    "policy_database_error",
                                    &[("kind", Logged::Text(&format!("{:?}", db_err.kind())))],
                                );
                                return JobStep::CloseGoingAway;
                            }
                        }
                    }
                }
                Err(policy::PolicyServiceError::BuiltinVersionMismatch { db_version, server_version }) => {
                    // MT-121.3: do not roll back `hello` or drop the agent channel; skip compiling until built-in
                    // versions match.
                    if db_version < server_version {
                        state.recompiler.request_sweep();
                        state.log.warn(
                            "policy_builtin_version_unsynced",
                            &[
                                ("db_version", Logged::Number(db_version)),
                                ("server_version", Logged::Number(server_version)),
                            ],
                        );
                    } else {
                        state.log.error(
                            "policy_builtin_version_ahead",
                            &[
                                ("db_version", Logged::Number(db_version)),
                                ("server_version", Logged::Number(server_version)),
                            ],
                        );
                    }
                }
                Err(policy::PolicyServiceError::InvalidStoredDocument) => {
                    // MT-186.8: keep newly persisted `policy_schemas` and any existing compiled policy untouched,
                    // mark due with a 5-minute lease so the recompiler retries after repair, and keep the channel open.
                    if let Err(db_err) = tx.set_device_policy_lease(&ctx.device_id).await {
                        let _ = tx.rollback().await;
                        state
                            .log
                            .error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", db_err.kind())))]);
                        return JobStep::CloseGoingAway;
                    }
                    if let Err(db_err) = tx.mark_policy_due(&ctx.device_id).await {
                        let _ = tx.rollback().await;
                        state
                            .log
                            .error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", db_err.kind())))]);
                        return JobStep::CloseGoingAway;
                    }
                    state.log.warn("policy_compile_unreadable_document", &[]);
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    state.log.error("policy_compile_error", &[("kind", Logged::Text(&format!("{err:?}")))]);
                    return JobStep::CloseGoingAway;
                }
            }
        }
    }

    if let Err(err) = tx.commit().await {
        state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
        return JobStep::CloseGoingAway;
    }
    if limit_alert_opened {
        state.delivery.request_fanout();
    }
    if journal_changed {
        state.output_hub.notify_device_jobs_ended(ctx.scope.tenant(), &ctx.device_id);
    }
    *last_journal_id = Some(hello.journal_id.clone());
    *last_reported_policy_sha256 = hello.policy_sha256;

    *negotiated_features = features;
    state.channels.mark_hello(&ctx.device_id, &ctx.session_id, negotiated_features.clone(), now_wall);
    let lacks_terminals = hello.capabilities.get("conpty").is_some_and(|capability| !capability.available);
    state.channels.note_lacks_terminals(&ctx.device_id, &ctx.session_id, lacks_terminals);

    let pf_negotiated = negotiated_features.contains(PROTECTION_FLOOR_FEATURE);
    // PR-201 & PF-18 item 2: key list and tenant exceptions go before any `job.offer` / `policy.set`.
    if negotiated_features.contains(SIGNED_MODE_FEATURE) {
        let step = deliver_trust_if_due(state, ctx, ws, send_seq, pf_negotiated, trust).await;
        if !matches!(step, JobStep::Continue) {
            return step;
        }
    }

    // PR-156 item 4: write owed cancels, then reminders, then full offers of still-unacknowledged `sent` jobs.
    let step = replay_after_hello(state, ctx, ws, pending, send_seq, negotiated_features).await;
    if !matches!(step, JobStep::Continue) {
        return step;
    }

    // PR-95, PR-175, MT-122.3, MT-281: read fresh delivery state AFTER `mark_hello` so no concurrent compile can slip
    // through a lost-wakeup window or send a stale pre-commit snapshot on the wire.
    let pstep = deliver_policy_if_due(
        state,
        ctx,
        ws,
        send_seq,
        last_compiled_policy_sha256,
        policy_retry_deadline,
        pf_negotiated,
        trust,
    )
    .await;
    if !matches!(pstep, JobStep::Continue) {
        return pstep;
    }

    // PR-183: if this device has a pending remote uninstall request and negotiated `uninstall.v1`, dispatch
    // `agent.uninstall` on reconnect whenever the server is not in restore quarantine (`TM-53`).
    if negotiated_features.contains(UNINSTALL_FEATURE) && !state.scheduler.is_quarantined() {
        let ustep = dispatch_pending_uninstall_if_any(state, ctx, ws, send_seq, pf_negotiated).await;
        if !matches!(ustep, JobStep::Continue) {
            return ustep;
        }
    }

    // Wake queued-job dispatch after reconnect replay so newly eligible queued jobs arrive strictly after
    // owed cancels, reminders, and `sent` offers.
    if negotiated_features.contains(START_GRANT_FEATURE) && !state.scheduler.is_quarantined() {
        ctx.job_wake.notify_one();
    }
    JobStep::Continue
}

/// What this connection carries to its PC of what root holders and operators signed (`PR-201`, `PR-207`, `PR-208`): the key
/// list, a trust change and withdrawals, one of them at a time.
#[derive(Debug, Default)]
struct TrustOnItsWay {
    /// The `seq` of the frame that is not answered yet, and what it was. No second one is sent meanwhile.
    unanswered: Option<(u64, Carried)>,
    /// The PC has taken this trust change, and has not said yet what it trusts now. Nothing is sent before it does.
    taken: Option<u64>,
    /// There was a reason to look again while one was on its way.
    look_again: bool,
    /// The PC refused the list with this serial. It is left alone until the PC reports again or its time comes, so that
    /// the withdrawals behind it are not held up.
    list_left_alone: Option<u64>,
    /// Key list serial accepted on this connection (`trust.ack { accepted: true }`), avoiding re-send while awaiting `trust.report`.
    accepted_list_serial: Option<u64>,
    /// When to look again for a list: after a refusal that can pass, or when no answer has come by then.
    list_retry_at: Option<Instant>,
    /// Refused tenant exceptions list `signed_ms` left alone on this connection (`PR-271`).
    exceptions_left_alone: Option<u64>,
    /// Accepted tenant exceptions list `signed_ms` on this connection (`MT-281` item 2).
    accepted_exceptions_signed_ms: Option<u64>,
    /// When to retry `trust.exceptions` after a passing refusal (e.g. `on_probation`).
    exceptions_retry_at: Option<Instant>,
    /// Whether a `policy.set` evaluation was deferred behind pending `trust.keys` or `trust.exceptions` (`MT-281` item 1).
    policy_deferred: bool,
    /// The same for the trust change with this serial. Until then that one is left alone, and any other is not.
    change_retry_at: Option<(Instant, u64)>,
    /// The withdrawals that the PC did not take: when to send each again, or `None` until it reports something else.
    withdrawals_left_alone: Vec<(Id, Option<Instant>)>,
    /// Whether the PC has reported on this connection. Only that says whether an earlier sending was carried out.
    reported: bool,
}

/// What is on its way.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Carried {
    /// The tenant's list with this serial.
    List(u64),
    /// The tenant's protection exceptions list with this `signed_ms` (`PR-271`).
    Exceptions(u64),
    /// The trust change with this serial.
    Change(u64),
    /// The withdrawal in this row.
    Withdrawal(Id),
}

impl TrustOnItsWay {
    /// The reasons that can pass by themselves.
    const PASSING: [&str; 5] = ["no_time", "not_stored", "no_record", "signed_in_future", "expired"];
    /// Those that can pass for a withdrawal or exceptions list alone (`PR-208` item 4, `PR-271` item 3).
    const PASSING_FOR_WITHDRAWALS: [&str; 3] = ["no_key_list", "on_probation", "no_room"];

    /// Whether `policy.set` must wait for an in-flight `trust.keys` or `trust.exceptions` (`MT-281` item 1).
    fn gates_policy(&self) -> bool {
        matches!(self.unanswered, Some((_, Carried::List(_) | Carried::Exceptions(_))))
    }

    /// When there is something to do that nobody will wake this connection for.
    fn next_retry(&self) -> Option<Instant> {
        let withdrawals = self.withdrawals_left_alone.iter().filter_map(|(_, at)| *at);
        [self.list_retry_at, self.exceptions_retry_at, self.change_retry_at.map(|(at, _)| at)]
            .into_iter()
            .flatten()
            .chain(withdrawals)
            .min()
    }

    /// Goes on after a time that has come. Whether there is something to look for.
    fn retry(&mut self, now: Instant) -> bool {
        let list = self.list_retry_at.take_if(|at| now >= *at).is_some();
        if list {
            self.list_left_alone = None;
        }
        let exceptions = self.exceptions_retry_at.take_if(|at| now >= *at).is_some();
        if exceptions {
            self.exceptions_left_alone = None;
        }
        let change = self.change_retry_at.take_if(|(at, _)| now >= *at).is_some();
        let before = self.withdrawals_left_alone.len();
        self.withdrawals_left_alone.retain(|(_, at)| at.is_none_or(|at| now < at));
        let withdrawal = self.withdrawals_left_alone.len() < before;
        let over = match &self.unanswered {
            Some((_, Carried::List(_))) => list,
            Some((_, Carried::Exceptions(_))) => exceptions,
            Some((_, Carried::Change(_))) => change,
            Some((_, Carried::Withdrawal(id))) => !self.withdrawals_left_alone.iter().any(|(left, _)| left == id),
            None => false,
        };
        if over {
            self.unanswered = None;
        }
        if change {
            self.taken = None;
        }
        list || exceptions || change || withdrawal
    }

    /// Leaves a withdrawal alone until then, or until the PC reports something else.
    fn leave_alone(&mut self, id: &Id, until: Option<Instant>) {
        self.withdrawals_left_alone.retain(|(left, _)| left != id);
        self.withdrawals_left_alone.push((id.clone(), until));
    }

    /// The PC reports something else than before: a newer list may let it take what it refused (`PR-208`, item 4).
    fn says_something_else(&mut self) {
        self.withdrawals_left_alone.retain(|(_, at)| at.is_some());
    }

    /// Takes the PC's answer to the frame with this `seq`: what it was about, or `None` when nothing waited for it.
    fn answered(&mut self, re: Option<u64>, ack: &TrustAck, retry: Duration) -> Option<Carried> {
        let (_, carried) = self.unanswered.take_if(|(seq, _)| Some(*seq) == re)?;
        let again = Self::passes(ack).then(|| Instant::now() + retry);
        match &carried {
            Carried::List(serial) => {
                self.list_retry_at = again;
                self.list_left_alone = (!ack.accepted).then_some(*serial);
                if ack.accepted {
                    self.accepted_list_serial = Some(*serial);
                }
            }
            Carried::Exceptions(signed_ms) if ack.accepted => {
                self.exceptions_retry_at = None;
                self.exceptions_left_alone = None;
                self.accepted_exceptions_signed_ms = Some(*signed_ms);
            }
            Carried::Exceptions(signed_ms) => {
                let reason = ack.reason.as_deref().unwrap_or_default();
                let passes = again.is_some() || Self::PASSING_FOR_WITHDRAWALS.contains(&reason);
                self.exceptions_retry_at = passes.then(|| Instant::now() + retry);
                self.exceptions_left_alone = Some(*signed_ms);
            }
            Carried::Withdrawal(id) if ack.accepted => self.withdrawals_left_alone.retain(|(left, _)| left != id),
            Carried::Withdrawal(id) => {
                let reason = ack.reason.as_deref().unwrap_or_default();
                let passes = again.is_some() || Self::PASSING_FOR_WITHDRAWALS.contains(&reason);
                self.leave_alone(id, passes.then(|| Instant::now() + retry));
            }
            // The PC says what it trusts now right behind its answer. If that never comes, the time of the sending counts.
            Carried::Change(serial) if ack.accepted => self.taken = Some(*serial),
            Carried::Change(serial) => self.change_retry_at = again.map(|at| (at, *serial)),
        }
        Some(carried)
    }

    fn passes(ack: &TrustAck) -> bool {
        ack.reason.as_deref().is_some_and(|reason| Self::PASSING.contains(&reason))
    }

    /// The PC has said what it trusts.
    fn heard(&mut self) {
        self.reported = true;
        self.list_left_alone = None;
        if self.taken.take().is_some() {
            self.change_retry_at = None;
        }
    }
}

/// Sends the PC what there is for it of what others signed: first its trust change (`PR-207`), then the tenant's newest key
/// list (`PR-201`, `MT-165`), then the tenant's protection exceptions list (`PR-271`, `PF-18` item 2), and then what
/// operators took back (`PR-208`).
async fn deliver_trust_if_due(
    state: &Shared,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    pf_negotiated: bool,
    trust: &mut TrustOnItsWay,
) -> JobStep {
    if trust.unanswered.is_some() || trust.taken.is_some() {
        trust.look_again = true;
        return JobStep::Continue;
    }
    trust.look_again = false;
    let now_ms = state.wall.now_ms();
    let due = async {
        if trust.reported {
            let left_alone = trust.change_retry_at.map(|(_, serial)| serial);
            let change = change_to_send(state, ctx, left_alone, now_ms).await?;
            if change.is_some() {
                return Ok(change);
            }
        }
        let list = list_due(state, ctx, trust.list_left_alone, trust.accepted_list_serial, now_ms).await?;
        if list.is_some() {
            return Ok(list);
        }
        if pf_negotiated {
            let exceptions =
                exceptions_due(state, ctx, trust.exceptions_left_alone, trust.accepted_exceptions_signed_ms).await?;
            if exceptions.is_some() {
                return Ok(exceptions);
            }
        }
        if !trust.reported {
            return Ok(None);
        }
        withdrawal_due(state, ctx, &trust.withdrawals_left_alone, now_ms).await
    };
    let (carried, frame) = match due.await {
        Ok(Some(due)) => due,
        Ok(None) => return JobStep::Continue,
        Err(err) => {
            state.log.error("trust_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    let seq = *send_seq;
    let sent =
        send_server_frame(ws, &ctx.effective_limits, send_seq, None, frame, state.bounds.channel_write_timeout).await;
    if sent.is_err() {
        return JobStep::Closed;
    }
    let retry_at = Some(Instant::now() + state.bounds.trust_list_retry);
    match &carried {
        Carried::List(_) => trust.list_retry_at = retry_at,
        Carried::Exceptions(_) => trust.exceptions_retry_at = retry_at,
        Carried::Change(serial) => trust.change_retry_at = retry_at.map(|at| (at, *serial)),
        Carried::Withdrawal(id) => trust.leave_alone(id, retry_at),
    }
    trust.unanswered = Some((seq, carried));
    JobStep::Continue
}

/// The tenant's newest list, unless the PC's last report shows that it is not for it, it was already accepted on this
/// connection, or it is the one that is left alone.
async fn list_due(
    state: &Shared,
    ctx: &AuthenticatedCtx,
    left_alone: Option<u64>,
    accepted_serial: Option<u64>,
    now_ms: u64,
) -> Result<Option<(Carried, ServerFrame)>, ownrmm_db::Error> {
    let mut tx = ctx.scope.begin_read(&state.db).await?;
    let signing = tx.tenant_signing().await?.and_then(|settings| settings.signing);
    let stored = if signing.is_some() { tx.device_trust_report(&ctx.device_id).await? } else { None };
    let _ = tx.rollback().await;
    let tenant = ctx.scope.tenant();
    let list = signing.filter(|signing| {
        Some(signing.serial) != left_alone
            && Some(signing.serial) != accepted_serial
            && wants_list(tenant, signing, stored.as_ref())
    });
    let list = list.and_then(|signing| Some((signing.serial, list_to_send(tenant, &signing, now_ms)?)));
    Ok(list.map(|(serial, key_list)| (Carried::List(serial), ServerFrame::TrustKeys(Box::new(TrustKeys { key_list })))))
}

/// The tenant's signed protection exceptions list, if stored and not yet accepted or left alone on this connection
/// (`PR-271`, `PF-18` item 2, `MT-281` item 1).
async fn exceptions_due(
    state: &Shared,
    ctx: &AuthenticatedCtx,
    left_alone: Option<u64>,
    accepted_signed_ms: Option<u64>,
) -> Result<Option<(Carried, ServerFrame)>, ownrmm_db::Error> {
    let mut tx = ctx.scope.begin_read(&state.db).await?;
    let stored = tx.protection_exceptions().await?;
    let _ = tx.rollback().await;
    let Some(exc) = stored.filter(|exc| Some(exc.signed_ms) != left_alone && Some(exc.signed_ms) != accepted_signed_ms)
    else {
        return Ok(None);
    };
    let Ok(exceptions_list) = json::decode(exc.exceptions_list.as_bytes(), EXCEPTIONS_BYTES * 2) else {
        return Ok(None);
    };
    Ok(Some((
        Carried::Exceptions(exc.signed_ms),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list })),
    )))
}

/// The PC's trust change, if it waits (`PR-207`, item 2) and is not the one that is left alone, once it is noted that it is
/// sent.
async fn change_to_send(
    state: &Shared,
    ctx: &AuthenticatedCtx,
    left_alone: Option<u64>,
    now_ms: u64,
) -> Result<Option<(Carried, ServerFrame)>, ownrmm_db::Error> {
    // Most PCs have none, so that is asked without a lock.
    let mut tx = ctx.scope.begin_read(&state.db).await?;
    let has_one = tx
        .device_trust_change(&ctx.device_id)
        .await?
        .is_some_and(|change| change.statement.is_some() && Some(change.act.serial) != left_alone);
    let _ = tx.rollback().await;
    if !has_one || ctx.scope.is_read_only() {
        return Ok(None);
    }
    let mut tx = ctx.scope.begin(&state.db).await?;
    if tx.lock_tenant(Hold::Shared).await? != Some(false) {
        let _ = tx.rollback().await;
        return Ok(None);
    }
    let signing = tx.tenant_signing().await?.and_then(|settings| settings.signing);
    let device = tx.lock_devices_for_trust_changes(std::slice::from_ref(&ctx.device_id)).await?.into_iter().next();
    let report = device.as_ref().and_then(|device| device.report.as_ref()).map(|stored| &stored.report);
    let waits = device.as_ref().and_then(|device| device.change.as_ref()).filter(|change| {
        change.state(ctx.scope.tenant(), signing.as_ref(), report, now_ms) == TrustChangeState::Waiting
            && change.fits(ctx.scope.tenant(), report) == Some(true)
    });
    let envelope = waits.and_then(|change| change.statement.as_deref()).map(stored_trust_change);
    let (Some(change), Some(Ok(envelope))) = (waits, envelope) else {
        let _ = tx.rollback().await;
        return Ok(None);
    };
    let serial = change.act.serial;
    tx.note_trust_change_sent(&ctx.device_id, serial, now_ms).await?;
    tx.commit().await?;
    let frame = ServerFrame::TrustChange(Box::new(TrustChangeFrame { change: envelope }));
    Ok(Some((Carried::Change(serial), frame)))
}

/// The first withdrawal that waits for the PC and is not left alone (`PR-208`, item 2).
async fn withdrawal_due(
    state: &Shared,
    ctx: &AuthenticatedCtx,
    left_alone: &[(Id, Option<Instant>)],
    now_ms: u64,
) -> Result<Option<(Carried, ServerFrame)>, ownrmm_db::Error> {
    let mut left_alone: Vec<Id> = left_alone.iter().map(|(id, _)| id.clone()).collect();
    let mut tx = ctx.scope.begin_read(&state.db).await?;
    let due = loop {
        let Some(waits) = tx.withdrawal_to_send(&ctx.device_id, &left_alone, now_ms).await? else { break None };
        if let Ok(withdrawal) = stored_withdrawal(&waits.statement) {
            break Some((waits.id, withdrawal));
        }
        // What cannot be read holds up nothing behind it.
        left_alone.push(waits.id);
    };
    let _ = tx.rollback().await;
    Ok(due.map(|(id, withdrawal)| {
        (Carried::Withdrawal(id), ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal })))
    }))
}

/// Writes what the PC said about a withdrawal (`MT-176`, item 2).
async fn store_withdrawal_answer(state: &Shared, ctx: &AuthenticatedCtx, withdrawal: &Id, ack: &TrustAck) -> JobStep {
    let Ok(row_id) = new_id() else { return JobStep::CloseGoingAway };
    let answer = match ack.reason.as_deref() {
        None => WithdrawalAnswer::Accepted,
        Some(reason) => WithdrawalAnswer::Refused(reason, ack.detail.as_deref()),
    };
    let store = async {
        let mut tx = ctx.scope.begin(&state.db).await?;
        if tx.lock_tenant(Hold::Shared).await? != Some(false) {
            return Ok(());
        }
        tx.lock_devices_for_trust_changes(std::slice::from_ref(&ctx.device_id)).await?;
        tx.note_withdrawal_answer(&row_id, &ctx.device_id, withdrawal, answer, state.wall.now_ms()).await?;
        tx.commit().await
    };
    match store.await {
        Ok(()) => JobStep::Continue,
        Err(err) => {
            state.log.error("trust_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            JobStep::CloseGoingAway
        }
    }
}

/// Writes why the PC did not take its trust change (`MT-175`, item 4).
async fn store_change_refusal(state: &Shared, ctx: &AuthenticatedCtx, serial: u64, ack: &TrustAck) -> JobStep {
    let Some(reason) = ack.reason.as_deref() else { return JobStep::Continue };
    let store = async {
        let mut tx = ctx.scope.begin(&state.db).await?;
        if tx.lock_tenant(Hold::Shared).await? != Some(false) {
            return Ok(());
        }
        tx.lock_devices_for_trust_changes(std::slice::from_ref(&ctx.device_id)).await?;
        let now_ms = state.wall.now_ms();
        let why = (reason, ack.detail.as_deref());
        let for_good = !TrustOnItsWay::passes(ack);
        if let Some(ended) = tx.refuse_trust_change(&ctx.device_id, serial, why, for_good, now_ms).await? {
            tx.audit(refused_entry(&ctx.device_id, ended, reason, now_ms));
        }
        tx.commit().await
    };
    match store.await {
        Ok(()) => JobStep::Continue,
        Err(err) => {
            state.log.error("trust_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            JobStep::CloseGoingAway
        }
    }
}

/// What becomes of a `trust.report` (`PR-202`, `MT-165`, item 2).
enum TrustReportStep {
    Stored,
    ErrorNotAllowed,
    CloseRevoked,
    CloseGoingAway,
}

async fn handle_trust_report(state: &Shared, ctx: &mut AuthenticatedCtx, report: &TrustReportFrame) -> TrustReportStep {
    if ctx.scope.is_read_only() {
        return TrustReportStep::CloseRevoked;
    }
    let Ok(row_id) = new_id() else { return TrustReportStep::CloseGoingAway };
    let store = async {
        let mut tx = ctx.scope.begin(&state.db).await?;
        if tx.lock_tenant(Hold::Shared).await? != Some(false) {
            let _ = tx.rollback().await;
            return Ok(CommitTrustReportOutcome::DeviceRevoked);
        }
        let now_ms = state.wall.now_ms();
        let outcome = tx.commit_trust_report(&row_id, &ctx.device_id, report, now_ms).await?;
        if let CommitTrustReportOutcome::Stored(carried_out) = outcome {
            if let Some(done) = carried_out {
                tx.audit(carried_out_entry(&ctx.device_id, done, now_ms));
            }
            tx.commit().await?;
        } else {
            let _ = tx.rollback().await;
        }
        Ok::<_, ownrmm_db::Error>(outcome)
    };
    match store.await {
        Ok(CommitTrustReportOutcome::Stored(_)) => TrustReportStep::Stored,
        Ok(CommitTrustReportOutcome::DeviceRevoked) => TrustReportStep::CloseRevoked,
        Ok(CommitTrustReportOutcome::DeviceAgentRemoved) => {
            ctx.agent_removed = true;
            TrustReportStep::ErrorNotAllowed
        }
        Err(err) => {
            state.log.error("trust_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            TrustReportStep::CloseGoingAway
        }
    }
}

/// What becomes of an `update.status` (`PR-212`, `MT-179`).
enum UpdateStatusStep {
    Taken,
    ErrorInvalid,
    ErrorNotAllowed,
    CloseRevoked,
    CloseGoingAway,
}

async fn handle_update_status(state: &Shared, ctx: &mut AuthenticatedCtx, status: &UpdateStatus) -> UpdateStatusStep {
    let Some(news) = UpdateNews::of(status) else { return UpdateStatusStep::ErrorInvalid };
    let ends_offer = ctx.offered.as_ref().is_some_and(|(_, version)| match status.state {
        UpdateState::Downloading | UpdateState::Refused => true,
        UpdateState::Installed | UpdateState::Failed | UpdateState::RolledBack => *version == status.version,
        UpdateState::Verified => false,
    });
    // It is the answer to the offer that this connection carried last, and to no other (PR-226).
    let answered = if ends_offer { ctx.offered.take().map(|(rollout, _)| rollout) } else { None };
    if news == UpdateNews::Nothing && answered.is_none() {
        return UpdateStatusStep::Taken;
    }
    if ctx.scope.is_read_only() {
        return UpdateStatusStep::CloseRevoked;
    }
    // Deduplicate identical frames at the same rollout_epoch (`TM-10`, `TM-13`, `UP-34.1`, `UP-36`):
    // starting or resuming a rollout bumps `rollout_epoch`, allowing one re-evaluation while preventing a
    // single compromised endpoint from spinning DB transactions on repeated identical frames.
    let rollout_epoch = state.rollout_epoch.load(Ordering::Acquire);
    if answered.is_none()
        && ctx.update_stored.as_ref().is_some_and(|(stored, epoch)| stored == status && *epoch == rollout_epoch)
    {
        return UpdateStatusStep::Taken;
    }
    let Ok(row_id) = new_id() else { return UpdateStatusStep::CloseGoingAway };
    #[cfg(test)]
    state.update_status_tx_count.fetch_add(1, Ordering::Relaxed);
    let store = async {
        let mut tx = ctx.scope.begin(&state.db).await?;
        // MT-192, item 3 / TM-10 / TM-13: pre-check whether this device actually has an offered rollout target
        // for `status.version` before acquiring the global exclusive `app.platform_state` lock.
        tx.hold_rollout_for_device_status(&ctx.device_id, status).await?;
        if tx.lock_tenant(Hold::Shared).await? != Some(false) {
            let _ = tx.rollback().await;
            return Ok(CommitUpdateStatusOutcome::DeviceRevoked);
        }
        let times = &state.bounds.rollout_times;
        let now_ms = state.wall.now_ms();
        let outcome =
            tx.commit_update_status(&row_id, &ctx.device_id, status, answered.as_ref(), times, now_ms).await?;
        if outcome == CommitUpdateStatusOutcome::Stored {
            tx.commit().await?;
        } else {
            let _ = tx.rollback().await;
        }
        Ok::<_, ownrmm_db::Error>(outcome)
    };
    match store.await {
        Ok(CommitUpdateStatusOutcome::Stored) => {
            // Do not cache while the database state still changed: a repeat can still supply a follow-up
            // transition (e.g. `PassedOver -> RolledBack(None) -> RolledBack(Some("timeout_connect"))`,
            // `Q-255`). Once a repeat returns `Unchanged`, further identical frames at the same
            // `rollout_epoch` are deduplicated in memory.
            ctx.update_stored = None;
            UpdateStatusStep::Taken
        }
        Ok(CommitUpdateStatusOutcome::Unchanged) => {
            ctx.update_stored = Some((status.clone(), rollout_epoch));
            UpdateStatusStep::Taken
        }
        Ok(CommitUpdateStatusOutcome::DeviceRevoked) => UpdateStatusStep::CloseRevoked,
        Ok(CommitUpdateStatusOutcome::DeviceAgentRemoved) => {
            ctx.agent_removed = true;
            UpdateStatusStep::ErrorNotAllowed
        }
        Err(err) => {
            state.log.error("update_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            UpdateStatusStep::CloseGoingAway
        }
    }
}

/// Best-effort recording of the first `agent.uninstall` dispatch timestamp (`MT-140.2`, `PR-183`).
async fn mark_uninstall_request_dispatched_best_effort(
    state: &Shared,
    scope: &TenantScope,
    device_id: &Id,
    request_id: &Id,
) {
    if scope.is_read_only() {
        return;
    }
    let Ok(mut tx) = scope.begin(&state.db).await else {
        return;
    };
    let marked = match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => tx
            .mark_uninstall_request_dispatched(device_id, request_id, state.wall.now_ms())
            .await
            .ok()
            .filter(|&updated| updated),
        _ => None,
    };
    if marked.is_some() {
        let _ = tx.commit().await;
    } else {
        let _ = tx.rollback().await;
    }
}

/// Dispatches any `pending` remote uninstall request on `hello` completion for a `uninstall.v1`-capable
/// device (`PR-183`, `TM-53`).
async fn dispatch_pending_uninstall_if_any(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    pf_negotiated: bool,
) -> JobStep {
    let mut tx = match ctx.scope.begin_read(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("uninstall_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    let device = match tx.device_for_handshake(&ctx.device_id).await {
        Ok(Some(dev)) => dev,
        Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("uninstall_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    if device.revoked || device.tenant_archived {
        let _ = tx.rollback().await;
        return JobStep::CloseRevoked;
    }
    if device.agent_removed {
        let _ = tx.rollback().await;
        return JobStep::Continue;
    }
    let pending_req = match tx.pending_uninstall_request_with_statement(&ctx.device_id).await {
        Ok(req) => req,
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("uninstall_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    let _ = tx.rollback().await;

    let Some((req, raw_statement)) = pending_req else {
        return JobStep::Continue;
    };
    // MT-283 item 2: attach `statement` only when `protection-floor.v1` is negotiated.
    let statement =
        if pf_negotiated { raw_statement.and_then(|text| json::decode(text.as_bytes(), 8192).ok()) } else { None };
    if send_server_frame(
        ws,
        &ctx.effective_limits,
        send_seq,
        None,
        ServerFrame::AgentUninstall(AgentUninstall {
            request_id: req.id.clone(),
            requested_at_ms: req.requested_at_ms,
            statement,
        }),
        state.bounds.channel_write_timeout,
    )
    .await
    .is_err()
    {
        return JobStep::Closed;
    }
    mark_uninstall_request_dispatched_best_effort(state, &ctx.scope, &ctx.device_id, &req.id).await;
    JobStep::Continue
}

/// Outcome of processing one authenticated `agent.uninstall_report` frame (`PR-184`, `PR-185`, `AL-42`).
enum UninstallReportStep {
    /// Flush `agent.uninstall_ack`, then close cleanly with `1000` Normal Closure (`accepted`, `duplicate`,
    /// `already_removed`).
    ReplyAndCloseNormal(AgentUninstallAck),
    /// Flush `agent.uninstall_ack` (`rejected`) and keep the channel open.
    ReplyAndKeepOpen(AgentUninstallAck),
    /// Device is revoked or missing: close with `4403` and write nothing.
    CloseRevoked,
    /// Transient database error: close with `1001` without sending a false receipt so the agent may retry.
    CloseGoingAway,
}

/// Processes an authenticated `agent.uninstall_report` inside one tenant-scoped transaction (`PR-184`,
/// `PR-185`, `AL-17`, `AL-42`, `TM-50`, `MT-139`, `MT-140`).
async fn handle_uninstall_report(
    state: &Arc<Shared>,
    ctx: &mut AuthenticatedCtx,
    report: &AgentUninstallReport,
) -> UninstallReportStep {
    if ctx.scope.is_read_only() {
        return UninstallReportStep::ReplyAndKeepOpen(AgentUninstallAck {
            report_id: report.report_id.clone(),
            status: UninstallAckStatus::Rejected,
            confirmed_at_ms: None,
            reason: Some(UninstallRejectReason::ArchivedTenant),
        });
    }
    let Ok(history_id) = new_id() else {
        return UninstallReportStep::CloseGoingAway;
    };
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("uninstall_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return UninstallReportStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) => {
            let _ = tx.rollback().await;
            return UninstallReportStep::ReplyAndKeepOpen(AgentUninstallAck {
                report_id: report.report_id.clone(),
                status: UninstallAckStatus::Rejected,
                confirmed_at_ms: None,
                reason: Some(UninstallRejectReason::ArchivedTenant),
            });
        }
        Ok(None) => {
            let _ = tx.rollback().await;
            return UninstallReportStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("uninstall_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return UninstallReportStep::CloseGoingAway;
        }
    }

    let now_ms = state.wall.now_ms();
    let outcome = match tx
        .confirm_device_uninstall(&ConfirmUninstallInput {
            history_id,
            device_id: ctx.device_id.clone(),
            report: report.clone(),
            now_ms,
        })
        .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("uninstall_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return UninstallReportStep::CloseGoingAway;
        }
    };

    match outcome {
        ConfirmUninstallOutcome::Confirmed { record, alert_id: _, alert_severity: _, jobs_interrupted } => {
            let agent = Withdrawal::Agent { tenant: ctx.scope.tenant().clone(), device: ctx.device_id.clone() };
            let terminals = state.terminals.announce(agent);
            if let Err(err) = tx.commit().await {
                state.log.error("uninstall_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return UninstallReportStep::CloseGoingAway;
            }
            // Before the connection knows that its agent is gone (MT-159, item 9).
            terminals.carried_out();
            ctx.agent_removed = true;
            if jobs_interrupted > 0 {
                state.output_hub.notify_device_jobs_ended(ctx.scope.tenant(), &ctx.device_id);
            }
            state.site_offline.request_sweep();
            state.delivery.request_fanout();
            // Zero endpoint text (`actor_name`, `actor_sid`, `hostname`) in server logs (`AL-2`, `PR-185.6`).
            state.log.info(
                "agent_uninstall_confirmed",
                &[
                    ("source", Logged::Text(record.source.as_str())),
                    ("mechanism", Logged::Text(record.mechanism.as_str())),
                    ("actor_kind", Logged::Text(record.actor.kind.as_str())),
                    ("jobs_interrupted", Logged::Number(jobs_interrupted)),
                ],
            );
            UninstallReportStep::ReplyAndCloseNormal(AgentUninstallAck {
                report_id: report.report_id.clone(),
                status: UninstallAckStatus::Accepted,
                confirmed_at_ms: Some(record.confirmed_at_ms),
                reason: None,
            })
        }
        ConfirmUninstallOutcome::Duplicate { confirmed_at_ms } => {
            let _ = tx.rollback().await;
            ctx.agent_removed = true;
            UninstallReportStep::ReplyAndCloseNormal(AgentUninstallAck {
                report_id: report.report_id.clone(),
                status: UninstallAckStatus::Duplicate,
                confirmed_at_ms: Some(confirmed_at_ms),
                reason: None,
            })
        }
        ConfirmUninstallOutcome::AlreadyRemoved { confirmed_at_ms } => {
            let _ = tx.rollback().await;
            ctx.agent_removed = true;
            UninstallReportStep::ReplyAndCloseNormal(AgentUninstallAck {
                report_id: report.report_id.clone(),
                status: UninstallAckStatus::AlreadyRemoved,
                confirmed_at_ms: Some(confirmed_at_ms),
                reason: None,
            })
        }
        ConfirmUninstallOutcome::UnknownRequest => {
            let _ = tx.rollback().await;
            UninstallReportStep::ReplyAndKeepOpen(AgentUninstallAck {
                report_id: report.report_id.clone(),
                status: UninstallAckStatus::Rejected,
                confirmed_at_ms: None,
                reason: Some(UninstallRejectReason::UnknownRequest),
            })
        }
        ConfirmUninstallOutcome::TenantArchived => {
            let _ = tx.rollback().await;
            UninstallReportStep::ReplyAndKeepOpen(AgentUninstallAck {
                report_id: report.report_id.clone(),
                status: UninstallAckStatus::Rejected,
                confirmed_at_ms: None,
                reason: Some(UninstallRejectReason::ArchivedTenant),
            })
        }
        ConfirmUninstallOutcome::DeviceRevokedOrMissing => {
            let _ = tx.rollback().await;
            UninstallReportStep::CloseRevoked
        }
    }
}

/// Evaluates delivery of `policy.set` from an already-loaded [`DevicePolicyDeliveryState`] (`PR-95`,
/// `PR-175` item 3, `MT-287` item 2).
#[expect(clippy::too_many_arguments, reason = "keeps per-connection policy and trust gating explicit")]
async fn deliver_policy_from_state(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    delivery: &DevicePolicyDeliveryState,
    last_compiled_policy_sha256: &mut Option<Sha256Hex>,
    policy_retry_deadline: &mut Option<Instant>,
    pf_negotiated: bool,
    accepted_exceptions_signed_ms: Option<u64>,
    gate: Option<policy::ProtectionDeliveryGate<'_>>,
) -> JobStep {
    if delivery.revoked {
        return JobStep::CloseRevoked;
    }
    *last_compiled_policy_sha256 = delivery.compiled.as_ref().map(|c| Sha256Hex(c.sha256));
    let Some(pending) =
        policy::pending_policy_set_for_channel_with_gate(delivery, pf_negotiated, accepted_exceptions_signed_ms, gate)
    else {
        *policy_retry_deadline = None;
        return JobStep::Continue;
    };

    if pending.below_floor_repush {
        // MT-281 item 2: override `policy_set_min_interval` for a `below_floor` re-push triggered by new exceptions
        // or a new matching per-PC statement.
        if send_server_frame(
            ws,
            &ctx.effective_limits,
            send_seq,
            None,
            ServerFrame::PolicySet(pending.frame),
            state.bounds.channel_write_timeout,
        )
        .await
        .is_err()
        {
            return JobStep::Closed;
        }
        if (pending.repush_exceptions_signed_ms.is_some() || pending.repush_statement_id.is_some())
            && !ctx.scope.is_read_only()
            && let Ok(mut tx) = ctx.scope.begin(&state.db).await
        {
            if tx.lock_tenant(Hold::Shared).await.ok() == Some(Some(false))
                && tx
                    .note_below_floor_repush(
                        &ctx.device_id,
                        pending.repush_exceptions_signed_ms,
                        pending.repush_statement_id.as_deref(),
                    )
                    .await
                    .is_ok()
            {
                let _ = tx.commit().await;
            } else {
                let _ = tx.rollback().await;
            }
        }
        *policy_retry_deadline = None;
        return JobStep::Continue;
    }

    let min_interval_ms = u64::try_from(state.bounds.policy_set_min_interval.as_millis()).unwrap_or(u64::MAX);
    let now_mono = state.clock.monotonic_ms();
    match state.channels.reserve_policy_send(&ctx.device_id, now_mono, min_interval_ms) {
        PolicySendReservation::Reserved(guard) => {
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                None,
                ServerFrame::PolicySet(pending.frame),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
            guard.commit(state.clock.monotonic_ms());
            if (pending.repush_exceptions_signed_ms.is_some() || pending.repush_statement_id.is_some())
                && !ctx.scope.is_read_only()
                && let Ok(mut tx) = ctx.scope.begin(&state.db).await
            {
                if tx.lock_tenant(Hold::Shared).await.ok() == Some(Some(false))
                    && tx
                        .note_below_floor_repush(
                            &ctx.device_id,
                            pending.repush_exceptions_signed_ms,
                            pending.repush_statement_id.as_deref(),
                        )
                        .await
                        .is_ok()
                {
                    let _ = tx.commit().await;
                } else {
                    let _ = tx.rollback().await;
                }
            }
            *policy_retry_deadline = None;
            JobStep::Continue
        }
        PolicySendReservation::RateLimited { remaining_ms } => {
            // PR-175 item 3: arm a deferred retry timer so mid-minute policy changes deliver once the minute
            // elapses without waiting for a heartbeat.
            *policy_retry_deadline = Some(Instant::now() + Duration::from_millis(remaining_ms.max(1)));
            JobStep::Continue
        }
    }
}

/// Reads current delivery state on a read-only snapshot and sends `policy.set` if due (`PR-95`, `MT-115`, `MT-281`,
/// `MT-287` item 2).
#[expect(clippy::too_many_arguments, reason = "keeps per-connection policy and trust gating explicit")]
async fn deliver_policy_if_due(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    last_compiled_policy_sha256: &mut Option<Sha256Hex>,
    policy_retry_deadline: &mut Option<Instant>,
    pf_negotiated: bool,
    trust: &mut TrustOnItsWay,
) -> JobStep {
    // MT-281 item 1: when `protection-floor.v1` is negotiated, wait for pending `trust.keys` / `trust.exceptions`.
    if pf_negotiated && trust.gates_policy() {
        trust.policy_deferred = true;
        return JobStep::Continue;
    }
    let mut tx = match ctx.scope.begin_read(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    let delivery = match tx.device_policy_delivery_state(&ctx.device_id).await {
        Ok(delivery) => delivery,
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    let Some(delivery) = delivery else {
        let _ = tx.rollback().await;
        return JobStep::CloseRevoked;
    };
    let now_ms = state.wall.now_ms();
    let gate_data = if pf_negotiated && !delivery.revoked {
        let settings = match tx.tenant_signing().await {
            Ok(s) => s,
            Err(err) => {
                let _ = tx.rollback().await;
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
        };
        let stored_exc = match tx.protection_exceptions().await {
            Ok(e) => e,
            Err(err) => {
                let _ = tx.rollback().await;
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
        };
        let signing_device = if delivery.policy_statement.is_some() {
            match tx.signing_devices(std::slice::from_ref(&ctx.device_id)).await {
                Ok(mut list) => list.pop(),
                Err(err) => {
                    let _ = tx.rollback().await;
                    state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                    return JobStep::CloseGoingAway;
                }
            }
        } else {
            None
        };
        Some(crate::protection::build_delivery_gate(
            ctx.scope.tenant(),
            settings,
            stored_exc.as_ref(),
            &delivery,
            signing_device.as_ref(),
            now_ms,
        ))
    } else {
        None
    };
    let _ = tx.rollback().await;
    let gate = gate_data.as_ref().map(|d| policy::ProtectionDeliveryGate {
        signed_script_mode: d.signed_script_mode,
        tenant_exceptions: &d.tenant_exceptions,
        verified_statement: d.verified_statement.clone(),
        now_ms,
    });
    deliver_policy_from_state(
        state,
        ctx,
        ws,
        send_seq,
        &delivery,
        last_compiled_policy_sha256,
        policy_retry_deadline,
        pf_negotiated,
        trust.accepted_exceptions_signed_ms,
        gate,
    )
    .await
}

/// Persists a changed `heartbeat.policy_sha256` and evaluates `policy.set` delivery (`PR-95`, `PR-175` item 3).
/// Steady-state heartbeats matching both the last reported and compiled hash perform zero DB queries (`PR-63`).
#[expect(clippy::too_many_arguments, reason = "keeps per-connection policy state explicit")]
async fn handle_heartbeat_policy(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    reported: Option<Sha256Hex>,
    last_reported_policy_sha256: &mut Option<Sha256Hex>,
    last_compiled_policy_sha256: &mut Option<Sha256Hex>,
    policy_retry_deadline: &mut Option<Instant>,
    pf_negotiated: bool,
    trust: &mut TrustOnItsWay,
) -> JobStep {
    if reported != *last_reported_policy_sha256 {
        if ctx.scope.is_read_only() {
            return JobStep::CloseRevoked;
        }
        let mut tx = match ctx.scope.begin(&state.db).await {
            Ok(tx) => tx,
            Err(err) => {
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
        };
        match tx.lock_tenant(Hold::Shared).await {
            Ok(Some(false)) => {}
            Ok(Some(true)) | Ok(None) => {
                let _ = tx.rollback().await;
                return JobStep::CloseRevoked;
            }
            Err(err) => {
                let _ = tx.rollback().await;
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
        }
        let _delivery = match tx.record_heartbeat_policy_sha256(&ctx.device_id, reported.map(|h| h.0)).await {
            Ok(Some(delivery)) => delivery,
            Ok(None) => {
                let _ = tx.rollback().await;
                return JobStep::CloseRevoked;
            }
            Err(err) => {
                let _ = tx.rollback().await;
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
        };
        if let Err(err) = tx.commit().await {
            state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
        *last_reported_policy_sha256 = reported;
        // MT-122.3: read fresh post-commit delivery state so a concurrent compile never loses to a pre-commit snapshot.
        return deliver_policy_if_due(
            state,
            ctx,
            ws,
            send_seq,
            last_compiled_policy_sha256,
            policy_retry_deadline,
            pf_negotiated,
            trust,
        )
        .await;
    }

    if last_compiled_policy_sha256.is_some_and(|compiled| Some(compiled) != reported) {
        return deliver_policy_if_due(
            state,
            ctx,
            ws,
            send_seq,
            last_compiled_policy_sha256,
            policy_retry_deadline,
            pf_negotiated,
            trust,
        )
        .await;
    }

    JobStep::Continue
}

/// Processes a `policy.ack` frame (`PR-93`, `PR-94`, `PR-95`, `PR-175` item 4, `PR-270` item 2, `PR-273`).
#[expect(clippy::too_many_arguments, reason = "keeps per-connection ack and error accounting explicit")]
async fn handle_policy_ack(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    errors_sent: &mut VecDeque<u64>,
    max_errors_per_minute: usize,
    now_mono: u64,
    frame_seq: u64,
    ack: &PolicyAck,
    last_reported_policy_sha256: &mut Option<Sha256Hex>,
    last_compiled_policy_sha256: &mut Option<Sha256Hex>,
    policy_retry_deadline: &mut Option<Instant>,
    pf_negotiated: bool,
    trust: &mut TrustOnItsWay,
) -> JobStep {
    if ctx.scope.is_read_only() {
        return JobStep::CloseRevoked;
    }
    // PR-270 item 2: refuse `below_floor` unless `protection-floor.v1` was negotiated.
    if ack.reason == Some(PolicyRefusal::BelowFloor) && !pf_negotiated {
        return if send_error_bounded(
            ws,
            &ctx.effective_limits,
            send_seq,
            errors_sent,
            max_errors_per_minute,
            now_mono,
            frame_seq,
            ErrorFrame::NOT_ALLOWED,
            "protection-floor.v1 not negotiated",
            state.bounds.channel_write_timeout,
        )
        .await
        {
            JobStep::Continue
        } else {
            JobStep::Closed
        };
    }
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    }

    let outcome = match tx.record_policy_ack(&ctx.device_id, ack).await {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };

    match outcome {
        RecordPolicyAckOutcome::DeviceRevoked => {
            let _ = tx.rollback().await;
            JobStep::CloseRevoked
        }
        RecordPolicyAckOutcome::NoCompiledPolicy => {
            let _ = tx.rollback().await;
            if send_error_bounded(
                ws,
                &ctx.effective_limits,
                send_seq,
                errors_sent,
                max_errors_per_minute,
                now_mono,
                frame_seq,
                ErrorFrame::NOT_ALLOWED,
                "no policy held for device",
                state.bounds.channel_write_timeout,
            )
            .await
            {
                JobStep::Continue
            } else {
                JobStep::Closed
            }
        }
        RecordPolicyAckOutcome::CurrentAccepted => {
            if let Err(err) = tx.commit().await {
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            *last_reported_policy_sha256 = Some(ack.sha256);
            *last_compiled_policy_sha256 = Some(ack.sha256);
            *policy_retry_deadline = None;
            JobStep::Continue
        }
        RecordPolicyAckOutcome::CurrentRefused => {
            if let Err(err) = tx.commit().await {
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            *policy_retry_deadline = None;
            JobStep::Continue
        }
        RecordPolicyAckOutcome::StaleAccepted => {
            if let Err(err) = tx.commit().await {
                state.log.error("policy_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            *last_reported_policy_sha256 = Some(ack.sha256);
            deliver_policy_if_due(
                state,
                ctx,
                ws,
                send_seq,
                last_compiled_policy_sha256,
                policy_retry_deadline,
                pf_negotiated,
                trust,
            )
            .await
        }
        RecordPolicyAckOutcome::StaleRefused => {
            let _ = tx.rollback().await;
            deliver_policy_if_due(
                state,
                ctx,
                ws,
                send_seq,
                last_compiled_policy_sha256,
                policy_retry_deadline,
                pf_negotiated,
                trust,
            )
            .await
        }
    }
}

/// Outcome of processing one `policy.report` frame (`PR-173`, `PR-174`, `MT-114`).
enum PolicyReportStep {
    Reply(PolicyReportAck),
    CloseRevoked,
    CloseGoingAway,
}

/// Outcome of processing one `event_log.report` frame (`PR-178`, `PR-179`, `AL-12`, `MT-131.3`).
enum EventLogReportStep {
    Reply(EventLogReportAck),
    CloseRevoked,
    CloseGoingAway,
}

/// Outcome of processing one `remote_access.report` frame (`PR-187` to `PR-189`, `AL-43`, `AL-44`, `MT-144.2`).
enum RemoteAccessReportStep {
    Reply(RemoteAccessReportAck),
    ErrorNotAllowed,
    CloseRevoked,
    CloseGoingAway,
}

async fn handle_remote_access_report(
    state: &Arc<Shared>,
    ctx: &mut AuthenticatedCtx,
    report: &RemoteAccessReport,
) -> RemoteAccessReportStep {
    if ctx.scope.is_read_only() {
        return RemoteAccessReportStep::Reply(RemoteAccessReportAck {
            report_id: report.report_id.clone(),
            status: RemoteAccessReportAckStatus::Rejected,
            reason: Some(RemoteAccessReportRejectReason::ArchivedTenant),
        });
    }

    let Ok(row_id) = new_id() else {
        return RemoteAccessReportStep::CloseGoingAway;
    };
    let now_ms = state.wall.now_ms();
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("remote_access_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return RemoteAccessReportStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true) | None) => {
            let _ = tx.rollback().await;
            return RemoteAccessReportStep::Reply(RemoteAccessReportAck {
                report_id: report.report_id.clone(),
                status: RemoteAccessReportAckStatus::Rejected,
                reason: Some(RemoteAccessReportRejectReason::ArchivedTenant),
            });
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("remote_access_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return RemoteAccessReportStep::CloseGoingAway;
        }
    }

    let obs = match tx
        .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
            row_id: &row_id,
            device_id: &ctx.device_id,
            report,
            now_ms,
        })
        .await
    {
        Ok(RecordRemoteAccessObservationOutcome::Stored(obs)) => obs,
        Ok(RecordRemoteAccessObservationOutcome::Duplicate) => {
            let _ = tx.rollback().await;
            return RemoteAccessReportStep::Reply(RemoteAccessReportAck {
                report_id: report.report_id.clone(),
                status: RemoteAccessReportAckStatus::Duplicate,
                reason: None,
            });
        }
        Ok(RecordRemoteAccessObservationOutcome::ArchivedTenant) => {
            let _ = tx.rollback().await;
            return RemoteAccessReportStep::Reply(RemoteAccessReportAck {
                report_id: report.report_id.clone(),
                status: RemoteAccessReportAckStatus::Rejected,
                reason: Some(RemoteAccessReportRejectReason::ArchivedTenant),
            });
        }
        Ok(RecordRemoteAccessObservationOutcome::DeviceRevoked) => {
            let _ = tx.rollback().await;
            return RemoteAccessReportStep::CloseRevoked;
        }
        Ok(RecordRemoteAccessObservationOutcome::DeviceAgentRemoved) => {
            let _ = tx.rollback().await;
            ctx.agent_removed = true;
            return RemoteAccessReportStep::ErrorNotAllowed;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("remote_access_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return RemoteAccessReportStep::CloseGoingAway;
        }
    };

    let site_id = match tx.device(&ctx.device_id).await {
        Ok(Some(dev)) => Some(dev.site),
        Ok(None) => {
            let _ = tx.rollback().await;
            return RemoteAccessReportStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("remote_access_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return RemoteAccessReportStep::CloseGoingAway;
        }
    };

    let should_fanout = match evaluate_unapproved_remote_access_in_tx(
        &mut tx,
        ctx.scope.tenant(),
        &ctx.device_id,
        site_id,
        now_ms,
        RemoteAccessEvalTrigger::Observation(&obs),
    )
    .await
    {
        Ok((MonitorCommitResult::Evaluated { event_ids, .. }, _)) => !event_ids.is_empty(),
        Ok((MonitorCommitResult::SkippedInactive, _)) => false,
        Err(err) => {
            let _ = tx.rollback().await;
            log_inventory_monitor_error(state, "unapproved_remote_access_monitor_eval_failed", &err);
            return RemoteAccessReportStep::CloseGoingAway;
        }
    };

    if let Err(err) = tx.commit().await {
        state.log.error("remote_access_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
        return RemoteAccessReportStep::CloseGoingAway;
    }
    if should_fanout {
        state.delivery.request_fanout();
    }

    RemoteAccessReportStep::Reply(RemoteAccessReportAck {
        report_id: report.report_id.clone(),
        status: RemoteAccessReportAckStatus::Accepted,
        reason: None,
    })
}

/// Outcome of processing one `patch.report` frame (`PR-192`, `PR-193`, `MT-158`).
enum PatchReportStep {
    Reply(PatchReportAck),
    ErrorNotAllowed,
    CloseRevoked,
    CloseGoingAway,
}

/// Stores a `patch.report` and answers it. `accepted` leaves only after everything the report says is committed.
async fn handle_patch_report(state: &Arc<Shared>, ctx: &mut AuthenticatedCtx, report: &PatchReport) -> PatchReportStep {
    let answer = |status, accepted: Option<(u64, Id)>, reason| {
        PatchReportStep::Reply(PatchReportAck {
            report_id: report.report_id.clone(),
            sequence: report.sequence,
            status,
            accepted,
            reason,
        })
    };
    let rejected = |reason| answer(PatchAckStatus::Rejected, None, Some(reason));
    let failed = |err: &ownrmm_db::Error| {
        state.log.error("patch_report_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
        match err.kind() {
            // What the report holds is refused, and would be refused every time (`PR-193`, item 5).
            ownrmm_db::ErrorKind::Check | ownrmm_db::ErrorKind::Invalid => rejected(PatchRejectReason::InvalidReport),
            _ => PatchReportStep::CloseGoingAway,
        }
    };
    if ctx.scope.is_read_only() {
        return rejected(PatchRejectReason::ArchivedTenant);
    }
    let Ok(row_id) = new_id() else { return PatchReportStep::CloseGoingAway };
    let Ok(outcome_row_ids) = report.outcomes.iter().map(|_| new_id()).collect::<Result<Vec<_>, _>>() else {
        return PatchReportStep::CloseGoingAway;
    };

    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => return failed(&err),
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true) | None) => {
            let _ = tx.rollback().await;
            return rejected(PatchRejectReason::ArchivedTenant);
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return failed(&err);
        }
    }
    let outcome = tx
        .commit_patch_report(&CommitPatchReportInput {
            row_id: &row_id,
            outcome_row_ids: &outcome_row_ids,
            device_id: &ctx.device_id,
            report,
            received_at_ms: state.wall.now_ms(),
        })
        .await;
    let (passed_over, missing_evicted) = match outcome {
        Ok(CommitPatchReportOutcome::Accepted { passed_over, missing_evicted }) => (passed_over, missing_evicted),
        other => {
            let _ = tx.rollback().await;
            return match other {
                Ok(CommitPatchReportOutcome::Stale { accepted_sequence, accepted_report_id }) => {
                    answer(PatchAckStatus::Stale, Some((accepted_sequence, accepted_report_id)), None)
                }
                Ok(CommitPatchReportOutcome::DeviceRevoked) => PatchReportStep::CloseRevoked,
                Ok(CommitPatchReportOutcome::DeviceAgentRemoved) => {
                    ctx.agent_removed = true;
                    PatchReportStep::ErrorNotAllowed
                }
                Ok(CommitPatchReportOutcome::Duplicate | CommitPatchReportOutcome::Accepted { .. }) => {
                    answer(PatchAckStatus::Duplicate, Some((report.sequence, report.report_id.clone())), None)
                }
                Err(err) => failed(&err),
            };
        }
    };
    if let Err(err) = tx.commit().await {
        return failed(&err);
    }
    if passed_over > 0 {
        let count = u64::try_from(passed_over).unwrap_or(u64::MAX);
        state.log.warn("patch_outcomes_passed_over", &[("count", Logged::Number(count))]);
    }
    if missing_evicted > 0 {
        let count = u64::try_from(missing_evicted).unwrap_or(u64::MAX);
        state.log.warn("patch_evidence_missing_evicted", &[("count", Logged::Number(count))]);
    }
    answer(PatchAckStatus::Accepted, Some((report.sequence, report.report_id.clone())), None)
}

/// Outcome of processing one `backup.report` frame (`PR-262`, `MT-220`).
enum BackupReportStep {
    Reply(BackupReportAck),
    ErrorNotAllowed,
    CloseRevoked,
    CloseGoingAway,
}

/// Stores a `backup.report` in the place of the device's last one and answers it. `accepted` leaves only after the commit.
async fn handle_backup_report(
    state: &Arc<Shared>,
    ctx: &mut AuthenticatedCtx,
    report: BackupReport,
) -> BackupReportStep {
    let answer = |status, reason| {
        BackupReportStep::Reply(BackupReportAck { report_id: report.report_id.clone(), status, reason })
    };
    let rejected = |reason| answer(BackupAckStatus::Rejected, Some(reason));
    let failed = |err: &ownrmm_db::Error| {
        state.log.error("backup_report_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
        match err.kind() {
            // What the report holds is refused, and would be refused every time (`PR-262`, item 5).
            ownrmm_db::ErrorKind::Check | ownrmm_db::ErrorKind::Invalid => rejected(BackupRejectReason::InvalidReport),
            _ => BackupReportStep::CloseGoingAway,
        }
    };
    if ctx.scope.is_read_only() {
        return rejected(BackupRejectReason::ArchivedTenant);
    }
    let Ok(row_id) = new_id() else { return BackupReportStep::CloseGoingAway };
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => return failed(&err),
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true) | None) => {
            let _ = tx.rollback().await;
            return rejected(BackupRejectReason::ArchivedTenant);
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return failed(&err);
        }
    }
    let received_at_ms = state.wall.now_ms();
    let outcome = tx
        .commit_backup_report(&CommitBackupReportInput {
            row_id: &row_id,
            device_id: &ctx.device_id,
            report: &report,
            received_at_ms,
        })
        .await;
    match outcome {
        Ok(CommitBackupReportOutcome::Accepted { site_id, enrolled_at_ms, previous }) => {
            // BK-25, MT-95: evaluate `backup_status` in the exact same transaction after `DeviceBackupReport`,
            // reading post-lock `eval_now_ms` so waiting behind a sweep never drops a fresh report (`Q-87 C1`).
            // Monitor errors map strictly to rollback + `CloseGoingAway` (`1001`), never `InvalidReport` (`Q-87 M5`).
            let settings = match tx.backup_monitor_settings().await {
                Ok(settings) => settings,
                Err(err) => {
                    let _ = tx.rollback().await;
                    state.log.error(
                        "backup_monitor_database_error",
                        &[("kind", Logged::Text(&format!("{:?}", err.kind())))],
                    );
                    return BackupReportStep::CloseGoingAway;
                }
            };
            let eval_now_ms = state.wall.now_ms().max(received_at_ms);
            let stored = ownrmm_db::StoredBackupReport { report: report.clone(), received_at_ms };
            let monitor_res = match evaluate_backup_monitor_in_tx(
                &mut tx,
                ctx.scope.tenant(),
                &ctx.device_id,
                &site_id,
                enrolled_at_ms,
                Some(&stored),
                settings,
                eval_now_ms,
                BackupMonitorEvalTrigger::Report { report_id: report.report_id.clone(), previous },
            )
            .await
            {
                Ok(res) => res,
                Err(err) => {
                    let _ = tx.rollback().await;
                    state.log.error(
                        "backup_monitor_eval_failed",
                        &[(
                            "reason",
                            Logged::Text(match err {
                                MonitorWorkerError::Database(_) => "database",
                                MonitorWorkerError::Config(_) => "config",
                                MonitorWorkerError::Encoding => "encoding",
                                MonitorWorkerError::Entropy => "entropy",
                                MonitorWorkerError::Retry => "retry",
                            }),
                        )],
                    );
                    return BackupReportStep::CloseGoingAway;
                }
            };
            if let Err(err) = tx.commit().await {
                return failed(&err);
            }
            if monitor_res.should_fanout {
                state.delivery.request_fanout();
            }
            answer(BackupAckStatus::Accepted, None)
        }
        Ok(CommitBackupReportOutcome::Duplicate) => {
            let _ = tx.rollback().await;
            answer(BackupAckStatus::Duplicate, None)
        }
        Ok(CommitBackupReportOutcome::DeviceRevoked) => {
            let _ = tx.rollback().await;
            BackupReportStep::CloseRevoked
        }
        Ok(CommitBackupReportOutcome::DeviceAgentRemoved) => {
            let _ = tx.rollback().await;
            ctx.agent_removed = true;
            BackupReportStep::ErrorNotAllowed
        }
        Err(err) => {
            let _ = tx.rollback().await;
            failed(&err)
        }
    }
}

async fn handle_event_log_report(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    report: &EventLogReport,
) -> EventLogReportStep {
    if ctx.scope.is_read_only() {
        return EventLogReportStep::Reply(EventLogReportAck {
            report_id: report.report_id.clone(),
            sequence: report.sequence,
            status: EventLogReportAckStatus::Rejected,
            reason: Some(EventLogReportRejectReason::ArchivedTenant),
        });
    }

    let now_ms = state.wall.now_ms();
    match evaluate_event_log_report(&AppState(Arc::clone(state)), ctx.scope.tenant(), &ctx.device_id, report, now_ms)
        .await
    {
        Ok(EventLogReportEvalOutcome::TenantArchived) => EventLogReportStep::Reply(EventLogReportAck {
            report_id: report.report_id.clone(),
            sequence: report.sequence,
            status: EventLogReportAckStatus::Rejected,
            reason: Some(EventLogReportRejectReason::ArchivedTenant),
        }),
        Ok(EventLogReportEvalOutcome::DeviceRevoked) => EventLogReportStep::CloseRevoked,
        Ok(EventLogReportEvalOutcome::Evaluated { duplicate, wrote, .. }) => {
            // PR-179: reply `duplicate` iff at least one configured rule was a duplicate/out-of-order replay
            // and zero configured rules committed a state update (so mid-loop crash recovery still returns
            // `accepted` while full replay with unallocated healthy sibling rules returns `duplicate`).
            let status = if duplicate > 0 && wrote == 0 {
                EventLogReportAckStatus::Duplicate
            } else {
                EventLogReportAckStatus::Accepted
            };
            EventLogReportStep::Reply(EventLogReportAck {
                report_id: report.report_id.clone(),
                sequence: report.sequence,
                status,
                reason: None,
            })
        }
        Err(err) => {
            // AL-2: log error kind alone, never any endpoint text; close `1001` so the agent retries idempotently.
            log_inventory_monitor_error(state, "event_log_monitor_eval_failed", &err);
            EventLogReportStep::CloseGoingAway
        }
    }
}

fn rejected_policy_report_ack(report: &PolicyReport, reason: PolicyReportRejectReason) -> PolicyReportAck {
    PolicyReportAck {
        report_id: report.report_id.clone(),
        family: report.family.clone(),
        sequence: report.sequence,
        status: PolicyReportAckStatus::Rejected,
        accepted_sequence: None,
        accepted_report_id: None,
        reason: Some(reason),
    }
}

fn log_defender_monitor_error(state: &Shared, err: &MonitorWorkerError) {
    let kind_label = match err {
        MonitorWorkerError::Database(db_err) => format!("{:?}", db_err.kind()),
        MonitorWorkerError::Config(_) => "Config".to_owned(),
        MonitorWorkerError::Retry => "Retry".to_owned(),
        MonitorWorkerError::Entropy => "Entropy".to_owned(),
        MonitorWorkerError::Encoding => "Encoding".to_owned(),
    };
    state.log.error("defender_monitor_eval_failed", &[("kind", Logged::Text(&kind_label))]);
}

async fn handle_policy_report(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    report: &PolicyReport,
    fallback_hello: Option<&DefenderHelloFallback>,
) -> PolicyReportStep {
    if let Err(reason) = policy::validate_policy_report_semantics(report) {
        return PolicyReportStep::Reply(rejected_policy_report_ack(report, reason));
    }
    if ctx.scope.is_read_only() {
        return PolicyReportStep::Reply(rejected_policy_report_ack(report, PolicyReportRejectReason::ArchivedTenant));
    }
    let Ok(report_row_id) = new_id() else {
        return PolicyReportStep::CloseGoingAway;
    };
    let mut compliance_row_ids = Vec::with_capacity(report.settings.len());
    for _ in 0..report.settings.len() {
        let Ok(row_id) = new_id() else {
            return PolicyReportStep::CloseGoingAway;
        };
        compliance_row_ids.push(row_id);
    }

    let received_at_ms = state.wall.now_ms();
    // Defender monitors commit separately before the report. A reader can see the incident
    // first. Acknowledge success only after the report commits. On a transient failure close
    // with 1001 so the agent can replay from its spool (MT-131.3, AL-4.3, DF-55).
    if report.family == DEFENDER_FAMILY
        && let Err(err) = evaluate_defender_policy_report(
            &AppState(Arc::clone(state)),
            ctx.scope.tenant(),
            &ctx.device_id,
            report,
            fallback_hello,
            received_at_ms,
        )
        .await
    {
        log_defender_monitor_error(state, &err);
        return PolicyReportStep::CloseGoingAway;
    }

    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("policy_report_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return PolicyReportStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return PolicyReportStep::Reply(rejected_policy_report_ack(
                report,
                PolicyReportRejectReason::ArchivedTenant,
            ));
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("policy_report_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return PolicyReportStep::CloseGoingAway;
        }
    }

    let outcome = match tx
        .commit_policy_report(&CommitPolicyReportInput {
            report_row_id,
            device_id: ctx.device_id.clone(),
            report,
            compliance_row_ids: &compliance_row_ids,
            received_at_ms,
        })
        .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("policy_report_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return PolicyReportStep::CloseGoingAway;
        }
    };

    match outcome {
        CommitPolicyReportOutcome::DeviceRevoked => {
            let _ = tx.rollback().await;
            PolicyReportStep::CloseRevoked
        }
        CommitPolicyReportOutcome::Accepted { sequence, report_id } => {
            if let Err(err) = tx.commit().await {
                state
                    .log
                    .error("policy_report_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return PolicyReportStep::CloseGoingAway;
            }
            PolicyReportStep::Reply(PolicyReportAck {
                report_id: report.report_id.clone(),
                family: report.family.clone(),
                sequence: report.sequence,
                status: PolicyReportAckStatus::Accepted,
                accepted_sequence: Some(sequence),
                accepted_report_id: Some(report_id),
                reason: None,
            })
        }
        CommitPolicyReportOutcome::Duplicate { sequence, report_id } => {
            let _ = tx.rollback().await;
            PolicyReportStep::Reply(PolicyReportAck {
                report_id: report.report_id.clone(),
                family: report.family.clone(),
                sequence: report.sequence,
                status: PolicyReportAckStatus::Duplicate,
                accepted_sequence: Some(sequence),
                accepted_report_id: Some(report_id),
                reason: None,
            })
        }
        CommitPolicyReportOutcome::Stale { accepted_sequence, accepted_report_id } => {
            let _ = tx.rollback().await;
            PolicyReportStep::Reply(PolicyReportAck {
                report_id: report.report_id.clone(),
                family: report.family.clone(),
                sequence: report.sequence,
                status: PolicyReportAckStatus::Stale,
                accepted_sequence: Some(accepted_sequence),
                accepted_report_id: Some(accepted_report_id),
                reason: None,
            })
        }
    }
}

/// Waits for startup expiry without blocking revocation, displacement, queue overflow, or server shutdown.
/// Returns `None` if interrupted by a channel control signal or server shutdown.
async fn await_startup_expiry(state: &Arc<Shared>, ctx: &AuthenticatedCtx, pending: &Pending) -> Option<bool> {
    if state.scheduler.is_startup_expiry_done() {
        return Some(true);
    }
    tokio::select! {
        biased;
        _ = ctx.signal.wait_any() => None,
        () = pending.closing() => None,
        done = scheduler::wait_for_startup_expiry(state, state.bounds.health_timeout) => Some(done),
    }
}

/// The code of an answer that means "not now" (`PR-231`, item 2). It is not `not_allowed`, so it ends nothing (`PR-154`).
const NOT_READY: &str = "not_ready";

/// The frame for a request to install updates that is waiting for its acknowledgement: the offer, or its reminder for an
/// agent that has lost the feature, so that its answer ends the job (`PR-230`, item 4).
fn install_frame(offer: InstallOffer, features: &BTreeSet<String>) -> ServerFrame {
    ServerFrame::JobOffer(if features.contains(INSTALL_FEATURE) {
        JobOffer::Install(Box::new(offer))
    } else {
        JobOffer::Reminder(Reminder { job_id: offer.job_id, expires_ms: offer.expires_ms, received: 0 })
    })
}

/// The same for a request to restart (`PR-300`, item 2).
fn restart_frame(offer: RestartOffer, features: &BTreeSet<String>) -> ServerFrame {
    ServerFrame::JobOffer(if features.contains(RESTART_FEATURE) {
        JobOffer::Restart(Box::new(offer))
    } else {
        JobOffer::Reminder(Reminder { job_id: offer.job_id, expires_ms: offer.expires_ms, received: 0 })
    })
}

/// A claimed job as this connection's agent may read it (`PR-203`, item 1): with what was signed only where both sides
/// speak the feature, so that no agent is given a signature that it would not look at.
fn full_offer(claimed: ClaimedOffer, features: &BTreeSet<String>) -> ServerFrame {
    let ClaimedOffer { job_id: _, offer, signature } = claimed;
    ServerFrame::JobOffer(match signature.filter(|_| features.contains(SIGNED_JOB_FEATURE)) {
        Some(signature) => JobOffer::Signed(Box::new(SignedOffer { offer, signature })),
        None => JobOffer::Full(Box::new(offer)),
    })
}

/// Reads one bounded, narrow page of reconnect cancels and reminders in its own short read transaction so
/// no database connection is held across socket writes (`MT-23`, `MT-99.9`, `PR-136`, `Q-56`).
async fn fetch_reconnect_page(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    now_ms: u64,
    takes_full: TakenRequests,
    after: Option<&ReconnectCursor>,
) -> Result<ReconnectRemindersPage, ErrorKind> {
    let mut tx = ctx.scope.begin_read(&state.db).await.map_err(|err| err.kind())?;
    let page =
        tx.device_reconnect_cancels_and_reminders_page(&ctx.device_id, now_ms, takes_full, after, RECONNECT_PAGE).await;
    let _ = tx.rollback().await;
    page.map_err(|err| err.kind())
}

/// Reads the bounded set of eligible `sent` full offers in its own short read transaction before socket writes.
async fn fetch_reconnect_sent_offers(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    now_ms: u64,
    takes_full: TakenRequests,
) -> Result<ReconnectSentOffers, ErrorKind> {
    let mut tx = ctx.scope.begin_read(&state.db).await.map_err(|err| err.kind())?;
    let offers = tx.device_reconnect_sent_offers(&ctx.device_id, now_ms, takes_full, &state.sealing_keys).await;
    let _ = tx.rollback().await;
    offers.map_err(|err| err.kind())
}

/// Reads and writes reconnect work in `PR-156` item 4 order: owed cancels across all pages first, then
/// reminders across all pages (including kind-free reminders for `sent` install/restart jobs when the
/// connection cannot receive them as full offers, `PR-230.4`, `PR-300.2`, `PR-149`), then bounded full offers
/// strictly gated on `job.start-grant` and non-quarantine (`PR-145`, `PR-149`, `MT-23`, `Q-56`).
async fn replay_after_hello(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    pending: &Pending,
    send_seq: &mut u64,
    negotiated_features: &BTreeSet<String>,
) -> JobStep {
    let can_full_offer = negotiated_features.contains(START_GRANT_FEATURE) && !state.scheduler.is_quarantined();
    if can_full_offer {
        match await_startup_expiry(state, ctx, pending).await {
            Some(true) => {}
            Some(false) => return JobStep::CloseGoingAway,
            None => return JobStep::Continue,
        }
    }

    let takes_full = if can_full_offer {
        TakenRequests {
            installs: negotiated_features.contains(INSTALL_FEATURE),
            restarts: negotiated_features.contains(RESTART_FEATURE),
        }
    } else {
        TakenRequests::default()
    };
    let now_ms = state.wall.now_ms();
    let page1 = match fetch_reconnect_page(state, ctx, now_ms, takes_full, None).await {
        Ok(page) => page,
        Err(kind) => {
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{kind:?}")))]);
            return JobStep::CloseGoingAway;
        }
    };

    // 1. Owed `job.cancel` frames first across all pages (PR-82, PR-156 item 4).
    for job_id in page1.owed_cancels {
        if ctx.signal.current().is_some() || pending.is_closing() {
            return JobStep::Continue;
        }
        if send_server_frame(
            ws,
            &ctx.effective_limits,
            send_seq,
            None,
            ServerFrame::JobCancel(JobRef { job_id }),
            state.bounds.channel_write_timeout,
        )
        .await
        .is_err()
        {
            return JobStep::Closed;
        }
    }
    let mut cancel_cursor = page1.next_cursor.clone();
    while let Some(cursor) = cancel_cursor {
        if ctx.signal.current().is_some() || pending.is_closing() {
            return JobStep::Continue;
        }
        let page = match fetch_reconnect_page(state, ctx, now_ms, takes_full, Some(&cursor)).await {
            Ok(page) => page,
            Err(kind) => {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{kind:?}")))]);
                return JobStep::CloseGoingAway;
            }
        };
        for job_id in page.owed_cancels {
            if ctx.signal.current().is_some() || pending.is_closing() {
                return JobStep::Continue;
            }
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                None,
                ServerFrame::JobCancel(JobRef { job_id }),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
        }
        cancel_cursor = page.next_cursor;
    }

    // 2. Reminders second across all pages, including unresolved cancels, restore-lost jobs, unsigned scripts
    //    in signed-only mode, and downgraded `sent` install/restart jobs (PR-136, PR-148, PR-230.4, PR-300.2).
    for reminder in page1.reminders {
        if ctx.signal.current().is_some() || pending.is_closing() {
            return JobStep::Continue;
        }
        if send_server_frame(
            ws,
            &ctx.effective_limits,
            send_seq,
            None,
            ServerFrame::JobOffer(JobOffer::Reminder(reminder)),
            state.bounds.channel_write_timeout,
        )
        .await
        .is_err()
        {
            return JobStep::Closed;
        }
    }
    let mut reminder_cursor = page1.next_cursor;
    while let Some(cursor) = reminder_cursor {
        if ctx.signal.current().is_some() || pending.is_closing() {
            return JobStep::Continue;
        }
        let page = match fetch_reconnect_page(state, ctx, now_ms, takes_full, Some(&cursor)).await {
            Ok(page) => page,
            Err(kind) => {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{kind:?}")))]);
                return JobStep::CloseGoingAway;
            }
        };
        for reminder in page.reminders {
            if ctx.signal.current().is_some() || pending.is_closing() {
                return JobStep::Continue;
            }
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                None,
                ServerFrame::JobOffer(JobOffer::Reminder(reminder)),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
        }
        reminder_cursor = page.next_cursor;
    }

    // 3. Unexpired, uncancelled `sent` full offers third, strictly gated on `job.start-grant` (PR-75, PR-149).
    if can_full_offer {
        if ctx.signal.current().is_some() || pending.is_closing() {
            state.channels.request_sent_replay(&ctx.device_id);
            return JobStep::Continue;
        }
        let offers = match fetch_reconnect_sent_offers(state, ctx, state.wall.now_ms(), takes_full).await {
            Ok(offers) => offers,
            Err(kind) => {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{kind:?}")))]);
                return JobStep::CloseGoingAway;
            }
        };
        if !offers.unreadable_sent.is_empty() {
            scheduler::record_unreadable_alerts(state, &ctx.scope, &ctx.device_id, &offers.unreadable_sent).await;
        }
        let scripts = offers.sent_offers.into_iter().map(|claimed| {
            let job_id = claimed.job_id.clone();
            (job_id, full_offer(claimed, negotiated_features))
        });
        let installs = offers.sent_installs.into_iter().map(|offer| {
            let job_id = offer.job_id.clone();
            (job_id, install_frame(offer, negotiated_features))
        });
        let restarts = offers.sent_restarts.into_iter().map(|offer| {
            let job_id = offer.job_id.clone();
            (job_id, restart_frame(offer, negotiated_features))
        });
        for (_job_id, frame) in scripts.chain(installs).chain(restarts) {
            #[cfg(test)]
            fire_job_hook(state, JobHookPoint::BeforeReconnectOfferSend, &_job_id).await;
            if ctx.signal.current().is_some() || pending.is_closing() {
                state.channels.request_sent_replay(&ctx.device_id);
                return JobStep::Continue;
            }
            if send_server_frame(ws, &ctx.effective_limits, send_seq, None, frame, state.bounds.channel_write_timeout)
                .await
                .is_err()
            {
                state.channels.request_sent_replay(&ctx.device_id);
                return JobStep::Closed;
            }
        }
    }

    JobStep::Continue
}

/// Replays still-unacknowledged `sent` offers (and any owed reminders) when a displaced predecessor connection
/// committed `claim_queued_jobs` after this connection's initial `replay_after_hello` snapshot.
async fn replay_sent_offers_only(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    pending: &Pending,
    send_seq: &mut u64,
    features: &BTreeSet<String>,
) -> JobStep {
    let takes_full =
        TakenRequests { installs: features.contains(INSTALL_FEATURE), restarts: features.contains(RESTART_FEATURE) };
    let now_ms = state.wall.now_ms();

    // MT-166 item 5 & PR-230.4 / PR-300.2: reminders first, paged with no DB connection held across writes.
    let mut cursor = None;
    loop {
        if ctx.signal.current().is_some() || pending.is_closing() {
            state.channels.request_sent_replay(&ctx.device_id);
            return JobStep::Continue;
        }
        let page = match fetch_reconnect_page(state, ctx, now_ms, takes_full, cursor.as_ref()).await {
            Ok(page) => page,
            Err(kind) => {
                state.log.warn("job_dispatch_db_error", &[("kind", Logged::Text(&format!("{kind:?}")))]);
                state.channels.request_sent_replay(&ctx.device_id);
                return JobStep::Continue;
            }
        };
        for reminder in page.reminders {
            if ctx.signal.current().is_some() || pending.is_closing() {
                state.channels.request_sent_replay(&ctx.device_id);
                return JobStep::Continue;
            }
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                None,
                ServerFrame::JobOffer(JobOffer::Reminder(reminder)),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                state.channels.request_sent_replay(&ctx.device_id);
                return JobStep::Closed;
            }
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    if ctx.signal.current().is_some() || pending.is_closing() {
        state.channels.request_sent_replay(&ctx.device_id);
        return JobStep::Continue;
    }
    let offers = match fetch_reconnect_sent_offers(state, ctx, state.wall.now_ms(), takes_full).await {
        Ok(offers) => offers,
        Err(kind) => {
            state.log.warn("job_dispatch_db_error", &[("kind", Logged::Text(&format!("{kind:?}")))]);
            state.channels.request_sent_replay(&ctx.device_id);
            return JobStep::Continue;
        }
    };
    if !offers.unreadable_sent.is_empty() {
        scheduler::record_unreadable_alerts(state, &ctx.scope, &ctx.device_id, &offers.unreadable_sent).await;
    }
    let scripts = offers.sent_offers.into_iter().map(|claimed| full_offer(claimed, features));
    let installs = offers.sent_installs.into_iter().map(|offer| install_frame(offer, features));
    let restarts = offers.sent_restarts.into_iter().map(|offer| restart_frame(offer, features));
    for frame in scripts.chain(installs).chain(restarts) {
        if ctx.signal.current().is_some() || pending.is_closing() {
            state.channels.request_sent_replay(&ctx.device_id);
            return JobStep::Continue;
        }
        if send_server_frame(ws, &ctx.effective_limits, send_seq, None, frame, state.bounds.channel_write_timeout)
            .await
            .is_err()
        {
            state.channels.request_sent_replay(&ctx.device_id);
            return JobStep::Closed;
        }
    }
    JobStep::Continue
}

/// Claims up to 4 eligible queued jobs for this device under `(Tenant Shared, Device Exclusive, Job Exclusive)`,
/// commits first (`PR-155`), and then writes each [`JobOffer::Full`] to the socket (`PR-145`).
async fn dispatch_device_jobs(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    pending: &Pending,
    send_seq: &mut u64,
    features: &BTreeSet<String>,
) -> JobStep {
    if state.scheduler.is_quarantined() {
        return JobStep::Continue;
    }
    if !matches!(await_startup_expiry(state, ctx, pending).await, Some(true)) {
        return JobStep::Continue;
    }
    if state.channels.take_sent_replay(&ctx.device_id, &ctx.session_id) {
        let step = replay_sent_offers_only(state, ctx, ws, pending, send_seq, features).await;
        if !matches!(step, JobStep::Continue) || ctx.signal.current().is_some() || pending.is_closing() {
            return step;
        }
    }
    if state.channels.is_job_dispatch_backed_off(&ctx.device_id, &ctx.session_id, Instant::now()) {
        return JobStep::Continue;
    }
    if ctx.scope.is_read_only() {
        return JobStep::CloseRevoked;
    }

    // Bound simultaneous claim transactions server-wide without blocking revocation, displacement, or shutdown.
    let permit = tokio::select! {
        biased;
        _ = ctx.signal.wait_any() => return JobStep::Continue,
        () = pending.closing() => return JobStep::Continue,
        acquired = state.job_dispatch_slots.clone().acquire_owned() => match acquired {
            Ok(permit) => permit,
            Err(_) => return JobStep::Continue,
        }
    };

    if ctx.signal.current().is_some() || pending.is_closing() {
        drop(permit);
        return JobStep::Continue;
    }

    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            drop(permit);
            state.log.warn("job_dispatch_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::Continue;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            drop(permit);
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            drop(permit);
            state.log.warn("job_dispatch_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::Continue;
        }
    }

    let claimed = match tx
        .claim_jobs_for(
            &ctx.device_id,
            DEVICE_MAX_ACTIVE_JOBS,
            state.wall.now_ms(),
            &state.sealing_keys,
            TakenRequests {
                installs: features.contains(INSTALL_FEATURE),
                restarts: features.contains(RESTART_FEATURE),
            },
        )
        .await
    {
        Ok(claimed) => claimed,
        Err(err) => {
            let _ = tx.rollback().await;
            drop(permit);
            state.log.warn("job_dispatch_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::Continue;
        }
    };

    let has_offers = !claimed.claimed.is_empty() || !claimed.installs.is_empty() || !claimed.restarts.is_empty();
    let hit_unreadable_pass_cap = claimed.unreadable.len() >= CLAIM_UNREADABLE_MAX_PASSES;
    if !has_offers && claimed.unreadable.is_empty() {
        let _ = tx.rollback().await;
        drop(permit);
        return JobStep::Continue;
    }

    // Avoid committing `sent` (or retry backoff) on an already-displaced, revoked, or shutting-down connection.
    if ctx.signal.current().is_some() || pending.is_closing() {
        let _ = tx.rollback().await;
        drop(permit);
        return JobStep::Continue;
    }

    // PR-155 / PR-145 / PR-148: commit `sent` state (and any `secret_retry_after` backoff on unreadable rows)
    // BEFORE writing any full offer to the wire so readable jobs behind 64+ unreadable rows are never starved.
    #[cfg(test)]
    let commit_res = commit_with_fault(tx, &state.dispatch_commit_fault).await;
    #[cfg(not(test))]
    let commit_res = tx.commit().await.map_err(|err| err.kind());
    if let Err(kind) = commit_res {
        drop(permit);
        state.log.warn("job_dispatch_db_error", &[("kind", Logged::Text(&format!("{kind:?}")))]);
        if has_offers {
            // PR-75 / PR-145 / PR-155 / MT-42: an uncertain commit error may have committed `sent`; request
            // a read-only `sent` replay on this active channel so committed offers never strand.
            state.channels.request_sent_replay(&ctx.device_id);
        }
        return JobStep::Continue;
    }
    drop(permit);

    if !claimed.unreadable.is_empty() {
        scheduler::record_unreadable_alerts(state, &ctx.scope, &ctx.device_id, &claimed.unreadable).await;
    }
    if hit_unreadable_pass_cap {
        let _ = state.channels.wake_device(&ctx.device_id);
    }
    if !has_offers {
        return JobStep::Continue;
    }

    let scripts = claimed.claimed.into_iter().map(|item| (item.job_id.clone(), full_offer(item, features)));
    let installs = claimed.installs.into_iter().map(|offer| (offer.job_id.clone(), install_frame(offer, features)));
    let restarts = claimed.restarts.into_iter().map(|offer| (offer.job_id.clone(), restart_frame(offer, features)));
    for (_job_id, frame) in scripts.chain(installs).chain(restarts) {
        #[cfg(test)]
        fire_job_hook(state, JobHookPoint::AfterClaimBeforeOfferSend, &_job_id).await;
        if ctx.signal.current().is_some() || pending.is_closing() {
            // A replacement connection may have already completed `replay_after_hello` before our commit;
            // ask it to replay unacknowledged `sent` offers so this job is never stranded.
            state.channels.request_sent_replay(&ctx.device_id);
            return JobStep::Continue;
        }
        if send_server_frame(ws, &ctx.effective_limits, send_seq, None, frame, state.bounds.channel_write_timeout)
            .await
            .is_err()
        {
            state.channels.request_sent_replay(&ctx.device_id);
            return JobStep::Closed;
        }
    }

    JobStep::Continue
}

#[expect(clippy::too_many_arguments, reason = "keeps per-connection job.ack handler state explicit")]
async fn handle_job_ack(
    state: &Arc<Shared>,
    ctx: &mut AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    errors_sent: &mut VecDeque<u64>,
    max_errors_per_minute: usize,
    now_mono: u64,
    re_seq: u64,
    ack: &JobAck,
) -> JobStep {
    if ctx.scope.is_read_only() {
        return JobStep::CloseRevoked;
    }
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    }

    let now_ms = state.wall.now_ms();
    let outcome = match tx.record_job_ack(&ctx.device_id, ack, now_ms).await {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };

    match outcome {
        JobAckOutcome::DeviceRevoked => {
            let _ = tx.rollback().await;
            JobStep::CloseRevoked
        }
        JobAckOutcome::NotAllowed => {
            let _ = tx.rollback().await;
            if send_error_bounded(
                ws,
                &ctx.effective_limits,
                send_seq,
                errors_sent,
                max_errors_per_minute,
                now_mono,
                re_seq,
                ErrorFrame::NOT_ALLOWED,
                "job not offered to this device",
                state.bounds.channel_write_timeout,
            )
            .await
            {
                JobStep::Continue
            } else {
                JobStep::Closed
            }
        }
        JobAckOutcome::Requeued => {
            // PR-81: raise a deduplicated high-severity alert on `journal_full` in the same tx (Place 12 -> 13).
            let mut alert_opened = false;
            if let JobAck::Refused { job_id, reason: AckReason::JournalFull } = ack
                && let Ok(alert_id) = new_id()
            {
                match tx.record_journal_full_alert(&alert_id, &ctx.device_id, job_id, now_ms).await {
                    Ok(opened) => alert_opened = opened,
                    Err(err) => {
                        let _ = tx.rollback().await;
                        state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                        return JobStep::CloseGoingAway;
                    }
                }
            }
            if let Err(err) = tx.commit().await {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            if alert_opened {
                state.delivery.request_fanout();
            }
            match ack {
                JobAck::Refused { reason: AckReason::Busy, .. } | JobAck::Unauthorized { passes: true, .. } => {
                    ctx.waits_to_judge = matches!(ack, JobAck::Unauthorized { .. });
                    state.channels.set_busy_until(
                        &ctx.device_id,
                        &ctx.session_id,
                        Instant::now() + state.bounds.job_busy_retry_interval,
                    );
                }
                JobAck::Refused { reason: AckReason::JournalFull, .. } => {
                    state.channels.set_journal_full_until(
                        &ctx.device_id,
                        &ctx.session_id,
                        Instant::now() + state.bounds.job_journal_full_retry_interval,
                    );
                }
                _ => {}
            }
            JobStep::Continue
        }
        JobAckOutcome::Acknowledged | JobAckOutcome::Unchanged | JobAckOutcome::Resolved => {
            if let Err(err) = tx.commit().await {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            JobStep::Continue
        }
        JobAckOutcome::Expired
        | JobAckOutcome::Refused { .. }
        | JobAckOutcome::Unauthorized
        | JobAckOutcome::Lost
        | JobAckOutcome::Finalized { .. } => {
            if let Err(err) = tx.commit().await {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            state.output_hub.notify_job_ended(ctx.scope.tenant(), ack.job_id());
            // Slot freed: wake dispatch only if neither `busy` nor `journal_full` backoff is active
            // (`PR-76` clears `busy` on `job.result` or after 5 minutes; `PR-145` clears `journal_full` after 5 minutes).
            let _ = state.channels.wake_device(&ctx.device_id);
            JobStep::Continue
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "keeps per-connection job.start_request handler state explicit")]
async fn handle_job_start_request(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    errors_sent: &mut VecDeque<u64>,
    max_errors_per_minute: usize,
    now_mono: u64,
    re_seq: u64,
    req: &StartRequest,
) -> JobStep {
    #[cfg(test)]
    fire_job_hook(state, JobHookPoint::BeforeStartGrantTx, &req.job_id).await;

    if ctx.scope.is_read_only() {
        return JobStep::CloseRevoked;
    }
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    }

    let outcome = match tx.request_job_start(&ctx.device_id, req, state.wall.now_ms()).await {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };

    match outcome {
        StartGrantOutcome::DeviceRevoked => {
            let _ = tx.rollback().await;
            JobStep::CloseRevoked
        }
        // PR-231, item 2: the agent asks again in 30 seconds, and by then the policy is there or on its way.
        StartGrantOutcome::NotReady => {
            let _ = tx.rollback().await;
            let answered = send_error_bounded(
                ws,
                &ctx.effective_limits,
                send_seq,
                errors_sent,
                max_errors_per_minute,
                now_mono,
                re_seq,
                NOT_READY,
                "the device has not confirmed its policy yet",
                state.bounds.channel_write_timeout,
            )
            .await;
            if answered { JobStep::Continue } else { JobStep::Closed }
        }
        StartGrantOutcome::NotAllowed => {
            let _ = tx.rollback().await;
            if send_error_bounded(
                ws,
                &ctx.effective_limits,
                send_seq,
                errors_sent,
                max_errors_per_minute,
                now_mono,
                re_seq,
                ErrorFrame::NOT_ALLOWED,
                "job not offered to this device",
                state.bounds.channel_write_timeout,
            )
            .await
            {
                JobStep::Continue
            } else {
                JobStep::Closed
            }
        }
        StartGrantOutcome::Granted(grant) => {
            // PR-153 item 3: durably commit the single-use grant BEFORE sending `job.start_grant`.
            if let Err(err) = tx.commit().await {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            #[cfg(test)]
            fire_job_hook(state, JobHookPoint::AfterStartGrantCommitBeforeSend, &grant.job_id).await;
            if ctx.signal.current().is_some() {
                return JobStep::Continue;
            }
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                Some(re_seq),
                ServerFrame::JobStartGrant(grant),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
            JobStep::Continue
        }
        StartGrantOutcome::GrantedAgain(grant) => {
            let _ = tx.rollback().await;
            if ctx.signal.current().is_some() {
                return JobStep::Continue;
            }
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                Some(re_seq),
                ServerFrame::JobStartGrant(grant),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
            JobStep::Continue
        }
        StartGrantOutcome::Refused(refusal) => {
            // PR-154: a refusal changes nothing in the job's record.
            let _ = tx.rollback().await;
            if ctx.signal.current().is_some() {
                return JobStep::Continue;
            }
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                Some(re_seq),
                ServerFrame::JobStartRefusal(refusal),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
            JobStep::Continue
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "keeps per-connection job.status handler state explicit")]
async fn handle_job_status(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    errors_sent: &mut VecDeque<u64>,
    max_errors_per_minute: usize,
    now_mono: u64,
    re_seq: u64,
    status: &JobStatus,
) -> JobStep {
    if ctx.scope.is_read_only() {
        return JobStep::CloseRevoked;
    }
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    }
    match tx.record_job_status(&ctx.device_id, status, state.wall.now_ms()).await {
        Ok(JobStatusOutcome::DeviceRevoked) => {
            let _ = tx.rollback().await;
            JobStep::CloseRevoked
        }
        Ok(JobStatusOutcome::NotAllowed) => {
            let _ = tx.rollback().await;
            if send_error_bounded(
                ws,
                &ctx.effective_limits,
                send_seq,
                errors_sent,
                max_errors_per_minute,
                now_mono,
                re_seq,
                ErrorFrame::NOT_ALLOWED,
                "job not offered to this device",
                state.bounds.channel_write_timeout,
            )
            .await
            {
                JobStep::Continue
            } else {
                JobStep::Closed
            }
        }
        Ok(JobStatusOutcome::Accepted { .. }) => {
            if let Err(err) = tx.commit().await {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            JobStep::Continue
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            JobStep::CloseGoingAway
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "keeps per-connection job.output handler state explicit")]
async fn handle_job_output(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    errors_sent: &mut VecDeque<u64>,
    max_errors_per_minute: usize,
    now_mono: u64,
    re_seq: u64,
    output: &JobOutput,
) -> JobStep {
    if ctx.scope.is_read_only() {
        return JobStep::CloseRevoked;
    }
    let Ok(chunk_id) = new_id() else {
        return JobStep::CloseGoingAway;
    };
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    }
    let received_ms = state.wall.now_ms();
    match tx.append_job_output(&ctx.device_id, &chunk_id, output, received_ms).await {
        Ok(JobOutputOutcome::DeviceRevoked) => {
            let _ = tx.rollback().await;
            JobStep::CloseRevoked
        }
        Ok(JobOutputOutcome::NotAllowed) => {
            let _ = tx.rollback().await;
            if send_error_bounded(
                ws,
                &ctx.effective_limits,
                send_seq,
                errors_sent,
                max_errors_per_minute,
                now_mono,
                re_seq,
                ErrorFrame::NOT_ALLOWED,
                "job output not permitted",
                state.bounds.channel_write_timeout,
            )
            .await
            {
                JobStep::Continue
            } else {
                JobStep::Closed
            }
        }
        Ok(JobOutputOutcome::Invalid) => {
            let _ = tx.rollback().await;
            if send_error_bounded(
                ws,
                &ctx.effective_limits,
                send_seq,
                errors_sent,
                max_errors_per_minute,
                now_mono,
                re_seq,
                ErrorFrame::INVALID,
                "invalid job output",
                state.bounds.channel_write_timeout,
            )
            .await
            {
                JobStep::Continue
            } else {
                JobStep::Closed
            }
        }
        Ok(outcome @ (JobOutputOutcome::Duplicate { .. } | JobOutputOutcome::Stored { .. })) => {
            let (received, stored) = match outcome {
                JobOutputOutcome::Stored { received, .. } => (received, true),
                JobOutputOutcome::Duplicate { received } => (received, false),
                _ => unreachable!(),
            };
            #[cfg(test)]
            let commit_res = commit_with_fault(tx, &state.output_commit_fault).await;
            #[cfg(not(test))]
            let commit_res = tx.commit().await.map_err(|err| err.kind());
            if let Err(kind) = commit_res {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{kind:?}")))]);
                if stored {
                    // PR-87 / PR-89 / PR-90 / MT-112.4: an uncertain commit error may have committed the
                    // piece in PostgreSQL; wake caught-up viewers to re-drain stored output immediately.
                    state.output_hub.mark_refresh_needed(ctx.scope.tenant(), &output.job_id);
                }
                return JobStep::CloseGoingAway;
            }
            // PR-90 / MT-112: publish newly committed piece non-blockingly (never publish duplicates).
            if stored {
                let piece = JobOutputPiece {
                    id: chunk_id,
                    offset_bytes: output.offset,
                    stream: output.stream,
                    data_b64: b64_encode(&output.data.0),
                    received_ms,
                };
                state.output_hub.publish_piece(
                    ctx.scope.tenant(),
                    &output.job_id,
                    piece,
                    u64::try_from(output.data.0.len()).unwrap_or(u64::MAX),
                );
            }
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                None,
                ServerFrame::JobOutputAck(JobOutputAck { job_id: output.job_id.clone(), received }),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
            JobStep::Continue
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            JobStep::CloseGoingAway
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "keeps per-connection job.result handler state explicit")]
async fn handle_job_result(
    state: &Arc<Shared>,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    send_seq: &mut u64,
    errors_sent: &mut VecDeque<u64>,
    max_errors_per_minute: usize,
    now_mono: u64,
    result: &JobResult,
) -> JobStep {
    if ctx.scope.is_read_only() {
        return JobStep::CloseRevoked;
    }
    let mut tx = match ctx.scope.begin(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true)) | Ok(None) => {
            let _ = tx.rollback().await;
            return JobStep::CloseRevoked;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return JobStep::CloseGoingAway;
        }
    }

    match tx.record_job_result(&ctx.device_id, result, state.wall.now_ms()).await {
        Ok(JobResultOutcome::DeviceRevoked) => {
            let _ = tx.rollback().await;
            JobStep::CloseRevoked
        }
        Ok(JobResultOutcome::IgnoredForeign) => {
            let _ = tx.rollback().await;
            // PR-80: foreign `job.result` counts against the 10/min `error` limit, and still answers
            // `job.result_ack` within that budget so an agent learns nothing about foreign job IDs.
            if !consume_error_budget(errors_sent, max_errors_per_minute, now_mono) {
                close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
                return JobStep::Closed;
            }
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                None,
                ServerFrame::JobResultAck(JobRef { job_id: result.job_id.clone() }),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
            JobStep::Continue
        }
        Ok(
            JobResultOutcome::IgnoredNeverOffered
            | JobResultOutcome::IgnoredAlreadyHasResult
            | JobResultOutcome::IgnoredNotEligible { .. },
        ) => {
            let _ = tx.rollback().await;
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                None,
                ServerFrame::JobResultAck(JobRef { job_id: result.job_id.clone() }),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
            JobStep::Continue
        }
        Ok(JobResultOutcome::Recorded { .. }) => {
            // PR-80: commit result + audit entry BEFORE sending `job.result_ack`.
            if let Err(err) = tx.commit().await {
                state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return JobStep::CloseGoingAway;
            }
            // PR-90 / MT-112: wake live output viewers non-blockingly so they emit `End` + Close `1000`.
            state.output_hub.notify_job_ended(ctx.scope.tenant(), &result.job_id);
            if send_server_frame(
                ws,
                &ctx.effective_limits,
                send_seq,
                None,
                ServerFrame::JobResultAck(JobRef { job_id: result.job_id.clone() }),
                state.bounds.channel_write_timeout,
            )
            .await
            .is_err()
            {
                return JobStep::Closed;
            }
            // PR-76, PR-145: a result frees a device slot and clears `busy` backoff (keeping `journal_full`
            // backoff intact until its 5-minute timer expires).
            state.channels.clear_busy_for_session(&ctx.device_id, &ctx.session_id);
            ctx.job_wake.notify_one();
            JobStep::Continue
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.error("job_database_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            JobStep::CloseGoingAway
        }
    }
}

/// Accounts one error-budget event in the rolling 60-second window (protocol section 16: 10/min).
/// Returns `false` when the budget is exceeded and the caller must close the connection with `4400`.
fn consume_error_budget(errors_sent: &mut VecDeque<u64>, max_errors_per_minute: usize, now_mono_ms: u64) -> bool {
    while let Some(&oldest) = errors_sent.front() {
        if now_mono_ms.saturating_sub(oldest) >= ERROR_WINDOW_MS {
            let _ = errors_sent.pop_front();
        } else {
            break;
        }
    }
    if errors_sent.len() >= max_errors_per_minute {
        return false;
    }
    errors_sent.push_back(now_mono_ms);
    true
}

/// Sends an `error` frame unless the server has already sent `max_errors_per_minute` (10) within 60 seconds,
/// in which case it closes the connection with `4400` and returns `false` (protocol section 16).
#[expect(clippy::too_many_arguments, reason = "bounded error-frame sender keeps state explicit in the session loop")]
async fn send_error_bounded(
    ws: &mut ServerWs<Stream>,
    limits: &EffectiveLimits,
    send_seq: &mut u64,
    errors_sent: &mut VecDeque<u64>,
    max_errors_per_minute: usize,
    now_mono_ms: u64,
    re_seq: u64,
    code: &str,
    message: &str,
    write_timeout: Duration,
) -> bool {
    if !consume_error_budget(errors_sent, max_errors_per_minute, now_mono_ms) {
        close_with(ws, close::PROTOCOL_ERROR, "protocol error").await;
        return false;
    }
    let err = ErrorFrame { code: code.to_owned(), message: message.to_owned() };
    send_server_frame(ws, limits, send_seq, Some(re_seq), ServerFrame::Error(err), write_timeout).await.is_ok()
}

fn intersect_features(server: &[&str], agent: &[String]) -> BTreeSet<String> {
    let mut shared: BTreeSet<_> =
        server.iter().filter(|s| agent.iter().any(|a| a == *s)).map(|s| (*s).to_owned()).collect();
    if !shared.contains(INVENTORY_FEATURE) {
        shared.remove(DAILY_SERVICES_FEATURE);
    }
    shared
}

/// PR-51, PR-160: bounded 5-second WebSocket Ping probe on a displaced connection `C1`.
///
/// `C1` immediately stops handling protocol frames and sending outbound frames, awaiting only the matching
/// WebSocket Pong, the 5-second timeout, a `Revoked` signal (`4403`), or shutdown.
#[expect(clippy::too_many_arguments, reason = "keeps displaced connection probe state explicit")]
async fn run_displaced_probe(
    state: &Shared,
    ctx: &AuthenticatedCtx,
    ws: &mut ServerWs<Stream>,
    pending: &Pending,
    send_seq: &mut u64,
    new_session_id: &Id,
    replacements_in_window: u32,
    mut rapid_replace_outcome: Option<tokio::sync::watch::Receiver<Option<bool>>>,
) {
    // Keep the established `max_recv_bytes` limit during the bounded 5-second displaced probe so a legitimate
    // in-flight `hello` or `job.output` frame from C1 does not abort the Ping/Pong check (`PR-51`, `PR-160`).
    let ping_payload = random_bytes::<8>().unwrap_or([0x50, 0x52, 0x35, 0x31, 0, 0, 0, 1]);
    if ws.send_ping(&ping_payload, CLOSE_WRITE_TIMEOUT).await.is_err() {
        return;
    }

    let deadline = Instant::now() + state.bounds.channel_duplicate_ping_timeout;
    let timer = tokio::time::sleep_until(deadline);
    tokio::pin!(timer);

    let mut answered = false;
    let mut control_frames: u32 = 0;
    loop {
        tokio::select! {
            biased;
            () = ctx.signal.wait_revoked() => {
                // PR-160: revocation or archive during the 5-second probe closes C1 with `4403`.
                close_with(ws, close::REVOKED, "revoked").await;
                return;
            }
            () = pending.closing() => {
                send_bye_and_close(
                    ws,
                    &ctx.effective_limits,
                    send_seq,
                    ByeReason::Replaced,
                    0,
                    close::REPLACED,
                    "replaced",
                )
                .await;
                return;
            }
            () = &mut timer => break,
            event = ws.recv() => match event {
                Ok(WsEvent::Pong(payload)) if payload == ping_payload => {
                    answered = true;
                    break;
                }
                Ok(WsEvent::Pong(_)) => {
                    control_frames = control_frames.saturating_add(1);
                    if control_frames > state.bounds.channel_handshake_control_frames {
                        close_with(ws, close::RATE_LIMITED, "rate limited").await;
                        return;
                    }
                }
                Ok(WsEvent::Ping(payload)) => {
                    control_frames = control_frames.saturating_add(1);
                    if control_frames > state.bounds.channel_handshake_control_frames {
                        close_with(ws, close::RATE_LIMITED, "rate limited").await;
                        return;
                    }
                    let pong_timeout = deadline.saturating_duration_since(Instant::now()).min(CLOSE_WRITE_TIMEOUT);
                    if pong_timeout.is_zero() || ws.send_pong(&payload, pong_timeout).await.is_err() {
                        return;
                    }
                }
                Ok(WsEvent::Text(_)) => {
                    // PR-160: displaced connection stops handling protocol frames immediately.
                }
                Ok(WsEvent::Closed { code, .. }) => {
                    if let Some(c) = code {
                        let _ = ws.send_close(c, "", CLOSE_WRITE_TIMEOUT).await;
                    } else {
                        let _ = ws.send_empty_close(CLOSE_WRITE_TIMEOUT).await;
                    }
                    return;
                }
                Err(_) => return,
            }
        }
    }

    if answered {
        let already_persisted = match rapid_replace_outcome.as_mut() {
            None => false,
            Some(rx) => {
                let wait = async {
                    match rx.wait_for(Option::is_some).await {
                        Ok(value) => (*value).unwrap_or(false),
                        Err(_) => false,
                    }
                };
                tokio::select! {
                    biased;
                    () = ctx.signal.wait_revoked() => {
                        close_with(ws, close::REVOKED, "revoked").await;
                        return;
                    }
                    () = pending.closing() => {
                        send_bye_and_close(
                            ws,
                            &ctx.effective_limits,
                            send_seq,
                            ByeReason::Replaced,
                            0,
                            close::REPLACED,
                            "replaced",
                        )
                        .await;
                        return;
                    }
                    persisted = tokio::time::timeout(state.bounds.channel_duplicate_ping_timeout, wait) => {
                        persisted.unwrap_or(false)
                    }
                }
            }
        };
        if !already_persisted {
            let _ = persist_duplicate_identity(
                state,
                &ctx.scope,
                &ctx.device_id,
                DuplicateTrigger::LivePong,
                replacements_in_window,
                new_session_id,
                &ctx.session_id,
            )
            .await;
        }
    }

    if ctx.signal.is_revoked() {
        close_with(ws, close::REVOKED, "revoked").await;
        return;
    }

    send_bye_and_close(ws, &ctx.effective_limits, send_seq, ByeReason::Replaced, 0, close::REPLACED, "replaced").await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_42_subprotocol_negotiation_picks_newest_common_and_rejects_unknown() {
        let mut headers = HeaderMap::new();
        assert_eq!(negotiate_subprotocol(&headers), None);

        headers.insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("ownrmm.agent.v2, ownrmm.agent.v1"));
        assert_eq!(negotiate_subprotocol(&headers), Some((SUBPROTOCOL_V1, PROTOCOL_V1)));

        let mut unsupported = HeaderMap::new();
        unsupported.insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("ownrmm.agent.v2, other"));
        assert_eq!(negotiate_subprotocol(&unsupported), None);
    }

    #[test]
    fn pr_122_feature_intersection_keeps_only_shared_features() {
        let server = &["job.start-grant"];
        let none = intersect_features(server, &[]);
        assert!(none.is_empty());
        let both = intersect_features(server, &["job.start-grant".to_owned(), "inventory.v1".to_owned()]);
        assert_eq!(both, BTreeSet::from(["job.start-grant".to_owned()]));
    }

    #[test]
    fn pr_208_what_can_pass_for_a_withdrawal_comes_again_and_the_rest_waits_for_a_report() {
        let id = Id::from_bytes([1; 16]);
        let retry = Duration::from_secs(60);
        for (reason, passes) in [
            ("no_key_list", true),
            ("on_probation", true),
            ("no_room", true),
            ("no_time", true),
            ("signed_in_future", true),
            ("unknown_signer", false),
            ("malformed", false),
        ] {
            let mut trust =
                TrustOnItsWay { unanswered: Some((4, Carried::Withdrawal(id.clone()))), ..Default::default() };
            let ack = TrustAck { accepted: false, reason: Some(reason.to_owned()), detail: None };
            assert_eq!(trust.answered(Some(3), &ack, retry), None, "an answer to something else");
            assert_eq!(trust.answered(Some(4), &ack, retry), Some(Carried::Withdrawal(id.clone())));
            assert_eq!(trust.next_retry().is_some(), passes, "{reason}");
            let later = Instant::now() + retry + retry;
            assert_eq!(trust.retry(later), passes, "{reason}");
            assert_eq!(trust.withdrawals_left_alone.is_empty(), passes, "{reason}");
            trust.says_something_else();
            assert!(trust.withdrawals_left_alone.is_empty(), "{reason}");
        }
    }

    fn future_size_of_5<A, B, C, D, E, Fut: std::future::Future>(_: fn(A, B, C, D, E) -> Fut) -> usize {
        std::mem::size_of::<Fut>()
    }

    #[test]
    fn tm_11_sr_002_run_channel_future_size_excludes_established_session() {
        let size = future_size_of_5(run_channel);
        eprintln!("run_channel future size = {size} bytes");
        assert!(
            size <= 4_096,
            "SR-002 / TM-11: run_channel future ({size} B) must stay <= 4,096 B so unauthenticated connections stay within 16 KiB"
        );
    }
}
