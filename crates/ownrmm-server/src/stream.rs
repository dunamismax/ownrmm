//! Live job output streaming and operator stream lifecycle management (`P1.4f`; `MT-37`, `MT-88`,
//! `MT-95`, `MT-97`, `MT-112`, `PR-85` to `PR-91`, `PR-129`, `TM-27`, `TM-35`, `TM-57`, `Q-11`, `Q-45`).
//!
//! Two-leg decoupled design (`PR-90`):
//! - **Leg 1 (Agent -> Server):** `channel.rs` commits each valid `job.output` chunk into partitioned
//!   `app.job_output` and publishes an `Arc<LivePiece>` into [`OutputHub`] via a strictly non-blocking
//!   in-memory push. Neither `job.output_ack` nor `job.result_ack` ever waits on any browser viewer.
//! - **Leg 2 (Server -> Browser):** `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream`
//!   upgrades to WebSocket subprotocol `ownrmm.operator.v1` behind `Action::ReadJobOutput`, never renews
//!   the operator's session (`Q-45`), replays stored chunks from `?from_offset`, and streams live pieces
//!   from its bounded queue. When a slow viewer's queue overflows, its queued live pieces are dropped
//!   immediately, `{"type":"lagged","next_offset":...}` is emitted, and the viewer resumes ordered
//!   catch-up from PostgreSQL without gaps or duplicates.
//!
//! Authority withdrawal (`MT-112`):
//! - In-process withdrawals fire non-blocking revocations on [`OutputHub`] inside `commit_then` /
//!   `commit_ceremony_then`.
//! - Register-then-recheck (`PR-134`-style): each stream registers in [`OutputHub`] behind an RAII guard
//!   before `101 Switching Protocols` is returned, and re-verifies full authority on a fresh
//!   `REPEATABLE READ, READ ONLY` snapshot inside `on_upgrade` before calling `Pending::established()` or
//!   sending any frame.
//! - Out-of-process withdrawals (e.g. `ownrmm-cli operator recover`) and session idle/absolute deadlines
//!   are enforced by periodic `REPEATABLE READ, READ ONLY` rechecks (`stream_auth_recheck_interval`), on
//!   every database catch-up read, and by the three-way deadline check before writing any live frame.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::header::{
    CONNECTION, HeaderName, HeaderValue, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use ownrmm_db::{JobRecord, Role, TenantScope};
use ownrmm_proto::api::{
    JobOutputPiece, JobOutputStreamFrame, JobStreamEnd, OPERATOR_STREAM_SUBPROTOCOL, ScriptLibrary,
};
use ownrmm_proto::encoding::{Id, hex_encode};
use tokio::sync::{Notify, watch};

use crate::access::Granted;
use crate::authz::{Action, Condition, Facts, Grant, Verdict, decide};
use crate::jobs::{job_output_piece, map_job_state, parse_from_offset, technician_could_start_job};
use crate::listener::{Connection, Pending, Stream};
use crate::log::Value as Logged;
use crate::respond::Refusal;
use crate::session::{Limits, database_refusal};
use crate::state::{AppState, Listener, Shared};
use crate::ws::{ServerWs, WsError, WsEvent, compute_accept_key, validate_client_key};

/// Maximum outgoing WebSocket frame size on an operator output stream (64 KiB; a full 16 KiB base64url
/// `JobOutputPiece` JSON frame is ~22 KiB, `MT-112`).
pub const OPERATOR_STREAM_MAX_SEND_BYTES: usize = 64 * 1024;

/// Rolling window for counting incoming client control frames (`Ping`/`Pong`) per stream (`MT-112`).
const CONTROL_FRAME_WINDOW_MS: u64 = 60_000;

/// RFC 6455 and OwnRMM operator stream close status codes (`MT-112`).
pub mod stream_close {
    /// Job reached a final state and all remaining stored chunks were delivered.
    pub const NORMAL: u16 = 1000;
    /// Server is shutting down or encountered a transient database/internal failure.
    pub const GOING_AWAY: u16 = 1001;
    /// Protocol or read-only policy violation (client sent data frame or invalid framing/UTF-8).
    pub const PROTOCOL_ERROR: u16 = 4400;
    /// Operator session ended (sign-out, expiry, idle timeout, factor change, disabled, recovered).
    pub const UNAUTHENTICATED: u16 = 4401;
    /// Authority revoked (tenant archived, role removed/lowered, or script version approval withdrawn).
    pub const FORBIDDEN: u16 = 4403;
    /// Incoming client frame exceeded `operator_stream_max_client_frame_bytes`.
    pub const MESSAGE_TOO_LARGE: u16 = 4413;
    /// Incoming client control frame rate exceeded `operator_stream_control_frames_per_minute`.
    pub const RATE_LIMITED: u16 = 4429;
}

/// Reason an open operator stream was revoked (`MT-112`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRevocation {
    /// Session is no longer valid (`4401`).
    Unauthenticated,
    /// Role, tenant, or script-version permission was withdrawn (`4403`).
    PermissionDenied,
}

impl StreamRevocation {
    const fn close_code_and_reason(self) -> (u16, &'static str) {
        match self {
            Self::Unauthenticated => (stream_close::UNAUTHENTICATED, "unauthenticated"),
            Self::PermissionDenied => (stream_close::FORBIDDEN, "permission_denied"),
        }
    }
}

/// Which pause point a [`StreamHook`] intercepts in tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamHookPoint {
    /// After `101` + `OutputHub::register`, before post-registration DB recheck and `Pending::established`.
    BeforeRecheck,
    /// Immediately after sending `CaughtUp`, before draining live pieces (proves deterministic slow-subscriber lag).
    AfterCaughtUp,
}

/// Test-only deterministic synchronization hook for proving `MT-112` upgrade-window withdrawal races
/// and deterministic `PR-90` slow-subscriber drop-to-catchup.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct StreamHook {
    /// Which point to pause at.
    pub(crate) point: StreamHookPoint,
    /// Signaled once the stream reaches `point`.
    pub(crate) entered: Arc<Notify>,
    /// Awaited before proceeding past `point`.
    pub(crate) proceed: Arc<Notify>,
}

/// One live output piece shared across all subscribers of a job without copying payload bytes.
#[derive(Debug)]
struct LivePiece {
    piece: JobOutputPiece,
    byte_len: u64,
}

#[derive(Debug, Default)]
struct SubscriberQueue {
    pieces: VecDeque<Arc<LivePiece>>,
    lagged: bool,
    refresh_needed: bool,
}

#[derive(Debug, Clone)]
struct StreamMeta {
    operator_id: Id,
    session_id: Id,
    tenant_id: Id,
    device_id: Id,
    job_id: Id,
    is_super_admin: bool,
    is_technician: bool,
    script_version: Option<(ScriptLibrary, Id)>,
}

struct SubscriberEntry {
    meta: StreamMeta,
    revocation: watch::Sender<Option<StreamRevocation>>,
    queue: Arc<Mutex<SubscriberQueue>>,
    wake: Arc<Notify>,
}

const fn library_key(library: ScriptLibrary) -> u8 {
    match library {
        ScriptLibrary::Global => 0,
        ScriptLibrary::Tenant => 1,
    }
}

struct HubInner {
    next_id: u64,
    stopping: bool,
    entries: BTreeMap<u64, SubscriberEntry>,
    by_job: BTreeMap<(Id, Id), BTreeSet<u64>>,
    by_device: BTreeMap<(Id, Id), BTreeSet<u64>>,
    by_operator: BTreeMap<Id, BTreeSet<u64>>,
    by_session: BTreeMap<Id, BTreeSet<u64>>,
    by_tenant: BTreeMap<Id, BTreeSet<u64>>,
    by_script_version: BTreeMap<(u8, Id), BTreeSet<u64>>,
}

/// Bounded in-memory pub/sub and authority-revocation registry for live operator streams (`MT-112`, `PR-90`).
pub(crate) struct OutputHub {
    max_total: usize,
    max_per_operator: usize,
    max_per_job: usize,
    queue_capacity: usize,
    inner: Mutex<HubInner>,
}

impl OutputHub {
    /// Creates an empty [`OutputHub`] enforcing the configured `Bounds` (`MT-112`).
    #[must_use]
    pub(crate) fn new(
        max_total: usize,
        max_per_operator: usize,
        max_per_job: usize,
        queue_capacity: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_total: max_total.max(1),
            max_per_operator: max_per_operator.max(1),
            max_per_job: max_per_job.max(1),
            queue_capacity: queue_capacity.max(1),
            inner: Mutex::new(HubInner {
                next_id: 1,
                stopping: false,
                entries: BTreeMap::new(),
                by_job: BTreeMap::new(),
                by_device: BTreeMap::new(),
                by_operator: BTreeMap::new(),
                by_session: BTreeMap::new(),
                by_tenant: BTreeMap::new(),
                by_script_version: BTreeMap::new(),
            }),
        })
    }

    /// Marks the server as shutting down so new stream admissions immediately answer `503 unavailable`.
    pub(crate) fn stop(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.stopping = true;
    }

    /// Number of currently registered operator streams (for tests and diagnostics).
    #[cfg(test)]
    pub(crate) fn active_count(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).entries.len()
    }

    /// Reserves a bounded stream slot and registers revocation + live output hooks atomically (`MT-112`).
    ///
    /// Check order: stopping (`503`) -> per-operator (`429`) -> per-job (`429`) -> server total (`503`).
    fn register(self: &Arc<Self>, meta: StreamMeta) -> Result<RegisteredStream, Refusal> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.stopping {
            return Err(Refusal::Unavailable);
        }
        let op_count = inner.by_operator.get(&meta.operator_id).map_or(0, BTreeSet::len);
        if op_count >= self.max_per_operator {
            return Err(Refusal::RateLimited { retry_after_s: 1 });
        }
        let job_key = (meta.tenant_id.clone(), meta.job_id.clone());
        let job_count = inner.by_job.get(&job_key).map_or(0, BTreeSet::len);
        if job_count >= self.max_per_job {
            return Err(Refusal::RateLimited { retry_after_s: 1 });
        }
        if inner.entries.len() >= self.max_total {
            return Err(Refusal::Unavailable);
        }

        let id = inner.next_id;
        inner.next_id = inner.next_id.wrapping_add(1);
        let (rev_tx, rev_rx) = watch::channel(None);
        let queue = Arc::new(Mutex::new(SubscriberQueue::default()));
        let wake = Arc::new(Notify::new());

        inner.by_job.entry(job_key).or_default().insert(id);
        inner.by_device.entry((meta.tenant_id.clone(), meta.device_id.clone())).or_default().insert(id);
        inner.by_operator.entry(meta.operator_id.clone()).or_default().insert(id);
        inner.by_session.entry(meta.session_id.clone()).or_default().insert(id);
        inner.by_tenant.entry(meta.tenant_id.clone()).or_default().insert(id);
        if let Some((lib, ref vid)) = meta.script_version {
            inner.by_script_version.entry((library_key(lib), vid.clone())).or_default().insert(id);
        }
        inner
            .entries
            .insert(id, SubscriberEntry { meta, revocation: rev_tx, queue: queue.clone(), wake: wake.clone() });

        Ok(RegisteredStream { guard: StreamGuard { hub: self.clone(), id }, rev_rx, queue, wake })
    }

    fn unregister(&self, id: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = inner.entries.remove(&id) else {
            return;
        };
        remove_from_index(&mut inner.by_job, &(entry.meta.tenant_id.clone(), entry.meta.job_id), id);
        remove_from_index(&mut inner.by_device, &(entry.meta.tenant_id.clone(), entry.meta.device_id), id);
        remove_from_index(&mut inner.by_operator, &entry.meta.operator_id, id);
        remove_from_index(&mut inner.by_session, &entry.meta.session_id, id);
        remove_from_index(&mut inner.by_tenant, &entry.meta.tenant_id, id);
        if let Some((lib, vid)) = entry.meta.script_version {
            remove_from_index(&mut inner.by_script_version, &(library_key(lib), vid), id);
        }
    }

    /// Publishes one newly committed `job.output` chunk to live subscribers of `(tenant_id, job_id)`
    /// without ever blocking Leg 1 (`PR-90`, `MT-112`).
    ///
    /// When a subscriber's bounded queue is full (or already lagged), its queued live pieces are dropped
    /// immediately and `lagged = true` is set so the subscriber catches up from PostgreSQL.
    pub(crate) fn publish_piece(&self, tenant_id: &Id, job_id: &Id, piece: JobOutputPiece, byte_len: u64) {
        let targets: Vec<(Arc<Mutex<SubscriberQueue>>, Arc<Notify>)> = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(ids) = inner.by_job.get(&(tenant_id.clone(), job_id.clone())) else {
                return;
            };
            ids.iter().filter_map(|id| inner.entries.get(id).map(|e| (e.queue.clone(), e.wake.clone()))).collect()
        };
        if targets.is_empty() {
            return;
        }
        let shared = Arc::new(LivePiece { piece, byte_len });
        for (queue, wake) in targets {
            {
                let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
                if !q.lagged && q.pieces.len() < self.queue_capacity {
                    q.pieces.push_back(shared.clone());
                } else {
                    q.pieces.clear();
                    q.lagged = true;
                }
            }
            wake.notify_one();
        }
    }

    /// Wakes every live subscriber of `(tenant_id, job_id)` so it drains any stored chunks from PostgreSQL
    /// (used both when the job ends and after an uncertain `job.output` commit so caught-up viewers recover
    /// immediately, `PR-87`, `PR-89`, `PR-90`, `MT-112.4`).
    pub(crate) fn mark_refresh_needed(&self, tenant_id: &Id, job_id: &Id) {
        let targets: Vec<(Arc<Mutex<SubscriberQueue>>, Arc<Notify>)> = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(ids) = inner.by_job.get(&(tenant_id.clone(), job_id.clone())) else {
                return;
            };
            ids.iter().filter_map(|id| inner.entries.get(id).map(|e| (e.queue.clone(), e.wake.clone()))).collect()
        };
        for (queue, wake) in targets {
            {
                let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
                q.refresh_needed = true;
            }
            wake.notify_one();
        }
    }

    /// Wakes every live subscriber of `(tenant_id, job_id)` so it drains any remaining stored chunks from
    /// PostgreSQL and emits `End` once the job's final state is committed (`PR-90`, `MT-112`).
    pub(crate) fn notify_job_ended(&self, tenant_id: &Id, job_id: &Id) {
        self.mark_refresh_needed(tenant_id, job_id);
    }

    /// Wakes every live subscriber watching any job on `(tenant_id, device_id)` (for bulk device
    /// revocation or `journal_id` change marking offered jobs `lost`, `MT-112`).
    pub(crate) fn notify_device_jobs_ended(&self, tenant_id: &Id, device_id: &Id) {
        let targets: Vec<(Arc<Mutex<SubscriberQueue>>, Arc<Notify>)> = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(ids) = inner.by_device.get(&(tenant_id.clone(), device_id.clone())) else {
                return;
            };
            ids.iter().filter_map(|id| inner.entries.get(id).map(|e| (e.queue.clone(), e.wake.clone()))).collect()
        };
        for (queue, wake) in targets {
            {
                let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
                q.refresh_needed = true;
            }
            wake.notify_one();
        }
    }

    /// Closes every open stream bound to `session_id` (`DELETE /api/v1/session`, `MT-112`).
    pub(crate) fn revoke_session(&self, session_id: &Id, reason: StreamRevocation) {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ids) = inner.by_session.get(session_id) else {
            return;
        };
        for id in ids {
            if let Some(entry) = inner.entries.get(id) {
                signal_revocation(entry, reason);
            }
        }
    }

    /// Closes every open stream of `operator_id` except those belonging to `keep_session_id`
    /// (`OA-40`, `Q-58`, `MT-112`).
    pub(crate) fn revoke_other_sessions(&self, operator_id: &Id, keep_session_id: &Id, reason: StreamRevocation) {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ids) = inner.by_operator.get(operator_id) else {
            return;
        };
        for id in ids {
            if let Some(entry) = inner.entries.get(id)
                && entry.meta.session_id != *keep_session_id
            {
                signal_revocation(entry, reason);
            }
        }
    }

    /// Closes every open stream belonging to `operator_id` (disabled, `is_super_admin` changed, or
    /// recovered; `MT-37`, `MT-112`).
    pub(crate) fn revoke_operator(&self, operator_id: &Id, reason: StreamRevocation) {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ids) = inner.by_operator.get(operator_id) else {
            return;
        };
        for id in ids {
            if let Some(entry) = inner.entries.get(id) {
                signal_revocation(entry, reason);
            }
        }
    }

    /// Closes every non-`super_admin` stream of `operator_id` in `tenant_id` (`PUT .../roles` removal or
    /// lowering; `MT-37`, `MT-66`, `MT-112`).
    pub(crate) fn revoke_tenant_non_super_admin(&self, tenant_id: &Id, operator_id: &Id, reason: StreamRevocation) {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ids) = inner.by_operator.get(operator_id) else {
            return;
        };
        for id in ids {
            if let Some(entry) = inner.entries.get(id)
                && !entry.meta.is_super_admin
                && entry.meta.tenant_id == *tenant_id
            {
                signal_revocation(entry, reason);
            }
        }
    }

    /// Closes every open operator stream in `tenant_id` (`POST /api/v1/tenants/{tenant_id}/archive`,
    /// `MT-97`, `MT-105`, `MT-112`).
    pub(crate) fn revoke_tenant(&self, tenant_id: &Id, reason: StreamRevocation) {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ids) = inner.by_tenant.get(tenant_id) else {
            return;
        };
        for id in ids {
            if let Some(entry) = inner.entries.get(id) {
                signal_revocation(entry, reason);
            }
        }
    }

    /// Wakes every live subscriber watching a job pinned to `(library, version_id)`, so that it looks at its
    /// job again: a withdrawn approval may have cancelled it (`MT-99`, `MT-112`).
    pub(crate) fn notify_script_version_jobs_ended(&self, library: ScriptLibrary, version_id: &Id) {
        let targets: Vec<(Arc<Mutex<SubscriberQueue>>, Arc<Notify>)> = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(ids) = inner.by_script_version.get(&(library_key(library), version_id.clone())) else {
                return;
            };
            ids.iter().filter_map(|id| inner.entries.get(id).map(|e| (e.queue.clone(), e.wake.clone()))).collect()
        };
        for (queue, wake) in targets {
            queue.lock().unwrap_or_else(PoisonError::into_inner).refresh_needed = true;
            wake.notify_one();
        }
    }

    /// Closes every open `technician` stream watching a job pinned to `(library, version_id)` when
    /// technician approval is withdrawn (`MT-88`, `MT-112`).
    pub(crate) fn revoke_script_version_technicians(
        &self,
        library: ScriptLibrary,
        version_id: &Id,
        reason: StreamRevocation,
    ) {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ids) = inner.by_script_version.get(&(library_key(library), version_id.clone())) else {
            return;
        };
        for id in ids {
            if let Some(entry) = inner.entries.get(id)
                && entry.meta.is_technician
            {
                signal_revocation(entry, reason);
            }
        }
    }
}

fn signal_revocation(entry: &SubscriberEntry, reason: StreamRevocation) {
    entry.revocation.send_if_modified(|current| {
        if current.is_none() {
            *current = Some(reason);
            true
        } else {
            false
        }
    });
    entry.wake.notify_one();
}

fn remove_from_index<K: Ord>(index: &mut BTreeMap<K, BTreeSet<u64>>, key: &K, id: u64) {
    let empty = if let Some(set) = index.get_mut(key) {
        set.remove(&id);
        set.is_empty()
    } else {
        false
    };
    if empty {
        index.remove(key);
    }
}

/// RAII guard that unregisters a stream slot on any exit, failure, timeout, or drop (`MT-112`).
struct StreamGuard {
    hub: Arc<OutputHub>,
    id: u64,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.hub.unregister(self.id);
    }
}

struct RegisteredStream {
    guard: StreamGuard,
    rev_rx: watch::Receiver<Option<StreamRevocation>>,
    queue: Arc<Mutex<SubscriberQueue>>,
    wake: Arc<Notify>,
}

struct StreamCtx {
    scope: TenantScope,
    operator_id: Id,
    session_id: Id,
    job_id: Id,
    initial_role: Role,
    limits: Limits,
    tenant_was_archived: bool,
    created_ms: u64,
    cached_last_seen_ms: u64,
    expires_ms: u64,
    last_recheck_mono_ms: u64,
    cursor_offset: u64,
}

fn named_job(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == crate::jobs::JOB_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn single_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut iter = headers.get_all(name).iter();
    match (iter.next(), iter.next()) {
        (Some(val), None) => val.to_str().ok(),
        _ => None,
    }
}

fn has_connection_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONNECTION)
        .iter()
        .any(|val| val.to_str().is_ok_and(|s| s.split(',').any(|token| token.trim().eq_ignore_ascii_case("upgrade"))))
}

fn offers_operator_subprotocol(headers: &HeaderMap) -> bool {
    headers
        .get_all(SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .any(|val| val.to_str().is_ok_and(|s| s.split(',').any(|token| token.trim() == OPERATOR_STREAM_SUBPROTOCOL)))
}

pub(crate) fn validate_upgrade_headers(headers: &HeaderMap) -> Result<String, Refusal> {
    let upgrade_ok = single_str(headers, &UPGRADE).is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let version_ok = single_str(headers, &SEC_WEBSOCKET_VERSION).is_some_and(|v| v.trim() == "13");
    let client_key = single_str(headers, &SEC_WEBSOCKET_KEY).map(str::trim).filter(|k| validate_client_key(k));
    if !upgrade_ok || !has_connection_upgrade(headers) || !version_ok || !offers_operator_subprotocol(headers) {
        return Err(Refusal::BadRequest);
    }
    let Some(client_key) = client_key else {
        return Err(Refusal::BadRequest);
    };
    Ok(compute_accept_key(client_key))
}

fn job_stream_end(rec: &JobRecord) -> JobStreamEnd {
    JobStreamEnd {
        job_id: rec.id.clone(),
        state: map_job_state(rec.state),
        exit_code: rec.exit_code,
        output_bytes: rec.output_bytes,
        output_kept_bytes: rec.output_kept_bytes,
        output_sha256: rec.output_sha256.as_ref().map(|h| hex_encode(h)),
        output_mismatch: rec.output_mismatch,
    }
}

/// `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream`: live WebSocket output stream
/// (`ownrmm.operator.v1`, `Action::ReadJobOutput`, `MT-88`, `MT-95`, `MT-112`, `PR-90`).
pub async fn job_output_stream(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    Extension(connection): Extension<Connection>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    try_job_output_stream(&state.0, granted, connection, &parameters, request)
        .await
        .unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

async fn try_job_output_stream(
    state: &Arc<Shared>,
    granted: Granted,
    connection: Connection,
    parameters: &RawPathParams,
    mut request: Request,
) -> Result<Response, Refusal> {
    // MT-112: WebSocket upgrade is strictly GET (`HEAD` answers 405, never 400 or 101).
    if request.method() != Method::GET {
        return Err(Refusal::MethodNotAllowed);
    }

    let job_id = named_job(parameters)?;
    let from_offset = parse_from_offset(request.uri().query())?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    // MT-112 / MT-80: evaluate authority, job existence and `JobATechnicianCouldStart` on a
    // `REPEATABLE READ, READ ONLY` snapshot BEFORE validating WebSocket upgrade headers so a plain
    // non-upgrade `GET` receives exact role/condition verdicts without ever leaking output.
    let mut reading = granted.begin_tenant_read(state).await?;
    let job = reading.tx.job_record(&job_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let facts = if reading.role == Role::Technician {
        if technician_could_start_job(&mut reading.tx, &job).await.map_err(failed)? {
            Facts::none().holds(Condition::JobATechnicianCouldStart)
        } else {
            Facts::none()
        }
    } else {
        Facts::none()
    };
    reading.confirm(facts, state)?;

    let session = reading.session();
    let script_version = match (&job.tenant_script_version, &job.global_script_version) {
        (Some(vid), None) => Some((ScriptLibrary::Tenant, vid.clone())),
        (None, Some(vid)) => Some((ScriptLibrary::Global, vid.clone())),
        _ => None,
    };
    let meta = StreamMeta {
        operator_id: session.operator.id.clone(),
        session_id: session.id.clone(),
        tenant_id: reading.scope().tenant().clone(),
        device_id: job.device.clone(),
        job_id: job.id.clone(),
        is_super_admin: reading.role == Role::SuperAdmin,
        is_technician: reading.role == Role::Technician,
        script_version,
    };
    let ctx = StreamCtx {
        scope: reading.scope().clone(),
        operator_id: session.operator.id.clone(),
        session_id: session.id.clone(),
        job_id: job.id.clone(),
        initial_role: reading.role,
        limits: reading.limits(),
        tenant_was_archived: reading.tenant_archived,
        created_ms: session.created_ms,
        cached_last_seen_ms: session.last_seen_ms.unwrap_or(session.created_ms),
        expires_ms: session.expires_ms,
        last_recheck_mono_ms: state.clock.monotonic_ms(),
        cursor_offset: from_offset,
    };
    // Release the read-only DB connection before checking headers / registering / upgrading (MT-23).
    drop(reading);

    let accept_key = validate_upgrade_headers(request.headers())?;

    // MT-112: register in OutputHub behind RAII `StreamGuard` BEFORE returning `101`, so any
    // withdrawal committing during the upgrade window signals this stream and any failure drops slots.
    let registered = state.output_hub.register(meta)?;
    let state_for_task = state.clone();
    connection.upgrade(&mut request, move |stream, pending| async move {
        run_job_output_stream(state_for_task, pending, stream, registered, ctx).await;
    })?;

    switching_protocols(&accept_key)
}

/// The answer that begins an operator's WebSocket (`MT-112`). It never has `Sec-WebSocket-Extensions` (`PR-126`).
pub(crate) fn switching_protocols(accept_key: &str) -> Result<Response, Refusal> {
    let accept_header = HeaderValue::from_str(accept_key).map_err(|_| Refusal::Internal)?;
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, HeaderValue::from_static("Upgrade"))
        .header(UPGRADE, HeaderValue::from_static("websocket"))
        .header(SEC_WEBSOCKET_ACCEPT, accept_header)
        .header(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(OPERATOR_STREAM_SUBPROTOCOL))
        .body(Body::empty())
        .map_err(|_| Refusal::Internal)
}

enum SnapshotOutcome {
    Authorized { job: Box<JobRecord>, chunks: Vec<JobOutputPiece>, end_offsets: Vec<u64>, full_page: bool },
    Revoked(StreamRevocation),
    DbError,
}

/// Re-judges full stream authority on one `REPEATABLE READ, READ ONLY` snapshot (never renewing the
/// session), optionally reads up to one page of stored `job_output` from `from_offset`, and drops the
/// `TenantTx` before returning (`MT-23`, `MT-95`, `MT-112`).
async fn recheck_snapshot(state: &Shared, ctx: &mut StreamCtx, read_chunks_from: Option<u64>) -> SnapshotOutcome {
    let mut tx = match ctx.scope.begin_read(&state.db).await {
        Ok(tx) => tx,
        Err(err) => {
            state.log.warn("stream_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return SnapshotOutcome::DbError;
        }
    };
    let session = match tx.read_actor(&ctx.operator_id, &ctx.session_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return SnapshotOutcome::Revoked(StreamRevocation::Unauthenticated),
        Err(err) => {
            state.log.warn("stream_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return SnapshotOutcome::DbError;
        }
    };
    let now_ms = state.wall.now_ms();
    if !ctx.limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, now_ms) {
        return SnapshotOutcome::Revoked(StreamRevocation::Unauthenticated);
    }
    // Refresh cached session deadlines (e.g. if another tab renewed `last_seen_ms`).
    ctx.created_ms = session.created_ms;
    ctx.cached_last_seen_ms = session.last_seen_ms.unwrap_or(session.created_ms);
    ctx.expires_ms = session.expires_ms;

    let tenant = match tx.tenant().await {
        Ok(Some(t)) => t,
        Ok(None) => return SnapshotOutcome::Revoked(StreamRevocation::PermissionDenied),
        Err(err) => {
            state.log.warn("stream_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return SnapshotOutcome::DbError;
        }
    };
    // MT-112 / MT-97: a stream opened while the tenant was active closes with `4403` if the tenant
    // transitions to archived mid-stream (for all roles, including `super_admin`).
    if !ctx.tenant_was_archived && tenant.archived {
        return SnapshotOutcome::Revoked(StreamRevocation::PermissionDenied);
    }
    let role = if session.operator.is_super_admin {
        Role::SuperAdmin
    } else if tenant.archived {
        return SnapshotOutcome::Revoked(StreamRevocation::PermissionDenied);
    } else {
        match tx.operator_role(&ctx.operator_id).await {
            Ok(Some(role)) => role,
            Ok(None) => return SnapshotOutcome::Revoked(StreamRevocation::PermissionDenied),
            Err(err) => {
                state.log.warn("stream_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return SnapshotOutcome::DbError;
            }
        }
    };
    if Action::ReadJobOutput.row().grant(role) == Grant::No {
        return SnapshotOutcome::Revoked(StreamRevocation::PermissionDenied);
    }
    // MT-112: lowering an operator's role (e.g. `tenant_admin` -> `technician` during the upgrade window
    // or out-of-process) must close the stream with `4403` so `OutputHub`'s `is_technician` index never
    // goes stale and fails open on a later script-version approval withdrawal.
    let role_lowered = match ctx.initial_role {
        Role::SuperAdmin => role != Role::SuperAdmin,
        Role::TenantAdmin => !matches!(role, Role::SuperAdmin | Role::TenantAdmin),
        Role::Technician | Role::Auditor => false,
    };
    if role_lowered {
        return SnapshotOutcome::Revoked(StreamRevocation::PermissionDenied);
    }

    let job = match tx.job_record(&ctx.job_id).await {
        Ok(Some(j)) => j,
        Ok(None) => return SnapshotOutcome::Revoked(StreamRevocation::PermissionDenied),
        Err(err) => {
            state.log.warn("stream_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return SnapshotOutcome::DbError;
        }
    };
    let facts = if role == Role::Technician {
        match technician_could_start_job(&mut tx, &job).await {
            Ok(true) => Facts::none().holds(Condition::JobATechnicianCouldStart),
            Ok(false) => Facts::none(),
            Err(err) => {
                state.log.warn("stream_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return SnapshotOutcome::DbError;
            }
        }
    } else {
        Facts::none()
    };
    if !matches!(decide(Action::ReadJobOutput, role, facts), Verdict::Allowed { step_up: false }) {
        return SnapshotOutcome::Revoked(StreamRevocation::PermissionDenied);
    }

    let (chunks, end_offsets, full_page) = if let Some(from) = read_chunks_from {
        let page = state.bounds.job_output_page;
        let raw = match tx.job_output(&ctx.job_id, from, page).await {
            Ok(raw) => raw,
            Err(err) => {
                state.log.warn("stream_db_error", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return SnapshotOutcome::DbError;
            }
        };
        let full = raw.len() >= usize::try_from(page).unwrap_or(usize::MAX);
        let mut pieces = Vec::with_capacity(raw.len());
        let mut ends = Vec::with_capacity(raw.len());
        for chunk in raw {
            let end = chunk.offset_bytes.saturating_add(u64::try_from(chunk.data.len()).unwrap_or(u64::MAX));
            pieces.push(job_output_piece(chunk));
            ends.push(end);
        }
        (pieces, ends, full)
    } else {
        (Vec::new(), Vec::new(), false)
    };

    drop(tx);
    ctx.last_recheck_mono_ms = state.clock.monotonic_ms();
    SnapshotOutcome::Authorized { job: Box::new(job), chunks, end_offsets, full_page }
}

/// Three-way session deadline check on `wall.now_ms()` (`MT-95`, `MT-112`, `Q-45`).
enum DeadlineCheck {
    /// Clearly live against cached deadlines.
    Live,
    /// Idle deadline reached against cached `last_seen_ms`; caller must run a DB recheck snapshot to
    /// pick up any concurrent renewal in another tab before writing or closing.
    NeedsRecheck,
    /// Absolute deadline reached or clock stepped backward before `created_ms` / `cached_last_seen_ms`.
    Expired,
}

fn check_cached_deadline(ctx: &StreamCtx, now_ms: u64) -> DeadlineCheck {
    if now_ms < ctx.created_ms || now_ms < ctx.cached_last_seen_ms || now_ms >= ctx.expires_ms {
        return DeadlineCheck::Expired;
    }
    let idle_deadline = ctx.cached_last_seen_ms.saturating_add(ctx.limits.idle_ms());
    if now_ms >= idle_deadline {
        return DeadlineCheck::NeedsRecheck;
    }
    DeadlineCheck::Live
}

fn recheck_interval_ms(state: &Shared) -> u64 {
    u64::try_from(state.bounds.stream_auth_recheck_interval.as_millis()).unwrap_or(u64::MAX)
}

fn next_recheck_delay(state: &Shared, ctx: &StreamCtx) -> Duration {
    let now_ms = state.wall.now_ms();
    if now_ms < ctx.created_ms || now_ms < ctx.cached_last_seen_ms || now_ms >= ctx.expires_ms {
        return Duration::ZERO;
    }
    let idle_deadline = ctx.cached_last_seen_ms.saturating_add(ctx.limits.idle_ms());
    let earliest = ctx.expires_ms.min(idle_deadline);
    let remaining_session_ms = earliest.saturating_sub(now_ms);
    let elapsed_mono_ms = state.clock.monotonic_ms().saturating_sub(ctx.last_recheck_mono_ms);
    let remaining_interval_ms = recheck_interval_ms(state).saturating_sub(elapsed_mono_ms);
    Duration::from_millis(remaining_session_ms.min(remaining_interval_ms))
}

fn consume_control_budget(window: &mut VecDeque<u64>, max_per_minute: usize, now_mono_ms: u64) -> bool {
    while let Some(&oldest) = window.front() {
        if now_mono_ms.saturating_sub(oldest) >= CONTROL_FRAME_WINDOW_MS {
            let _ = window.pop_front();
        } else {
            break;
        }
    }
    if window.len() >= max_per_minute {
        return false;
    }
    window.push_back(now_mono_ms);
    true
}

fn revocation_of(rev_rx: &watch::Receiver<Option<StreamRevocation>>) -> Option<StreamRevocation> {
    *rev_rx.borrow()
}

/// Result of a raced outgoing frame write (`MT-112`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendOutcome {
    /// Complete frame written to the socket.
    Sent,
    /// Revocation or shutdown observed BEFORE writing any byte of the frame: caller sends Close.
    CloseBeforeWrite(u16, &'static str),
    /// Write timed out, failed, or was cancelled mid-frame by revocation/shutdown: drop socket immediately
    /// without injecting Close bytes into a partial RFC 6455 frame.
    AbortMidWrite,
}

async fn send_frame_raced(
    ws: &mut ServerWs<Stream>,
    frame: &JobOutputStreamFrame,
    write_timeout: Duration,
    rev_rx: &watch::Receiver<Option<StreamRevocation>>,
    pending: &Pending,
) -> SendOutcome {
    send_frame_raced_io(ws, frame, write_timeout, rev_rx, pending.is_closing(), pending.closing()).await
}

async fn send_frame_raced_io<T, F>(
    ws: &mut ServerWs<T>,
    frame: &JobOutputStreamFrame,
    write_timeout: Duration,
    rev_rx: &watch::Receiver<Option<StreamRevocation>>,
    is_closing: bool,
    closing: F,
) -> SendOutcome
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: std::future::Future<Output = ()>,
{
    if let Some(reason) = revocation_of(rev_rx) {
        let (code, text) = reason.close_code_and_reason();
        return SendOutcome::CloseBeforeWrite(code, text);
    }
    if is_closing {
        return SendOutcome::CloseBeforeWrite(stream_close::GOING_AWAY, "going_away");
    }
    let Ok(bytes) = serde_json::to_vec(frame) else {
        return SendOutcome::CloseBeforeWrite(stream_close::GOING_AWAY, "internal");
    };
    let wait_rev = async {
        let mut rx = rev_rx.clone();
        loop {
            if let Some(reason) = revocation_of(&rx) {
                return reason;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        biased;
        _ = wait_rev => SendOutcome::AbortMidWrite,
        () = closing => SendOutcome::AbortMidWrite,
        res = ws.send_text(&bytes, write_timeout) => match res {
            Ok(()) => SendOutcome::Sent,
            Err(_) => SendOutcome::AbortMidWrite,
        }
    }
}

async fn send_pong_raced(
    ws: &mut ServerWs<Stream>,
    payload: &[u8],
    write_timeout: Duration,
    rev_rx: &watch::Receiver<Option<StreamRevocation>>,
    pending: &Pending,
) -> SendOutcome {
    if let Some(reason) = revocation_of(rev_rx) {
        let (code, text) = reason.close_code_and_reason();
        return SendOutcome::CloseBeforeWrite(code, text);
    }
    if pending.is_closing() {
        return SendOutcome::CloseBeforeWrite(stream_close::GOING_AWAY, "going_away");
    }
    let wait_rev = async {
        let mut rx = rev_rx.clone();
        loop {
            if let Some(reason) = revocation_of(&rx) {
                return reason;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        biased;
        _ = wait_rev => SendOutcome::AbortMidWrite,
        () = pending.closing() => SendOutcome::AbortMidWrite,
        res = ws.send_pong(payload, write_timeout) => match res {
            Ok(()) => SendOutcome::Sent,
            Err(_) => SendOutcome::AbortMidWrite,
        }
    }
}

/// How long a connection of the console's is read after its Close frame, for the page's answer. What still comes is thrown away.
/// A socket that is dropped with unread bytes in it, or that gets some afterwards, is reset by the system, and what the page had
/// not been given by then is lost with it, the last word too (`ServerWs::finish_close`).
pub(crate) const HEARS_THE_CLOSE: Duration = Duration::from_secs(2);

async fn close_quietly(ws: &mut ServerWs<Stream>, code: u16, reason: &str, timeout: Duration) {
    let close_timeout = timeout.min(Duration::from_secs(2));
    let _ = ws.send_close(code, reason, close_timeout).await;
}

/// Verifies in-process revocation, shutdown, three-way session deadline (`MT-95`, `Q-45`), and the
/// monotonic `stream_auth_recheck_interval` bound (`MT-112`) immediately before writing any frame.
async fn ensure_live_before_write(
    state: &Shared,
    ctx: &mut StreamCtx,
    ws: &mut ServerWs<Stream>,
    rev_rx: &watch::Receiver<Option<StreamRevocation>>,
    pending: &Pending,
) -> Result<(), ()> {
    let write_timeout = state.bounds.operator_stream_write_timeout;
    if let Some(reason) = revocation_of(rev_rx) {
        let (code, text) = reason.close_code_and_reason();
        close_quietly(ws, code, text, write_timeout).await;
        return Err(());
    }
    if pending.is_closing() {
        close_quietly(ws, stream_close::GOING_AWAY, "going_away", write_timeout).await;
        return Err(());
    }
    let needs_db_recheck = match check_cached_deadline(ctx, state.wall.now_ms()) {
        DeadlineCheck::Expired => {
            close_quietly(ws, stream_close::UNAUTHENTICATED, "unauthenticated", write_timeout).await;
            return Err(());
        }
        DeadlineCheck::NeedsRecheck => true,
        DeadlineCheck::Live => {
            state.clock.monotonic_ms().saturating_sub(ctx.last_recheck_mono_ms) >= recheck_interval_ms(state)
        }
    };
    if needs_db_recheck {
        match recheck_snapshot(state, ctx, None).await {
            SnapshotOutcome::Authorized { .. } => {}
            SnapshotOutcome::Revoked(reason) => {
                let (code, text) = reason.close_code_and_reason();
                close_quietly(ws, code, text, write_timeout).await;
                return Err(());
            }
            SnapshotOutcome::DbError => {
                close_quietly(ws, stream_close::GOING_AWAY, "database_unavailable", write_timeout).await;
                return Err(());
            }
        }
    }
    Ok(())
}

async fn write_stream_frame(
    state: &Shared,
    ctx: &mut StreamCtx,
    ws: &mut ServerWs<Stream>,
    frame: &JobOutputStreamFrame,
    rev_rx: &watch::Receiver<Option<StreamRevocation>>,
    pending: &Pending,
) -> Result<(), ()> {
    ensure_live_before_write(state, ctx, ws, rev_rx, pending).await?;
    let write_timeout = state.bounds.operator_stream_write_timeout;
    match send_frame_raced(ws, frame, write_timeout, rev_rx, pending).await {
        SendOutcome::Sent => Ok(()),
        SendOutcome::CloseBeforeWrite(code, text) => {
            close_quietly(ws, code, text, write_timeout).await;
            Err(())
        }
        SendOutcome::AbortMidWrite => Err(()),
    }
}

/// Drains all currently stored chunks >= `ctx.cursor_offset` from PostgreSQL in bounded pages,
/// re-judging authority on each page snapshot and dropping `TenantTx` before writing (`MT-23`, `MT-112`).
///
/// Returns `Ok(Some(job))` if the job is NOT final (ready for live streaming), `Ok(None)` if the job
/// was final and `End` + Close `1000` were sent (stream complete), or `Err(())` if closed due to
/// revocation, shutdown, DB error, or write stall.
async fn drain_stored_and_maybe_end(
    state: &Shared,
    ctx: &mut StreamCtx,
    ws: &mut ServerWs<Stream>,
    rev_rx: &watch::Receiver<Option<StreamRevocation>>,
    pending: &Pending,
) -> Result<Option<JobRecord>, ()> {
    let write_timeout = state.bounds.operator_stream_write_timeout;
    loop {
        if let Some(reason) = revocation_of(rev_rx) {
            let (code, text) = reason.close_code_and_reason();
            close_quietly(ws, code, text, write_timeout).await;
            return Err(());
        }
        let snapshot = recheck_snapshot(state, ctx, Some(ctx.cursor_offset)).await;
        match snapshot {
            SnapshotOutcome::Revoked(reason) => {
                let (code, text) = reason.close_code_and_reason();
                close_quietly(ws, code, text, write_timeout).await;
                return Err(());
            }
            SnapshotOutcome::DbError => {
                close_quietly(ws, stream_close::GOING_AWAY, "database_unavailable", write_timeout).await;
                return Err(());
            }
            SnapshotOutcome::Authorized { job, chunks, end_offsets, full_page } => {
                for (piece, end_offset) in chunks.into_iter().zip(end_offsets) {
                    write_stream_frame(state, ctx, ws, &JobOutputStreamFrame::Piece(piece), rev_rx, pending).await?;
                    ctx.cursor_offset = ctx.cursor_offset.max(end_offset);
                }
                if full_page {
                    continue;
                }
                if job.state.is_final() {
                    let end = JobOutputStreamFrame::End(job_stream_end(&job));
                    if write_stream_frame(state, ctx, ws, &end, rev_rx, pending).await.is_ok() {
                        close_quietly(ws, stream_close::NORMAL, "job_ended", write_timeout).await;
                    }
                    return Ok(None);
                }
                return Ok(Some(*job));
            }
        }
    }
}

async fn run_job_output_stream(
    state: Arc<Shared>,
    pending: Pending,
    stream: Stream,
    registered: RegisteredStream,
    ctx: StreamCtx,
) {
    let mut ws =
        ServerWs::new(stream, state.bounds.operator_stream_max_client_frame_bytes, OPERATOR_STREAM_MAX_SEND_BYTES);
    ws.set_reject_client_data(true);
    stream_job_output(&state, pending, &mut ws, registered, ctx).await;
    // Its place is free by now. Only the socket is kept, so that the page hears why.
    ws.finish_close(HEARS_THE_CLOSE).await;
}

async fn stream_job_output(
    state: &Arc<Shared>,
    pending: Pending,
    ws: &mut ServerWs<Stream>,
    registered: RegisteredStream,
    mut ctx: StreamCtx,
) {
    // Keep the RAII guard alive across the entire stream task so slots release on every exit path.
    let RegisteredStream { guard: _guard, rev_rx, queue, wake } = registered;
    let write_timeout = state.bounds.operator_stream_write_timeout;

    #[cfg(test)]
    {
        let hook = state.stream_hook.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(hook) = hook.filter(|h| h.point == StreamHookPoint::BeforeRecheck) {
            hook.entered.notify_one();
            hook.proceed.notified().await;
        }
    }

    // MT-112 / PR-134-style register-then-recheck: verify we were neither revoked in the upgrade window
    // nor lost authority before calling `Pending::established()` or sending any frame.
    if let Some(reason) = revocation_of(&rev_rx) {
        let (code, text) = reason.close_code_and_reason();
        close_quietly(ws, code, text, write_timeout).await;
        return;
    }
    if pending.is_closing() {
        close_quietly(ws, stream_close::GOING_AWAY, "going_away", write_timeout).await;
        return;
    }

    // Perform initial authority recheck before marking established (freeing Stage::Upgrade).
    match recheck_snapshot(state, &mut ctx, None).await {
        SnapshotOutcome::Authorized { .. } => {}
        SnapshotOutcome::Revoked(reason) => {
            let (code, text) = reason.close_code_and_reason();
            close_quietly(ws, code, text, write_timeout).await;
            return;
        }
        SnapshotOutcome::DbError => {
            close_quietly(ws, stream_close::GOING_AWAY, "database_unavailable", write_timeout).await;
            return;
        }
    }
    if let Some(reason) = revocation_of(&rev_rx) {
        let (code, text) = reason.close_code_and_reason();
        close_quietly(ws, code, text, write_timeout).await;
        return;
    }
    pending.established();

    // Clear any pre-replay queued items before initial DB drain (any concurrent arrivals during drain
    // queue cleanly for the live loop; duplicates < cursor_offset are skipped).
    {
        let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
        q.pieces.clear();
        q.lagged = false;
        q.refresh_needed = false;
    }

    // Initial catch-up from PostgreSQL: emits `piece* -> end -> Close 1000` for an already-final job
    // (omitting `caught_up`), or `piece* -> caught_up` for an active job.
    let Ok(Some(initial_job)) = drain_stored_and_maybe_end(state, &mut ctx, ws, &rev_rx, &pending).await else {
        return;
    };
    let caught_up =
        JobOutputStreamFrame::CaughtUp { next_offset: ctx.cursor_offset, state: map_job_state(initial_job.state) };
    if write_stream_frame(state, &mut ctx, ws, &caught_up, &rev_rx, &pending).await.is_err() {
        return;
    }

    #[cfg(test)]
    {
        let hook = state.stream_hook.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(hook) = hook.filter(|h| h.point == StreamHookPoint::AfterCaughtUp) {
            hook.entered.notify_one();
            hook.proceed.notified().await;
        }
    }

    let mut control_window = VecDeque::new();
    let max_controls = usize::try_from(state.bounds.operator_stream_control_frames_per_minute).unwrap_or(30);

    loop {
        if let Some(reason) = revocation_of(&rev_rx) {
            let (code, text) = reason.close_code_and_reason();
            close_quietly(ws, code, text, write_timeout).await;
            return;
        }
        if pending.is_closing() {
            close_quietly(ws, stream_close::GOING_AWAY, "going_away", write_timeout).await;
            return;
        }

        // Fast-check if there is already queued work before awaiting notifications.
        let has_work = {
            let q = queue.lock().unwrap_or_else(PoisonError::into_inner);
            q.lagged || q.refresh_needed || !q.pieces.is_empty()
        };

        if !has_work {
            let delay = next_recheck_delay(state, &ctx);
            let sleep = tokio::time::sleep(delay);
            tokio::pin!(sleep);

            let wait_rev = async {
                let mut rx = rev_rx.clone();
                loop {
                    if let Some(reason) = revocation_of(&rx) {
                        return reason;
                    }
                    if rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            };

            enum Event {
                Revoked(StreamRevocation),
                Closing,
                Recheck,
                Client(Result<WsEvent, WsError>),
                Wake,
            }

            let event = tokio::select! {
                biased;
                reason = wait_rev => Event::Revoked(reason),
                () = pending.closing() => Event::Closing,
                () = &mut sleep => Event::Recheck,
                ev = ws.recv() => Event::Client(ev),
                () = wake.notified() => Event::Wake,
            };

            match event {
                Event::Revoked(reason) => {
                    let (code, text) = reason.close_code_and_reason();
                    close_quietly(ws, code, text, write_timeout).await;
                    return;
                }
                Event::Closing => {
                    close_quietly(ws, stream_close::GOING_AWAY, "going_away", write_timeout).await;
                    return;
                }
                Event::Recheck => {
                    match recheck_snapshot(state, &mut ctx, None).await {
                        SnapshotOutcome::Authorized { job, .. } => {
                            if job.state.is_final() || job.output_kept_bytes > ctx.cursor_offset {
                                match drain_stored_and_maybe_end(state, &mut ctx, ws, &rev_rx, &pending).await {
                                    Ok(Some(_)) => {}
                                    Ok(None) | Err(()) => return,
                                }
                            }
                        }
                        SnapshotOutcome::Revoked(reason) => {
                            let (code, text) = reason.close_code_and_reason();
                            close_quietly(ws, code, text, write_timeout).await;
                            return;
                        }
                        SnapshotOutcome::DbError => {
                            close_quietly(ws, stream_close::GOING_AWAY, "database_unavailable", write_timeout).await;
                            return;
                        }
                    }
                    continue;
                }
                Event::Client(Ok(WsEvent::Ping(payload))) => {
                    let now_mono = state.clock.monotonic_ms();
                    if !consume_control_budget(&mut control_window, max_controls, now_mono) {
                        close_quietly(ws, stream_close::RATE_LIMITED, "rate_limited", write_timeout).await;
                        return;
                    }
                    match send_pong_raced(ws, &payload, write_timeout, &rev_rx, &pending).await {
                        SendOutcome::Sent => {}
                        SendOutcome::CloseBeforeWrite(code, text) => {
                            close_quietly(ws, code, text, write_timeout).await;
                            return;
                        }
                        SendOutcome::AbortMidWrite => return,
                    }
                    continue;
                }
                Event::Client(Ok(WsEvent::Pong(_))) => {
                    let now_mono = state.clock.monotonic_ms();
                    if !consume_control_budget(&mut control_window, max_controls, now_mono) {
                        close_quietly(ws, stream_close::RATE_LIMITED, "rate_limited", write_timeout).await;
                        return;
                    }
                    continue;
                }
                Event::Client(Ok(WsEvent::Closed { code, .. })) => {
                    let reply = code.unwrap_or(stream_close::NORMAL);
                    close_quietly(ws, reply, "", write_timeout).await;
                    return;
                }
                Event::Client(Ok(WsEvent::Text(_))) => {
                    close_quietly(ws, stream_close::PROTOCOL_ERROR, "read_only_stream", write_timeout).await;
                    return;
                }
                Event::Client(Err(WsError::MessageTooLarge)) => {
                    close_quietly(ws, stream_close::MESSAGE_TOO_LARGE, "message_too_large", write_timeout).await;
                    return;
                }
                Event::Client(Err(WsError::BinaryNotAllowed | WsError::ProtocolError | WsError::InvalidUtf8)) => {
                    close_quietly(ws, stream_close::PROTOCOL_ERROR, "protocol_error", write_timeout).await;
                    return;
                }
                Event::Client(Err(WsError::UnexpectedEof | WsError::Io(_) | WsError::WriteTimeout)) => {
                    return;
                }
                Event::Wake => {}
            }
        }

        // Drain subscriber queue state cleanly.
        let (was_lagged, refresh_needed, pieces) = {
            let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
            if q.lagged {
                // MT-112: clear `lagged` and drop stale queued pieces BEFORE opening DB catch-up snapshot.
                q.lagged = false;
                q.pieces.clear();
                let refresh = q.refresh_needed;
                q.refresh_needed = false;
                (true, refresh, VecDeque::new())
            } else {
                let pieces = std::mem::take(&mut q.pieces);
                let refresh = q.refresh_needed;
                q.refresh_needed = false;
                (false, refresh, pieces)
            }
        };

        if was_lagged {
            // Re-verify authority before emitting `lagged` so a revoked subscriber receives `4401`/`4403`,
            // not a spurious `lagged` frame.
            match recheck_snapshot(state, &mut ctx, None).await {
                SnapshotOutcome::Authorized { .. } => {}
                SnapshotOutcome::Revoked(reason) => {
                    let (code, text) = reason.close_code_and_reason();
                    close_quietly(ws, code, text, write_timeout).await;
                    return;
                }
                SnapshotOutcome::DbError => {
                    close_quietly(ws, stream_close::GOING_AWAY, "database_unavailable", write_timeout).await;
                    return;
                }
            }
            let lagged_frame = JobOutputStreamFrame::Lagged { next_offset: ctx.cursor_offset };
            if write_stream_frame(state, &mut ctx, ws, &lagged_frame, &rev_rx, &pending).await.is_err() {
                return;
            }
            match drain_stored_and_maybe_end(state, &mut ctx, ws, &rev_rx, &pending).await {
                Ok(Some(_)) => {}
                Ok(None) | Err(()) => return,
            }
            continue;
        }

        for live in pieces {
            if ensure_live_before_write(state, &mut ctx, ws, &rev_rx, &pending).await.is_err() {
                return;
            }

            if live.piece.offset_bytes < ctx.cursor_offset {
                // Already delivered from DB catch-up (or skipped before requested `?from_offset`).
                // Advance cursor across any chunk straddling `from_offset` to avoid an extra DB read.
                ctx.cursor_offset = ctx.cursor_offset.max(live.piece.offset_bytes.saturating_add(live.byte_len));
                continue;
            }
            if live.piece.offset_bytes > ctx.cursor_offset {
                // Gap beyond cursor (initial race or mid-chunk `?from_offset`): catch up cleanly from DB.
                match drain_stored_and_maybe_end(state, &mut ctx, ws, &rev_rx, &pending).await {
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(()) => return,
                }
            }
            let frame = JobOutputStreamFrame::Piece(live.piece.clone());
            if write_stream_frame(state, &mut ctx, ws, &frame, &rev_rx, &pending).await.is_err() {
                return;
            }
            ctx.cursor_offset = live.piece.offset_bytes.saturating_add(live.byte_len);
        }

        if refresh_needed {
            match drain_stored_and_maybe_end(state, &mut ctx, ws, &rev_rx, &pending).await {
                Ok(Some(_)) => {}
                Ok(None) | Err(()) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::api::Stream as OutputStream;

    use super::*;

    fn id(n: u8) -> Id {
        Id::from_bytes([n; 16])
    }

    fn meta(op: u8, sess: u8, tenant: u8, dev: u8, job: u8, super_admin: bool, tech: bool) -> StreamMeta {
        StreamMeta {
            operator_id: id(op),
            session_id: id(sess),
            tenant_id: id(tenant),
            device_id: id(dev),
            job_id: id(job),
            is_super_admin: super_admin,
            is_technician: tech,
            script_version: None,
        }
    }

    fn sample_piece(n: u8, offset: u64) -> JobOutputPiece {
        JobOutputPiece {
            id: id(n),
            offset_bytes: offset,
            stream: OutputStream::Stdout,
            data_b64: "YWJj".to_owned(),
            received_ms: 1_000,
        }
    }

    #[test]
    fn mt_112_output_hub_enforces_admission_bounds_and_raii_cleanup() {
        let hub = OutputHub::new(3, 2, 2, 4);
        let s1 = hub.register(meta(1, 10, 100, 50, 200, false, false)).expect("s1");
        let s2 = hub.register(meta(1, 10, 100, 50, 201, false, false)).expect("s2");
        // Per-operator bound (2) -> 429
        assert_eq!(
            hub.register(meta(1, 10, 100, 50, 202, false, false)).err(),
            Some(Refusal::RateLimited { retry_after_s: 1 })
        );
        // Second operator on job 200 succeeds (job count = 2, total = 3)
        let s3 = hub.register(meta(2, 20, 100, 50, 200, false, false)).expect("s3");
        // Third operator on job 200 hits per-job bound (2) BEFORE server total (3) -> 429
        assert_eq!(
            hub.register(meta(3, 30, 100, 50, 200, false, false)).err(),
            Some(Refusal::RateLimited { retry_after_s: 1 })
        );
        // Third operator on job 205 hits server total bound (3) -> 503
        assert_eq!(hub.register(meta(3, 30, 100, 50, 205, false, false)).err(), Some(Refusal::Unavailable));
        assert_eq!(hub.active_count(), 3);

        // Dropping s1 frees both operator 1 and total slots.
        drop(s1);
        assert_eq!(hub.active_count(), 2);
        let s4 = hub.register(meta(3, 30, 100, 50, 205, false, false)).expect("s4");
        assert_eq!(hub.active_count(), 3);

        // Stopping refuses all new admissions with 503.
        hub.stop();
        assert_eq!(hub.register(meta(4, 40, 100, 50, 206, false, false)).err(), Some(Refusal::Unavailable));
        drop((s2, s3, s4));
        assert_eq!(hub.active_count(), 0);
    }

    #[test]
    fn pr_90_mt_112_bounded_queue_drops_live_pieces_to_lagged_and_keeps_sticky_refresh() {
        let hub = OutputHub::new(8, 8, 8, 2);
        let reg = hub.register(meta(1, 10, 100, 50, 200, false, false)).expect("reg");
        hub.publish_piece(&id(100), &id(200), sample_piece(1, 0), 3);
        hub.publish_piece(&id(100), &id(200), sample_piece(2, 3), 3);
        {
            let q = reg.queue.lock().unwrap();
            assert!(!q.lagged);
            assert_eq!(q.pieces.len(), 2);
        }
        // Third piece overflows capacity 2: drops queued live pieces and sets lagged = true.
        hub.publish_piece(&id(100), &id(200), sample_piece(3, 6), 3);
        hub.notify_job_ended(&id(100), &id(200));
        // Another piece while lagged keeps refresh_needed sticky!
        hub.publish_piece(&id(100), &id(200), sample_piece(4, 9), 3);
        {
            let q = reg.queue.lock().unwrap();
            assert!(q.lagged);
            assert!(q.pieces.is_empty());
            assert!(q.refresh_needed);
        }
    }

    #[test]
    fn mt_112_revocation_selectors_match_exact_scopes() {
        let hub = OutputHub::new(16, 8, 8, 4);
        let sa = hub.register(meta(1, 11, 100, 50, 200, true, false)).expect("sa");
        let admin = hub.register(meta(2, 21, 100, 50, 200, false, false)).expect("admin");
        let mut tech_meta = meta(3, 31, 100, 50, 200, false, true);
        tech_meta.script_version = Some((ScriptLibrary::Tenant, id(77)));
        let tech = hub.register(tech_meta).expect("tech");

        // Role change for super_admin does not close super_admin's stream (MT-66).
        hub.revoke_tenant_non_super_admin(&id(100), &id(1), StreamRevocation::PermissionDenied);
        assert_eq!(*sa.rev_rx.borrow(), None);

        // Role lowering/removal for tenant_admin closes admin's stream with 4403.
        hub.revoke_tenant_non_super_admin(&id(100), &id(2), StreamRevocation::PermissionDenied);
        assert_eq!(*admin.rev_rx.borrow(), Some(StreamRevocation::PermissionDenied));
        assert_eq!(*tech.rev_rx.borrow(), None);

        // Withdrawing approval on tenant script version 77 closes tech's stream, leaving super_admin open.
        hub.revoke_script_version_technicians(ScriptLibrary::Tenant, &id(77), StreamRevocation::PermissionDenied);
        assert_eq!(*tech.rev_rx.borrow(), Some(StreamRevocation::PermissionDenied));
        assert_eq!(*sa.rev_rx.borrow(), None);

        // Archiving tenant 100 closes super_admin's active stream too (MT-97, MT-112).
        hub.revoke_tenant(&id(100), StreamRevocation::PermissionDenied);
        assert_eq!(*sa.rev_rx.borrow(), Some(StreamRevocation::PermissionDenied));
    }

    #[test]
    fn mt_112_control_frame_budget_and_upgrade_headers() {
        let mut window = VecDeque::new();
        for i in 0..30 {
            assert!(consume_control_budget(&mut window, 30, 1_000 + i));
        }
        assert!(!consume_control_budget(&mut window, 30, 2_000));
        // After 60 s window slides, control frames are accepted again.
        assert!(consume_control_budget(&mut window, 30, 61_000));

        let mut headers = HeaderMap::new();
        headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        headers.insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
        headers.insert(SEC_WEBSOCKET_KEY, HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="));
        headers.insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("other, ownrmm.operator.v1"));
        assert!(validate_upgrade_headers(&headers).is_ok());

        // Missing subprotocol -> 400
        headers.remove(SEC_WEBSOCKET_PROTOCOL);
        assert_eq!(validate_upgrade_headers(&headers), Err(Refusal::BadRequest));
    }

    #[tokio::test]
    async fn pr_90_mt_112_send_frame_raced_times_out_on_stalled_transport_and_aborts_on_revocation() {
        let big_piece = JobOutputStreamFrame::Piece(JobOutputPiece {
            id: id(1),
            offset_bytes: 0,
            stream: OutputStream::Stdout,
            data_b64: "A".repeat(4096),
            received_ms: 1_000,
        });

        // 1. Stalled transport (64-byte duplex buffer whose peer never reads) hits write_timeout cleanly.
        let (server_io, _stalled_peer) = tokio::io::duplex(64);
        let mut ws = ServerWs::new(server_io, 1024, OPERATOR_STREAM_MAX_SEND_BYTES);
        let (_rev_tx, rev_rx) = watch::channel(None);
        let started = std::time::Instant::now();
        let outcome =
            send_frame_raced_io(&mut ws, &big_piece, Duration::from_millis(40), &rev_rx, false, std::future::pending())
                .await;
        assert_eq!(outcome, SendOutcome::AbortMidWrite, "stalled transport must time out cleanly");
        assert!(started.elapsed() < Duration::from_secs(1), "write timeout must fire promptly");

        // 2. Revocation firing while blocked on a stalled write aborts mid-write immediately (never stalls
        //    10 s and never injects Close bytes into a half-written RFC 6455 frame).
        let (server_io2, _stalled_peer2) = tokio::io::duplex(64);
        let mut ws2 = ServerWs::new(server_io2, 1024, OPERATOR_STREAM_MAX_SEND_BYTES);
        let (rev_tx2, rev_rx2) = watch::channel(None);
        let rev_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = rev_tx2.send(Some(StreamRevocation::Unauthenticated));
        });
        let started2 = std::time::Instant::now();
        let outcome2 =
            send_frame_raced_io(&mut ws2, &big_piece, Duration::from_secs(10), &rev_rx2, false, std::future::pending())
                .await;
        rev_task.await.expect("rev task");
        assert_eq!(outcome2, SendOutcome::AbortMidWrite);
        assert!(started2.elapsed() < Duration::from_secs(1), "revocation must interrupt stalled write promptly");

        // 3. Revocation observed BEFORE starting a write yields CloseBeforeWrite(4401) for clean Close frame.
        let (server_io3, _peer3) = tokio::io::duplex(64);
        let mut ws3 = ServerWs::new(server_io3, 1024, OPERATOR_STREAM_MAX_SEND_BYTES);
        let (_rev_tx3, rev_rx3) = watch::channel(Some(StreamRevocation::Unauthenticated));
        let outcome3 =
            send_frame_raced_io(&mut ws3, &big_piece, Duration::from_secs(10), &rev_rx3, false, std::future::pending())
                .await;
        assert_eq!(outcome3, SendOutcome::CloseBeforeWrite(stream_close::UNAUTHENTICATED, "unauthenticated"));
    }
}
