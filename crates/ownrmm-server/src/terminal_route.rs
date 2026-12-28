//! The interactive terminal: its route, the browser's connection and the task that is responsible for one terminal
//! (`docs/spec/terminal.md`, sections 2, 4, 5, 7 and 8; `docs/spec/multi-tenancy.md`, `MT-159`, `MT-160`, `MT-240`, `MT-242`;
//! `P4.3c`).
//!
//! Two tasks share one terminal. The *connection* belongs to the browser: it reads its frames, puts what was typed where the
//! device's connection takes it from ([`crate::terminals`]), and writes what it is given. It can be dropped at any moment. The
//! *terminal's task* belongs to the server: it judges, records and ends, and it goes on until the end is in the record.
//!
//! Nothing that was typed or printed is logged, stored or counted here (`RT-40`).

use std::collections::BTreeMap;
use std::sync::Arc;
#[cfg(test)]
use std::sync::PoisonError;
use std::time::Duration;

use axum::Extension;
use axum::extract::{RawPathParams, Request, State};
use axum::http::Method;
use axum::http::header::UPGRADE;
use axum::response::Response;
use ownrmm_db::{NewTerminal, TerminalEndReason, TerminalEnding};
use ownrmm_proto::api::{TerminalBytes, TerminalFromBrowser, TerminalShellName, TerminalToBrowser};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Bytes, Id};
use ownrmm_proto::json;
use ownrmm_proto::terminal::{
    TERMINAL_INPUT_BYTES, TERMINAL_OUTPUT_BYTES, TerminalRefusal, TerminalShell, TerminalSize,
};
#[cfg(test)]
use tokio::sync::Notify;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::access::{Cleared, Granted, NotJudged, TerminalAuthority, TerminalVerdict};
use crate::authz::{Condition, Facts};
use crate::devices::DEVICE_PARAMETER;
use crate::entropy::new_id;
use crate::listener::{Connection, Pending, Stream};
use crate::log::Value as Logged;
use crate::ratelimit::FrameRateLimiter;
use crate::respond::{self, Refusal};
use crate::session::{Limits, database_refusal};
use crate::state::{AppState, Listener, Shared};
use crate::stream::{HEARS_THE_CLOSE, stream_close, switching_protocols, validate_upgrade_headers};
use crate::terminal_registry::{NotTaken, Owner, Place};
use crate::terminals::{EndReason, Judged, Moment, News, NotOpened, Opening, Over, Terminal, TerminalHand};
use crate::ws::{ServerWs, WsError, WsEvent};

/// What one frame to the browser may take: a full piece of output is under 23 KiB.
const MOST_TO_BROWSER: usize = 64 * 1024;
/// Frames that wait for the browser's connection. With pieces of 16 KiB the window of `RT-23` is full before this is.
const FRAMES_WAITING: usize = 16;
/// How long before a limit the browser is told (`RT-27`).
const TOLD_BEFORE_MS: u64 = 120_000;
/// How long the end of a terminal may take to reach the browser (`RT-12`).
const GOODBYE: Duration = Duration::from_secs(5);
/// How long the last output of a shell that exited may take to reach the browser (`RT-12`, item 1).
const LAST_OUTPUT_MS: u64 = 5_000;
/// The first and the longest pause between two tries to record an end (`RT-39`, item 3).
const RECORD_AGAIN: (Duration, Duration) = (Duration::from_millis(500), Duration::from_secs(15));

// ------------------------------------------------------------------------------------------------------------- the route

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/terminal` (`MT-159`).
pub async fn open(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    Extension(connection): Extension<Connection>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    try_open(&state.0, granted, connection, &parameters, request)
        .await
        .unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

async fn try_open(
    state: &Arc<Shared>,
    granted: Granted,
    connection: Connection,
    parameters: &RawPathParams,
    mut request: Request,
) -> Result<Response, Refusal> {
    if request.method() != Method::GET {
        return Err(Refusal::MethodNotAllowed);
    }
    let device = parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)?;
    if request.uri().query().is_some_and(|query| !query.is_empty()) {
        return Err(Refusal::BadRequest);
    }
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = granted.clone().begin_tenant_read(state).await?;
    let (operator, session) = (reading.session().operator.id.clone(), reading.session().id.clone());
    let facts = reading.tx.terminal_facts(&operator, &session, &device, None).await.map_err(failed)?;
    // The role's cell first, so that nothing is said to somebody who may not.
    let allowed = if facts.technician_terminals {
        Facts::none().holds(Condition::TenantAllowsTechnicianTerminals)
    } else {
        Facts::none()
    };
    reading.confirm(allowed, state)?;
    if reading.tenant_archived {
        return Err(Refusal::Conflict);
    }
    let Some(standing) = facts.device else { return Err(Refusal::NotFound) };
    if standing.revoked || standing.agent_removed || facts.signed_script_mode {
        return Err(Refusal::Conflict);
    }
    if !request.headers().contains_key(UPGRADE) {
        // The page asks first, because it cannot read why an upgrade was refused (MT-159, item 1).
        return Ok(respond::no_content());
    }
    let limits = reading.limits();
    drop(reading);
    let cleared = granted.confirm(allowed)?;

    let accept = validate_upgrade_headers(request.headers())?;
    let asked = Asked { cleared, device, limits };
    let for_task = Arc::clone(state);
    connection.upgrade(&mut request, move |stream, pending| async move {
        serve(for_task, pending, stream, asked).await;
    })?;
    switching_protocols(&accept)
}

/// What the gate let through, for the opening that the browser has not asked for yet.
struct Asked {
    cleared: Cleared,
    device: Id,
    limits: Limits,
}

// -------------------------------------------------------------------------------------------------- what the two tasks share

/// What became of the browser. The first word stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Browser {
    There,
    /// The operator closed the terminal.
    Closed,
    /// It left, went silent or took nothing.
    Lost,
    /// It broke a rule.
    Broke,
}

/// The last word to the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Farewell {
    /// `ended` or `refused`, where `RT-48` has one.
    frame: Option<TerminalToBrowser>,
    code: u16,
    text: &'static str,
    /// The frames that wait go first: the last output of a shell that exited.
    after_the_rest: bool,
    /// What to send instead if `!after_the_rest` and `carry` never sent `TerminalToBrowser::Opened`
    /// to the browser socket (`RT-48`).
    before_opened: Option<Box<Farewell>>,
}

/// What the terminal's task gives to the connection.
struct ToBrowser {
    frames: mpsc::Sender<TerminalToBrowser>,
    farewell: watch::Sender<Option<Farewell>>,
    /// The latest judgement that succeeded. What was printed is shown only while it is good (`RT-9`, item 3; `RT-10`).
    judged: watch::Sender<Option<Judged>>,
    /// The terminal, once it is on the device's connection.
    hand: watch::Sender<Option<TerminalHand>>,
}

struct FromTask {
    frames: mpsc::Receiver<TerminalToBrowser>,
    farewell: watch::Receiver<Option<Farewell>>,
    judged: watch::Receiver<Option<Judged>>,
    hand: watch::Receiver<Option<TerminalHand>>,
    withdrawn: watch::Receiver<Option<TerminalEndReason>>,
}

/// Whether what was printed may be shown under this judgement: for 5 seconds, and not a millisecond past the session's limits
/// (`RT-9`, item 3; `RT-10`).
fn may_show(state: &Shared, judged: Judged, now: Moment) -> bool {
    let good_for = u64::try_from(state.bounds.stream_auth_recheck_interval.as_millis()).unwrap_or(u64::MAX);
    now.mono_ms.saturating_sub(judged.at.mono_ms) < good_for
        && now.wall_ms >= judged.at.wall_ms
        && now.wall_ms < judged.session_ends_ms
}

// ------------------------------------------------------------------------------------------------- the browser's connection

/// Says that the browser is gone when its connection is dropped, however that happens.
struct Speaks(watch::Sender<Browser>);

impl Speaks {
    fn say(&self, what: Browser) {
        self.0.send_if_modified(|now| {
            let is_first = *now == Browser::There;
            if is_first {
                *now = what;
            }
            is_first
        });
    }
}

impl Drop for Speaks {
    fn drop(&mut self) {
        self.say(Browser::Lost);
    }
}

/// How the connection ends, in the browser's own words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// A frame that is unknown, malformed, out of place or over a bound.
    Rule,
    /// Over 8 KiB.
    TooLarge,
    /// Too many of them.
    Rate,
    /// It is gone.
    Gone,
}

impl Fault {
    const fn close(self) -> Option<(u16, &'static str)> {
        match self {
            Self::Rule => Some((stream_close::PROTOCOL_ERROR, "protocol error")),
            Self::TooLarge => Some((stream_close::MESSAGE_TOO_LARGE, "too large")),
            Self::Rate => Some((stream_close::RATE_LIMITED, "rate limited")),
            Self::Gone => None,
        }
    }
}

impl From<WsError> for Fault {
    fn from(error: WsError) -> Self {
        match error {
            WsError::MessageTooLarge => Self::TooLarge,
            WsError::BinaryNotAllowed | WsError::ProtocolError | WsError::InvalidUtf8 => Self::Rule,
            WsError::UnexpectedEof | WsError::Io(_) | WsError::WriteTimeout => Self::Gone,
        }
    }
}

/// The frames of the browser, within their rates (`RT-21`, item 4).
struct Reads {
    data: FrameRateLimiter,
    controls: FrameRateLimiter,
    heard: Instant,
}

impl Reads {
    /// The next thing the browser says. `None` for one that only shows that it is there. It can be dropped at any moment.
    async fn next(&mut self, state: &Shared, ws: &mut ServerWs<Stream>) -> Result<Option<Heard>, Fault> {
        let event = ws.recv().await?;
        self.heard = Instant::now();
        let now = state.clock.monotonic_ms();
        match event {
            WsEvent::Text(bytes) => {
                if !self.data.admit(now) {
                    return Err(Fault::Rate);
                }
                json::decode(&bytes, state.bounds.terminal_client_frame_bytes)
                    .map(|frame| Some(Heard::Frame(frame)))
                    .map_err(|_| Fault::Rule)
            }
            WsEvent::Ping(payload) => {
                if self.controls.admit(now) {
                    Ok(Some(Heard::Ping(payload)))
                } else {
                    Err(Fault::Rate)
                }
            }
            WsEvent::Pong(_) => {
                if self.controls.admit(now) {
                    Ok(None)
                } else {
                    Err(Fault::Rate)
                }
            }
            WsEvent::Closed { .. } => Err(Fault::Gone),
        }
    }
}

enum Heard {
    Frame(TerminalFromBrowser),
    Ping(Vec<u8>),
}

async fn serve(state: Arc<Shared>, pending: Pending, stream: Stream, asked: Asked) {
    let mut ws = ServerWs::new(stream, state.bounds.terminal_client_frame_bytes, MOST_TO_BROWSER);
    speak(&state, pending, &mut ws, asked).await;
    // Every end comes here. The terminal knows that its browser is gone, so neither its record nor its places wait for this. What
    // the page still sends is read and thrown away, so that it hears the last word (RT-48). Where a write was cut off nothing was
    // said, and the connection is just dropped.
    ws.finish_close(HEARS_THE_CLOSE).await;
}

/// Everything that the page and the server have to say to each other, until either has the last word.
async fn speak(state: &Arc<Shared>, pending: Pending, ws: &mut ServerWs<Stream>, asked: Asked) {
    let bounds = &state.bounds;
    let now = state.clock.monotonic_ms();
    let mut reads = Reads {
        data: FrameRateLimiter::new(bounds.terminal_client_frames_per_second, bounds.terminal_client_frames_burst, now),
        // Thirty a minute, as every operator stream (MT-112).
        controls: FrameRateLimiter::per_minute(bounds.operator_stream_control_frames_per_minute, now),
        heard: Instant::now(),
    };
    // Until its `open` was read the upgrade is not complete, and there is no terminal (MT-159, item 2).
    let first = tokio::select! {
        biased;
        () = pending.closing() => {
            goodbye(ws, stream_close::GOING_AWAY, "going away").await;
            return;
        }
        first = tokio::time::timeout(bounds.terminal_open_timeout, async {
            loop {
                match reads.next(state, ws).await? {
                    Some(Heard::Frame(TerminalFromBrowser::Open { shell, cols, rows })) => {
                        return TerminalSize::new(cols, rows).map(|size| (shell, size)).map_err(|_| Fault::Rule);
                    }
                    Some(Heard::Frame(_)) => return Err(Fault::Rule),
                    Some(Heard::Ping(payload)) => ws.send_pong(&payload, GOODBYE).await?,
                    None => {}
                }
            }
        }) => first,
    };
    let (shell, size) = match first {
        Ok(Ok(open)) => open,
        Ok(Err(fault)) => {
            if let Some((code, text)) = fault.close() {
                goodbye(ws, code, text).await;
            }
            return;
        }
        Err(_) => {
            goodbye(ws, stream_close::PROTOCOL_ERROR, "timeout").await;
            return;
        }
    };
    pending.established();

    let (says, hears) = watch::channel(Browser::There);
    let speaks = Speaks(says);
    match begin(state, asked, shell, size, hears).await {
        Ok(from_task) => carry(state, &pending, ws, &mut reads, from_task, &speaks).await,
        Err(reason) => {
            let farewell = not_recorded(reason);
            say_farewell(state, ws, &farewell).await;
        }
    }
}

/// Carries a terminal between the browser and the server until either has the last word.
async fn carry(
    state: &Shared,
    pending: &Pending,
    ws: &mut ServerWs<Stream>,
    reads: &mut Reads,
    mut task: FromTask,
    speaks: &Speaks,
) {
    let timeout = state.bounds.operator_stream_write_timeout;
    let mut early_size = None;
    let ping_every = state.bounds.terminal_ping_interval;
    let mut pings = tokio::time::interval_at(Instant::now() + ping_every, ping_every);
    // The frame that goes next. What was printed waits here while nobody has said that it may be shown.
    let mut next = None;
    let mut sent_opened = false;
    let mut unsent_output_discarded = false;
    loop {
        if let Some(hand) = task.hand.borrow().as_ref()
            && let Some(size) = early_size.take()
        {
            hand.resize(size, Moment::now(state));
        }
        let farewell = task.farewell.borrow_and_update().clone();
        let has_waited = |word: &Farewell| !word.after_the_rest || next.is_none() && task.frames.is_empty();
        if let Some(word) = farewell.filter(has_waited) {
            let word = prepare_farewell(word, sent_opened, unsent_output_discarded, &mut next, &mut task.frames);
            say_farewell(state, ws, &word).await;
            return;
        }
        let judged = *task.judged.borrow_and_update();
        let may_go = match &next {
            None => false,
            Some(TerminalToBrowser::Output { .. }) => {
                judged.is_some_and(|judged| may_show(state, judged, Moment::now(state)))
            }
            Some(_) => true,
        };
        let silent_at = reads.heard + state.bounds.terminal_browser_silence;
        tokio::select! {
            biased;
            // A withdrawal goes before everything, also before what waits to be shown (RT-10).
            reason = withdrawal(&mut task.withdrawn) => {
                match withdrawn_close(reason) {
                    Some((code, text)) => goodbye(ws, code, text).await,
                    // The server stops, or does not know: the task has the words for it.
                    None => {
                        await_farewell(
                            state,
                            ws,
                            &mut task.farewell,
                            sent_opened,
                            unsent_output_discarded,
                            &mut next,
                            &mut task.frames,
                        )
                        .await;
                    }
                }
                return;
            }
            changed = task.farewell.changed() => if changed.is_err() {
                // The task is gone. It had the last word, or it failed (RT-48).
                let word = task.farewell.borrow().clone();
                match word {
                    Some(word) => {
                        let word =
                            prepare_farewell(word, sent_opened, unsent_output_discarded, &mut next, &mut task.frames);
                        say_farewell(state, ws, &word).await;
                    }
                    None => goodbye(ws, stream_close::GOING_AWAY, "internal").await,
                }
                return;
            },
            () = pending.closing() => {
                // The server ended every terminal before it says this (RT-42).
                await_farewell(
                    state,
                    ws,
                    &mut task.farewell,
                    sent_opened,
                    unsent_output_discarded,
                    &mut next,
                    &mut task.frames,
                )
                .await;
                return;
            }
            () = tokio::time::sleep_until(silent_at) => {
                speaks.say(Browser::Lost);
                return;
            }
            _ = pings.tick() => {
                let sent = tokio::select! {
                    biased;
                    _ = withdrawal(&mut task.withdrawn) => return,
                    sent = ws.send_ping(b"", timeout) => sent,
                };
                if sent.is_err() {
                    speaks.say(Browser::Lost);
                    return;
                }
            }
            // What is typed goes before what is printed, so that a program that prints without an end can be stopped. Its rate
            // has a limit.
            heard = reads.next(state, ws) => {
                let heard = heard.and_then(|heard| match heard {
                    Some(Heard::Frame(frame)) => {
                        obey(state, frame, task.hand.borrow().as_ref(), &mut early_size, speaks).map(|()| None)
                    }
                    Some(Heard::Ping(payload)) => Ok(Some(payload)),
                    None => Ok(None),
                });
                match heard {
                    Ok(None) => {}
                    Ok(Some(payload)) => {
                        let sent = tokio::select! {
                            biased;
                            _ = withdrawal(&mut task.withdrawn) => return,
                            sent = ws.send_pong(&payload, timeout) => sent,
                        };
                        if sent.is_err() {
                            speaks.say(Browser::Lost);
                            return;
                        }
                    }
                    Err(fault) => {
                        speaks.say(if fault == Fault::Gone { Browser::Lost } else { Browser::Broke });
                        if let Some((code, text)) = fault.close() {
                            goodbye(ws, code, text).await;
                        }
                        return;
                    }
                }
            }
            frame = task.frames.recv(), if next.is_none() => match frame {
                Some(frame) => next = Some(frame),
                // The task is gone, which the farewell says as well.
                None => tokio::task::yield_now().await,
            },
            () = std::future::ready(()), if may_go => {
                #[cfg(test)]
                {
                    let hold = state
                        .terminal_hook
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .as_ref()
                        .and_then(|hook| hook.carry_hold.clone());
                    if let Some(hold) = hold {
                        let matched = matches!(
                            (&next, hold.kind),
                            (Some(TerminalToBrowser::Opened { .. }), CarryHoldKind::Opened)
                                | (Some(TerminalToBrowser::Output { .. }), CarryHoldKind::Output)
                        );
                        if matched && !hold.fired.swap(true, std::sync::atomic::Ordering::AcqRel) {
                            hold.entered.notify_one();
                            hold.proceed.notified().await;
                        }
                    }
                }
                let Some(frame) = next.take() else { return };
                let is_opened = matches!(frame, TerminalToBrowser::Opened { .. });
                let is_output = matches!(frame, TerminalToBrowser::Output { .. });
                let Ok(bytes) = serde_json::to_vec(&frame) else { return };
                let is_over = task.farewell.borrow().as_ref().is_some_and(|word| !word.after_the_rest);
                if is_over || task.withdrawn.borrow().is_some() {
                    if is_output {
                        unsent_output_discarded = true;
                    }
                    // It came just now, and nothing has begun: the next turn has the word for it.
                    continue;
                }
                let write = ws.send_text(&bytes, timeout);
                tokio::pin!(write);
                let written = tokio::select! {
                    biased;
                    // A write that has begun is cut off, and nothing can follow half a frame.
                    _ = withdrawal(&mut task.withdrawn) => return,
                    has_frame = last_word(&mut task.farewell) => {
                        // Whose authority is gone gets nothing more. Any other end lets the frame finish, so that the browser
                        // still hears why (RT-12).
                        if !has_frame {
                            return;
                        }
                        tokio::select! {
                            biased;
                            _ = withdrawal(&mut task.withdrawn) => return,
                            written = tokio::time::timeout(GOODBYE, &mut write) => written.unwrap_or(Err(WsError::WriteTimeout)),
                        }
                    }
                    written = &mut write => written,
                };
                if written.is_err() {
                    speaks.say(Browser::Lost);
                    return;
                }
                if is_opened {
                    sent_opened = true;
                }
            }
            // A held frame waits for the next judgement.
            changed = task.judged.changed(), if next.is_some() => if changed.is_err() {
                tokio::task::yield_now().await;
            },
        }
    }
}

/// Returns when the task has said a last word that does not wait for the frames before it, and whether that word has a frame.
async fn last_word(farewell: &mut watch::Receiver<Option<Farewell>>) -> bool {
    let has_frame = match farewell.wait_for(|word| word.as_ref().is_some_and(|word| !word.after_the_rest)).await {
        Ok(word) => Some(word.as_ref().is_some_and(|word| word.frame.is_some())),
        // The task is gone, and it had none.
        Err(_) => None,
    };
    match has_frame {
        Some(has_frame) => has_frame,
        None => std::future::pending().await,
    }
}

/// Acts on one frame of the browser.
fn obey(
    state: &Shared,
    frame: TerminalFromBrowser,
    hand: Option<&TerminalHand>,
    early_size: &mut Option<TerminalSize>,
    speaks: &Speaks,
) -> Result<(), Fault> {
    let now = Moment::now(state);
    let broke = |_| Fault::Rule;
    match frame {
        TerminalFromBrowser::Open { .. } => Err(Fault::Rule),
        TerminalFromBrowser::Close {} => {
            speaks.say(Browser::Closed);
            Ok(())
        }
        TerminalFromBrowser::Resize { cols, rows } => {
            let size = TerminalSize::new(cols, rows).map_err(broke)?;
            match hand {
                Some(hand) => hand.resize(size, now),
                // The latest one is kept until there is a shell (RT-43).
                None => *early_size = Some(size),
            }
            Ok(())
        }
        TerminalFromBrowser::Input { offset, data_b64: TerminalBytes(Bytes(data)) } => {
            if data.is_empty() || data.len() > TERMINAL_INPUT_BYTES {
                return Err(Fault::Rule);
            }
            hand.ok_or(Fault::Rule)?.take_input(offset, true, &data, now).map_err(|_| Fault::Rule)
        }
        TerminalFromBrowser::Answer { offset, data_b64: TerminalBytes(Bytes(data)) } => {
            hand.ok_or(Fault::Rule)?.take_input(offset, false, &data, now).map_err(|_| Fault::Rule)
        }
        TerminalFromBrowser::Keep {} => hand.ok_or(Fault::Rule)?.keep_open(now).map_err(|_| Fault::Rule),
        TerminalFromBrowser::Ack { received } => {
            hand.ok_or(Fault::Rule)?.confirm_output(received, now).map_err(|_| Fault::Rule)
        }
    }
}

/// Returns when the terminal was withdrawn, and why. It never returns otherwise.
async fn withdrawal(withdrawn: &mut watch::Receiver<Option<TerminalEndReason>>) -> TerminalEndReason {
    loop {
        if let Some(reason) = *withdrawn.borrow_and_update() {
            return reason;
        }
        if withdrawn.changed().await.is_err() {
            // The place is gone, and the task with it, which had the last word.
            std::future::pending::<()>().await;
        }
    }
}

fn discard_unsent_output(next: &mut Option<TerminalToBrowser>, frames: &mut mpsc::Receiver<TerminalToBrowser>) -> bool {
    let mut discarded = matches!(next.take(), Some(TerminalToBrowser::Output { .. }));
    while let Ok(frame) = frames.try_recv() {
        if matches!(frame, TerminalToBrowser::Output { .. }) {
            discarded = true;
        }
    }
    discarded
}

/// Applies `RT-12`/`RT-43`/`RT-48`/`RT-63` browser-delivery adjustments right before `say_farewell`:
/// - if `Opened` was never written to the browser socket and a pre-open fallback exists, emit `refused` + `1001`;
/// - if any queued `Output` frame sitting in `next` or `frames` was discarded, mark `output_dropped = true` on `Ended`.
fn prepare_farewell(
    word: Farewell,
    sent_opened: bool,
    unsent_output_discarded: bool,
    next: &mut Option<TerminalToBrowser>,
    frames: &mut mpsc::Receiver<TerminalToBrowser>,
) -> Farewell {
    let discarded = unsent_output_discarded || discard_unsent_output(next, frames);
    let mut chosen = if !sent_opened {
        match word.before_opened {
            Some(before) => *before,
            None => word,
        }
    } else {
        word
    };
    if discarded && let Some(TerminalToBrowser::Ended { output_dropped, .. }) = &mut chosen.frame {
        *output_dropped = true;
    }
    chosen
}

async fn await_farewell(
    state: &Shared,
    ws: &mut ServerWs<Stream>,
    farewell: &mut watch::Receiver<Option<Farewell>>,
    sent_opened: bool,
    unsent_output_discarded: bool,
    next: &mut Option<TerminalToBrowser>,
    frames: &mut mpsc::Receiver<TerminalToBrowser>,
) {
    let _ = tokio::time::timeout(GOODBYE, last_word(farewell)).await;
    let word = farewell.borrow().clone();
    match word.filter(|word| !word.after_the_rest) {
        Some(word) => {
            let word = prepare_farewell(word, sent_opened, unsent_output_discarded, next, frames);
            say_farewell(state, ws, &word).await;
        }
        None => goodbye(ws, stream_close::GOING_AWAY, "going away").await,
    }
}

async fn say_farewell(state: &Shared, ws: &mut ServerWs<Stream>, farewell: &Farewell) {
    if let Some(frame) = &farewell.frame {
        let timeout = state.bounds.operator_stream_write_timeout.min(GOODBYE);
        let Ok(bytes) = serde_json::to_vec(frame) else { return };
        if ws.send_text(&bytes, timeout).await.is_err() {
            return;
        }
    }
    goodbye(ws, farewell.code, farewell.text).await;
}

async fn goodbye(ws: &mut ServerWs<Stream>, code: u16, text: &str) {
    let _ = ws.send_close(code, text, Duration::from_secs(2)).await;
}

// ----------------------------------------------------------------------------------------- what the browser is told (RT-48)

const fn withdrawn_close(reason: TerminalEndReason) -> Option<(u16, &'static str)> {
    use TerminalEndReason as Why;
    match reason {
        Why::OperatorChanged | Why::SignedOut | Why::SessionExpired => {
            Some((stream_close::UNAUTHENTICATED, "unauthenticated"))
        }
        Why::RoleLost
        | Why::TerminalsDisabled
        | Why::SignedMode
        | Why::TenantArchived
        | Why::DeviceRevoked
        | Why::AgentRemoved => Some((stream_close::FORBIDDEN, "permission_denied")),
        _ => None,
    }
}

/// Why nothing was opened and nothing was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotBegun {
    ProofNeeded,
    Busy,
    Offline,
    Outdated,
    Unsupported,
    ServerError,
    Falls(TerminalEndReason),
}

impl From<NotOpened> for NotBegun {
    fn from(why: NotOpened) -> Self {
        match why {
            NotOpened::Offline => Self::Offline,
            NotOpened::Outdated => Self::Outdated,
            NotOpened::Unsupported => Self::Unsupported,
            NotOpened::Busy => Self::Busy,
        }
    }
}

fn refused(reason: &str, code: u16) -> Farewell {
    let frame = Some(TerminalToBrowser::Refused { reason: reason.to_owned() });
    Farewell { frame, code, text: "refused", after_the_rest: false, before_opened: None }
}

fn not_recorded(why: NotBegun) -> Farewell {
    match why {
        NotBegun::ProofNeeded => refused("proof_needed", stream_close::NORMAL),
        NotBegun::Busy => refused("busy", stream_close::NORMAL),
        NotBegun::Offline => refused("device_offline", stream_close::NORMAL),
        NotBegun::Outdated => refused("agent_outdated", stream_close::NORMAL),
        NotBegun::Unsupported => refused("unsupported", stream_close::NORMAL),
        NotBegun::ServerError => refused("server_error", stream_close::GOING_AWAY),
        NotBegun::Falls(reason) => match withdrawn_close(reason) {
            Some((code, text)) => Farewell { frame: None, code, text, after_the_rest: false, before_opened: None },
            None => refused("server_error", stream_close::GOING_AWAY),
        },
    }
}

/// The end of a recorded terminal, as the browser hears it. `None` where it hears nothing.
fn farewell(ending: &TerminalEnding, output_dropped: bool, was_told_open: bool) -> Option<Farewell> {
    use TerminalEndReason as Why;
    let reason = ending.reason;
    if let Some((code, text)) = withdrawn_close(reason) {
        return Some(Farewell { frame: None, code, text, after_the_rest: false, before_opened: None });
    }
    let code = match reason {
        Why::OperatorClosed | Why::Exited | Why::Idle | Why::LifeOver => stream_close::NORMAL,
        _ => stream_close::GOING_AWAY,
    };
    match reason {
        Why::BrowserLost => return None,
        Why::Refused => {
            return Some(refused(ending.detail.as_deref().unwrap_or("invalid"), stream_close::NORMAL));
        }
        Why::NoAnswer => return Some(refused("no_answer", stream_close::GOING_AWAY)),
        // An opening that failed before the browser heard `opened`.
        Why::AgentLost | Why::AgentStopping if !was_told_open => {
            return Some(refused("device_offline", stream_close::GOING_AWAY));
        }
        Why::OperatorClosed => {}
        _ if !was_told_open => return Some(refused("server_error", stream_close::GOING_AWAY)),
        _ => {}
    }
    let before_opened = (was_told_open && reason != Why::OperatorClosed)
        .then(|| farewell(ending, false, false).map(Box::new))
        .flatten();
    let frame =
        TerminalToBrowser::Ended { reason: reason.as_str().to_owned(), exit_code: ending.exit_code, output_dropped };
    Some(Farewell { frame: Some(frame), code, text: "ended", after_the_rest: reason == Why::Exited, before_opened })
}

/// The last word when something ended the delivery of what a shell that had exited had printed: the code of that cause and no
/// `ended` (`RT-12`, item 1).
fn cut_short(cause: TerminalEndReason) -> Farewell {
    let (code, text) = withdrawn_close(cause).unwrap_or(match cause {
        TerminalEndReason::OperatorClosed => (stream_close::NORMAL, "closed"),
        _ => (stream_close::GOING_AWAY, "going away"),
    });
    Farewell { frame: None, code, text, after_the_rest: false, before_opened: None }
}

/// What the device's connection said, as the record names it (`RT-48`).
fn recorded(over: Over) -> (TerminalEndReason, Option<String>) {
    use TerminalEndReason as Why;
    let reason = match over.why {
        EndReason::Exited => Why::Exited,
        EndReason::Idle => Why::Idle,
        EndReason::LifeOver => Why::LifeOver,
        EndReason::LeaseExpired => Why::LeaseExpired,
        EndReason::Failed => Why::Failed,
        EndReason::AgentStopping => Why::AgentStopping,
        EndReason::Suspended => Why::Suspended,
        EndReason::ProtocolError => Why::ProtocolError,
        EndReason::AgentLost => Why::AgentLost,
        EndReason::Refused(why) => return (Why::Refused, Some(refusal_name(why).to_owned())),
        EndReason::Invalid => return (Why::Refused, Some("invalid".to_owned())),
        EndReason::NoAnswer => Why::NoAnswer,
        // Whoever told it to end has a reason of their own, and that one is looked for first.
        EndReason::ServerError | EndReason::Told => Why::ServerError,
    };
    (reason, None)
}

const fn refusal_name(why: TerminalRefusal) -> &'static str {
    match why {
        TerminalRefusal::SignedMode => "signed_mode",
        TerminalRefusal::Unsupported => "unsupported",
        TerminalRefusal::Stopping => "stopping",
        TerminalRefusal::MachineBusy => "machine_busy",
        TerminalRefusal::Busy => "busy",
        TerminalRefusal::Expired => "expired",
        TerminalRefusal::FailedToStart => "failed_to_start",
    }
}

// ---------------------------------------------------------------------------------------------------- the terminal's task

/// Everything that the terminal's task has.
struct Task {
    state: Arc<Shared>,
    cleared: Cleared,
    authority: TerminalAuthority,
    shell: TerminalShellName,
    size: TerminalSize,
    place: Place,
    withdrawn: watch::Receiver<Option<TerminalEndReason>>,
    browser: watch::Receiver<Browser>,
    to_browser: ToBrowser,
}

const fn shell_of(name: TerminalShellName) -> TerminalShell {
    match name {
        TerminalShellName::Powershell => TerminalShell::Powershell,
        TerminalShellName::Cmd => TerminalShell::Cmd,
    }
}

/// Takes the places and starts the terminal's task. From here on the terminal is the task's, whatever becomes of the browser.
async fn begin(
    state: &Arc<Shared>,
    asked: Asked,
    shell: TerminalShellName,
    size: TerminalSize,
    browser: watch::Receiver<Browser>,
) -> Result<FromTask, NotBegun> {
    let Asked { cleared, device, limits } = asked;
    let scope = cleared.scope().map_err(|_| NotBegun::ServerError)?.clone();
    let epoch = state.terminals.epoch();
    let authority = TerminalAuthority {
        operator: cleared.operator().id.clone(),
        session: cleared.session_id().clone(),
        role: cleared.role,
        terminal: new_id().map_err(|_| NotBegun::ServerError)?,
        scope,
        device,
        epoch: epoch.unwrap_or(0),
        limits,
    };
    let owner = Owner {
        terminal: authority.terminal.clone(),
        operator: authority.operator.clone(),
        session: authority.session.clone(),
        role: authority.role,
        tenant: authority.scope.tenant().clone(),
        device: authority.device.clone(),
    };
    // Whether the device can carry one is looked at first, so that nothing is taken for one that cannot (RT-45).
    let taken = state.channels.terminal_connection(&authority.device).map_err(NotBegun::from).and_then(|_| {
        state.terminals.take(owner).map_err(|why| match why {
            NotTaken::Busy => NotBegun::Busy,
            NotTaken::NotReady => NotBegun::ServerError,
        })
    });
    let place = match taken {
        Ok(place) if epoch.is_some() => place,
        Ok(_) => return Err(NotBegun::ServerError),
        // Whoever has lost their authority since the gate hears that, and nothing about the device.
        Err(why) => return Err(authority.what_fell(state).await.map_or(why, NotBegun::Falls)),
    };
    let (frames, frames_seen) = mpsc::channel(FRAMES_WAITING);
    let (farewell, farewell_seen) = watch::channel(None);
    let (hand, hand_seen) = watch::channel(None);
    let (judged, judged_seen) = watch::channel(None);
    let withdrawn = place.withdrawn();
    let from_task = FromTask {
        frames: frames_seen,
        farewell: farewell_seen,
        judged: judged_seen,
        hand: hand_seen,
        withdrawn: withdrawn.clone(),
    };
    let task = Task {
        state: Arc::clone(state),
        cleared,
        authority,
        shell,
        size,
        place,
        withdrawn,
        browser,
        to_browser: ToBrowser { frames, farewell, judged, hand },
    };
    tokio::spawn(task.run());
    Ok(from_task)
}

/// How a terminal ended.
struct Ended {
    ending: TerminalEnding,
    /// The last word, where it is not the one of `ending`.
    word: Option<Farewell>,
    /// What the agent had said of its processes by then, if nothing of it is left on the connection.
    gone: Option<Option<bool>>,
    /// Its row is another server's to end (`RT-48`).
    is_ours: bool,
}

impl Task {
    async fn run(mut self) {
        let Some(terminal) = self.opens().await else { return };
        let mut told = false;
        // The record of a shell that exited is written while its last output is still on its way (RT-12, item 1).
        let mut recording = Slot::empty();
        let ended = self.goes_on(&terminal, &mut told, &mut recording).await;
        // First it is marked ended. Then its end is told, recorded and carried out, and none of the three waits for another
        // (RT-12).
        terminal.end(Moment::now(&self.state));
        let word = ended.word.or_else(|| farewell(&ended.ending, terminal.has_dropped_output(), told));
        self.tells(word);
        let recorded = async {
            if !recording.is_empty() {
                recording.wait().await;
            }
            if ended.is_ours {
                // Once more after a shell that exited, which changes nothing then.
                self.records(&ended.ending).await;
            }
        };
        let gone = async {
            match ended.gone {
                Some(tree_ended) => {
                    self.place.give_back();
                    tree_ended
                }
                None => self.waits_until_gone(&terminal).await,
            }
        };
        let ((), tree_ended) = tokio::join!(recorded, gone);
        if tree_ended == Some(false) {
            // Also for one whose end another server records: nobody else has heard it.
            self.records_the_tree().await;
        }
        drop(recording);
        if !ended.is_ours {
            // Its name goes first, or the look would leave it alone.
            let state = Arc::clone(&self.state);
            drop(terminal);
            drop(self);
            state.terminals.look.notify_one();
        }
    }

    fn tells(&self, word: Option<Farewell>) {
        // Where the browser hears nothing its connection is over.
        let nothing = Farewell {
            frame: None,
            code: stream_close::GOING_AWAY,
            text: "gone",
            after_the_rest: false,
            before_opened: None,
        };
        self.to_browser.farewell.send_replace(Some(word.unwrap_or(nothing)));
    }

    fn ending(&self, reason: TerminalEndReason) -> TerminalEnding {
        TerminalEnding { reason, detail: None, exit_code: None, ended_ms: self.state.wall.now_ms() }
    }

    /// What ended it from outside, if anything did: a withdrawal first, then the browser.
    fn is_ended(&self) -> Option<TerminalEndReason> {
        if let Some(reason) = *self.withdrawn.borrow() {
            return Some(reason);
        }
        match *self.browser.borrow() {
            Browser::There => None,
            Browser::Closed => Some(TerminalEndReason::OperatorClosed),
            Browser::Lost => Some(TerminalEndReason::BrowserLost),
            Browser::Broke => Some(TerminalEndReason::ProtocolError),
        }
    }

    /// Returns when something ended it from outside.
    async fn ends(&self) -> TerminalEndReason {
        let (mut withdrawn, mut browser) = (self.withdrawn.clone(), self.browser.clone());
        loop {
            if let Some(reason) = self.is_ended() {
                return reason;
            }
            tokio::select! {
                changed = withdrawn.changed() => if changed.is_err() { return TerminalEndReason::ServerError },
                changed = browser.changed() => if changed.is_err() { return TerminalEndReason::BrowserLost },
            }
        }
    }

    /// Judges the opening, records it and puts it on the device's connection (`RT-6`; `MT-159`, item 4).
    async fn opens(&mut self) -> Option<Terminal> {
        let deadline = Instant::now() + self.state.bounds.terminal_opening_timeout;
        let judged = tokio::select! {
            biased;
            reason = self.ends() => Err(NotBegun::Falls(reason)),
            judged = tokio::time::timeout_at(deadline, self.judges_the_opening()) => match judged {
                Ok(judged) => judged,
                Err(_) => Err(NotBegun::ServerError),
            },
        };
        let (change, judged, session) = match judged {
            Ok(judged) => judged,
            Err(why) => {
                // Nothing was written, and nothing is recorded.
                let word = match why {
                    NotBegun::Falls(TerminalEndReason::OperatorClosed) => {
                        farewell(&self.ending(TerminalEndReason::OperatorClosed), false, false)
                    }
                    why => Some(not_recorded(why)),
                };
                self.to_browser.farewell.send_replace(word);
                return None;
            }
        };
        // Nothing interrupts a commit that has begun: its answer is awaited (MT-159, item 2).
        if let Err(refusal) = change.commit(&self.state).await {
            // Written or not, it ends here. The end takes the device's row, which the opening holds until it is over, so it sees
            // the row or its absence for certain (MT-159, item 3).
            let why = match refusal {
                Refusal::StepUpRequired => NotBegun::ProofNeeded,
                Refusal::Unauthenticated => NotBegun::Falls(TerminalEndReason::SessionExpired),
                _ => NotBegun::ServerError,
            };
            self.to_browser.farewell.send_replace(Some(not_recorded(why)));
            self.place.give_back();
            self.records(&self.ending(TerminalEndReason::ServerError)).await;
            return None;
        }
        #[cfg(test)]
        {
            let hook = self.state.terminal_hook.lock().unwrap_or_else(PoisonError::into_inner).clone();
            if let Some(hook) = hook.filter(|hook| hook.pause_after_open_commit) {
                assert!(!hook.panics, "a test wants this task to fail");
                hook.entered.notify_one();
                hook.proceed.notified().await;
            }
        }
        let opening = Opening {
            terminal_id: self.authority.terminal.clone(),
            shell: shell_of(self.shell),
            size: self.size,
            idle_s: self.state.bounds.terminal_idle_s,
            life_s: self.state.bounds.terminal_life_s,
            judged,
            waits: true,
        };
        let now = Moment::now(&self.state);
        match self.state.channels.open_terminal(&self.authority.device, &session, opening, now) {
            Ok(terminal) => {
                self.place.is_at((*terminal).clone());
                // Whatever ended it since the commit goes first: the agent is not asked for one that is over.
                if self.is_ended().is_none() && self.is_current() {
                    terminal.let_go(now);
                }
                self.to_browser.hand.send_replace(Some((*terminal).clone()));
                Some(terminal)
            }
            Err(why) => {
                let reason = self.is_ended().unwrap_or(match why {
                    NotOpened::Busy => TerminalEndReason::Refused,
                    _ => TerminalEndReason::AgentLost,
                });
                let detail = (reason == TerminalEndReason::Refused).then(|| "busy".to_owned());
                let ending = TerminalEnding { detail, ..self.ending(reason) };
                self.tells(farewell(&ending, false, false));
                self.place.give_back();
                self.records(&ending).await;
                None
            }
        }
    }

    /// Whether the server still holds the fence under which this terminal was opened (`MT-241`, item 1).
    fn is_current(&self) -> bool {
        self.state.terminals.epoch() == Some(self.authority.epoch)
    }

    async fn judges_the_opening(&self) -> Result<(crate::access::Change<ownrmm_db::TenantTx>, Judged, Id), NotBegun> {
        let session = self.state.channels.terminal_connection(&self.authority.device)?;
        let opened = self.cleared.terminal_opening(&self.state, &self.authority).await;
        let (mut change, judged) = opened.map_err(|why| match why {
            NotJudged::ProofNeeded => NotBegun::ProofNeeded,
            NotJudged::Falls(reason) => NotBegun::Falls(reason),
            NotJudged::ServerError => NotBegun::ServerError,
        })?;
        let new = NewTerminal {
            id: self.authority.terminal.clone(),
            device: self.authority.device.clone(),
            operator: self.authority.operator.clone(),
            shell: shell_of(self.shell),
            epoch: self.authority.epoch,
        };
        change.tx.open_terminal(&new, judged.at.wall_ms).await.map_err(|error| {
            database_refusal(&self.state, &error);
            NotBegun::ServerError
        })?;
        // The wait for the audit chain belongs to the opening's time, and can be interrupted like the others (MT-159, item 2).
        change.wait_for_the_chain(&self.state).await.map_err(|_| NotBegun::ServerError)?;
        Ok((change, judged, session))
    }

    /// From the opening to the end. It judges, passes on what the shell prints, and says why it was over.
    async fn goes_on<'a>(&'a self, terminal: &Terminal, told: &mut bool, recording: &mut Slot<'a, ()>) -> Ended {
        let state = &self.state;
        let look_every = state.bounds.stream_auth_recheck_interval;
        // The latest judgement that succeeded. Both kinds write it.
        self.to_browser.judged.send_replace(Some(terminal.judged(Moment::now(state))));
        let note = |judged: Judged| {
            self.to_browser.judged.send_if_modified(|latest| {
                let is_newer = latest.is_none_or(|latest| judged.at.mono_ms >= latest.at.mono_ms);
                if is_newer {
                    *latest = Some(judged);
                }
                is_newer
            });
        };
        let mut typing = Slot::empty();
        let mut looking = Slot::empty();
        let mut soon = BTreeMap::new();
        let mut offset = 0_u64;
        let mut ack = None;
        let mut gone = None;
        // The end of a shell that exited, and when that was read.
        let mut exited: Option<(TerminalEnding, u64)> = None;
        if self.is_ended().is_none() && !self.is_current() {
            return self.not_ours(gone);
        }
        loop {
            #[cfg(test)]
            {
                let hook = state.terminal_hook.lock().unwrap_or_else(PoisonError::into_inner).clone();
                let fails = hook.is_some_and(|hook| hook.fails.load(std::sync::atomic::Ordering::SeqCst));
                assert!(!fails, "a test wants this task to fail");
            }
            let now = Moment::now(state);
            // 1. An exit fixes what is recorded. Only the delivery of what came before it goes on (RT-12, item 1).
            if exited.is_none()
                && let Some(over) = terminal.over(now).filter(|over| over.why == EndReason::Exited)
            {
                exited = Some((self.has_exited(over, recording), now.mono_ms));
            }
            // 2. What ended it from outside goes before everything else (RT-58, item 3).
            if let Some(reason) = self.is_ended() {
                return self.stops(exited, reason, gone);
            }
            if let Some((ending, since_ms)) = &exited
                && now.mono_ms.saturating_sub(*since_ms) >= LAST_OUTPUT_MS
            {
                // What the browser has not taken by now is thrown away.
                let word = farewell(ending, true, *told).map(|word| Farewell { after_the_rest: false, ..word });
                return Ended { ending: ending.clone(), word, gone, is_ours: true };
            }
            // 3. Judging in its time (RT-58, item 1).
            let judged = (*self.to_browser.judged.borrow()).unwrap_or_else(|| terminal.judged(now));
            let is_good = may_show(state, judged, now);
            if !is_good && looking.is_empty() {
                let has_exited = exited.is_some();
                looking.fill(async move {
                    let look = tokio::time::timeout(look_every, self.authority.look(state, has_exited)).await;
                    (look, has_exited)
                });
            }
            // 4. What the shell printed, unless nobody has said for 5 seconds that it may be shown (RT-9, item 3).
            if let Some(received) = ack.take()
                && self.to_browser.frames.try_send(TerminalToBrowser::Ack { received }).is_err()
            {
                ack = Some(received);
            }
            if *told && exited.is_none() {
                self.tells_what_ends_soon(terminal, judged, now, &mut soon);
            }
            let has_room = self.to_browser.frames.capacity() > 1;
            let most = if is_good && has_room && *told { TERMINAL_OUTPUT_BYTES } else { 0 };
            match terminal.news(most, now) {
                Some(News::Opened) => {
                    *told = true;
                    let opened = TerminalToBrowser::Opened {
                        terminal_id: self.authority.terminal.clone(),
                        shell: self.shell,
                        opened_ms: now.wall_ms,
                        idle_s: state.bounds.terminal_idle_s,
                        life_s: state.bounds.terminal_life_s,
                    };
                    // It is the first frame, so there is room.
                    let _ = self.to_browser.frames.try_send(opened);
                    continue;
                }
                Some(News::InputTaken(received)) => {
                    ack = Some(received);
                    continue;
                }
                Some(News::Judge) => {
                    typing
                        .fill(self.authority.judge_typing(state, |judged| terminal.allow(judged, Moment::now(state))));
                    continue;
                }
                Some(News::Output(data)) => {
                    let length = data.0.len() as u64;
                    let _ = self
                        .to_browser
                        .frames
                        .try_send(TerminalToBrowser::Output { offset, data_b64: TerminalBytes(data) });
                    offset += length;
                    continue;
                }
                Some(News::Over(over)) => match &exited {
                    // Everything is on its way. The connection ends when the browser has it, and that ends this as well.
                    Some((ending, _)) => {
                        self.tells(farewell(ending, terminal.has_dropped_output(), *told));
                        continue;
                    }
                    // Who told it to end has given the reason before.
                    None if over.why == EndReason::Told => {
                        return self.stops(None, self.is_ended().unwrap_or(TerminalEndReason::ServerError), gone);
                    }
                    // It was read since this turn began. The rest is on its way here too.
                    None if over.why == EndReason::Exited => {
                        let ending = self.has_exited(over, recording);
                        self.tells(farewell(&ending, terminal.has_dropped_output(), *told));
                        exited = Some((ending, now.mono_ms));
                        continue;
                    }
                    None => {
                        let (reason, detail) = recorded(over);
                        let ending = TerminalEnding { detail, exit_code: over.exit_code, ..self.ending(reason) };
                        return Ended { ending, word: None, gone, is_ours: true };
                    }
                },
                Some(News::Gone { tree_ended, .. }) => {
                    gone = Some(tree_ended);
                    continue;
                }
                None => {}
            }
            // 5. Nothing to do until something happens.
            let (verdict, knew_of_the_exit) = tokio::select! {
                biased;
                _ = self.ends() => continue,
                verdict = typing.wait() => (verdict, false),
                (verdict, knew_of_the_exit) = looking.wait() => {
                    if let Ok(TerminalVerdict::Stands(judged)) = verdict {
                        terminal.renew(judged, Moment::now(state));
                    }
                    (verdict.unwrap_or(TerminalVerdict::Unknown), knew_of_the_exit)
                }
                () = recording.wait() => continue,
                () = terminal.changed() => continue,
            };
            match verdict {
                TerminalVerdict::Stands(judged) => note(judged),
                TerminalVerdict::Falls(reason) => return self.stops(exited, reason, gone),
                TerminalVerdict::NotOurs if exited.is_none() => return self.not_ours(gone),
                // Another server has the epoch.
                TerminalVerdict::NotOurs if knew_of_the_exit => {
                    return self.stops(exited, TerminalEndReason::ServerStopping, gone);
                }
                // The row of a shell that exited is ended by now, and a judgement that began before found it so.
                TerminalVerdict::NotOurs => {}
                TerminalVerdict::Unknown => return self.stops(exited, TerminalEndReason::ServerError, gone),
            }
        }
    }

    /// The shell exited, which its `terminal.closed` said: nothing is left to close, so its places are free, and its end is
    /// recorded at once (`RT-12`, items 1 and 3).
    fn has_exited<'a>(&'a self, over: Over, recording: &mut Slot<'a, ()>) -> TerminalEnding {
        self.place.give_back();
        let ending = TerminalEnding { exit_code: over.exit_code, ..self.ending(TerminalEndReason::Exited) };
        let to_record = ending.clone();
        recording.fill(async move { self.records(&to_record).await });
        ending
    }

    /// Something other than the shell ended it. After an exit only the delivery ends, and the record stays (`RT-12`, item 1).
    fn stops(
        &self,
        exited: Option<(TerminalEnding, u64)>,
        cause: TerminalEndReason,
        gone: Option<Option<bool>>,
    ) -> Ended {
        match exited {
            Some((ending, _)) => Ended { ending, word: Some(cut_short(cause)), gone, is_ours: true },
            None => Ended { ending: self.ending(cause), word: None, gone, is_ours: true },
        }
    }

    /// Another server is the active one, or it has ended the row. This one records nothing, and tells the browser that it stops.
    fn not_ours(&self, gone: Option<Option<bool>>) -> Ended {
        Ended { ending: self.ending(TerminalEndReason::ServerStopping), word: None, gone, is_ours: false }
    }

    /// Two minutes before each limit, once for each time that it is set (`RT-27`).
    fn tells_what_ends_soon(
        &self,
        terminal: &Terminal,
        judged: Judged,
        now: Moment,
        soon: &mut BTreeMap<&'static str, u64>,
    ) {
        let Some((idle, life)) = terminal.limits_at(now) else { return };
        let on_the_wall = |at_mono: u64| now.wall_ms.saturating_add(at_mono.saturating_sub(now.mono_ms));
        let limits = [("idle", idle, on_the_wall(idle)), ("life_over", life, on_the_wall(life)), {
            let left = judged.session_ends_ms.saturating_sub(now.wall_ms);
            ("session_expired", judged.session_ends_ms, now.wall_ms.saturating_add(left))
        }];
        for (reason, set_to, at_ms) in limits {
            let is_soon = at_ms.saturating_sub(now.wall_ms) <= TOLD_BEFORE_MS;
            if !is_soon {
                soon.remove(reason);
            } else if soon.get(reason) != Some(&set_to) {
                let frame = TerminalToBrowser::EndingSoon { reason: reason.to_owned(), at_ms };
                if self.to_browser.frames.try_send(frame).is_ok() {
                    soon.insert(reason, set_to);
                }
            }
        }
    }

    /// Writes the end, and tries until the database has an answer (`RT-39`, item 3; `MT-160`, item 2).
    async fn records(&self, ending: &TerminalEnding) {
        let actor = if ending.reason == TerminalEndReason::OperatorClosed {
            AuditActor::Operator(self.authority.operator.clone())
        } else {
            AuditActor::System
        };
        self.until_written(|| async {
            let now_ms = self.state.wall.now_ms();
            let mut tx = self.authority.scope.begin(&self.state.db).await?;
            // An archive has ended every row there (MT-160, item 3).
            if tx.lock_tenant(ownrmm_db::Hold::Shared).await? == Some(false)
                && tx
                    .end_terminal(&self.authority.device, &self.authority.terminal, ending, actor.clone(), now_ms)
                    .await?
            {
                tx.commit().await?;
            }
            Ok(())
        })
        .await;
    }

    /// The agent did not see the whole tree end (`RT-39`, item 4).
    async fn records_the_tree(&self) {
        self.until_written(|| async {
            let now_ms = self.state.wall.now_ms();
            let mut tx = self.authority.scope.begin(&self.state.db).await?;
            if tx.lock_tenant(ownrmm_db::Hold::Shared).await? == Some(false)
                && tx.note_terminal_tree_left(&self.authority.device, &self.authority.terminal, now_ms).await?
            {
                tx.commit().await?;
            }
            Ok(())
        })
        .await;
    }

    async fn until_written<F>(&self, mut write: impl FnMut() -> F)
    where
        F: Future<Output = Result<(), ownrmm_db::Error>>,
    {
        let (shortest, longest) = RECORD_AGAIN;
        let mut pause = shortest;
        let mut stopping = self.state.terminals.stopping();
        loop {
            match write().await {
                Ok(()) => return,
                Err(error) => {
                    let kind = format!("{:?}", error.kind());
                    let terminal = Logged::Text(self.authority.terminal.as_str());
                    self.state
                        .log
                        .warn("terminal_record_deferred", &[("terminal_id", terminal), ("kind", Logged::Text(&kind))]);
                }
            }
            // A server that stops has little time left, and uses it (RT-42).
            let is_stopping = *stopping.borrow_and_update();
            tokio::select! {
                () = tokio::time::sleep(if is_stopping { shortest } else { pause }) => {}
                _ = stopping.changed(), if !is_stopping => {}
            }
            pause = pause.saturating_mul(2).min(longest);
        }
    }

    /// Waits until nothing of the terminal is left on the device's connection, and gives its places back then (`RT-12`, item 3).
    async fn waits_until_gone(&self, terminal: &Terminal) -> Option<bool> {
        loop {
            match terminal.news(usize::MAX, Moment::now(&self.state)) {
                Some(News::Gone { tree_ended, .. }) => {
                    self.place.give_back();
                    return tree_ended;
                }
                Some(_) => {}
                None if terminal.is_forgotten() => {
                    self.place.give_back();
                    return None;
                }
                None => terminal.changed().await,
            }
        }
    }
}

/// At most one future of its kind.
struct Slot<'a, T>(Option<std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>>);

impl<'a, T> Slot<'a, T> {
    const fn empty() -> Self {
        Self(None)
    }

    const fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    fn fill(&mut self, work: impl Future<Output = T> + Send + 'a) {
        self.0 = Some(Box::pin(work));
    }

    /// Its result, once. It never returns while the slot is empty, and it can be dropped at any moment.
    async fn wait(&mut self) -> T {
        match &mut self.0 {
            Some(work) => {
                let done = work.await;
                self.0 = None;
                done
            }
            None => std::future::pending().await,
        }
    }
}

/// Which browser-bound frame a [`CarryHold`] pauses in `carry` right before writing (`F597`/`F598` tests).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarryHoldKind {
    Opened,
    Output,
}

/// Pauses `carry` once when a matching frame sits in `next`, before checking `is_over` or writing to `ws`.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct CarryHold {
    pub(crate) kind: CarryHoldKind,
    pub(crate) entered: Arc<Notify>,
    pub(crate) proceed: Arc<Notify>,
    pub(crate) fired: Arc<std::sync::atomic::AtomicBool>,
}

/// Holds a terminal's task for a test: its opening is committed, and the device's connection has not got it yet.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct TerminalHook {
    /// Told when a task is there.
    pub(crate) entered: Arc<Notify>,
    /// Awaited by it.
    pub(crate) proceed: Arc<Notify>,
    /// Whether `Task::opens` pauses right after commit (default `true` for existing tests).
    pub(crate) pause_after_open_commit: bool,
    /// It fails there instead.
    pub(crate) panics: bool,
    /// Once this is set, every task fails that has an open terminal.
    pub(crate) fails: Arc<std::sync::atomic::AtomicBool>,
    /// Optional pause inside `carry` right before writing `Opened` or `Output`.
    pub(crate) carry_hold: Option<CarryHold>,
}

#[cfg(test)]
impl Default for TerminalHook {
    fn default() -> Self {
        Self {
            entered: Arc::new(Notify::new()),
            proceed: Arc::new(Notify::new()),
            pause_after_open_commit: true,
            panics: false,
            fails: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            carry_hold: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `RT-12`, `RT-43`, `RT-48`, `RT-63` (`F597`, `F598`): `prepare_farewell` flags `output_dropped` when
    /// `Output` frames remain queued in `frames` (even with `next == None`) and switches non-operator-closed
    /// `Ended` farewells to `Refused` + `1001` when `Opened` was never written to the browser socket.
    #[test]
    fn rt_12_rt_48_prepare_farewell_handles_queued_frames_and_before_opened_fallback() {
        let (tx, mut rx) = mpsc::channel(4);
        tx.try_send(TerminalToBrowser::Ack { received: 1 }).expect("ack");
        tx.try_send(TerminalToBrowser::Output { offset: 0, data_b64: TerminalBytes(Bytes(b"queued".to_vec())) })
            .expect("output");
        let ending =
            TerminalEnding { reason: TerminalEndReason::AgentLost, detail: None, exit_code: None, ended_ms: 1 };
        let word = farewell(&ending, false, true).expect("farewell");
        let mut next = None;

        // Post-open: queued Output in `frames` sets `output_dropped = true` on `Ended`.
        let post = prepare_farewell(word.clone(), true, false, &mut next, &mut rx);
        assert_eq!(
            post.frame,
            Some(TerminalToBrowser::Ended { reason: "agent_lost".to_owned(), exit_code: None, output_dropped: true })
        );
        assert_eq!(post.code, stream_close::GOING_AWAY);

        // Pre-open: switches to `Refused { reason: "device_offline" }` + `1001`.
        let (_tx2, mut rx2) = mpsc::channel(4);
        let pre = prepare_farewell(word, false, false, &mut next, &mut rx2);
        assert_eq!(pre.frame, Some(TerminalToBrowser::Refused { reason: "device_offline".to_owned() }));
        assert_eq!(pre.code, stream_close::GOING_AWAY);

        // OperatorClosed keeps `Ended` even before `Opened` was sent (`RT-48`).
        let closed =
            TerminalEnding { reason: TerminalEndReason::OperatorClosed, detail: None, exit_code: None, ended_ms: 2 };
        let op_word = farewell(&closed, false, true).expect("op farewell");
        let (_tx3, mut rx3) = mpsc::channel(4);
        let pre_op = prepare_farewell(op_word, false, false, &mut next, &mut rx3);
        assert_eq!(
            pre_op.frame,
            Some(TerminalToBrowser::Ended {
                reason: "operator_closed".to_owned(),
                exit_code: None,
                output_dropped: false
            })
        );
        assert_eq!(pre_op.code, stream_close::NORMAL);
    }
}
