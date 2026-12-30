//! One listener: accepting connections and serving HTTP/1.1 on each, within stated bounds.
//!
//! The server drives hyper's connection itself, not through a ready-made serve loop, for the bounds that loop
//! does not offer (AGENTS.md section 8, "Bounded everything"):
//!
//! - **Connections.** A listener serves at most `max_connections` at once. When that many are open it stops
//!   accepting, and a new connection waits in the kernel's queue until one closes. A connection counts from
//!   when it is accepted until it is closed, whatever it comes to speak: one that was upgraded is the same
//!   connection, in the same task, holding the same place.
//! - **Headers.** A connection that has not sent a request's headers within `header_timeout` is closed; so is
//!   one that sits idle that long between requests. Headers are read into at most [`HEADER_BUFFER_BYTES`].
//!   At most `waiting` connections wait for headers at once: when one more does, the one that has waited
//!   longest is closed ([`crate::room`]).
//! - **Upgrades.** A connection that a handler upgraded ([`Connection::upgrade`]) has `upgrade_timeout` to
//!   complete what it was upgraded for, which its handler says with [`Pending::established`]; until then it
//!   is one of at most `upgrades`, and the one that has taken longest gives way to one more.
//! - **Long answers.** A handler whose answer is large holds the connection to a time of its own
//!   ([`Connection::answer_within`]). hyper does not ask a body for more while the client takes nothing, so the body
//!   itself could never notice.
//! - **Shutdown.** When the server is told to stop, every connection finishes the request it is answering
//!   and closes; an idle one closes at once, and so does an upgrade that is not complete. If the caller stops
//!   waiting and drops [`serve`], every connection that is still open is cut off with it.
//!
//! A request's body has its own deadline and bound, which the request guard sets ([`crate::guard`]).
//!
//! HTTP is HTTP/1.1 (PR-7): the reverse proxy in front speaks it to the server whatever the client spoke.

use std::fmt;
use std::future::{Future, pending, poll_fn};
use std::io::IoSlice;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::StatusCode;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::log::{Log, Value};
use crate::respond::Refusal;
use crate::room::{Place, Room};

/// The most bytes hyper buffers for one request's head: its request line and headers.
pub const HEADER_BUFFER_BYTES: usize = 16 * 1024;

/// Binds a listener's address.
///
/// # Errors
///
/// The operating system's error when the address cannot be bound.
pub async fn bind(address: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(address).await
}

/// What [`serve`] needs besides the socket and the application.
#[derive(Debug, Clone)]
pub struct Serving {
    /// Static listener label for structured logs (`"agent"`, `"operator"`, or `"metrics"`).
    pub listener_name: &'static str,
    /// The most connections open at once.
    pub max_connections: usize,
    /// How long a connection may take to send a request's headers.
    pub header_timeout: Duration,
    /// Default total deadline for writing an ordinary HTTP response (`TM-57`, `Q-300`).
    pub response_time: Duration,
    /// Default idle deadline while a client takes nothing of an ordinary HTTP response (`TM-57`, `Q-300`).
    pub response_idle: Duration,
    /// The connections that are waiting for a request's headers: as many at once as this room has places.
    pub waiting: Arc<Room>,
    /// How long an upgraded connection may take to complete what it was upgraded for.
    pub upgrade_timeout: Duration,
    /// The upgraded connections that are short of that: as many at once as this room has places.
    pub upgrades: Arc<Room>,
    /// Optional counter of currently accepted open TCP connections (`MT-316`, incremented strictly after
    /// `socket.accept()` returns `Ok` and decremented on task exit via RAII drop guard).
    pub open_connections: Option<Arc<AtomicUsize>>,
    /// Becomes `true` when the server is stopping.
    pub closing: watch::Receiver<bool>,
    /// Where to say what happened.
    pub log: Log,
}

struct OpenConnectionGuard(Arc<AtomicUsize>);

impl OpenConnectionGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for OpenConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn closed(mut closing: watch::Receiver<bool>) {
    // An error means the sender is gone, which is a shutdown too.
    let _ = closing.wait_for(|closing| *closing).await;
}

/// The connection an upgraded request arrived on, as bytes to read and write.
pub type Stream = TokioIo<Upgraded>;

type Continuation = Box<dyn FnOnce(Stream, Pending) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// What a handler asked for when it answered a request with `101`.
struct Asked {
    on_upgrade: OnUpgrade,
    then: Continuation,
}

/// The times that a long answer is held to.
#[derive(Debug, Clone, Copy)]
struct Limits {
    ends: Instant,
    idle: Duration,
    moved: Instant,
}

impl Limits {
    fn due(&self) -> Instant {
        self.ends.min(self.moved + self.idle)
    }
}

/// What one connection's task and the requests on that connection share.
struct Link {
    /// The listener's connections that are waiting for a request's headers.
    waiting_room: Arc<Room>,
    /// This connection's place among them, while it waits.
    waiting: Mutex<Option<Place>>,
    /// What to run when the connection has been upgraded, if a handler asked.
    asked: Mutex<Option<Asked>>,
    /// The times of the answer that is being written, if its handler set any.
    limits: Mutex<Option<Limits>>,
    /// Says that `limits` were set.
    limited: Notify,
    /// Set once hyper has finished polling and dropped the current response body (`Answering`), so the next
    /// completed `poll_flush` on the underlying TCP stream knows the full response is written (`TM-57`).
    body_done: AtomicBool,
}

impl Link {
    /// A connection that was just accepted: it waits for its first request's headers. Called as each
    /// connection is accepted, so that the order of waiting is the order of arriving.
    fn accepted(waiting_room: Arc<Room>) -> Arc<Self> {
        let place = waiting_room.enter();
        Arc::new(Self {
            waiting_room,
            waiting: Mutex::new(Some(place)),
            asked: Mutex::new(None),
            limits: Mutex::new(None),
            limited: Notify::new(),
            body_done: AtomicBool::new(false),
        })
    }

    fn limits(&self) -> std::sync::MutexGuard<'_, Option<Limits>> {
        self.limits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Arms the default response-write deadline if the handler did not set an explicit one (`TM-57`, `Q-300`).
    fn arm_default_if_unset(&self, all: Duration, idle: Duration) {
        let mut guard = self.limits();
        if guard.is_none() {
            let now = Instant::now();
            *guard = Some(Limits { ends: now + all, idle, moved: now });
            drop(guard);
            self.limited.notify_one();
        }
    }

    /// Notes that the underlying socket accepted response bytes from hyper (`TM-57`).
    fn moved(&self) {
        if let Some(limits) = self.limits().as_mut() {
            limits.moved = Instant::now();
        }
    }

    /// Notes that hyper finished polling and dropped the response body (`Answering`).
    fn body_finished(&self) {
        self.body_done.store(true, Ordering::Release);
    }

    /// Called when `poll_flush` succeeds after the response body has finished: clears response-write limits
    /// and returns the connection to `waiting_room` so idle keep-alive connections wait up to `header_timeout`.
    fn finish_response_if_body_done(&self) {
        if self.body_done.swap(false, Ordering::AcqRel) {
            *self.limits() = None;
            self.waits();
        }
    }

    /// Returns when an answer has run out of one of its times.
    async fn overdue(&self) {
        loop {
            let due = self.limits().map(|limits| limits.due());
            match due {
                None => self.limited.notified().await,
                // It may have moved while this slept, or belong to a later answer: then there is another time to wait for.
                Some(due) if due > Instant::now() => tokio::select! {
                    () = tokio::time::sleep_until(due) => {}
                    () = self.limited.notified() => {}
                },
                Some(_) => return,
            }
        }
    }

    /// The connection waits for a request's headers again: the response before was written to its end.
    fn waits(&self) {
        let place = self.waiting_room.enter();
        *self.waiting.lock().unwrap_or_else(PoisonError::into_inner) = Some(place);
    }

    /// The connection waits for headers no longer: a request's have arrived, or the connection is done with
    /// HTTP. If its place had been told to give way and nobody had acted on that yet, nobody will. Whatever was answered
    /// before is with the client, and its times are over.
    fn occupied(&self) {
        self.body_done.store(false, Ordering::Release);
        *self.limits() = None;
        let place = self.waiting.lock().unwrap_or_else(PoisonError::into_inner).take();
        // Given back here, with this connection's own lock released.
        drop(place);
    }

    /// Ready when the connection is waiting for headers and its place was told to give way.
    fn poll_gave_way(&self, context: &mut Context<'_>) -> Poll<()> {
        match self.waiting.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            Some(place) => place.poll_gave_way(context),
            None => Poll::Pending,
        }
    }
}

/// A request's hold on the connection it arrived on. The listener puts one in every request's extensions.
#[derive(Clone)]
pub struct Connection(Arc<Link>);

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// Arranges for `then` to be given the connection once the response to `request` has been written.
    ///
    /// The handler that calls this answers `101` with the `connection` and `upgrade` headers of the protocol
    /// it switches to; any other answer leaves the connection speaking HTTP and `then` is never run. `then`
    /// runs in the connection's own task, so the connection still counts against the listener's bound and is
    /// still ended by a shutdown. Until `then` calls [`Pending::established`], the connection is held to the
    /// upgrade deadline and to the bound on upgrades in progress.
    ///
    /// # Errors
    ///
    /// [`Refusal::BadRequest`] when the request did not ask to switch protocols, so there is nothing to
    /// upgrade.
    pub fn upgrade<F, Fut>(&self, request: &mut Request, then: F) -> Result<(), Refusal>
    where
        F: FnOnce(Stream, Pending) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        // hyper leaves this in a request's extensions when the request carries `Upgrade`, and only then.
        let on_upgrade = request.extensions_mut().remove::<OnUpgrade>().ok_or(Refusal::BadRequest)?;
        let then: Continuation = Box::new(move |stream, pending| Box::pin(then(stream, pending)));
        *self.0.asked.lock().unwrap_or_else(PoisonError::into_inner) = Some(Asked { on_upgrade, then });
        Ok(())
    }

    /// Holds the answer to this request to `all` the time it may take, and to `idle`, the time in which the client may take
    /// nothing of it. Past either, the connection is closed with the answer cut short. What is returned lives in the
    /// answer's body and says each time that the client has taken something.
    #[must_use]
    pub fn answer_within(&self, all: Duration, idle: Duration) -> Answer {
        let now = Instant::now();
        *self.0.limits() = Some(Limits { ends: now + all, idle, moved: now });
        self.0.limited.notify_one();
        Answer(self.0.clone())
    }
}

/// An answer that is held to a time ([`Connection::answer_within`]). hyper drops it with the body, and that is when it has
/// taken the last piece and not when the client has. So what is left then has the time in which a client may take nothing,
/// and the limits go when the next request's headers arrive.
pub struct Answer(Arc<Link>);

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer").finish_non_exhaustive()
    }
}

impl Answer {
    /// The client has taken what it was given.
    pub fn moves(&self) {
        if let Some(limits) = self.0.limits().as_mut() {
            limits.moved = Instant::now();
        }
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        if let Some(limits) = self.0.limits().as_mut() {
            let now = Instant::now();
            *limits = Limits { ends: now + limits.idle, idle: limits.idle, moved: now };
        }
    }
}

/// An upgraded connection's side of the listener's bounds.
pub struct Pending {
    established: watch::Sender<bool>,
    closing: watch::Receiver<bool>,
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending").field("established", &*self.established.borrow()).finish_non_exhaustive()
    }
}

impl Pending {
    /// Says that the connection has completed what it was upgraded for: the peer has proved whatever the
    /// protocol asks it to prove. From then on the upgrade deadline does not apply, and the connection is no
    /// longer one of the upgrades in progress. It cannot be taken back.
    pub fn established(&self) {
        self.established.send_replace(true);
    }

    /// Waits until the server is stopping. A protocol that has a way to say goodbye says it then and returns.
    pub async fn closing(&self) {
        closed(self.closing.clone()).await;
    }

    /// Whether the server has already begun stopping.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        *self.closing.borrow()
    }
}

/// A response's body, and the moment the connection is free again: when hyper drops it, the response has
/// been written to its end or the connection is gone, and the connection waits for headers once more.
struct Answering {
    inner: Body,
    link: Arc<Link>,
}

impl HttpBody for Answering {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(context)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Answering {
    fn drop(&mut self) {
        self.link.body_finished();
    }
}

/// Wraps a TCP stream so socket write progress refreshes `Limits::moved`, and a completed flush after the
/// response body ends clears response-write limits and returns the connection to `waiting_room` (`TM-57`).
struct TrackedStream {
    inner: tokio::net::TcpStream,
    link: Arc<Link>,
}

impl AsyncRead for TrackedStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.link.moved();
        }
        poll
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.link.moved();
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(poll, Poll::Ready(Ok(()))) {
            self.link.finish_response_if_body_done();
        }
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// What one listener's connections share.
struct Shared {
    builder: http1::Builder,
    app: Router,
    response_time: Duration,
    response_idle: Duration,
    upgrade_room: Arc<Room>,
    upgrade_timeout: Duration,
    closing: watch::Receiver<bool>,
}

/// One connection, from when it was accepted to when it is closed.
async fn connection(stream: tokio::net::TcpStream, link: Arc<Link>, shared: Arc<Shared>) {
    let finished = {
        let app = TowerToHyperService::new(shared.app.clone());
        let response_time = shared.response_time;
        let response_idle = shared.response_idle;
        let service = service_fn(|mut request: hyper::Request<Incoming>| {
            // The headers are here: this connection is being served, not waited on.
            link.occupied();
            request.extensions_mut().insert(Connection(link.clone()));
            let answered = app.call(request);
            let link = link.clone();
            async move {
                answered.await.map(|response| {
                    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
                        link.arm_default_if_unset(response_time, response_idle);
                    }
                    response.map(|inner| Answering { inner, link })
                })
            }
        });
        let tracked = TrackedStream { inner: stream, link: link.clone() };
        let http = shared.builder.serve_connection(TokioIo::new(tracked), service).with_upgrades();
        let mut http = std::pin::pin!(http);
        // In this order: a place the connection takes while it is polled is watched in the same turn, so
        // that whoever tells it to give way finds this task listening.
        tokio::select! {
            biased;
            () = closed(shared.closing.clone()) => {
                http.as_mut().graceful_shutdown();
                http.as_mut().await.is_ok()
            }
            // An error here is the peer's: a reset, a malformed request, a timeout. Nothing to report.
            result = http.as_mut() => result.is_ok(),
            // Too many connections wait for headers, and this one has waited longest. It has no request in
            // flight: its place is given back the moment a request's headers arrive.
            () = poll_fn(|context| link.poll_gave_way(context)) => false,
            // A long answer has had its time, or its client takes nothing more of it.
            () = link.overdue() => false,
        }
        // Here hyper's connection is dropped, and with it whatever it still held: a request cut short, a
        // response not written.
    };
    // Whatever the connection does next, it is not waiting for a request's headers.
    link.occupied();
    let asked = link.asked.lock().unwrap_or_else(PoisonError::into_inner).take();
    if finished && let Some(asked) = asked {
        upgraded(asked, &shared).await;
    }
}

/// An upgraded connection, from the `101` to its end.
async fn upgraded(asked: Asked, shared: &Shared) {
    let Asked { on_upgrade, then } = asked;
    let (established, mut is_established) = watch::channel(false);
    let handle = Pending { established, closing: shared.closing.clone() };
    let work = async move {
        // An error is a request that could not be upgraded after all: there is no connection to give.
        if let Ok(stream) = on_upgrade.await {
            then(TokioIo::new(stream), handle).await;
        }
    };
    let mut work = std::pin::pin!(work);
    let deadline = tokio::time::sleep(shared.upgrade_timeout);
    let mut deadline = std::pin::pin!(deadline);
    // While this is held, the upgrade is in progress: it has a deadline, and it can be told to give way.
    let mut place = Some(shared.upgrade_room.enter());
    while let Some(held) = &place {
        let now_established = async {
            // An error is a handler that dropped its `Pending` without a word: never established.
            if is_established.wait_for(|established| *established).await.is_err() {
                pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            () = work.as_mut() => return,
            () = now_established => place = None,
            // Returning drops the work, and with it the connection.
            () = held.gave_way() => return,
            () = &mut deadline => return,
            () = closed(shared.closing.clone()) => return,
        }
    }
    // Established: the protocol's own rules bound it from here, and a shutdown is its to answer.
    work.await;
}

/// Accepts connections until the server is closing, then returns once every connection has finished.
pub async fn serve(socket: TcpListener, app: Router, serving: Serving) {
    let Serving {
        listener_name,
        max_connections,
        header_timeout,
        response_time,
        response_idle,
        waiting,
        upgrade_timeout,
        upgrades,
        open_connections,
        closing,
        log,
    } = serving;
    let permits = Arc::new(Semaphore::new(max_connections.max(1)));
    let mut builder = http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(header_timeout).max_buf_size(HEADER_BUFFER_BYTES);
    let shared = Arc::new(Shared {
        builder,
        app,
        response_time,
        response_idle,
        upgrade_room: upgrades,
        upgrade_timeout,
        closing: closing.clone(),
    });
    // Every connection's task belongs to this set, so that dropping this future ends them all. The set holds
    // at most one finished task more than there are connections: it is emptied of them before each accept.
    let mut connections = JoinSet::new();

    loop {
        while connections.try_join_next().is_some() {}
        let permit = tokio::select! {
            permit = permits.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                // The semaphore is never closed.
                Err(_) => break,
            },
            () = closed(closing.clone()) => break,
        };
        let stream = tokio::select! {
            accepted = socket.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => {
                    // Out of file descriptors, most likely. Say so, and do not spin.
                    log.error("accept_failed", &[("listener", Value::Text(listener_name))]);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = closed(closing.clone()) => break,
        };
        let _ = stream.set_nodelay(true);
        let open_guard = open_connections.clone().map(OpenConnectionGuard::enter);
        let link = Link::accepted(waiting.clone());
        let shared = shared.clone();
        connections.spawn(async move {
            connection(stream, link, shared).await;
            drop(open_guard);
            drop(permit);
        });
    }

    drop(socket);
    while connections.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::Clock;
    use crate::room::Stage;
    use crate::state::Listener;

    #[test]
    fn pr_211_what_is_left_of_a_long_answer_keeps_a_deadline_until_the_next_request() {
        ownrmm_db::testing::run(async {
            let (log, _) = Log::captured();
            let link = Link::accepted(Room::new(Stage::Headers, Listener::Agent, 4, log, Clock::start()));
            let connection = Connection(link.clone());
            let is_due =
                async |within_ms| tokio::time::timeout(Duration::from_millis(within_ms), link.overdue()).await.is_ok();
            let (long, short) = (Duration::from_secs(600), Duration::from_millis(150));
            assert!(!is_due(50).await, "no answer has a time yet");
            // The client takes something again and again, and is left alone.
            let answer = connection.answer_within(long, short);
            for _ in 0..6 {
                assert!(!is_due(60).await);
                answer.moves();
            }
            // hyper has the last piece and drops the body. The client may still have to take it.
            drop(answer);
            assert!(!is_due(50).await && is_due(5_000).await);
            // The next request ends that, and a later answer has its own times.
            link.occupied();
            assert!(!is_due(300).await);
            let answer = connection.answer_within(short, long);
            assert!(!is_due(50).await);
            answer.moves();
            assert!(is_due(5_000).await, "all of it has a time as well");
            // One that begins while the connection waits for an earlier one's end.
            let _long = connection.answer_within(long, long);
            let waits = async { is_due(5_000).await };
            let begins = async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                connection.answer_within(short, long)
            };
            assert!(tokio::join!(waits, begins).0);
        });
    }
}
