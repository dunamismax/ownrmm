//! One listener: accepting connections and serving HTTP/1.1 on each, within stated bounds.
//!
//! The server drives hyper's connection itself, not through a ready-made serve loop, for three bounds
//! that loop does not offer (AGENTS.md section 8, "Bounded everything"):
//!
//! - **Connections.** A listener serves at most `max_connections` at once. When that many are open it stops
//!   accepting, and a new connection waits in the kernel's queue until one closes.
//! - **Headers.** A connection that has not sent a request's headers within `header_timeout` is closed; so is
//!   one that sits idle that long between requests. Headers are read into at most [`HEADER_BUFFER_BYTES`].
//! - **Shutdown.** When the server is told to stop, every connection finishes the request it is answering
//!   and closes; an idle one closes at once. If the caller stops waiting and drops [`serve`], every
//!   connection that is still open is cut off with it.
//!
//! HTTP is HTTP/1.1 (PR-7): the reverse proxy in front speaks it to the server whatever the client spoke.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::log::{Log, Value};
use crate::state::Listener;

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
    /// Which listener this is, for the log.
    pub listener: Listener,
    /// The most connections open at once.
    pub max_connections: usize,
    /// How long a connection may take to send a request's headers.
    pub header_timeout: Duration,
    /// Becomes `true` when the server is stopping.
    pub closing: watch::Receiver<bool>,
    /// Where to say what happened.
    pub log: Log,
}

async fn closed(mut closing: watch::Receiver<bool>) {
    // An error means the sender is gone, which is a shutdown too.
    let _ = closing.wait_for(|closing| *closing).await;
}

/// Accepts connections until the server is closing, then returns once every connection has finished.
pub async fn serve(socket: TcpListener, app: Router, serving: Serving) {
    let Serving { listener, max_connections, header_timeout, closing, log } = serving;
    let permits = Arc::new(Semaphore::new(max_connections.max(1)));
    let mut builder = http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(header_timeout).max_buf_size(HEADER_BUFFER_BYTES);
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
                    log.error("accept_failed", &[("listener", Value::Text(listener.name()))]);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = closed(closing.clone()) => break,
        };
        let _ = stream.set_nodelay(true);
        let connection =
            builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app.clone())).with_upgrades();
        let closing = closing.clone();
        connections.spawn(async move {
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                // An error here is the peer's: a reset, a malformed request, a timeout. Nothing to report.
                _ = connection.as_mut() => {}
                () = closed(closing) => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
            drop(permit);
        });
    }

    drop(socket);
    while connections.join_next().await.is_some() {}
}
