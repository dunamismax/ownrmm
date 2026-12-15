//! Starting the server, and stopping it.
//!
//! [`start`] brings up both listeners and returns at once with where they are; [`Running::stop`] ends them
//! and waits for requests in flight. [`run`] is what `ownrmm-server serve` does: start, wait for `SIGTERM`
//! or `SIGINT`, stop.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ownrmm_db::credentials::{Decoy, PasswordHash};
use ownrmm_db::{Db, cross_tenant};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::client::Salt;
use crate::config::Config;
use crate::entropy::{EntropyError, random_bytes};
use crate::guard;
use crate::listener::{self, Serving};
use crate::log::{Log, Value};
use crate::presence;
use crate::room::Stage;
use crate::routes;
use crate::scheduler;
use crate::state::{AppState, Bounds, Listener, build_revision};
use crate::stream::OutputHub;
use crate::turns::Turns;

/// Why the server did not start.
#[derive(Debug)]
pub enum StartError {
    /// The operating system gave no random bytes.
    Entropy(EntropyError),
    /// The database's settings are not usable. Its text never holds the connection string.
    Database(ownrmm_db::Error),
    /// A listener's address could not be bound.
    Bind {
        /// Which listener.
        listener: Listener,
        /// What the operating system said.
        kind: std::io::ErrorKind,
    },
    /// The signal handlers could not be installed.
    Signals,
    /// The password parameters cannot make a hash.
    Password,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entropy(error) => write!(f, "{error}"),
            Self::Database(error) => write!(f, "{error}"),
            Self::Bind { listener, kind } => {
                write!(f, "the {} listener's address could not be bound: {kind}", listener.name())
            }
            Self::Signals => f.write_str("the signal handlers could not be installed"),
            Self::Password => f.write_str("the password parameters cannot make a hash"),
        }
    }
}

impl std::error::Error for StartError {}

/// A server that is listening.
pub struct Running {
    /// Where the agent API is listening.
    pub agent: SocketAddr,
    /// Where the operator API is listening.
    pub operator: SocketAddr,
    closing: watch::Sender<bool>,
    listeners: Vec<JoinHandle<()>>,
    scheduler_stop: watch::Sender<bool>,
    scheduler_tasks: Vec<JoinHandle<()>>,
    presence_stop: watch::Sender<bool>,
    presence_flusher: JoinHandle<()>,
    db: Db,
    log: Log,
    drain_timeout: Duration,
    turns: Arc<Turns>,
    output_hub: Arc<OutputHub>,
    #[cfg(test)]
    pub(crate) state: AppState,
}

impl fmt::Debug for Running {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Running").field("agent", &self.agent).field("operator", &self.operator).finish_non_exhaustive()
    }
}

async fn bound(listener: Listener, address: SocketAddr) -> Result<(tokio::net::TcpListener, SocketAddr), StartError> {
    let failed = |error: std::io::Error| StartError::Bind { listener, kind: error.kind() };
    let socket = listener::bind(address).await.map_err(failed)?;
    let local = socket.local_addr().map_err(failed)?;
    Ok((socket, local))
}

/// Brings the server up: the pool, then both listeners.
///
/// The pool opens no connection here. A database that is down does not stop the server from starting: it
/// starts, says so in the log, and answers `503` on `GET /healthz` until the database answers.
///
/// # Errors
///
/// A [`StartError`] when the server cannot listen.
pub async fn start(config: &Config, bounds: Bounds, log: Log) -> Result<Running, StartError> {
    start_with_routes(config, bounds, log, routes::agent_routes(), routes::operator_routes()).await
}

/// [`start`], with each listener's routes given: the two tables in production, and a test's own besides.
pub(crate) async fn start_with_routes(
    config: &Config,
    bounds: Bounds,
    log: Log,
    agent_routes: Vec<routes::Route>,
    operator_routes: Vec<routes::Route>,
) -> Result<Running, StartError> {
    let salt = Salt::new(random_bytes().map_err(StartError::Entropy)?);
    let db = Db::connect_lazy(config.database_url.expose(), config.pool_size).map_err(StartError::Database)?;
    // A sign-in that names no account is checked against the hash of a password nobody knows: 32 random
    // bytes that are dropped here. Hashing is slow by design, so it runs off the async runtime.
    let decoy_password: [u8; 32] = random_bytes().map_err(StartError::Entropy)?;
    let decoy_salt = random_bytes().map_err(StartError::Entropy)?;
    let params = bounds.password_params;
    let decoy_hash = tokio::task::spawn_blocking(move || PasswordHash::create(&decoy_password, decoy_salt, params))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(StartError::Password)?;
    // An assertion whose checks end before its signature costs one verification all the same, against a key
    // that is nobody's (OA-42).
    let passkey_decoy = Decoy::new(&random_bytes().map_err(StartError::Entropy)?);
    // An agent channel handshake claiming an unknown device still verifies against a fixed dummy key (PR-48).
    let handshake_dummy_key =
        SigningKey::from_seed(KeyFamily::Device, &random_bytes().map_err(StartError::Entropy)?).public_key();
    let state =
        AppState::new(config, bounds, db.clone(), log.clone(), salt, decoy_hash, passkey_decoy, handshake_dummy_key);

    // Both addresses are bound before either is served, so a port that is taken stops the start whole.
    let (agent_socket, agent) = bound(Listener::Agent, config.agent_listen).await?;
    let (operator_socket, operator) = bound(Listener::Operator, config.operator_listen).await?;

    let (scheduler_stop, scheduler_stop_seen) = watch::channel(false);
    let mut scheduler_tasks = Vec::with_capacity(3);

    // Acquire a fresh presence epoch BEFORE spawning listeners so devices left connected by a crashed prior
    // process never appear connected during startup (MT-40).
    match tokio::time::timeout(bounds.health_timeout, db.ping()).await {
        Ok(Ok(())) => {
            log.info("database_ready", &[("pool", Value::Number(u64::from(config.pool_size)))]);
            match tokio::time::timeout(bounds.health_timeout, cross_tenant::take_presence_epoch(&db)).await {
                Ok(Ok(epoch)) => {
                    state.0.presence.set_epoch(epoch);
                    log.info("presence_epoch", &[("epoch", Value::Number(epoch))]);
                }
                Ok(Err(error)) => {
                    log.warn("presence_epoch_deferred", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
                }
                Err(_) => {
                    log.warn("presence_epoch_deferred", &[("kind", Value::Text("Timeout"))]);
                }
            }
            // PR-146, PR-157: record any jobs that expired while the server was stopped BEFORE dispatching.
            // Run in a dedicated non-cancelable task so a `health_timeout` wait never cancels an active sweep.
            scheduler_tasks.push(scheduler::spawn_startup_expiry(state.clone(), scheduler_stop_seen.clone()));
            let _ = scheduler::wait_for_startup_expiry(&state.0, bounds.health_timeout).await;
        }
        Ok(Err(error)) => {
            log.error("database_unavailable_at_start", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
            scheduler_tasks.push(scheduler::spawn_startup_expiry(state.clone(), scheduler_stop_seen.clone()));
        }
        Err(_) => {
            log.error("database_unavailable_at_start", &[("kind", Value::Text("Timeout"))]);
            scheduler_tasks.push(scheduler::spawn_startup_expiry(state.clone(), scheduler_stop_seen.clone()));
        }
    }

    let (closing, closing_seen) = watch::channel(false);
    let mut listeners = Vec::with_capacity(2);
    for (listener, socket, local, routes, max_connections) in [
        (Listener::Agent, agent_socket, agent, agent_routes, bounds.agent_connections),
        (Listener::Operator, operator_socket, operator, operator_routes, bounds.operator_connections),
    ] {
        let app = guard::app(routes, listener, state.clone());
        let upgrade_timeout = match listener {
            Listener::Agent => bounds.agent_upgrade_timeout,
            Listener::Operator => bounds.upgrade_timeout,
        };
        let serving = Serving {
            listener,
            max_connections,
            header_timeout: bounds.header_timeout,
            waiting: state.room(Stage::Headers, listener).clone(),
            upgrade_timeout,
            upgrades: state.room(Stage::Upgrade, listener).clone(),
            closing: closing_seen.clone(),
            log: log.clone(),
        };
        listeners.push(tokio::spawn(listener::serve(socket, app, serving)));
        log.info(
            "listening",
            &[
                ("listener", Value::Text(listener.name())),
                ("address", Value::Text(&local.to_string())),
                ("max_connections", Value::Number(u64::try_from(max_connections).unwrap_or(u64::MAX))),
            ],
        );
    }

    scheduler_tasks.push(tokio::spawn(scheduler::run_listener(
        state.clone(),
        config.database_url.clone(),
        scheduler_stop_seen.clone(),
    )));
    scheduler_tasks.push(tokio::spawn(scheduler::run_periodic(state.clone(), scheduler_stop_seen)));

    let (presence_stop, presence_stop_seen) = watch::channel(false);
    let presence_flusher = tokio::spawn(presence::run_flusher(state.clone(), presence_stop_seen));
    log.info("started", &[("revision", Value::Text(build_revision()))]);

    Ok(Running {
        agent,
        operator,
        closing,
        listeners,
        scheduler_stop,
        scheduler_tasks,
        presence_stop,
        presence_flusher,
        db,
        log,
        drain_timeout: bounds.drain_timeout,
        turns: state.0.turns.clone(),
        output_hub: state.0.output_hub.clone(),
        #[cfg(test)]
        state,
    })
}

impl Running {
    /// Stops the server: no new connection is accepted, every request in flight is answered, pending presence
    /// disconnects are flushed, and the pool is closed. Returns `true` when every connection finished inside
    /// the drain timeout, and `false` when the wait ran out and the rest were cut off.
    pub async fn stop(self) -> bool {
        let Self {
            closing,
            listeners,
            scheduler_stop,
            scheduler_tasks,
            presence_stop,
            presence_flusher,
            db,
            log,
            drain_timeout,
            turns,
            output_hub,
            ..
        } = self;
        let _ = closing.send(true);
        output_hub.stop();
        let _ = scheduler_stop.send(true);
        // A request that waits for its operator's turn is answered now: a drain is for what is in flight.
        turns.stop();
        let aborts: Vec<_> = listeners.iter().map(JoinHandle::abort_handle).collect();
        let all = async {
            for listener in listeners {
                let _ = listener.await;
            }
        };
        let drained = tokio::time::timeout(drain_timeout, all).await.is_ok();
        if !drained {
            for abort in aborts {
                abort.abort();
            }
        }
        // Wait for the scheduler and its dedicated LISTEN connection to close cleanly before closing the pool.
        let sched_aborts: Vec<_> = scheduler_tasks.iter().map(JoinHandle::abort_handle).collect();
        let sched_all = async {
            for task in scheduler_tasks {
                let _ = task.await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(5), sched_all).await.is_err() {
            for abort in sched_aborts {
                abort.abort();
            }
        }
        // Stop the presence flusher after listeners drain so clean disconnects flush before the pool closes.
        let _ = presence_stop.send(true);
        let flusher_abort = presence_flusher.abort_handle();
        if tokio::time::timeout(Duration::from_secs(5), presence_flusher).await.is_err() {
            flusher_abort.abort();
        }
        // Closing the pool waits for connections that are in use, so it is bounded too.
        let _ = tokio::time::timeout(Duration::from_secs(5), db.close()).await;
        log.info("stopped", &[("drained", Value::Flag(drained))]);
        drained
    }
}

#[cfg(unix)]
async fn stop_signal() -> Result<&'static str, StartError> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| StartError::Signals)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| StartError::Signals)?;
    Ok(tokio::select! {
        _ = terminate.recv() => "SIGTERM",
        _ = interrupt.recv() => "SIGINT",
    })
}

#[cfg(not(unix))]
async fn stop_signal() -> Result<&'static str, StartError> {
    tokio::signal::ctrl_c().await.map_err(|_| StartError::Signals)?;
    Ok("ctrl-c")
}

/// Runs the server until it is told to stop: `SIGTERM` (what systemd sends) or `SIGINT`.
///
/// # Errors
///
/// A [`StartError`] when the server could not start.
pub async fn run(config: &Config, bounds: Bounds, log: Log) -> Result<(), StartError> {
    let running = start(config, bounds, log.clone()).await?;
    let signal = stop_signal().await;
    log.info("stopping", &[("signal", Value::Text(signal.as_ref().copied().unwrap_or("none")))]);
    running.stop().await;
    signal.map(|_| ())
}
