//! The OwnRMM server: the agent API and the operator API, each on its own listener (D-16).
//!
//! This step (`P1.1`) is the skeleton every later route stands on, and its security baseline:
//!
//! - [`config`]: settings from the environment, with no secret in an error or in `Debug` output.
//! - [`listener`]: HTTP/1.1 on a loopback port, with a cap on connections and a timeout on headers.
//! - [`guard`]: what every request passes before a handler sees it (the proxy's mark, the client address,
//!   the rate limit, `Origin`, the body's size) and the headers every response leaves with.
//! - [`routes`]: every route, in one table for each listener.
//! - [`ratelimit`] and [`client`]: limits keyed by a salted hash of the client address.
//! - [`health`]: `GET /healthz`.
//! - [`serve`]: start-up and a graceful shutdown.
//! - [`log`]: one JSON object on a line for each event.
//!
//! `docs/security.md` states each rule and number in one place. The server holds no SQL: it reaches the
//! database through `ownrmm-db`, and reads every message from a peer with `ownrmm-proto`.

pub mod cli;
pub mod client;
pub mod config;
pub mod entropy;
pub mod guard;
pub mod headers;
pub mod health;
pub mod listener;
pub mod log;
pub mod ratelimit;
pub mod respond;
pub mod routes;
pub mod serve;
pub mod state;

#[cfg(test)]
mod tests;
