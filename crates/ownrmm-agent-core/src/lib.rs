//! The core of the OwnRMM agent: its loop, transport, identity and offline cache, with every call into an
//! operating system behind a trait.
//!
//! This crate holds no operating-system code. The backends live in `ownrmm-agent`, under `src/os/`.

pub mod agent;
pub mod backup;
pub mod clock;
pub mod defender;
pub mod event_log;
pub mod inventory;
pub mod jobs;
pub mod journal;
pub mod notice;
pub mod os;
pub mod patch;
pub mod policy_engine;
pub mod remote_access;
pub mod restart;
pub mod retry;
pub mod sim;
pub mod store;
pub mod terminal;
pub mod tls;
pub mod transport;
pub mod trust;
pub mod uninstall;
pub mod update;
pub mod ws;

#[cfg(test)]
mod tests;
