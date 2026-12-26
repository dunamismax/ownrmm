//! Wire types for OwnRMM: the agent protocol's frames, device signatures, release manifests, the operator
//! API's request and response types, and the readers of a WebAuthn response.
//!
//! This crate is pure. It has no I/O, no async runtime and no system clock, so the server, the agent and the
//! tests share one deterministic implementation. Time and randomness are passed in.
//!
//! It is built from `docs/spec/protocol.md`, [`webauthn`] from `docs/spec/operator-accounts.md`, and [`intent`]
//! from `docs/spec/signed-intent.md`. A test
//! that proves a rule carries the rule's identifier in its name (`pr_24_...`, `oa_64_...`), so
//! `grep -ri "pr_24" crates/` finds the proof.
//!
//! # Reading untrusted bytes
//!
//! Every decoder checks the size of its input before it parses anything, returns a typed error for every
//! refusal, and never panics, whatever bytes it is given (PR-18). No error carries any of the input.
//!
//! On the channel, read a frame with [`channel::decode_agent_frame`] or [`channel::decode_server_frame`].
//! A [`channel::FrameError`] says whether to close the connection or to answer and carry on; where it
//! carries a `seq`, pass that to [`channel::SeqCheck::accept`] exactly as for a good frame, because a frame
//! with a valid `seq` uses up its number whether or not the rest of it is valid (PR-55).

pub mod alert;
pub mod api;
pub mod audit;
pub mod backup;
pub mod channel;
pub mod encoding;
pub mod enroll;
pub mod error;
pub mod event_log;
#[doc(hidden)]
pub mod fuzz;
pub mod install;
pub mod intent;
pub mod inventory;
pub mod job;
pub mod json;
pub mod limits;
pub mod manifest;
pub mod metrics;
pub mod patch;
pub mod policy;
pub mod policy_report;
pub mod release_files;
pub mod remote_access;
pub mod restart;
pub mod sign;
pub mod terminal;
pub mod uninstall;
pub mod update;
pub mod webauthn;

pub use error::{DecodeError, EncodeError};
