//! The core of the OwnRMM agent: its loop, transport, identity and offline cache, with every call into an
//! operating system behind a trait.
//!
//! This crate holds no operating-system code. The backends live in `ownrmm-agent`, under `src/os/`.

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
pub mod tls;
