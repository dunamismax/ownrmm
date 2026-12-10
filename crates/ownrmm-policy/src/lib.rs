//! The policy engine for OwnRMM: the cascade that compiles one device's effective policy with its provenance,
//! and the diff of desired state against actual state.
//!
//! This crate is pure. It depends on `ownrmm-proto` alone and has no I/O, no async runtime and no system clock.
