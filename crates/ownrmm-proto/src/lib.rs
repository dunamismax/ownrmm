//! Wire types for OwnRMM: the agent protocol's frames, device signatures, release manifests and the operator
//! API's request and response types.
//!
//! This crate is pure. It has no I/O, no async runtime and no system clock, so the server, the agent and the
//! tests share one deterministic implementation.
