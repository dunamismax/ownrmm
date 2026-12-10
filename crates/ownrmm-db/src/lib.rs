//! The database layer for OwnRMM: the schema and its migrations, tenant-scoped queries and the append-only audit
//! log.
//!
//! This is the only crate that holds SQL, and it is never linked into the agent.
