//! Hashing and checking passwords without blocking the server or letting them exhaust it.
//!
//! Argon2 takes tens of megabytes and a noticeable fraction of a second for each hash, by design. So each
//! one runs on the blocking pool, off the async runtime, and no more than
//! [`crate::state::Bounds::password_checks_at_once`] run at once: a burst of sign-ins waits its turn; it does
//! not multiply the server's memory. The rules for a password and its hash are `ownrmm_db::credentials`'s.

use std::sync::atomic::Ordering;

use ownrmm_db::credentials::PasswordHash;

use crate::entropy::random_bytes;
use crate::respond::Refusal;
use crate::state::Shared;

/// Whether `password` is the password `hash` was made from.
///
/// With no hash, which is a sign-in that names no account or an account with no password, the server's
/// decoy hash is checked instead and the answer is no: such a sign-in costs what a real one costs, so its
/// timing says nothing about whether the account exists (TM-25).
pub(crate) async fn check(state: &Shared, hash: Option<PasswordHash>, password: String) -> bool {
    let Ok(_turn) = state.password_gate.acquire().await else {
        return false;
    };
    state.password_checks.fetch_add(1, Ordering::Relaxed);
    let real = hash.is_some();
    let hash = hash.unwrap_or_else(|| state.decoy_hash.clone());
    let matched = tokio::task::spawn_blocking(move || hash.verify(password.as_bytes())).await.unwrap_or(false);
    matched && real
}

/// Hashes a new password with the server's current parameters and a fresh salt.
///
/// # Errors
///
/// [`Refusal::BadRequest`] for a password the rules refuse (fewer than 12 bytes or more than 128), and
/// [`Refusal::Internal`] when no random bytes are to be had.
pub(crate) async fn hash(state: &Shared, password: String) -> Result<PasswordHash, Refusal> {
    let salt = random_bytes().map_err(|_| Refusal::Internal)?;
    let params = state.bounds.password_params;
    let _turn = state.password_gate.acquire().await.map_err(|_| Refusal::Internal)?;
    tokio::task::spawn_blocking(move || PasswordHash::create(password.as_bytes(), salt, params))
        .await
        .map_err(|_| Refusal::Internal)?
        .map_err(|_| Refusal::BadRequest)
}
