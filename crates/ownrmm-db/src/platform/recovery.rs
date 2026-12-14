//! Recovery: a setup token for an operator who has lost every factor, or whose factors someone else holds
//! (`docs/spec/operator-accounts.md`, OA-26, OA-33, OA-34).
//!
//! It is three statements that existed, in the one order MT-95 allows: the operator's sessions end, the token
//! is issued, and every factor is removed. This file puts them in that order once, for the server's route
//! and for `ownrmm-cli operator recover`, and writes the one entry both leave, so that the two cannot record
//! it differently. One statement is new here: the lookup of an operator by address that reads nothing of
//! their credentials, so that a stored hash that cannot be read does not keep its operator from being
//! recovered.

use std::collections::BTreeMap;

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;

use super::{NewSetupToken, PlatformTx, SignInMethods};
use crate::audit::AuditRecord;
use crate::convert;
use crate::db::Db;
use crate::error::{Error, ErrorKind};

/// What issuing a setup token replaced, removed and ended: what its entry counts (OA-75).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedSetup {
    /// Whether an earlier token of the operator, still unspent, was replaced.
    pub replaced: bool,
    /// The factors the operator had, every one of which a recovery removed. For an issue that is no
    /// recovery the operator had none.
    pub removed: SignInMethods,
    /// How many sessions of the operator a recovery ended.
    pub sessions_ended: u64,
}

/// The entry of an issued setup token: `operator.setup_issue`, by the `super_admin` who issued it or by
/// `system` for `ownrmm-cli` (OA-75). It holds the token's identifier, which is not the token, and counts.
#[must_use]
pub fn setup_issue_record(actor: AuditActor, token: &NewSetupToken, issued: &IssuedSetup) -> AuditRecord {
    let count = |number: u64| Value::Int(i64::try_from(number).unwrap_or(i64::MAX));
    let removed = BTreeMap::from([
        ("passkeys".to_owned(), count(u64::from(issued.removed.passkeys))),
        ("password".to_owned(), Value::Bool(issued.removed.password)),
        ("totp".to_owned(), Value::Bool(issued.removed.totp)),
    ]);
    AuditRecord {
        time_ms: token.issued_ms,
        actor,
        action: "operator.setup_issue".to_owned(),
        target: Some(("operator".to_owned(), Some(token.operator.clone()))),
        detail: BTreeMap::from([
            ("setup_token".to_owned(), Value::Str(token.id.as_str().to_owned())),
            ("replaced".to_owned(), Value::Bool(issued.replaced)),
            ("removed".to_owned(), Value::Object(removed)),
            ("sessions_ended".to_owned(), count(issued.sessions_ended)),
        ]),
    }
}

/// What `ownrmm-cli operator recover` came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRecovery {
    /// The operator is recovered: their sessions are ended, their factors removed, and the token issued.
    Recovered {
        /// The operator.
        operator: Id,
        /// What was replaced, removed and ended.
        issued: IssuedSetup,
    },
    /// No operator has the address.
    NoSuchOperator,
    /// The operator is disabled, and a disabled operator gets no token (OA-26).
    Disabled,
}

/// A setup token for a recovery from the host, before its operator is known and before it is issued:
/// what the caller makes of a [`NewSetupToken`]. When it is issued is read after the recovery's locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostToken {
    /// An identifier the caller made.
    pub id: Id,
    /// The SHA-256 of the token.
    pub token_sha256: [u8; 32],
    /// How long it lives from when it is issued, in milliseconds: more than none.
    pub lifetime_ms: u64,
}

/// The identifier of the operator who has an address, read on a connection from the pool, with no lock.
/// It reads the operator's row and nothing of their credentials: a recovery is for an operator whose
/// credentials are lost, and must not depend on any of them being readable.
async fn operator_by_email(db: &Db, email: &str) -> Result<Option<Id>, Error> {
    let found =
        sqlx::query_scalar!("SELECT id FROM app.operators WHERE email = $1", email).fetch_optional(&db.pool).await?;
    Ok(found.map(convert::id))
}

impl PlatformTx {
    /// Recovers an operator (OA-33): ends every session of theirs, issues `token`, which replaces any
    /// token they had, and removes every factor, in the order of MT-95's list, where a session's place is
    /// before a setup token's and a factor's after it. The caller holds the operator's row exclusively, and
    /// has judged whether a usable `super_admin` remains where that is asked (OA-23).
    ///
    /// # Errors
    ///
    /// As [`PlatformTx::issue_setup_token`] and [`PlatformTx::remove_sign_in_methods`].
    pub async fn recover_operator(&mut self, token: &NewSetupToken) -> Result<IssuedSetup, Error> {
        let sessions_ended = self.revoke_sessions(&token.operator, token.issued_ms).await?;
        let replaced = self.issue_setup_token(token).await?;
        let removed = self.remove_sign_in_methods(&token.operator).await?;
        Ok(IssuedSetup { replaced, removed, sessions_ended })
    }
}

/// Recovers the operator who has an address, from the host: what `ownrmm-cli operator recover` does (OA-34).
/// It does what the console's recovery does for any operator who is not disabled, the last usable
/// `super_admin` included, and records it as `operator.setup_issue` by `system`. Access to the host is the
/// authority.
///
/// It takes the platform's one row first, as every recovery does (MT-95, "Place 1 is decided from the
/// request"), and then the operator's row, which orders it among that operator's own changes: the server's
/// turns are another process's. `clock` is the caller's wall clock, in milliseconds. It is read once, after
/// both locks, and that reading dates the token, the ended sessions and the entry, however long the
/// recovery waited for the rows (MT-95): this crate reads no clock of its own.
///
/// # Errors
///
/// A database error.
pub async fn recover_from_host(
    db: &Db,
    email: &str,
    token: &HostToken,
    clock: impl Fn() -> u64,
) -> Result<HostRecovery, Error> {
    let Some(found) = operator_by_email(db, email).await? else {
        return Ok(HostRecovery::NoSuchOperator);
    };
    let mut tx = PlatformTx::begin(db).await?;
    tx.lock_platform_state().await?;
    // Read again under the lock: the address may have passed to nobody, or the operator been disabled.
    let Some(operator) = tx.lock_operator(&found).await?.filter(|locked| locked.email == email) else {
        return Ok(HostRecovery::NoSuchOperator);
    };
    if operator.disabled {
        return Ok(HostRecovery::Disabled);
    }
    let issued_ms = clock();
    let token = NewSetupToken {
        id: token.id.clone(),
        operator: operator.id.clone(),
        token_sha256: token.token_sha256,
        issued_by: None,
        issued_ms,
        expires_ms: issued_ms.saturating_add(token.lifetime_ms),
    };
    let issued = tx.recover_operator(&token).await?;
    tx.audit(setup_issue_record(AuditActor::System, &token, &issued));
    tx.commit().await?;
    Ok(HostRecovery::Recovered { operator: operator.id, issued })
}

/// [`recover_from_host`] for a caller with no async runtime of its own: `ownrmm-cli`. `url` is the web role's
/// connection string (MT-22).
///
/// # Errors
///
/// What [`recover_from_host`] returns, and [`ErrorKind::Unavailable`] when the database cannot be reached or
/// no runtime could be started.
pub fn recover_from_host_blocking(
    url: &str,
    email: &str,
    token: &HostToken,
    clock: impl Fn() -> u64,
) -> Result<HostRecovery, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(async {
            let db = Db::connect(url, 1).await?;
            let recovered = recover_from_host(&db, email, token, clock).await;
            db.close().await;
            recovered
        })
}
