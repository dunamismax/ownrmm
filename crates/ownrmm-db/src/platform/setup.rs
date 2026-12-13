//! Setup tokens: how a new operator, or one who has lost every factor, sets their own credentials
//! (`docs/spec/operator-accounts.md`, OA-25 to OA-35).
//!
//! A token is 32 random bytes that the server returns once. Only its SHA-256 is stored, and this module
//! never sees the token. One operator has at most one token that is neither spent nor replaced, and every
//! change to an operator's tokens is made under that operator's row, held exclusively (MT-95, place 4).

use ownrmm_proto::encoding::Id;

use super::PlatformTx;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::db::Db;
use crate::error::Error;

/// A setup token to issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSetupToken {
    /// An identifier the caller made. It is what an audit entry names; it is not the token.
    pub id: Id,
    /// Whose credentials the token's holder may set.
    pub operator: Id,
    /// The SHA-256 of the token. The token itself is never stored.
    pub token_sha256: [u8; 32],
    /// The `super_admin` who issued it, or `None` for `ownrmm-cli` (OA-34).
    pub issued_by: Option<Id>,
    /// When it was issued.
    pub issued_ms: u64,
    /// When it expires: after `issued_ms`.
    pub expires_ms: u64,
}

/// A setup token's row, and whether its operator is disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupToken {
    /// The token's identifier.
    pub id: Id,
    /// Its operator.
    pub operator: Id,
    /// When it was issued.
    pub issued_ms: u64,
    /// When it expires.
    pub expires_ms: u64,
    /// Whether a setup was completed with it.
    pub spent: bool,
    /// Whether a later token, or the disabling of its operator, ended it.
    pub replaced: bool,
    /// Whether its operator is disabled.
    pub operator_disabled: bool,
}

/// Why a setup token is refused (OA-27). The answer to the request is the same for each (OA-28); the word
/// is for the audit entry (OA-75).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetupRefusal {
    /// The server holds no such hash.
    UnknownToken,
    /// A setup was completed with it.
    Spent,
    /// A later token, or the disabling of its operator, ended it.
    Replaced,
    /// It is at or past its expiry.
    Expired,
    /// It is dated after the server's clock.
    Clock,
    /// Its operator is disabled.
    Disabled,
}

impl SetupRefusal {
    /// The word OA-75 gives the reason.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownToken => "unknown_token",
            Self::Spent => "spent",
            Self::Replaced => "replaced",
            Self::Expired => "expired",
            Self::Clock => "clock",
            Self::Disabled => "disabled",
        }
    }
}

impl SetupToken {
    /// Whether the token is good at `now_ms` (OA-27): `None` when it is, or the first of OA-27's checks
    /// that fails, in that rule's order, so that a token with two faults always gets the same word. A limit
    /// denies at equality, and a token dated after the clock is refused (OA-9).
    #[must_use]
    pub fn refusal(&self, now_ms: u64) -> Option<SetupRefusal> {
        if self.spent {
            Some(SetupRefusal::Spent)
        } else if self.replaced {
            Some(SetupRefusal::Replaced)
        } else if now_ms >= self.expires_ms {
            Some(SetupRefusal::Expired)
        } else if self.issued_ms > now_ms {
            Some(SetupRefusal::Clock)
        } else if self.operator_disabled {
            Some(SetupRefusal::Disabled)
        } else {
            None
        }
    }
}

/// Judges what a lookup found: [`SetupRefusal::UnknownToken`] for nothing, or what [`SetupToken::refusal`]
/// says.
///
/// # Errors
///
/// The reason the token is refused.
pub fn judge_setup_token(found: Option<&SetupToken>, now_ms: u64) -> Result<(), SetupRefusal> {
    match found.map(|token| token.refusal(now_ms)) {
        None => Err(SetupRefusal::UnknownToken),
        Some(Some(refusal)) => Err(refusal),
        Some(None) => Ok(()),
    }
}

/// Reads the setup token a hash names, with no lock, on whatever it is given to ask with.
async fn read_setup_token<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    token_sha256: &[u8; 32],
) -> Result<Option<SetupToken>, Error> {
    let row = sqlx::query!(
        r#"SELECT t.id, t.operator_id,
                  (extract(epoch FROM t.issued_at) * 1000)::bigint AS "issued_ms!",
                  (extract(epoch FROM t.expires_at) * 1000)::bigint AS "expires_ms!",
                  t.spent_at IS NOT NULL AS "spent!",
                  t.replaced_at IS NOT NULL AS "replaced!",
                  o.disabled_at IS NOT NULL AS "operator_disabled!"
           FROM app.operator_setup_tokens AS t
           JOIN app.operators AS o ON o.id = t.operator_id
           WHERE t.token_sha256 = $1"#,
        &token_sha256[..]
    )
    .fetch_optional(executor)
    .await?;
    row.map(|row| {
        Ok(SetupToken {
            id: convert::id(row.id),
            operator: convert::id(row.operator_id),
            issued_ms: convert::unsigned(row.issued_ms)?,
            expires_ms: convert::unsigned(row.expires_ms)?,
            spent: row.spent,
            replaced: row.replaced,
            operator_disabled: row.operator_disabled,
        })
    })
    .transpose()
}

/// The setup token a hash names, read on a connection from the pool, with no lock: the lookup a setup
/// request starts with, before it asks for its operator's turn and so before it has a transaction (MT-95,
/// "What takes a turn, and whose"; OA-77). A token that does not read good here is refused from this
/// reading and takes no turn and no operator's row. One that does is read again with
/// [`PlatformTx::lock_setup_token`], under its operator's row.
///
/// # Errors
///
/// A database error.
pub async fn setup_token_by_hash(db: &Db, token_sha256: &[u8; 32]) -> Result<Option<SetupToken>, Error> {
    read_setup_token(&db.pool, token_sha256).await
}

impl PlatformTx {
    /// The setup token a hash names, with no lock, read inside this transaction. It is not the lookup a
    /// setup request starts with: that one is made before the request's turn, on the pool, with
    /// [`setup_token_by_hash`]. A request that began its transaction to look would wait for a turn while it
    /// holds a connection.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn setup_token(&mut self, token_sha256: &[u8; 32]) -> Result<Option<SetupToken>, Error> {
        read_setup_token(&mut *self.tx, token_sha256).await
    }

    /// Locks an operator's setup token and reads it again, under that operator's row: what judges a token
    /// before anything is done with it (OA-27, OA-77). `None` when the hash names no token of that operator.
    /// The caller holds the operator's row exclusively, having found the operator with
    /// [`PlatformTx::setup_token`], and judges the row this returns with a clock it reads afterwards.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`](crate::ErrorKind::LockOrder) when the operator's row is not held
    /// exclusively or a lock below a setup token's is held, or a database error.
    pub async fn lock_setup_token(
        &mut self,
        token_sha256: &[u8; 32],
        operator: &Id,
    ) -> Result<Option<SetupToken>, Error> {
        let guard = convert::uuid(operator)?;
        self.held.require_exclusive(Place::Operator, guard)?;
        self.held.take(Place::SetupToken, guard, Hold::Exclusive)?;
        // `FOR NO KEY UPDATE`: a ceremony points at a setup token, and its check must not wait for this.
        let row = sqlx::query!(
            r#"SELECT t.id,
                      (extract(epoch FROM t.issued_at) * 1000)::bigint AS "issued_ms!",
                      (extract(epoch FROM t.expires_at) * 1000)::bigint AS "expires_ms!",
                      t.spent_at IS NOT NULL AS "spent!",
                      t.replaced_at IS NOT NULL AS "replaced!",
                      o.disabled_at IS NOT NULL AS "operator_disabled!"
               FROM app.operator_setup_tokens AS t
               JOIN app.operators AS o ON o.id = t.operator_id
               WHERE t.token_sha256 = $1 AND t.operator_id = $2
               FOR NO KEY UPDATE OF t"#,
            &token_sha256[..],
            guard,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(SetupToken {
                id: convert::id(row.id),
                operator: operator.clone(),
                issued_ms: convert::unsigned(row.issued_ms)?,
                expires_ms: convert::unsigned(row.expires_ms)?,
                spent: row.spent,
                replaced: row.replaced,
                operator_disabled: row.operator_disabled,
            })
        })
        .transpose()
    }

    /// Ends every setup token of an operator that is neither spent nor replaced, by marking it replaced:
    /// what disabling an operator does, so that enabling them again brings no token back to life (OA-22).
    /// `true` when there was one. The caller holds the operator's row exclusively.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`](crate::ErrorKind::LockOrder) when the operator's row is not held
    /// exclusively or a lock below a setup token's is held, or a database error.
    pub async fn end_setup_tokens(&mut self, operator: &Id, now_ms: u64) -> Result<bool, Error> {
        let guard = convert::uuid(operator)?;
        self.held.require_exclusive(Place::Operator, guard)?;
        self.held.take(Place::SetupToken, guard, Hold::Exclusive)?;
        let done = sqlx::query!(
            "UPDATE app.operator_setup_tokens
             SET replaced_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE operator_id = $1 AND spent_at IS NULL AND replaced_at IS NULL",
            guard,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected() != 0)
    }

    /// Issues a setup token for an operator, and replaces the one they had: an earlier token that is still
    /// unspent is dead from then on (OA-26). `true` when one was replaced. The caller holds the operator's
    /// row exclusively, so two issues at once leave one live token; a new operator's row is its maker's
    /// from the moment it is inserted ([`PlatformTx::create_operator`]).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`](crate::ErrorKind::LockOrder) when the operator's row is not held
    /// exclusively or a lock below a setup token's is held; [`ErrorKind::Unique`](crate::ErrorKind::Unique)
    /// when the hash is taken, which random tokens never are;
    /// [`ErrorKind::ForeignKey`](crate::ErrorKind::ForeignKey) when the issuer is nobody;
    /// [`ErrorKind::Check`](crate::ErrorKind::Check) for an expiry that is not after the issue; or another
    /// database error.
    pub async fn issue_setup_token(&mut self, token: &NewSetupToken) -> Result<bool, Error> {
        let replaced = self.end_setup_tokens(&token.operator, token.issued_ms).await?;
        sqlx::query!(
            "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_by, issued_at, expires_at)
             VALUES ($1, $2, $3, $4,
                     'epoch'::timestamptz + $5::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $6::bigint * interval '1 millisecond')",
            convert::uuid(&token.id)?,
            convert::uuid(&token.operator)?,
            &token.token_sha256[..],
            token.issued_by.as_ref().map(convert::uuid).transpose()?,
            convert::ms(token.issued_ms)?,
            convert::ms(token.expires_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(replaced)
    }

    /// Marks a setup token spent: the last thing the request that completes a setup does with it (OA-32).
    /// `token` is what [`PlatformTx::lock_setup_token`] returned in this transaction. `false`, with nothing
    /// changed, when the row is already spent or replaced, which under its lock it cannot have become.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`](crate::ErrorKind::LockOrder) when the token was not locked by this
    /// transaction, or a database error.
    pub async fn spend_setup_token(&mut self, token: &SetupToken, now_ms: u64) -> Result<bool, Error> {
        self.held.require_exclusive(Place::SetupToken, convert::uuid(&token.operator)?)?;
        let done = sqlx::query!(
            "UPDATE app.operator_setup_tokens
             SET spent_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             WHERE id = $1 AND operator_id = $2 AND spent_at IS NULL AND replaced_at IS NULL",
            convert::uuid(&token.id)?,
            convert::uuid(&token.operator)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// The setup token of an operator that is neither spent nor replaced, and when it expires: what a list
    /// of operators shows (OA-24). Whether it has expired is the caller's to judge.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn outstanding_setup_token(&mut self, operator: &Id) -> Result<Option<(Id, u64)>, Error> {
        let row = sqlx::query!(
            r#"SELECT id, (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!"
               FROM app.operator_setup_tokens
               WHERE operator_id = $1 AND spent_at IS NULL AND replaced_at IS NULL"#,
            convert::uuid(operator)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| Ok((convert::id(row.id), convert::unsigned(row.expires_ms)?))).transpose()
    }
}
