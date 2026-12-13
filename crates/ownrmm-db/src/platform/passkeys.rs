//! An operator's passkeys, and the counts that keep an operator and an instance from being locked out
//! (`docs/spec/operator-accounts.md`, OA-1, OA-6, OA-7, OA-38, OA-58, OA-67, OA-68).
//!
//! A passkey's record is public material: the credential id, the COSE public key that arrived, the
//! signature counter and the backup flags. Whether an assertion verifies against it is decided elsewhere;
//! this module stores, reads and counts. Every change to an operator's passkeys is made under that
//! operator's row, held exclusively (MT-95, place 6).

use std::fmt;

use ownrmm_proto::encoding::Id;
use sqlx::types::Uuid;

use super::PlatformTx;
use crate::authority::{Hold, ONE, Place};
use crate::convert;
use crate::db::Db;
use crate::error::{Error, ErrorKind};

/// A passkey's record (OA-6).
#[derive(Clone, PartialEq, Eq)]
pub struct Passkey {
    /// The record's own identifier: what a route and an audit entry name.
    pub id: Id,
    /// Whose it is.
    pub operator: Id,
    /// The credential id: 1 to 1,023 bytes, unique across the instance.
    pub credential_id: Vec<u8>,
    /// The credential public key, as the COSE bytes that arrived. It is read again, strictly, at every use
    /// (OA-56).
    pub public_key: Vec<u8>,
    /// The signature counter of the last accepted assertion.
    pub sign_count: u32,
    /// Whether the credential is backup eligible. Set once, when it is stored (OA-53).
    pub backup_eligible: bool,
    /// Whether it was backed up at its last use.
    pub backup_state: bool,
    /// The label the operator gave it.
    pub label: String,
    /// When it was stored.
    pub created_ms: u64,
    /// When an assertion by it was last accepted. The assertion that confirmed it is the first (OA-59).
    pub last_used_ms: Option<u64>,
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Public, and long: sizes are enough for a log.
        f.debug_struct("Passkey")
            .field("id", &self.id)
            .field("operator", &self.operator)
            .field("credential_id_len", &self.credential_id.len())
            .field("public_key_len", &self.public_key.len())
            .field("sign_count", &self.sign_count)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("label_len", &self.label.len())
            .finish_non_exhaustive()
    }
}

/// A passkey to store: a candidate that an assertion has just confirmed (OA-68).
#[derive(Clone, PartialEq, Eq)]
pub struct NewPasskey {
    /// An identifier the caller made.
    pub id: Id,
    /// Whose it is.
    pub operator: Id,
    /// The candidate's credential id.
    pub credential_id: Vec<u8>,
    /// The candidate's public key.
    pub public_key: Vec<u8>,
    /// The counter of the assertion that confirmed it.
    pub sign_count: u32,
    /// Whether the credential is backup eligible.
    pub backup_eligible: bool,
    /// The backup state of the assertion that confirmed it.
    pub backup_state: bool,
    /// The label the operator gave it: 1 to 64 bytes.
    pub label: String,
    /// When: the time of the confirmation, which is also its first use.
    pub created_ms: u64,
}

impl fmt::Debug for NewPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPasskey")
            .field("id", &self.id)
            .field("operator", &self.operator)
            .field("credential_id_len", &self.credential_id.len())
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

/// What became of a passkey that was to be stored (OA-67, OA-68).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredPasskey {
    /// It is stored, and is one of the operator's passkeys from this transaction's commit.
    Stored,
    /// Some operator's passkey already has that credential id: OA-44's `duplicate_credential`.
    Duplicate,
    /// The operator already has as many passkeys as they may: OA-44's `limit`.
    Limit,
}

/// The sign-in factors an operator has (OA-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignInMethods {
    /// How many passkeys. Every stored passkey was confirmed (OA-68).
    pub passkeys: u32,
    /// Whether a password hash.
    pub password: bool,
    /// Whether a TOTP seed, confirmed or not.
    pub totp: bool,
    /// Whether that seed is confirmed.
    pub totp_confirmed: bool,
}

impl SignInMethods {
    /// Whether the password and the seed together are a method: a password without a seed, a seed without
    /// a password and a seed that is not confirmed sign nobody in (OA-1).
    #[must_use]
    pub fn password_with_totp(&self) -> bool {
        self.password && self.totp && self.totp_confirmed
    }

    /// Whether the operator has a usable method (OA-1).
    #[must_use]
    pub fn usable(&self) -> bool {
        self.passkeys > 0 || self.password_with_totp()
    }

    /// Whether the operator has any of the three, usable or not: what makes a new setup token a recovery
    /// (OA-26).
    #[must_use]
    pub fn any(&self) -> bool {
        self.passkeys > 0 || self.password || self.totp
    }
}

struct Row {
    id: Uuid,
    operator_id: Uuid,
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
    sign_count: i64,
    backup_eligible: bool,
    backup_state: bool,
    label: String,
    created_ms: i64,
    last_used_ms: Option<i64>,
}

impl Row {
    fn passkey(self) -> Result<Passkey, Error> {
        Ok(Passkey {
            id: convert::id(self.id),
            operator: convert::id(self.operator_id),
            credential_id: self.credential_id,
            public_key: self.public_key,
            sign_count: u32::try_from(self.sign_count)
                .map_err(|_| Error::new(ErrorKind::Invalid, "a stored signature counter is out of range"))?,
            backup_eligible: self.backup_eligible,
            backup_state: self.backup_state,
            label: self.label,
            created_ms: convert::unsigned(self.created_ms)?,
            last_used_ms: self.last_used_ms.map(convert::unsigned).transpose()?,
        })
    }
}

/// The identifier of the passkey that is stored under a credential's identifier for one operator, read on
/// a connection from the pool, with no lock. `None` when no passkey has that credential identifier, and
/// when the one that has it is another operator's.
///
/// It is the lookup a passkey sign-in makes before it asks for an operator's turn (MT-95, "What takes a
/// turn, and whose"; OA-77): the user handle names the operator, and only a credential that is stored as
/// theirs brings the request to their turn. It judges nothing: the record is read again, under the
/// operator's row, with [`PlatformTx::lock_passkey`].
///
/// # Errors
///
/// [`ErrorKind::Invalid`] for an identifier that is not one, or a database error.
pub async fn passkey_of(db: &Db, operator: &Id, credential_id: &[u8]) -> Result<Option<Id>, Error> {
    let found = sqlx::query_scalar!(
        "SELECT id FROM app.operator_passkeys WHERE credential_id = $1 AND operator_id = $2",
        credential_id,
        convert::uuid(operator)?
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(found.map(convert::id))
}

impl PlatformTx {
    /// Requires an operator's row held exclusively, and notes that operator's passkey rows: place 6.
    fn take_passkeys(&mut self, operator: &Id) -> Result<Uuid, Error> {
        let guard = convert::uuid(operator)?;
        self.held.require_exclusive(Place::Operator, guard)?;
        self.held.take(Place::Passkey, guard, Hold::Exclusive)?;
        Ok(guard)
    }

    /// An operator's passkeys, oldest first, with no lock. Under the operator's row this is the list until
    /// the transaction ends.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] for a stored row that breaks its own rules, or another database error.
    pub async fn passkeys(&mut self, operator: &Id) -> Result<Vec<Passkey>, Error> {
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT id, operator_id, credential_id, public_key, sign_count, backup_eligible, backup_state, label,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM last_used_at) * 1000)::bigint AS "last_used_ms?"
               FROM app.operator_passkeys
               WHERE operator_id = $1
               ORDER BY created_at, id"#,
            convert::uuid(operator)?
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(Row::passkey).collect()
    }

    /// The passkey a credential id names, whoever's it is, with no lock: how a sign-in learns which
    /// operator's row to take (OA-55). The record is read again under that row with
    /// [`PlatformTx::lock_passkey`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] for a stored row that breaks its own rules, or another database error.
    pub async fn passkey_by_credential(&mut self, credential_id: &[u8]) -> Result<Option<Passkey>, Error> {
        let row = sqlx::query_as!(
            Row,
            r#"SELECT id, operator_id, credential_id, public_key, sign_count, backup_eligible, backup_state, label,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM last_used_at) * 1000)::bigint AS "last_used_ms?"
               FROM app.operator_passkeys
               WHERE credential_id = $1"#,
            credential_id
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(Row::passkey).transpose()
    }

    /// Locks one of an operator's passkeys and reads it under the lock, so that two assertions cannot both
    /// be accepted with one counter value (OA-58). `None` when the operator has no such passkey: it was
    /// removed, or it is another operator's. The caller holds the operator's row exclusively.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator's row is not held exclusively or a lock below a passkey's
    /// is held, [`ErrorKind::Invalid`] for a stored row that breaks its own rules, or another database
    /// error.
    pub async fn lock_passkey(&mut self, operator: &Id, passkey: &Id) -> Result<Option<Passkey>, Error> {
        let guard = self.take_passkeys(operator)?;
        let row = sqlx::query_as!(
            Row,
            r#"SELECT id, operator_id, credential_id, public_key, sign_count, backup_eligible, backup_state, label,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM last_used_at) * 1000)::bigint AS "last_used_ms?"
               FROM app.operator_passkeys
               WHERE id = $1 AND operator_id = $2
               FOR UPDATE"#,
            convert::uuid(passkey)?,
            guard,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(Row::passkey).transpose()
    }

    /// Records an accepted assertion on a passkey: its counter, its backup state and the time, and nothing
    /// else (OA-59). The statement holds OA-58 itself: it changes the row only when the new counter is
    /// greater than the stored one, or both are zero, so a stored counter never goes back whatever the
    /// caller judged. `false`, with nothing changed, when it does not hold or the operator has no such
    /// passkey: the assertion is then refused.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator's row is not held exclusively or a lock below a passkey's
    /// is held, [`ErrorKind::Check`] for a backup state the record's eligibility does not allow, or another
    /// database error.
    pub async fn record_passkey_use(
        &mut self,
        operator: &Id,
        passkey: &Id,
        sign_count: u32,
        backup_state: bool,
        now_ms: u64,
    ) -> Result<bool, Error> {
        let guard = self.take_passkeys(operator)?;
        let done = sqlx::query!(
            "UPDATE app.operator_passkeys
             SET sign_count = $3, backup_state = $4,
                 last_used_at = 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
             WHERE id = $1 AND operator_id = $2 AND ($3 > sign_count OR ($3 = 0 AND sign_count = 0))",
            convert::uuid(passkey)?,
            guard,
            i64::from(sign_count),
            backup_state,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Stores a confirmed passkey, and judges OA-67 for the last time as it does (OA-68): under the
    /// operator's row, an operator who already has `limit` passkeys gets [`StoredPasskey::Limit`], and a
    /// credential id that any operator's passkey has gets [`StoredPasskey::Duplicate`], with nothing
    /// stored. Two confirmations of one operator run one after the other, so two that were both accepted
    /// at `limit - 1` store one passkey between them. Two operators who store one credential id at the same
    /// instant meet at its unique index, which decides: the second waits for the first and is a duplicate
    /// if the first commits.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator's row is not held exclusively or a lock below a passkey's
    /// is held, [`ErrorKind::Check`] for a row the table refuses, or another database error.
    pub async fn store_passkey(&mut self, new: &NewPasskey, limit: u32) -> Result<StoredPasskey, Error> {
        let guard = self.take_passkeys(&new.operator)?;
        let have = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM app.operator_passkeys WHERE operator_id = $1"#,
            guard
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if have >= i64::from(limit) {
            return Ok(StoredPasskey::Limit);
        }
        let done = sqlx::query!(
            "INSERT INTO app.operator_passkeys
                 (id, operator_id, credential_id, public_key, sign_count, backup_eligible, backup_state, label,
                  created_at, last_used_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                     'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $9::bigint * interval '1 millisecond')
             ON CONFLICT ON CONSTRAINT operator_passkeys_credential_key DO NOTHING",
            convert::uuid(&new.id)?,
            guard,
            &new.credential_id[..],
            &new.public_key[..],
            i64::from(new.sign_count),
            new.backup_eligible,
            new.backup_state,
            new.label,
            convert::ms(new.created_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(if done.rows_affected() == 1 { StoredPasskey::Stored } else { StoredPasskey::Duplicate })
    }

    /// Removes one of an operator's passkeys and returns what it was, or `None` when the operator has no
    /// such passkey. Whether the operator would be left with no usable method is the caller's to judge
    /// first, from [`PlatformTx::sign_in_methods`], under the same lock (OA-38).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator's row is not held exclusively or a lock below a passkey's
    /// is held, [`ErrorKind::Invalid`] for a stored row that breaks its own rules, or another database
    /// error.
    pub async fn remove_passkey(&mut self, operator: &Id, passkey: &Id) -> Result<Option<Passkey>, Error> {
        let guard = self.take_passkeys(operator)?;
        let row = sqlx::query_as!(
            Row,
            r#"DELETE FROM app.operator_passkeys
               WHERE id = $1 AND operator_id = $2
               RETURNING id, operator_id, credential_id, public_key, sign_count, backup_eligible, backup_state,
                         label,
                         (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                         (extract(epoch FROM last_used_at) * 1000)::bigint AS "last_used_ms?""#,
            convert::uuid(passkey)?,
            guard,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(Row::passkey).transpose()
    }

    /// The sign-in factors an operator has now. Every change to them holds the operator's row, so under
    /// that row, which the caller holds exclusively, the count stands until the transaction ends: two
    /// removals at once cannot together remove an operator's last method (OA-38).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator's row is not held exclusively, or a database error.
    pub async fn sign_in_methods(&mut self, operator: &Id) -> Result<SignInMethods, Error> {
        let guard = convert::uuid(operator)?;
        self.held.require_exclusive(Place::Operator, guard)?;
        let row = sqlx::query!(
            r#"SELECT (SELECT count(*) FROM app.operator_passkeys WHERE operator_id = $1) AS "passkeys!",
                      EXISTS (SELECT 1 FROM app.operator_passwords WHERE operator_id = $1) AS "password!",
                      EXISTS (SELECT 1 FROM app.operator_totp WHERE operator_id = $1) AS "totp!",
                      EXISTS (SELECT 1 FROM app.operator_totp WHERE operator_id = $1 AND confirmed_at IS NOT NULL)
                          AS "totp_confirmed!""#,
            guard
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(SignInMethods {
            passkeys: u32::try_from(row.passkeys)
                .map_err(|_| Error::new(ErrorKind::Invalid, "a count of passkeys is out of range"))?,
            password: row.password,
            totp: row.totp,
            totp_confirmed: row.totp_confirmed,
        })
    }

    /// Removes every sign-in factor of an operator: each passkey, the password hash and the TOTP seed. It
    /// is what recovery does when it issues a setup token (OA-33), after it has ended the operator's
    /// sessions with [`PlatformTx::revoke_sessions`] and issued the token: sessions, the token and then the
    /// factors is the order of MT-95's list. Returns what there was. The caller holds the operator's row
    /// exclusively.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator's row is not held exclusively or a lock below the factors'
    /// rows is held, or a database error.
    pub async fn remove_sign_in_methods(&mut self, operator: &Id) -> Result<SignInMethods, Error> {
        let had = self.sign_in_methods(operator).await?;
        let guard = self.take_passkeys(operator)?;
        sqlx::query!("DELETE FROM app.operator_passkeys WHERE operator_id = $1", guard).execute(&mut *self.tx).await?;
        self.held.take(Place::Password, guard, Hold::Exclusive)?;
        sqlx::query!("DELETE FROM app.operator_passwords WHERE operator_id = $1", guard).execute(&mut *self.tx).await?;
        self.held.take(Place::Totp, guard, Hold::Exclusive)?;
        sqlx::query!("DELETE FROM app.operator_totp WHERE operator_id = $1", guard).execute(&mut *self.tx).await?;
        Ok(had)
    }

    /// Locks the platform's one row: place 1 of MT-95's list, which a change that could leave no usable
    /// `super_admin` takes before any other row (OA-7). Whether a request takes it is decided from the
    /// request alone.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when any other row is already held, or a database error.
    pub async fn lock_platform_state(&mut self) -> Result<(), Error> {
        self.held.take(Place::PlatformState, ONE, Hold::Exclusive)?;
        sqlx::query!("SELECT singleton FROM app.platform_state WHERE singleton FOR UPDATE")
            .fetch_one(&mut *self.tx)
            .await?;
        Ok(())
    }

    /// How many usable `super_admin`s there are beside one operator (OA-7): operators who are a
    /// `super_admin`, are not disabled and have a passkey, or a password hash with a confirmed seed. A
    /// change that disables, demotes or recovers `operator` leaves this many, and is refused when it is
    /// none (OA-23, OA-33).
    ///
    /// The caller holds the platform's one row ([`PlatformTx::lock_platform_state`]). Every change that
    /// could lower the count holds it too, so under it the count can only rise.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the platform's one row is not held, or a database error.
    pub async fn usable_super_admins_besides(&mut self, operator: &Id) -> Result<u64, Error> {
        self.held.require_exclusive(Place::PlatformState, ONE)?;
        let count = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!"
               FROM app.operators AS o
               WHERE o.is_super_admin AND o.disabled_at IS NULL AND o.id <> $1
                 AND (EXISTS (SELECT 1 FROM app.operator_passkeys AS k WHERE k.operator_id = o.id)
                      OR (EXISTS (SELECT 1 FROM app.operator_passwords AS p WHERE p.operator_id = o.id)
                          AND EXISTS (SELECT 1 FROM app.operator_totp AS t
                                      WHERE t.operator_id = o.id AND t.confirmed_at IS NOT NULL)))"#,
            convert::uuid(operator)?
        )
        .fetch_one(&mut *self.tx)
        .await?;
        convert::unsigned(count)
    }
}
