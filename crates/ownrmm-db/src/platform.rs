//! The platform's own rows: operators, their credentials and their sessions (MT-10, MT-37).
//!
//! These tables belong to no tenant, so they are reached without a `TenantScope`. A change goes through a
//! [`PlatformTx`], which appends to the platform's audit chain when it commits, exactly as
//! [`crate::TenantTx::commit`] does for a tenant's: the action and its record happen together or not at all
//! (MT-45, MT-46). The two lookups every request makes, and the one a sign-in starts with, are single
//! statements on the pool.
//!
//! Who may do any of this is the server's to decide, from section 10 of the spec; the database does not
//! know. No function here reads the clock, makes an identifier or sees a secret in the clear: a password
//! arrives as a [`PasswordHash`], a seed as a [`Sealed`] value and a session token as its SHA-256.
//!
//! Three kinds of row have a file of their own beside this one: ceremonies, setup tokens and passkeys
//! (`docs/spec/operator-accounts.md`, OA-78). So have the statement that changes an operator's own row and
//! the ones that list operators (OA-22, OA-24), and the order of a recovery (OA-33, OA-34). Their functions
//! are methods of [`PlatformTx`] like the rest.

mod ceremonies;
mod operators;
mod passkeys;
mod recovery;
mod setup;

pub use ceremonies::{
    BegunCeremony, Candidate, CeremonyBinding, CeremonyBounds, CeremonyCarries, CeremonyPurpose, ConsumedCeremony,
    NewCeremony,
};
#[cfg(test)]
pub(crate) use operators::PAGE_OF_OPERATORS;
pub use operators::{ChangedMembers, ListedOperator, OPERATORS_PAGE, OperatorChange};
pub use passkeys::{NewPasskey, Passkey, SignInMethods, StoredPasskey, passkey_of};
pub use recovery::{
    HostRecovery, HostToken, IssuedSetup, recover_from_host, recover_from_host_blocking, setup_issue_record,
};
pub use setup::{NewSetupToken, SetupRefusal, SetupToken, judge_setup_token, setup_token_by_hash};

use std::collections::BTreeMap;

use ownrmm_proto::audit::{AuditChain, StoredEntry};
use ownrmm_proto::encoding::Id;
use sqlx::types::Uuid;
use sqlx::{Postgres, Transaction};

use crate::audit::{self, AuditRecord, Row};
use crate::authority::{self, Held, Hold, LockedSession, ONE, Place, Renewable};
use crate::convert;
use crate::credentials::{PasswordHash, Sealed};
use crate::db::{Db, RolledBack};
use crate::error::{Error, ErrorKind};
use crate::withdrawal::set_tenant;

/// A person who signs in (MT-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operator {
    /// The operator's identifier.
    pub id: Id,
    /// The e-mail address they sign in with, in lower case.
    pub email: String,
    /// The name shown beside what they did.
    pub display_name: String,
    /// Whether they are a `super_admin`.
    pub is_super_admin: bool,
    /// Whether they are disabled. A disabled operator signs in nowhere and holds no session.
    pub disabled: bool,
}

/// An operator to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOperator {
    /// An identifier the caller made.
    pub id: Id,
    /// An address [`normalize_email`] returned.
    pub email: String,
    /// 1 to 128 bytes.
    pub display_name: String,
    /// Whether to make a `super_admin`.
    pub is_super_admin: bool,
    /// When.
    pub created_ms: u64,
}

/// An e-mail address as an operator's row holds it, or `None` for text that cannot be one.
///
/// The rule is deliberately narrow, because the address is a key that is typed at every sign-in: 3 to 254
/// bytes of visible ASCII with exactly one `@` that is neither first nor last, with ASCII letters made lower
/// case. An address outside ASCII is not supported in 1.0.
#[must_use]
pub fn normalize_email(text: &str) -> Option<String> {
    let visible = text.bytes().all(|byte| byte.is_ascii_graphic());
    let (local, domain) = text.split_once('@')?;
    let one_at = !local.is_empty() && !domain.is_empty() && !domain.contains('@');
    ((3..=254).contains(&text.len()) && visible && one_at).then(|| text.to_ascii_lowercase())
}

/// An operator's TOTP row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTotp {
    /// The sealed seed.
    pub seed: Sealed,
    /// Whether the operator has proved, once, that their authenticator holds the seed.
    pub confirmed: bool,
    /// The newest time step a code was accepted for: no code for that step or an earlier one is accepted
    /// again.
    pub last_step: Option<u64>,
}

/// A session to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    /// An identifier the caller made.
    pub id: Id,
    /// Whose it is.
    pub operator: Id,
    /// The SHA-256 of the token. The token itself is never stored.
    pub token_sha256: [u8; 32],
    /// When it was made.
    pub created_ms: u64,
    /// When it ends, whatever happens: after `created_ms`.
    pub expires_ms: u64,
    /// When this session last proved a second factor, if signing in did so (MT-67).
    pub step_up_ms: Option<u64>,
}

/// A session that is not revoked, of an operator who is not disabled. Whether it has expired or sat idle too
/// long is the caller's to judge, with its own clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The session's identifier. It is not the token and is safe to log.
    pub id: Id,
    /// Whose it is, as their row reads now.
    pub operator: Operator,
    /// When it was made.
    pub created_ms: u64,
    /// When it ends.
    pub expires_ms: u64,
    /// When a request last used it.
    pub last_seen_ms: Option<u64>,
    /// When it last proved a second factor.
    pub step_up_ms: Option<u64>,
}

/// What a password sign-in starts from: the operator of an address and the password hash they have, if any.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] for a stored hash that is not one, or another database error.
pub async fn operator_for_sign_in(db: &Db, email: &str) -> Result<Option<(Operator, Option<PasswordHash>)>, Error> {
    let row = sqlx::query!(
        r#"SELECT o.id, o.email, o.display_name, o.is_super_admin, o.disabled_at IS NOT NULL AS "disabled!",
                  p.password_hash AS "password_hash?"
           FROM app.operators AS o
           LEFT JOIN app.operator_passwords AS p ON p.operator_id = o.id
           WHERE o.email = $1"#,
        email
    )
    .fetch_optional(&db.pool)
    .await?;
    row.map(|row| {
        let hash = row
            .password_hash
            .map(PasswordHash::from_stored)
            .transpose()
            .map_err(|_| Error::new(ErrorKind::Invalid, "a stored password hash cannot be read"))?;
        let operator = Operator {
            id: convert::id(row.id),
            email: row.email,
            display_name: row.display_name,
            is_super_admin: row.is_super_admin,
            disabled: row.disabled,
        };
        Ok((operator, hash))
    })
    .transpose()
}

/// The session a token's SHA-256 names, unless it is revoked or its operator is disabled (MT-37). The server
/// asks on every request, so disabling an operator or revoking a session takes effect on the next one.
///
/// # Errors
///
/// A database error.
pub async fn session_by_token(db: &Db, token_sha256: &[u8; 32]) -> Result<Option<Session>, Error> {
    let row = sqlx::query!(
        r#"SELECT s.id, s.operator_id,
                  (extract(epoch FROM s.created_at) * 1000)::bigint AS "created_ms!",
                  (extract(epoch FROM s.expires_at) * 1000)::bigint AS "expires_ms!",
                  (extract(epoch FROM s.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                  (extract(epoch FROM s.step_up_at) * 1000)::bigint AS "step_up_ms?",
                  o.email, o.display_name, o.is_super_admin
           FROM app.sessions AS s
           JOIN app.operators AS o ON o.id = s.operator_id
           WHERE s.token_sha256 = $1 AND s.revoked_at IS NULL AND o.disabled_at IS NULL"#,
        &token_sha256[..]
    )
    .fetch_optional(&db.pool)
    .await?;
    row.map(|row| {
        Ok(Session {
            id: convert::id(row.id),
            operator: Operator {
                id: convert::id(row.operator_id),
                email: row.email,
                display_name: row.display_name,
                is_super_admin: row.is_super_admin,
                disabled: false,
            },
            created_ms: convert::unsigned(row.created_ms)?,
            expires_ms: convert::unsigned(row.expires_ms)?,
            last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
            step_up_ms: row.step_up_ms.map(convert::unsigned).transpose()?,
        })
    })
    .transpose()
}

/// Reads the current head `(seq, head_hash)` of the platform audit chain on the pool (TM-53 watermark sync).
///
/// # Errors
///
/// A database error.
pub async fn platform_audit_head(db: &Db) -> Result<audit::ChainHead, Error> {
    let row = sqlx::query!("SELECT seq, head_hash FROM app.platform_audit_chain_head").fetch_one(&db.pool).await?;
    Ok(audit::ChainHead { seq: convert::unsigned(row.seq)?, hash: convert::bytes32(&row.head_hash)? })
}

/// Reads the `entry_hash` of one platform audit entry by sequence number (TM-53 startup divergence check).
///
/// # Errors
///
/// A database error.
pub async fn platform_audit_entry_hash(db: &Db, seq: u64) -> Result<Option<[u8; 32]>, Error> {
    let hash =
        sqlx::query_scalar!("SELECT entry_hash FROM app.platform_audit_events WHERE seq = $1", convert::ms(seq)?,)
            .fetch_optional(&db.pool)
            .await?;
    hash.map(|bytes| convert::bytes32(&bytes)).transpose()
}

/// The first operator of an instance, with the credentials they sign in with. `ownrmm-cli bootstrap` makes
/// one; no route of the server does (TM-22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstOperator {
    /// The operator, who is a `super_admin`.
    pub operator: NewOperator,
    /// The hash of their password.
    pub password: PasswordHash,
    /// Their TOTP seed, sealed for their row.
    pub totp: Sealed,
}

/// Creates the first operator with their password and TOTP seed, and records it in the platform's audit
/// chain, in one transaction. `false`, with nothing written, when the instance already has an operator.
///
/// # Errors
///
/// [`ErrorKind::Check`] for an address or a name the table refuses, or another database error.
pub async fn bootstrap(db: &Db, first: &FirstOperator) -> Result<bool, Error> {
    let mut tx = PlatformTx::begin(db).await?;
    if !tx.create_first_operator(&first.operator).await? {
        return Ok(false);
    }
    let (id, now_ms) = (&first.operator.id, first.operator.created_ms);
    tx.set_password(id, &first.password, now_ms).await?;
    tx.set_totp(id, &first.totp, false, now_ms).await?;
    tx.audit(AuditRecord {
        time_ms: now_ms,
        // Nobody is signed in when an instance gets its first operator: whoever runs the tool on the server
        // is the author, and the entry says it was the tool.
        actor: ownrmm_proto::audit::AuditActor::System,
        action: "operator.bootstrap".to_owned(),
        target: Some(("operator".to_owned(), Some(id.clone()))),
        detail: std::collections::BTreeMap::from([(
            "by".to_owned(),
            ownrmm_proto::json::Value::Str("ownrmm-cli bootstrap".to_owned()),
        )]),
    });
    tx.commit().await?;
    Ok(true)
}

/// [`bootstrap`] for a caller with no async runtime of its own: `ownrmm-cli`. `url` is the web role's
/// connection string (MT-22).
///
/// # Errors
///
/// What [`bootstrap`] returns, and [`ErrorKind::Unavailable`] when the database cannot be reached or no
/// runtime could be started.
pub fn bootstrap_blocking(url: &str, first: &FirstOperator) -> Result<bool, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(async {
            let db = Db::connect(url, 1).await?;
            let created = bootstrap(&db, first).await;
            db.close().await;
            created
        })
}

/// A transaction on the platform's rows. Dropping it without [`PlatformTx::commit`] rolls everything back,
/// the audit entries included.
pub struct PlatformTx {
    pub(crate) tx: Transaction<'static, Postgres>,
    audit: Vec<AuditRecord>,
    /// The entries for the chains of tenants, from the one change that works in several (MT-99, item 10).
    tenant_audit: BTreeMap<Uuid, Vec<AuditRecord>>,
    /// The row locks this transaction holds, in the order of MT-95.
    pub(crate) held: Held,
}

impl std::fmt::Debug for PlatformTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlatformTx").field("audit_entries", &self.audit.len()).finish_non_exhaustive()
    }
}

fn operator_from(id: Uuid, email: String, display_name: String, is_super_admin: bool, disabled: bool) -> Operator {
    Operator { id: convert::id(id), email, display_name, is_super_admin, disabled }
}

impl PlatformTx {
    fn of(tx: Transaction<'static, Postgres>) -> Self {
        Self { tx, audit: Vec::new(), tenant_audit: BTreeMap::new(), held: Held::default() }
    }

    /// Begins a transaction that sets no tenant: it sees no row of any tenant-owned table (MT-28).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn begin(db: &Db) -> Result<Self, Error> {
        Ok(Self::of(db.pool.begin().await?))
    }

    /// Begins a transaction that only reads, on one snapshot (`REPEATABLE READ`, read only): everything it
    /// reads is as of one moment, so who is asking and what they are shown are judged together, and it
    /// takes no lock that a change would wait for (MT-95, "Reads").
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn begin_read(db: &Db) -> Result<Self, Error> {
        let tx = db.pool.begin_with(authority::BEGIN_READ).await?;
        Ok(Self::of(tx))
    }

    /// Locks the rows of whoever is acting, the operator's and then the session's, and reads both under
    /// the locks (MT-95). Both are held exclusively, as everything holds them (Q-79): this transaction
    /// waits for every change, sign-in and withdrawal of that operator that asked before it, and those that
    /// ask after it wait for this. `None` when the session cannot act: it or its operator does not exist,
    /// it is revoked or another operator's, or the operator is disabled. Whether it has expired or sat idle
    /// is the caller's to judge, with a clock it reads after this returns.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below these in MT-95's list is already held, or a database
    /// error.
    pub async fn lock_actor(&mut self, operator: &Id, session: &Id) -> Result<Option<Session>, Error> {
        let (operator, session) = (convert::uuid(operator)?, convert::uuid(session)?);
        authority::lock_actor(&mut self.tx, &mut self.held, operator, session, None).await.map(|(actor, _)| actor)
    }

    /// [`PlatformTx::lock_actor`] for a change the actor makes to another operator: it locks that
    /// operator's row as well, exclusively, and reads it under the lock. The two operators' rows are taken
    /// in ascending order of identifier and both before the session's row, which comes after every
    /// operator's in MT-95's list, so a caller cannot take the second afterwards. The second of the pair is
    /// the other operator, or `None` when there is none. When `other` is the actor, it is the actor.
    ///
    /// The other operator's row may be taken before the actor's, and so before the actor is judged: the
    /// caller is a request the gate has let through for an action that names that operator.
    ///
    /// # Errors
    ///
    /// As [`PlatformTx::lock_actor`].
    pub async fn lock_actor_and(
        &mut self,
        operator: &Id,
        session: &Id,
        other: &Id,
    ) -> Result<(Option<Session>, Option<Operator>), Error> {
        let (operator, session) = (convert::uuid(operator)?, convert::uuid(session)?);
        let other = Some(convert::uuid(other)?);
        authority::lock_actor(&mut self.tx, &mut self.held, operator, session, other).await
    }

    /// What [`PlatformTx::lock_actor`] reads, with no lock: for a transaction from
    /// [`PlatformTx::begin_read`].
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn read_actor(&mut self, operator: &Id, session: &Id) -> Result<Option<Session>, Error> {
        authority::read_actor(&mut self.tx, convert::uuid(operator)?, convert::uuid(session)?).await
    }

    /// Locks one operator's row, exclusively, and reads it under the lock: what a sign-in does before it
    /// creates a session, and what a transaction with no session of its own starts a change to an operator
    /// with. `None` when there is no such operator.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the lock would be out of order, or a database error.
    pub async fn lock_operator(&mut self, operator: &Id) -> Result<Option<Operator>, Error> {
        authority::lock_operator(&mut self.tx, &mut self.held, convert::uuid(operator)?).await
    }

    /// The password hash an operator has now. A change of password holds the operator's row, as everything
    /// that takes it does, so under a lock on that row this is the hash until the transaction ends (MT-95).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] for a stored hash that is not one, or another database error.
    pub async fn password_hash(&mut self, operator: &Id) -> Result<Option<PasswordHash>, Error> {
        let stored = sqlx::query_scalar!(
            "SELECT password_hash FROM app.operator_passwords WHERE operator_id = $1",
            convert::uuid(operator)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        stored
            .map(PasswordHash::from_stored)
            .transpose()
            .map_err(|_| Error::new(ErrorKind::Invalid, "a stored password hash cannot be read"))
    }

    /// Locks one session's row, and no other, and reads its times, waiting for the row if another
    /// transaction holds it. `None` when there is no such session or it is revoked. No request of the
    /// server waits for a session's row alone: a renewal asks with
    /// [`PlatformTx::lock_session_at_once`]. This is for whatever must hold the row and may wait for it,
    /// and a test holds a session's row with it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the lock would be out of order, or a database error.
    pub async fn lock_session(&mut self, session: &Id) -> Result<Option<LockedSession>, Error> {
        authority::lock_session_alone(&mut self.tx, &mut self.held, convert::uuid(session)?).await
    }

    /// Asks for one session's row, and no other, without waiting for it: what a renewal does (MT-95, "A
    /// renewal is a transaction of its own"). [`Renewable::NotNow`] when no row came, because another
    /// transaction holds it or the session is gone; nothing is held then, and the caller writes nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the lock would be out of order, or a database error.
    pub async fn lock_session_at_once(&mut self, session: &Id) -> Result<Renewable, Error> {
        authority::lock_session_at_once(&mut self.tx, &mut self.held, convert::uuid(session)?).await
    }

    /// Notes that an operator used a session: its idle time runs from `now_ms` (MT-95, "Renewal"). The
    /// caller has the row from [`PlatformTx::lock_session_at_once`], read its clock after that, and found
    /// the session live at `now_ms`: a renewal that was not judged so could bring an ended session back.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the session's row is not held exclusively, or a database error.
    pub async fn renew_session(&mut self, session: &Id, now_ms: u64) -> Result<(), Error> {
        let session = convert::uuid(session)?;
        self.held.require_exclusive(Place::Session, session)?;
        sqlx::query!(
            "UPDATE app.sessions
             SET last_seen_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE id = $1 AND revoked_at IS NULL",
            session,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Locks the head of the platform's audit chain: the last lock a transaction takes (MT-47, MT-95). A
    /// caller that judges a limit of time reads its clock after this returns, and then commits.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], which no order of calls reaches since no place is below this one, or a
    /// database error.
    pub async fn lock_audit_chain(&mut self) -> Result<(), Error> {
        self.held.take(Place::PlatformHead, ONE, Hold::Exclusive)?;
        audit::lock_platform_head(&mut self.tx).await.map(|_| ())
    }

    /// Locks the heads of the audit chains this transaction will append to, the tenants' in ascending order
    /// before the platform's (MT-47), matching [`crate::TenantTx::lock_audit_chains`] (MT-95, MT-105). A transaction with nothing to record
    /// locks nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below place 15 is already held, or a database error.
    pub async fn lock_pending_audit_chain(&mut self) -> Result<(), Error> {
        if !self.tenant_audit.is_empty() {
            self.held.take(Place::TenantHead, ONE, Hold::Exclusive)?;
            let mut lock_err = None;
            for tenant in self.tenant_audit.keys() {
                if let Err(err) = set_tenant(&mut self.tx, Some(*tenant)).await {
                    lock_err = Some(err);
                    break;
                }
                if let Err(err) = audit::lock_tenant_head(&mut self.tx, *tenant).await {
                    lock_err = Some(err);
                    break;
                }
            }
            if let Some(err) = lock_err {
                let _ = set_tenant(&mut self.tx, None).await;
                return Err(err);
            }
            set_tenant(&mut self.tx, None).await?;
        }
        if self.audit.is_empty() {
            return Ok(());
        }
        self.lock_audit_chain().await
    }

    /// Takes an operator's row exclusively unless this transaction holds it so already: the guard of that
    /// operator's factors and of their sessions as a set (MT-95, "Rows of one kind").
    async fn guard_operator(&mut self, operator: Uuid) -> Result<(), Error> {
        if self.held.require_exclusive(Place::Operator, operator).is_ok() {
            return Ok(());
        }
        authority::lock_operator(&mut self.tx, &mut self.held, operator).await.map(|_| ())
    }

    /// Records an event in the platform's audit chain. The entry is written when the transaction commits.
    pub fn audit(&mut self, record: AuditRecord) {
        self.audit.push(record);
    }

    /// Records an event in one tenant's chain, for the one change that works in several (MT-46, MT-99).
    pub(crate) fn audit_in_tenant(&mut self, tenant: Uuid, record: AuditRecord) {
        self.tenant_audit.entry(tenant).or_default().push(record);
    }

    /// Writes the audit entries and commits. Appending is the last step before the commit (MT-47).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Audit`] when an entry has no canonical form, or a database error. In every case nothing
    /// of the transaction is kept.
    pub async fn commit(mut self) -> Result<(), Error> {
        if !self.tenant_audit.is_empty() {
            self.held.take(Place::TenantHead, ONE, Hold::Exclusive)?;
            for (tenant, records) in &self.tenant_audit {
                set_tenant(&mut self.tx, Some(*tenant)).await?;
                audit::append_tenant(&mut self.tx, *tenant, &convert::id(*tenant), records).await?;
            }
            set_tenant(&mut self.tx, None).await?;
        }
        if !self.audit.is_empty() {
            self.held.take(Place::PlatformHead, ONE, Hold::Exclusive)?;
        }
        audit::append_platform(&mut self.tx, &self.audit).await?;
        self.tx.commit().await?;
        Ok(())
    }

    /// Ends the transaction without keeping anything of it, and returns when the database has said so, or
    /// has failed the statement that was in flight, or cannot be heard (MT-95, "A turn is held until its
    /// transaction has ended"). A transaction that is only dropped is rolled back too, but later, by the
    /// pool, and nothing learns when: whoever must know when its rows are free awaits this.
    ///
    /// A statement whose future was dropped goes on in PostgreSQL, so this waits for it first: for as long
    /// as that statement waits for a row, and no longer than the statement limit.
    pub async fn rollback(self) -> RolledBack {
        RolledBack::from_sqlx(self.tx.rollback().await)
    }

    /// Creates the first operator, and only the first: `false`, with nothing written, when any operator
    /// exists. Two callers at once cannot both succeed, because each first locks the platform's one row.
    /// This is what `ownrmm-cli bootstrap` does, and nothing else calls it.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn create_first_operator(&mut self, operator: &NewOperator) -> Result<bool, Error> {
        self.lock_platform_state().await?;
        let existing =
            sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.operators"#).fetch_one(&mut *self.tx).await?;
        if existing != 0 {
            return Ok(false);
        }
        self.create_operator(operator).await?;
        Ok(true)
    }

    /// Creates an operator. The caller records the action with [`PlatformTx::audit`].
    ///
    /// A request that has an actor calls this after [`PlatformTx::lock_actor`], when it holds every other
    /// row it will take: the insert can wait for another transaction that holds the same address and has
    /// not committed, and the address has its turn after every row and before the heads (MT-95, "An insert
    /// that can meet another"). The new row has no turn: nobody can wait for a row that is not committed,
    /// so its identifier may be lower or higher than the actor's. After this the transaction may take the
    /// rows it makes for the new operator ([`PlatformTx::set_password`], [`PlatformTx::set_totp`]) and the
    /// platform's head, and nothing else.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unique`] when the address is taken, [`ErrorKind::Check`] for an address or a name the
    /// table refuses, [`ErrorKind::LockOrder`] when a head is already held, or another database error.
    pub async fn create_operator(&mut self, operator: &NewOperator) -> Result<(), Error> {
        self.held.make_operator(convert::uuid(&operator.id)?)?;
        sqlx::query!(
            "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
             VALUES ($1, $2, $3, $4, 'epoch'::timestamptz + $5::bigint * interval '1 millisecond')",
            convert::uuid(&operator.id)?,
            operator.email,
            operator.display_name,
            operator.is_super_admin,
            convert::ms(operator.created_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// One operator, or `None`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn operator(&mut self, id: &Id) -> Result<Option<Operator>, Error> {
        let row = sqlx::query!(
            r#"SELECT id, email, display_name, is_super_admin, disabled_at IS NOT NULL AS "disabled!"
               FROM app.operators
               WHERE id = $1"#,
            convert::uuid(id)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(row.map(|row| operator_from(row.id, row.email, row.display_name, row.is_super_admin, row.disabled)))
    }

    /// Disables an operator: they sign in nowhere, and every session of theirs stops at its next request
    /// (MT-37). `false` when there is no such operator or they are disabled already. The statement takes
    /// the operator's row exclusively, as every change that operator makes does: it waits for those that
    /// asked for the row before it, and each that asks after it waits for it and then sees it (MT-95).
    ///
    /// This is the one statement and no more: it ends no session's row and no setup token, and says
    /// nothing of the other members. A request to change an operator (OA-22) uses
    /// [`PlatformTx::change_operator`], under the row it has already locked, after the sessions and the
    /// token; this stays for a transaction that has no actor and nothing else to do, as a test of what a
    /// disabling does to a request in flight is.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below the row is held, or a database error.
    pub async fn disable_operator(&mut self, id: &Id, now_ms: u64) -> Result<bool, Error> {
        self.held.take(Place::Operator, convert::uuid(id)?, Hold::Exclusive)?;
        let done = sqlx::query!(
            "UPDATE app.operators
             SET disabled_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE id = $1 AND disabled_at IS NULL",
            convert::uuid(id)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Sets or replaces an operator's password hash. It holds the operator's row, taking it if this
    /// transaction has not, so a sign-in that is rechecking the old hash under that row has finished first
    /// or sees the new one (MT-95).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ForeignKey`] when there is no such operator, [`ErrorKind::LockOrder`] when a lock below
    /// the operator's row is held and the row is not, or another database error.
    pub async fn set_password(&mut self, operator: &Id, hash: &PasswordHash, now_ms: u64) -> Result<(), Error> {
        let guard = convert::uuid(operator)?;
        self.guard_operator(guard).await?;
        self.held.take(Place::Password, guard, Hold::Exclusive)?;
        sqlx::query!(
            "INSERT INTO app.operator_passwords (operator_id, password_hash, changed_at)
             VALUES ($1, $2, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
             ON CONFLICT (operator_id) DO UPDATE
             SET password_hash = EXCLUDED.password_hash, changed_at = EXCLUDED.changed_at",
            convert::uuid(operator)?,
            hash.as_str(),
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Sets or replaces an operator's TOTP seed, sealed for that operator's row. A replaced seed's
    /// `last_step` is forgotten with it. Like [`PlatformTx::set_password`] it holds the operator's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ForeignKey`] when there is no such operator, [`ErrorKind::LockOrder`] when a lock below
    /// the operator's row is held and the row is not, or another database error.
    pub async fn set_totp(&mut self, operator: &Id, seed: &Sealed, confirmed: bool, now_ms: u64) -> Result<(), Error> {
        let guard = convert::uuid(operator)?;
        self.guard_operator(guard).await?;
        self.held.take(Place::Totp, guard, Hold::Exclusive)?;
        let key_version = i32::try_from(seed.key_version)
            .map_err(|_| Error::new(ErrorKind::Invalid, "a sealing key's version is out of range"))?;
        sqlx::query!(
            "INSERT INTO app.operator_totp (operator_id, seed_sealed, seed_key_version, confirmed_at, last_step, created_at)
             VALUES ($1, $2, $3,
                     CASE WHEN $4 THEN 'epoch'::timestamptz + $5::bigint * interval '1 millisecond' END,
                     NULL,
                     'epoch'::timestamptz + $5::bigint * interval '1 millisecond')
             ON CONFLICT (operator_id) DO UPDATE
             SET seed_sealed = EXCLUDED.seed_sealed, seed_key_version = EXCLUDED.seed_key_version,
                 confirmed_at = EXCLUDED.confirmed_at, last_step = NULL, created_at = EXCLUDED.created_at",
            convert::uuid(operator)?,
            &seed.bytes[..],
            key_version,
            confirmed,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Reads an operator's TOTP row and locks it until this transaction ends, so that two requests cannot
    /// both have one code accepted: the second waits, and then reads the step the first recorded.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn lock_totp(&mut self, operator: &Id) -> Result<Option<StoredTotp>, Error> {
        self.held.take(Place::Totp, convert::uuid(operator)?, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT seed_sealed, seed_key_version, confirmed_at IS NOT NULL AS "confirmed!", last_step
               FROM app.operator_totp
               WHERE operator_id = $1
               FOR UPDATE"#,
            convert::uuid(operator)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            let key_version = u32::try_from(row.seed_key_version)
                .map_err(|_| Error::new(ErrorKind::Invalid, "a stored key version is negative"))?;
            Ok(StoredTotp {
                seed: Sealed { key_version, bytes: row.seed_sealed },
                confirmed: row.confirmed,
                last_step: row.last_step.map(convert::unsigned).transpose()?,
            })
        })
        .transpose()
    }

    /// Records the time step a code was accepted for, and that the seed is confirmed: an accepted code is
    /// the proof.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn record_totp_step(&mut self, operator: &Id, step: u64, now_ms: u64) -> Result<(), Error> {
        self.held.take(Place::Totp, convert::uuid(operator)?, Hold::Exclusive)?;
        sqlx::query!(
            "UPDATE app.operator_totp
             SET last_step = $2,
                 confirmed_at = coalesce(confirmed_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
             WHERE operator_id = $1",
            convert::uuid(operator)?,
            convert::ms(step)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Creates a session.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unique`] when the token's hash is taken, which random tokens never are, or another
    /// database error.
    pub async fn create_session(&mut self, session: &NewSession) -> Result<(), Error> {
        sqlx::query!(
            "INSERT INTO app.sessions (id, operator_id, token_sha256, created_at, expires_at, last_seen_at, step_up_at)
             VALUES ($1, $2, $3,
                     'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $5::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $6::bigint * interval '1 millisecond')",
            convert::uuid(&session.id)?,
            convert::uuid(&session.operator)?,
            &session.token_sha256[..],
            convert::ms(session.created_ms)?,
            convert::ms(session.expires_ms)?,
            session.step_up_ms.map(convert::ms).transpose()?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Records that a session proved a second factor now (MT-67). The proof belongs to this session's row
    /// and to no other. `false` when the session is revoked or does not exist.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn mark_step_up(&mut self, session: &Id, now_ms: u64) -> Result<bool, Error> {
        self.held.take(Place::Session, convert::uuid(session)?, Hold::Exclusive)?;
        let done = sqlx::query!(
            "UPDATE app.sessions
             SET step_up_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE id = $1 AND revoked_at IS NULL",
            convert::uuid(session)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Revokes a session, at once and for good. `false` when it was revoked already or does not exist.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn revoke_session(&mut self, session: &Id, now_ms: u64) -> Result<bool, Error> {
        self.held.take(Place::Session, convert::uuid(session)?, Hold::Exclusive)?;
        let done = sqlx::query!(
            "UPDATE app.sessions
             SET revoked_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE id = $1 AND revoked_at IS NULL",
            convert::uuid(session)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Revokes every session of an operator but one: what a change of password does, so that whoever else
    /// held a session loses it. Returns how many were revoked. One statement changes several sessions here,
    /// so it runs under the operator's row, taking it if this transaction has not: two such changes then
    /// never hold each other's sessions (MT-95).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below a session's is held, or a database error.
    pub async fn revoke_other_sessions(&mut self, operator: &Id, keep: &Id, now_ms: u64) -> Result<u64, Error> {
        self.guard_operator(convert::uuid(operator)?).await?;
        self.held.take(Place::Session, ONE, Hold::Exclusive)?;
        let done = sqlx::query!(
            "UPDATE app.sessions
             SET revoked_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             WHERE operator_id = $1 AND id <> $2 AND revoked_at IS NULL",
            convert::uuid(operator)?,
            convert::uuid(keep)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected())
    }

    /// Locks every session of an operator but one, without changing any: what a change that will end them
    /// does first when it must take a lock further down MT-95's list before it knows whether to end them.
    /// Confirming a new passkey or a new seed is such a change: a session's row is place 3 and a ceremony
    /// place 5, so the sessions are locked here, the ceremony is consumed and its response judged, and
    /// [`PlatformTx::revoke_other_sessions`] then ends rows this transaction already holds. Returns how many
    /// it locked. No session of that operator is made meanwhile, because a sign-in needs the operator's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below a session's is held, or a database error.
    pub async fn lock_other_sessions(&mut self, operator: &Id, keep: &Id) -> Result<u64, Error> {
        self.guard_operator(convert::uuid(operator)?).await?;
        self.held.take(Place::Session, ONE, Hold::Exclusive)?;
        let locked = sqlx::query_scalar!(
            "SELECT id FROM app.sessions
             WHERE operator_id = $1 AND id <> $2 AND revoked_at IS NULL
             FOR NO KEY UPDATE",
            convert::uuid(operator)?,
            convert::uuid(keep)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(locked.len() as u64)
    }

    /// Revokes every session of an operator, the one that asked included: what recovery does, and what a
    /// change of `disabled` or `is_super_admin` does (OA-22, OA-33). Returns how many were revoked. Like
    /// [`PlatformTx::revoke_other_sessions`] it runs under the operator's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below a session's is held, or a database error.
    pub async fn revoke_sessions(&mut self, operator: &Id, now_ms: u64) -> Result<u64, Error> {
        self.guard_operator(convert::uuid(operator)?).await?;
        self.held.take(Place::Session, ONE, Hold::Exclusive)?;
        let done = sqlx::query!(
            "UPDATE app.sessions
             SET revoked_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE operator_id = $1 AND revoked_at IS NULL",
            convert::uuid(operator)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected())
    }

    /// Reads up to `limit` (at most 500) entries of the platform's chain, in order, after position
    /// `after_seq`. A `super_admin` alone reads it (MT-48); the server checks that.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when a stored entry cannot be read back.
    pub async fn audit_entries(&mut self, after_seq: u64, limit: u32) -> Result<Vec<StoredEntry>, Error> {
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT seq, time_ms, actor_kind, actor_id, action, target_kind, target_id,
                      detail::text AS "detail!", prev_hash, entry_hash
               FROM app.platform_audit_events
               WHERE seq > $1
               ORDER BY seq
               LIMIT $2"#,
            convert::ms(after_seq)?,
            i64::from(limit.min(500)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(|row| audit::stored(&AuditChain::Platform, row)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_email;

    #[test]
    fn an_email_address_is_narrow_ascii_in_lower_case() {
        assert_eq!(normalize_email("Ada.Lovelace+ops@Example.Test").as_deref(), Some("ada.lovelace+ops@example.test"));
        assert_eq!(normalize_email("a@b").as_deref(), Some("a@b"));
        let longest = format!("{}@example.test", "a".repeat(254 - 13));
        assert_eq!(normalize_email(&longest).map(|email| email.len()), Some(254));
        for bad in [
            "",
            "ab",
            "@b.test",
            "a@",
            "a@@b.test",
            "a@b@c.test",
            "no-at.example.test",
            "a b@example.test",
            " a@example.test",
            "a@example.test\n",
            "ä@example.test",
            &format!("{}@example.test", "a".repeat(254 - 12)),
        ] {
            assert_eq!(normalize_email(bad), None, "{bad:?}");
        }
    }
}
