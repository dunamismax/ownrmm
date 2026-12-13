//! Ceremonies: what the server remembers between the two requests of a WebAuthn exchange, of a new
//! passkey's confirmation and of a new TOTP seed's proof (`docs/spec/operator-accounts.md`, OA-10 to OA-19).
//!
//! A ceremony has one purpose, fixed when it begins, and is bound to the browser that began it, to the
//! session where there is one, to the operator where they are known and to the setup token for the setup
//! purposes (OA-11, OA-12). The request that finishes it consumes it, once (OA-14), and a request that
//! begins one keeps the table within its bounds (OA-16). Nothing here reads a clock, draws a challenge or
//! sees a secret in the clear: a pending seed arrives sealed for the ceremony's row, and a pending password
//! as its hash (OA-18).

use std::fmt;

use ownrmm_proto::encoding::Id;
use sqlx::types::Uuid;

use super::PlatformTx;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::credentials::{PasswordHash, Sealed};
use crate::error::{Error, ErrorKind};

/// What a ceremony is for (OA-11). A response is accepted only by the route of its ceremony's purpose, and
/// the purpose is read from the server's record, never from the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CeremonyPurpose {
    /// Signing in with a passkey: begun by anyone.
    SignIn,
    /// Proving a second factor with one of the operator's passkeys.
    StepUp,
    /// Registering a passkey for an operator who is signed in.
    PasskeyRegister,
    /// Confirming the candidate a `passkey_register` gave.
    PasskeyConfirm,
    /// Registering a passkey with a setup token.
    SetupRegister,
    /// Confirming the candidate a `setup_register` gave.
    SetupConfirm,
    /// Proving the TOTP seed that goes with a new password, with a setup token.
    SetupPassword,
    /// Proving a new TOTP seed for an operator who is signed in.
    TotpReplace,
}

/// What kind of thing a purpose is bound to beside the browser (OA-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    Browser,
    Session,
    SetupToken,
}

/// What kind of thing a purpose carries (OA-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kept {
    Nothing,
    Candidate,
    Seed,
    PasswordAndSeed,
}

impl CeremonyPurpose {
    /// Every purpose, in OA-11's order.
    pub const ALL: [Self; 8] = [
        Self::SignIn,
        Self::StepUp,
        Self::PasskeyRegister,
        Self::PasskeyConfirm,
        Self::SetupRegister,
        Self::SetupConfirm,
        Self::SetupPassword,
        Self::TotpReplace,
    ];

    /// The purpose's name, as the table and the spec write it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::StepUp => "step_up",
            Self::PasskeyRegister => "passkey_register",
            Self::PasskeyConfirm => "passkey_confirm",
            Self::SetupRegister => "setup_register",
            Self::SetupConfirm => "setup_confirm",
            Self::SetupPassword => "setup_password",
            Self::TotpReplace => "totp_replace",
        }
    }

    /// Whether a ceremony of this purpose has a challenge: every purpose that uses WebAuthn has one, and
    /// the two that prove a TOTP seed have none.
    #[must_use]
    pub fn has_challenge(self) -> bool {
        !matches!(self, Self::SetupPassword | Self::TotpReplace)
    }

    fn bound(self) -> Bound {
        match self {
            Self::SignIn => Bound::Browser,
            Self::StepUp | Self::PasskeyRegister | Self::PasskeyConfirm | Self::TotpReplace => Bound::Session,
            Self::SetupRegister | Self::SetupConfirm | Self::SetupPassword => Bound::SetupToken,
        }
    }

    fn keeps(self) -> Kept {
        match self {
            Self::SignIn | Self::StepUp | Self::PasskeyRegister | Self::SetupRegister => Kept::Nothing,
            Self::PasskeyConfirm | Self::SetupConfirm => Kept::Candidate,
            Self::TotpReplace => Kept::Seed,
            Self::SetupPassword => Kept::PasswordAndSeed,
        }
    }

    /// The place of a ceremony of this purpose in MT-95's list. A `sign_in` ceremony is the one exception:
    /// it is locked before its operator.
    fn place(self) -> Place {
        if self == Self::SignIn { Place::SignInCeremony } else { Place::Ceremony }
    }
}

/// What a ceremony is bound to beside the browser and the purpose (OA-12). The request that finishes it
/// must carry the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeremonyBinding {
    /// Nothing more: a `sign_in` ceremony, whose operator is not known until its response is read.
    Browser,
    /// The session that began it, and that session's operator.
    Session {
        /// The session.
        session: Id,
        /// Its operator.
        operator: Id,
    },
    /// The setup token it was begun with, and that token's operator.
    SetupToken {
        /// The token's identifier, never the token.
        setup_token: Id,
        /// Its operator.
        operator: Id,
    },
}

impl CeremonyBinding {
    fn bound(&self) -> Bound {
        match self {
            Self::Browser => Bound::Browser,
            Self::Session { .. } => Bound::Session,
            Self::SetupToken { .. } => Bound::SetupToken,
        }
    }

    /// The operator the ceremony is bound to: every binding's but a `sign_in` ceremony's.
    #[must_use]
    pub fn operator(&self) -> Option<&Id> {
        match self {
            Self::Browser => None,
            Self::Session { operator, .. } | Self::SetupToken { operator, .. } => Some(operator),
        }
    }

    /// The three columns: the session, the operator and the setup token.
    fn columns(&self) -> Result<BoundColumns, Error> {
        Ok(match self {
            Self::Browser => (None, None, None),
            Self::Session { session, operator } => {
                (Some(convert::uuid(session)?), Some(convert::uuid(operator)?), None)
            }
            Self::SetupToken { setup_token, operator } => {
                (None, Some(convert::uuid(operator)?), Some(convert::uuid(setup_token)?))
            }
        })
    }
}

/// `session_id`, `operator_id` and `setup_token_id`, as a row holds them.
type BoundColumns = (Option<Uuid>, Option<Uuid>, Option<Uuid>);

/// A credential that a registration response gave and no assertion has confirmed yet (OA-18, OA-68). It is
/// public material, is in no operator's list of passkeys and signs nobody in.
#[derive(Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The credential id: 1 to 1,023 bytes.
    pub credential_id: Vec<u8>,
    /// The credential public key, as the COSE bytes that arrived: at most 1,024 bytes.
    pub public_key: Vec<u8>,
    /// The signature counter of the registration.
    pub sign_count: u32,
    /// Whether the credential is backup eligible.
    pub backup_eligible: bool,
    /// Whether it was backed up when it was registered.
    pub backup_state: bool,
    /// The label the operator gave it: 1 to 64 bytes.
    pub label: String,
}

impl fmt::Debug for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Public, and long: sizes are enough for a log.
        f.debug_struct("Candidate")
            .field("credential_id_len", &self.credential_id.len())
            .field("public_key_len", &self.public_key.len())
            .field("sign_count", &self.sign_count)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("label_len", &self.label.len())
            .finish()
    }
}

/// What a ceremony carries from its first request to its second (OA-18). No ceremony holds a secret in the
/// clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeremonyCarries {
    /// Nothing: the challenge is all there is.
    Nothing,
    /// The candidate of `passkey_confirm` and `setup_confirm`.
    Candidate(Candidate),
    /// The pending seed of `totp_replace`, sealed as [`crate::credentials::SealedPlace::CeremonyPendingSeed`]
    /// for the ceremony's row.
    PendingSeed(Sealed),
    /// The new password's hash and the pending seed of `setup_password`.
    PendingPassword {
        /// The Argon2id hash of the new password.
        password: PasswordHash,
        /// The pending seed, sealed for the ceremony's row.
        seed: Sealed,
    },
}

impl CeremonyCarries {
    fn kept(&self) -> Kept {
        match self {
            Self::Nothing => Kept::Nothing,
            Self::Candidate(_) => Kept::Candidate,
            Self::PendingSeed(_) => Kept::Seed,
            Self::PendingPassword { .. } => Kept::PasswordAndSeed,
        }
    }

    fn candidate(&self) -> Option<&Candidate> {
        if let Self::Candidate(candidate) = self { Some(candidate) } else { None }
    }

    fn seed(&self) -> Option<&Sealed> {
        match self {
            Self::PendingSeed(seed) | Self::PendingPassword { seed, .. } => Some(seed),
            Self::Nothing | Self::Candidate(_) => None,
        }
    }

    fn password(&self) -> Option<&PasswordHash> {
        if let Self::PendingPassword { password, .. } = self { Some(password) } else { None }
    }
}

/// A ceremony to begin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCeremony {
    /// An identifier the caller made.
    pub id: Id,
    /// What it is for.
    pub purpose: CeremonyPurpose,
    /// The SHA-256 of the browser's ceremony cookie (OA-17). The cookie's value is never stored.
    pub browser_sha256: [u8; 32],
    /// What else it is bound to: what the purpose asks for, exactly.
    pub binding: CeremonyBinding,
    /// 32 bytes the caller drew for this ceremony, or `None` for the purposes that have no challenge
    /// (OA-15). It is stored as it is: it is not a secret.
    pub challenge: Option<[u8; 32]>,
    /// What it carries: what the purpose asks for, exactly.
    pub carries: CeremonyCarries,
    /// When it begins.
    pub begun_ms: u64,
    /// When it expires: after `begun_ms`.
    pub expires_ms: u64,
}

/// The bounds of OA-16. The server holds the numbers (`Bounds`); these are the spec's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CeremonyBounds {
    /// How many open ceremonies of one purpose a session, a setup token or a browser may have.
    pub open: u32,
    /// How many ceremonies that have no session the server holds at once.
    pub without_session: u32,
    /// How many ceremonies that are no longer open one beginning deletes.
    pub cleanup: u32,
}

impl CeremonyBounds {
    /// OA-16's numbers: 4, 4,096 and 64.
    pub const OA_16: Self = Self { open: 4, without_session: 4096, cleanup: 64 };
}

/// What beginning a ceremony removed to keep the table within OA-16.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BegunCeremony {
    /// Ceremonies that were no longer open: consumed or expired.
    pub cleaned: u64,
    /// The oldest open ceremonies of the same purpose and the same session, setup token or browser.
    pub replaced: u64,
    /// The oldest ceremonies that have no session, removed for the bound on how many the server holds.
    pub evicted: u64,
}

/// A ceremony that a finishing request consumed, as its row read when it was marked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedCeremony {
    /// The ceremony.
    pub id: Id,
    /// The purpose it was consumed as: the statement found the row by it (OA-11).
    pub purpose: CeremonyPurpose,
    /// What it was consumed as bound to: the statement found the row by this too (OA-12). The verifier of a
    /// WebAuthn response compares both with what it is asked to verify.
    pub binding: CeremonyBinding,
    /// Its challenge, for the purposes that have one: what the response's client data must repeat.
    pub challenge: Option<[u8; 32]>,
    /// When it began.
    pub begun_ms: u64,
    /// When it expires. The caller judges this again against the clock it reads after its last lock
    /// (OA-13; MT-95, "Before the commit").
    pub expires_ms: u64,
    /// What it carried.
    pub carries: CeremonyCarries,
}

fn invalid(context: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, context)
}

fn key_version(seed: &Sealed) -> Result<i32, Error> {
    i32::try_from(seed.key_version).map_err(|_| invalid("a sealing key's version is out of range"))
}

/// Deletes the oldest open ceremonies of one purpose and one session, setup token or browser, so that at
/// most `keep` of them stay. `$scope` is the condition on the first parameter.
macro_rules! replace_oldest {
    ($tx:expr, $scope:literal, $key:expr, $purpose:expr, $now_ms:expr, $keep:expr) => {
        sqlx::query!(
            "WITH doomed AS MATERIALIZED (
                 SELECT id FROM app.ceremonies
                 WHERE "
                + $scope
                + " AND purpose = $2 AND consumed_at IS NULL
                       AND expires_at > 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                 ORDER BY begun_at, id
                 LIMIT greatest(
                     (SELECT count(*) FROM app.ceremonies
                      WHERE "
                + $scope
                + " AND purpose = $2 AND consumed_at IS NULL
                            AND expires_at > 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                     - $4::bigint,
                     0)
                 FOR UPDATE SKIP LOCKED
             )
             DELETE FROM app.ceremonies AS c USING doomed WHERE c.id = doomed.id",
            $key,
            $purpose,
            $now_ms,
            $keep,
        )
        .execute(&mut *$tx)
        .await?
        .rows_affected()
    };
}

impl PlatformTx {
    /// Requires what a ceremony of an operator is begun and consumed under: the operator's row, held
    /// exclusively, and for a setup purpose the operator's setup token, which the caller has locked to
    /// judge it (OA-27, OA-77). A `sign_in` ceremony has no operator and needs neither.
    fn require_bound(&self, binding: &CeremonyBinding) -> Result<(), Error> {
        let Some(operator) = binding.operator() else { return Ok(()) };
        let operator = convert::uuid(operator)?;
        self.held.require_exclusive(Place::Operator, operator)?;
        if matches!(binding, CeremonyBinding::SetupToken { .. }) {
            self.held.require_exclusive(Place::SetupToken, operator)?;
        }
        Ok(())
    }

    /// Begins a ceremony, and first keeps the table within OA-16, at `new.begun_ms`:
    ///
    /// 1. deletes up to `bounds.cleanup` ceremonies that are no longer open, consumed ones included;
    /// 2. deletes the oldest open ceremonies of the same purpose and the same session, setup token or
    ///    browser, so that with the new one there are at most `bounds.open`;
    /// 3. for a ceremony that has no session, deletes the oldest of those, so that with the new one there
    ///    are at most `bounds.without_session`.
    ///
    /// Each takes its rows with `SKIP LOCKED` and waits for none (MT-95, "Rows of one kind"): a ceremony
    /// that another request is consuming at that moment is left for the next beginning. The counts are
    /// therefore exact for beginnings that run one after another, as those of one session and of one setup
    /// token do, under their operator's row; beginnings of `sign_in` ceremonies that run at the same instant
    /// do not see each other's new rows, and the next one removes what they left over (OA-16).
    ///
    /// The caller holds the operator's row exclusively when the ceremony has an operator, and has locked the
    /// setup token when it has one.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when the binding, the challenge or what the ceremony carries is not what its
    /// purpose asks for; [`ErrorKind::LockOrder`] when the operator's row or the setup token is not held;
    /// [`ErrorKind::ForeignKey`] when the session or the setup token is not that operator's;
    /// [`ErrorKind::Check`] for a row the table refuses; or another database error.
    pub async fn begin_ceremony(&mut self, new: &NewCeremony, bounds: CeremonyBounds) -> Result<BegunCeremony, Error> {
        let purpose = new.purpose;
        if new.binding.bound() != purpose.bound() {
            return Err(invalid("a ceremony's binding is not its purpose's"));
        }
        if new.challenge.is_some() != purpose.has_challenge() {
            return Err(invalid("a ceremony's challenge is not its purpose's"));
        }
        if new.carries.kept() != purpose.keeps() {
            return Err(invalid("what a ceremony carries is not its purpose's"));
        }
        self.require_bound(&new.binding)?;
        let (session, operator, setup_token) = new.binding.columns()?;
        let (begun_ms, expires_ms) = (convert::ms(new.begun_ms)?, convert::ms(new.expires_ms)?);
        let seed_key_version = new.carries.seed().map(key_version).transpose()?;

        let cleaned = sqlx::query!(
            "WITH doomed AS MATERIALIZED (
                 SELECT id FROM app.ceremonies
                 WHERE consumed_at IS NOT NULL
                    OR expires_at <= 'epoch'::timestamptz + $1::bigint * interval '1 millisecond'
                 ORDER BY expires_at, id
                 LIMIT $2
                 FOR UPDATE SKIP LOCKED
             )
             DELETE FROM app.ceremonies AS c USING doomed WHERE c.id = doomed.id",
            begun_ms,
            i64::from(bounds.cleanup),
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        let keep = i64::from(bounds.open.saturating_sub(1));
        let replaced = match (session, setup_token) {
            (Some(session), _) => {
                replace_oldest!(self.tx, "session_id = $1", session, purpose.as_str(), begun_ms, keep)
            }
            (None, Some(setup_token)) => {
                replace_oldest!(self.tx, "setup_token_id = $1", setup_token, purpose.as_str(), begun_ms, keep)
            }
            (None, None) => {
                replace_oldest!(
                    self.tx,
                    "browser_sha256 = $1",
                    &new.browser_sha256[..],
                    purpose.as_str(),
                    begun_ms,
                    keep
                )
            }
        };

        let evicted = if session.is_none() {
            sqlx::query!(
                "WITH doomed AS MATERIALIZED (
                     SELECT id FROM app.ceremonies
                     WHERE session_id IS NULL
                     ORDER BY begun_at, id
                     LIMIT greatest((SELECT count(*) FROM app.ceremonies WHERE session_id IS NULL) - $1::bigint, 0)
                     FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM app.ceremonies AS c USING doomed WHERE c.id = doomed.id",
                i64::from(bounds.without_session.saturating_sub(1)),
            )
            .execute(&mut *self.tx)
            .await?
            .rows_affected()
        } else {
            0
        };

        let candidate = new.carries.candidate();
        sqlx::query!(
            "INSERT INTO app.ceremonies
                 (id, purpose, challenge, browser_sha256, session_id, operator_id, setup_token_id, begun_at,
                  expires_at, candidate_credential_id, candidate_public_key, candidate_sign_count,
                  candidate_backup_eligible, candidate_backup_state, candidate_label, pending_seed_sealed,
                  pending_seed_key_version, pending_password_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7,
                     'epoch'::timestamptz + $8::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                     $10, $11, $12, $13, $14, $15, $16, $17, $18)",
            convert::uuid(&new.id)?,
            purpose.as_str(),
            new.challenge.as_ref().map(|challenge| &challenge[..]),
            &new.browser_sha256[..],
            session,
            operator,
            setup_token,
            begun_ms,
            expires_ms,
            candidate.map(|candidate| &candidate.credential_id[..]),
            candidate.map(|candidate| &candidate.public_key[..]),
            candidate.map(|candidate| i64::from(candidate.sign_count)),
            candidate.map(|candidate| candidate.backup_eligible),
            candidate.map(|candidate| candidate.backup_state),
            candidate.map(|candidate| candidate.label.as_str()),
            new.carries.seed().map(|seed| &seed.bytes[..]),
            seed_key_version,
            new.carries.password().map(PasswordHash::as_str),
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(BegunCeremony { cleaned, replaced, evicted })
    }

    /// Consumes a ceremony (OA-14): one statement that finds the row by its identifier, its purpose, its
    /// binding and its lifetime at `now_ms`, locks it and marks it. `None`, with nothing changed, when no
    /// such row is open: another purpose's, another browser's, session's, operator's or token's, one that
    /// was consumed or deleted, one at or past its expiry, and one dated after `now_ms`. Which of them it
    /// was is not said: a mismatch is one refusal (OA-12).
    ///
    /// Of two transactions that ask for one ceremony, the second waits for the first. If the first commits,
    /// the second gets `None`; if the first is abandoned, the ceremony is as it was and the second consumes
    /// it. The caller judges `expires_ms` again against the clock it reads after its last lock.
    ///
    /// A `sign_in` ceremony is taken before any other row, its operator's included (MT-95, "One
    /// exception"). Every other ceremony is taken under its operator's row, held exclusively, and after the
    /// setup token for a setup purpose.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when the binding is not the purpose's, or for a stored row that breaks its own
    /// rules; [`ErrorKind::LockOrder`] when the lock would be out of order or the operator's row or the
    /// setup token is not held; or another database error.
    pub async fn consume_ceremony(
        &mut self,
        id: &Id,
        purpose: CeremonyPurpose,
        browser_sha256: &[u8; 32],
        binding: &CeremonyBinding,
        now_ms: u64,
    ) -> Result<Option<ConsumedCeremony>, Error> {
        if binding.bound() != purpose.bound() {
            return Err(invalid("a ceremony's binding is not its purpose's"));
        }
        self.require_bound(binding)?;
        let ceremony = convert::uuid(id)?;
        let (session, operator, setup_token) = binding.columns()?;
        self.held.take(purpose.place(), ceremony, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"UPDATE app.ceremonies
               SET consumed_at = 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
               WHERE id = $1 AND purpose = $2 AND browser_sha256 = $3
                 AND session_id IS NOT DISTINCT FROM $4::uuid
                 AND operator_id IS NOT DISTINCT FROM $5::uuid
                 AND setup_token_id IS NOT DISTINCT FROM $6::uuid
                 AND consumed_at IS NULL
                 AND begun_at <= 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
                 AND expires_at > 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
               RETURNING challenge,
                         (extract(epoch FROM begun_at) * 1000)::bigint AS "begun_ms!",
                         (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                         candidate_credential_id, candidate_public_key, candidate_sign_count,
                         candidate_backup_eligible, candidate_backup_state, candidate_label,
                         pending_seed_sealed, pending_seed_key_version, pending_password_hash"#,
            ceremony,
            purpose.as_str(),
            &browser_sha256[..],
            session,
            operator,
            setup_token,
            convert::ms(now_ms)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(None) };

        let broken = || invalid("a stored ceremony breaks its own rules");
        let seed = match (row.pending_seed_sealed, row.pending_seed_key_version) {
            (Some(bytes), Some(version)) => {
                Some(Sealed { key_version: u32::try_from(version).map_err(|_| broken())?, bytes })
            }
            (None, None) => None,
            _ => return Err(broken()),
        };
        let password = row.pending_password_hash.map(PasswordHash::from_stored).transpose().map_err(|_| broken())?;
        let candidate = match row.candidate_credential_id {
            Some(credential_id) => Some(Candidate {
                credential_id,
                public_key: row.candidate_public_key.ok_or_else(broken)?,
                sign_count: row.candidate_sign_count.and_then(|count| u32::try_from(count).ok()).ok_or_else(broken)?,
                backup_eligible: row.candidate_backup_eligible.ok_or_else(broken)?,
                backup_state: row.candidate_backup_state.ok_or_else(broken)?,
                label: row.candidate_label.ok_or_else(broken)?,
            }),
            None => None,
        };
        let carries = match (purpose.keeps(), candidate, seed, password) {
            (Kept::Nothing, None, None, None) => CeremonyCarries::Nothing,
            (Kept::Candidate, Some(candidate), None, None) => CeremonyCarries::Candidate(candidate),
            (Kept::Seed, None, Some(seed), None) => CeremonyCarries::PendingSeed(seed),
            (Kept::PasswordAndSeed, None, Some(seed), Some(password)) => {
                CeremonyCarries::PendingPassword { password, seed }
            }
            _ => return Err(broken()),
        };
        let challenge = row.challenge.as_deref().map(convert::bytes32).transpose()?;
        if challenge.is_some() != purpose.has_challenge() {
            return Err(broken());
        }
        Ok(Some(ConsumedCeremony {
            id: id.clone(),
            purpose,
            binding: binding.clone(),
            challenge,
            begun_ms: convert::unsigned(row.begun_ms)?,
            expires_ms: convert::unsigned(row.expires_ms)?,
            carries,
        }))
    }
}
