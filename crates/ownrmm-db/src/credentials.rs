//! How an operator's secrets are made, kept and checked: the password hash, the sealed values, the TOTP
//! seed and its codes, and the verifier of a WebAuthn response.
//!
//! The server and the operator tool both keep credentials, and they must keep them the same way, so the rules
//! live here, beside the columns they fill, and nowhere else. Nothing here reads a clock or a random source:
//! a salt, a nonce and a seed are bytes the caller draws from the operating system and passes in, and a time
//! is a number the caller passes in, so every test is exact. `docs/security.md` states each number.
//!
//! - **A password** is only ever compared, so only its Argon2id hash is kept, in PHC form (RFC 9106).
//! - **A value that must be read back** (a TOTP seed) is kept *sealed*: XChaCha20-Poly1305 under a key that
//!   is never in the database, bound to the column and the row it was sealed for.
//! - **A signing key's file** on an operator's own PC is sealed the same way, under a key that Argon2id makes from a
//!   passphrase ([`KeyFile`], SI-43).
//! - **A TOTP code** is RFC 6238 with HMAC-SHA-1, six digits and a 30-second step, which is what
//!   authenticator apps implement.
//! - **A passkey's response** is verified by [`verify_assertion`] and [`verify_registration`], and by nothing
//!   else: the only code in the workspace that calls an ECDSA or RSA library (OA-8).
//!
//! No error and no `Debug` output of this module shows a password, a key, a seed or a code.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::RangeInclusive;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

mod key_file;
mod passkey;

pub use key_file::{KEY_FILE_PARAMS, KeyFile, KeyFileKind};
#[cfg(any(test, feature = "test-support"))]
pub use passkey::SoftwareKey;
pub use passkey::{
    Asserting, AssertionCheck, Decoy, PasskeyOperator, PasskeyRoom, RegistrationCheck, RelyingParty, VerifiedAssertion,
    VerifiedRegistration, verify_assertion, verify_registration,
};

/// Something about a credential that cannot be used. It says which kind and never shows the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    /// A password outside [`PASSWORD_BYTES`], or parameters Argon2 refuses.
    Password,
    /// A stored password hash that is not an Argon2id hash this module would have written.
    StoredHash,
    /// The sealing keys' text is not `version:hex` entries, or holds a version twice or none at all.
    Keys,
    /// A sealed value that does not open: the wrong key, the wrong row, or bytes that were changed.
    Sealed,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password => "the password cannot be used",
            Self::StoredHash => "a stored password hash cannot be read",
            Self::Keys => "the sealing keys cannot be read",
            Self::Sealed => "a sealed value does not open",
        })
    }
}

impl std::error::Error for CredentialError {}

// ------------------------------------------------------------------------------------------------ passwords

/// The fewest and the most bytes a password may have. The lower bound is the policy; the upper one bounds
/// the work of hashing whatever a request sends.
pub const PASSWORD_BYTES: RangeInclusive<usize> = 12..=128;

/// Argon2's cost: memory in KiB, passes and lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    /// Memory, in blocks of 1 KiB.
    pub memory_kib: u32,
    /// Passes over the memory.
    pub passes: u32,
    /// Lanes. They are computed one after another: the count shapes the hash, not the threads used.
    pub lanes: u32,
}

/// The parameters a new hash is made with: RFC 9106's second recommended option, for where memory is
/// constrained. Argon2id, 64 MiB, 3 passes, 4 lanes, a 16-byte salt and a 32-byte tag (section 4).
pub const PASSWORD_PARAMS: PasswordParams = PasswordParams { memory_kib: 65_536, passes: 3, lanes: 4 };

/// The most a stored hash may ask of the server when it is checked: a row that was tampered with must not be
/// able to make a sign-in allocate without bound.
const MAX_STORED_PARAMS: PasswordParams = PasswordParams { memory_kib: 1_048_576, passes: 16, lanes: 16 };

const SALT_BYTES: usize = 16;
const TAG_BYTES: usize = 32;

/// An Argon2id hash of a password in PHC form: `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`.
///
/// It is made only by [`PasswordHash::create`] or read back from the database, so no other text can be
/// stored where a hash belongs.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash(String);

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordHash(..)")
    }
}

/// Base64 as PHC strings write it: the standard alphabet with no padding. `ownrmm-proto` writes the URL
/// alphabet, which differs in two characters.
fn phc_b64(bytes: &[u8]) -> String {
    b64_encode(bytes).replace('-', "+").replace('_', "/")
}

fn phc_b64_decode(text: &str, max_bytes: usize) -> Option<Vec<u8>> {
    if text.contains(['-', '_']) {
        return None;
    }
    b64_decode(&text.replace('+', "-").replace('/', "_"), max_bytes).ok()
}

fn argon2id(params: PasswordParams, password: &[u8], salt: &[u8]) -> Option<[u8; TAG_BYTES]> {
    let params = Params::new(params.memory_kib, params.passes, params.lanes, Some(TAG_BYTES)).ok()?;
    let mut tag = [0_u8; TAG_BYTES];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password, salt, &mut tag).ok()?;
    Some(tag)
}

/// One `name=number` pair of a PHC string, written the one way this module writes it.
fn phc_number(text: &str, name: &str) -> Option<u32> {
    let digits = text.strip_prefix(name)?.strip_prefix('=')?;
    let canonical = !digits.is_empty() && digits.len() <= 10 && !digits.starts_with('0');
    if canonical && digits.bytes().all(|byte| byte.is_ascii_digit()) { digits.parse().ok() } else { None }
}

impl PasswordHash {
    /// Hashes a password with `params` and a salt of 16 random bytes that the caller drew.
    ///
    /// This takes tens to hundreds of milliseconds and tens of megabytes by design. The server runs it off
    /// the async runtime and bounds how many run at once.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Password`] for a password outside [`PASSWORD_BYTES`] or parameters Argon2 refuses.
    pub fn create(password: &[u8], salt: [u8; SALT_BYTES], params: PasswordParams) -> Result<Self, CredentialError> {
        if !PASSWORD_BYTES.contains(&password.len()) {
            return Err(CredentialError::Password);
        }
        let tag = argon2id(params, password, &salt).ok_or(CredentialError::Password)?;
        Ok(Self(format!(
            "$argon2id$v=19$m={},t={},p={}${}${}",
            params.memory_kib,
            params.passes,
            params.lanes,
            phc_b64(&salt),
            phc_b64(&tag)
        )))
    }

    /// Reads a hash back from its column.
    pub(crate) fn from_stored(text: String) -> Result<Self, CredentialError> {
        let hash = Self(text);
        hash.parts().map(|_| hash).ok_or(CredentialError::StoredHash)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// The parameters, the salt and the tag, when the text is exactly what [`PasswordHash::create`] writes
    /// and asks no more than [`MAX_STORED_PARAMS`].
    fn parts(&self) -> Option<(PasswordParams, Vec<u8>, Vec<u8>)> {
        let mut fields = self.0.split('$');
        let (Some(""), Some("argon2id"), Some("v=19"), Some(costs), Some(salt), Some(tag), None) =
            (fields.next(), fields.next(), fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        let mut costs = costs.split(',');
        let (Some(memory), Some(passes), Some(lanes), None) = (costs.next(), costs.next(), costs.next(), costs.next())
        else {
            return None;
        };
        let params = PasswordParams {
            memory_kib: phc_number(memory, "m")?,
            passes: phc_number(passes, "t")?,
            lanes: phc_number(lanes, "p")?,
        };
        let within = params.memory_kib <= MAX_STORED_PARAMS.memory_kib
            && params.passes <= MAX_STORED_PARAMS.passes
            && params.lanes <= MAX_STORED_PARAMS.lanes;
        let salt = phc_b64_decode(salt, SALT_BYTES)?;
        let tag = phc_b64_decode(tag, TAG_BYTES)?;
        (within && salt.len() == SALT_BYTES && tag.len() == TAG_BYTES).then_some((params, salt, tag))
    }

    /// The parameters this hash was made with: what says whether it should be made again with
    /// [`PASSWORD_PARAMS`] at the next sign-in.
    #[must_use]
    pub fn params(&self) -> Option<PasswordParams> {
        self.parts().map(|(params, _, _)| params)
    }

    /// Whether `password` is the password this hash was made from. The tags are compared in constant time.
    /// A password outside [`PASSWORD_BYTES`] is still hashed, cut to the upper bound, so that a wrong
    /// password takes the same work whatever its length.
    #[must_use]
    pub fn verify(&self, password: &[u8]) -> bool {
        let Some((params, salt, tag)) = self.parts() else {
            return false;
        };
        let in_range = PASSWORD_BYTES.contains(&password.len());
        let hashed = password.get(..(*PASSWORD_BYTES.end()).min(password.len())).unwrap_or(password);
        let Some(computed) = argon2id(params, hashed, &salt) else {
            return false;
        };
        bool::from(computed.ct_eq(tag.as_slice())) && in_range
    }
}

// --------------------------------------------------------------------------------------------------- sealing

/// The column a value is sealed for. A sealed value opens only as the column and the row it was sealed for,
/// so one row's value cannot be moved to another row or another column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedPlace {
    /// `operator_totp.seed_sealed`, for the operator's row.
    OperatorTotpSeed,
    /// `ceremonies.pending_seed_sealed`, for the ceremony's row: a seed that is not yet anybody's (OA-18).
    /// It is never copied to where it will live: the request that completes the ceremony opens it and
    /// seals it again as [`SealedPlace::OperatorTotpSeed`] for the operator's row.
    CeremonyPendingSeed,
    /// `jobs.secret_env_sealed`, for the job's row (`P1.4`).
    JobSecretEnv,
    /// `alert_routes.secret_sealed`, for the route's row (`P2.6`).
    AlertRouteSecret,
    /// `jobs.statement_salt_sealed`, for the job's row (`P4.6s`, SI-18).
    JobStatementSalt,
}

impl SealedPlace {
    /// Complete, authoritative list of every sealed column in schema `app` (`MT-310`).
    ///
    /// `crates/ownrmm-db/src/tests/catalog.rs` checks this slice bi-directionally against `pg_catalog.pg_attribute`.
    pub const ALL: &'static [Self] = &[
        Self::OperatorTotpSeed,
        Self::CeremonyPendingSeed,
        Self::JobSecretEnv,
        Self::JobStatementSalt,
        Self::AlertRouteSecret,
    ];

    /// The canonical `table.column` name bound into associated data and shown in diagnostics.
    #[must_use]
    pub const fn column_name(self) -> &'static str {
        self.name()
    }

    /// Parses an exact canonical `table.column` name from [`SealedPlace::ALL`] (`MT-321`).
    #[must_use]
    pub fn parse_column_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|place| place.column_name() == name)
    }

    /// Unqualified PostgreSQL table name inside schema `app`.
    #[must_use]
    pub const fn table_name(self) -> &'static str {
        match self {
            Self::OperatorTotpSeed => "operator_totp",
            Self::CeremonyPendingSeed => "ceremonies",
            Self::JobSecretEnv | Self::JobStatementSalt => "jobs",
            Self::AlertRouteSecret => "alert_routes",
        }
    }

    /// PostgreSQL `bytea` column name holding the sealed ciphertext.
    #[must_use]
    pub const fn sealed_column_name(self) -> &'static str {
        match self {
            Self::OperatorTotpSeed => "seed_sealed",
            Self::CeremonyPendingSeed => "pending_seed_sealed",
            Self::JobSecretEnv => "secret_env_sealed",
            Self::JobStatementSalt => "statement_salt_sealed",
            Self::AlertRouteSecret => "secret_sealed",
        }
    }

    /// PostgreSQL `integer` column name storing the sealing key version beside this column.
    #[must_use]
    pub const fn version_column_name(self) -> &'static str {
        match self {
            Self::OperatorTotpSeed => "seed_key_version",
            Self::CeremonyPendingSeed => "pending_seed_key_version",
            Self::JobSecretEnv | Self::JobStatementSalt => "secret_key_version",
            Self::AlertRouteSecret => "secret_key_version",
        }
    }

    /// PostgreSQL `uuid` primary-key column bound as the row identifier in associated data.
    #[must_use]
    pub const fn row_id_column_name(self) -> &'static str {
        match self {
            Self::OperatorTotpSeed => "operator_id",
            Self::CeremonyPendingSeed | Self::JobSecretEnv | Self::JobStatementSalt | Self::AlertRouteSecret => "id",
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::OperatorTotpSeed => "operator_totp.seed_sealed",
            Self::CeremonyPendingSeed => "ceremonies.pending_seed_sealed",
            Self::JobSecretEnv => "jobs.secret_env_sealed",
            Self::AlertRouteSecret => "alert_routes.secret_sealed",
            Self::JobStatementSalt => "jobs.statement_salt_sealed",
        }
    }
}

/// A sealed value as its column holds it: a 24-byte nonce, the ciphertext and a 16-byte tag, with the
/// version of the key that sealed it beside it.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Which key sealed it.
    pub key_version: u32,
    /// The nonce, the ciphertext and the tag.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed").field("key_version", &self.key_version).field("len", &self.bytes.len()).finish()
    }
}

const NONCE_BYTES: usize = 24;
const KEY_BYTES: usize = 32;
/// The most key versions an instance holds at once: the current one and those still needed to open old rows.
const MAX_KEYS: usize = 8;

/// The keys that seal and open the *sealed* columns (`docs/schema.md`, section 2). They are never in the
/// database: the server and the operator tool read them from their environment.
///
/// Each key has a version, from 1. The highest version seals; every version opens what it sealed, so a key
/// is replaced by adding a higher version and keeping the old one until no row names it. Raw key material is
/// wrapped in [`Zeroizing`] so copies are scrubbed on drop (`TM-34`, `MT-310`).
#[derive(Clone, PartialEq, Eq)]
pub struct SealingKeys {
    keys: BTreeMap<u32, Zeroizing<[u8; KEY_BYTES]>>,
}

impl fmt::Debug for SealingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKeys").field("versions", &self.keys.keys().collect::<Vec<_>>()).finish()
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn key_from_hex(text: &str) -> Option<[u8; KEY_BYTES]> {
    let text = text.as_bytes();
    if text.len() != KEY_BYTES * 2 {
        return None;
    }
    let mut key = [0_u8; KEY_BYTES];
    for (to, pair) in key.iter_mut().zip(text.chunks(2)) {
        *to = (hex_nibble(*pair.first()?)? << 4) | hex_nibble(*pair.get(1)?)?;
    }
    Some(key)
}

impl SealingKeys {
    /// Parses one canonical sealing-key version (`1..=999_999_999`, no leading zero), matching [`Self::parse`]
    /// and `ownrmm-cli sealing check-retire` (`MT-312`).
    #[must_use]
    pub fn parse_version(text: &str) -> Option<u32> {
        let canonical = !text.is_empty() && text.len() <= 9 && !text.starts_with('0');
        if canonical && text.bytes().all(|byte| byte.is_ascii_digit()) { text.parse().ok() } else { None }
    }

    /// Reads the keys from their setting: one or more `version:key` entries separated by commas, where
    /// `version` is a number from 1 and `key` is 32 bytes as 64 lower-case hexadecimal characters.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Keys`] for anything else: no entry, more than eight, a version twice, a version of
    /// zero, a key that is not 64 hexadecimal characters, or a key of all zero bytes.
    pub fn parse(text: &str) -> Result<Self, CredentialError> {
        let mut keys = BTreeMap::new();
        for entry in text.split(',') {
            let (version, key) = entry.split_once(':').ok_or(CredentialError::Keys)?;
            let version = Self::parse_version(version).ok_or(CredentialError::Keys)?;
            let key = key_from_hex(key).filter(|key| key != &[0; KEY_BYTES]).ok_or(CredentialError::Keys)?;
            if keys.insert(version, Zeroizing::new(key)).is_some() || keys.len() > MAX_KEYS {
                return Err(CredentialError::Keys);
            }
        }
        Ok(Self { keys })
    }

    /// All configured key versions in ascending order.
    #[must_use]
    pub fn versions(&self) -> Vec<u32> {
        self.keys.keys().copied().collect()
    }

    /// Returns a copy of this key set with `version` removed, or `None` if removing `version` would leave
    /// zero keys (`MT-312`).
    #[must_use]
    pub fn without_version(&self, version: u32) -> Option<Self> {
        let mut remaining = self.keys.clone();
        remaining.remove(&version);
        if remaining.is_empty() { None } else { Some(Self { keys: remaining }) }
    }

    /// The version that seals: the highest.
    #[must_use]
    pub fn current_version(&self) -> u32 {
        self.keys.keys().next_back().copied().unwrap_or(0)
    }

    /// Whether this key set contains `version`.
    #[must_use]
    pub fn has_version(&self, version: u32) -> bool {
        self.keys.contains_key(&version)
    }

    /// What a sealed value is bound to besides its key: the format, the column, the row and the key's version.
    fn bound_to(place: SealedPlace, row: &Id, key_version: u32) -> Vec<u8> {
        let mut bound = Vec::with_capacity(96);
        bound.extend_from_slice(b"ownrmm.v1.seal\0");
        bound.extend_from_slice(place.name().as_bytes());
        bound.push(0);
        bound.extend_from_slice(row.as_str().as_bytes());
        bound.push(0);
        bound.extend_from_slice(&key_version.to_be_bytes());
        bound
    }

    /// Seals `plaintext` for one row of one column, under the current key, with a nonce of 24 random bytes
    /// that the caller drew. A nonce is never used twice; at 24 random bytes that needs no counter.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Sealed`] when the cipher refuses, which it does only for a value too long to seal.
    pub fn seal(
        &self,
        place: SealedPlace,
        row: &Id,
        nonce: [u8; NONCE_BYTES],
        plaintext: &[u8],
    ) -> Result<Sealed, CredentialError> {
        let key_version = self.current_version();
        let key = self.keys.get(&key_version).ok_or(CredentialError::Sealed)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| CredentialError::Sealed)?;
        let bound = Self::bound_to(place, row, key_version);
        let sealed = cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: &bound })
            .map_err(|_| CredentialError::Sealed)?;
        let mut bytes = Vec::with_capacity(NONCE_BYTES + sealed.len());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&sealed);
        Ok(Sealed { key_version, bytes })
    }

    /// Opens a value that was sealed for this row of this column.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Sealed`] when the key's version is not held, or the value was sealed for another
    /// row or column, or a byte of it has changed.
    pub fn open(&self, place: SealedPlace, row: &Id, sealed: &Sealed) -> Result<Vec<u8>, CredentialError> {
        let key = self.keys.get(&sealed.key_version).ok_or(CredentialError::Sealed)?;
        let (nonce, body) = sealed.bytes.split_at_checked(NONCE_BYTES).ok_or(CredentialError::Sealed)?;
        let nonce = <[u8; NONCE_BYTES]>::try_from(nonce).map_err(|_| CredentialError::Sealed)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| CredentialError::Sealed)?;
        let bound = Self::bound_to(place, row, sealed.key_version);
        cipher.decrypt(&XNonce::from(nonce), Payload { msg: body, aad: &bound }).map_err(|_| CredentialError::Sealed)
    }
}

// ------------------------------------------------------------------------------------------------------ TOTP

/// The length of a TOTP seed: 160 bits, the size of HMAC-SHA-1's output (RFC 4226, section 4).
pub const TOTP_SEED_BYTES: usize = 20;
/// The length of a time step.
pub const TOTP_STEP_SECONDS: u64 = 30;
/// The digits of a code.
pub const TOTP_DIGITS: usize = 6;
/// How many steps before and after the server's own a code is accepted from, for a clock that is a little
/// off and a code typed as its step ends (RFC 6238, section 5.2).
pub const TOTP_SKEW_STEPS: u64 = 1;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A TOTP seed: the secret an authenticator app and the server share.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpSeed([u8; TOTP_SEED_BYTES]);

impl Zeroize for TotpSeed {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for TotpSeed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for TotpSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSeed(..)")
    }
}

/// Writes text as a URI's path segment or query value: everything but unreserved characters is escaped.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

impl TotpSeed {
    /// A seed from 20 random bytes that the caller drew.
    #[must_use]
    pub fn new(bytes: [u8; TOTP_SEED_BYTES]) -> Self {
        Self(bytes)
    }

    /// Reads a seed that was sealed.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Sealed`] unless it is exactly 20 bytes.
    pub fn from_opened(bytes: &[u8]) -> Result<Self, CredentialError> {
        <[u8; TOTP_SEED_BYTES]>::try_from(bytes).map(Self).map_err(|_| CredentialError::Sealed)
    }

    /// The seed's bytes, for sealing.
    #[must_use]
    pub fn bytes(&self) -> &[u8; TOTP_SEED_BYTES] {
        &self.0
    }

    /// The seed as an authenticator app takes it when typed: 32 characters of base32, with no padding.
    #[must_use]
    pub fn base32(&self) -> String {
        let mut out = String::with_capacity(32);
        for chunk in self.0.chunks(5) {
            let mut word = 0_u64;
            for index in 0..5 {
                word = (word << 8) | u64::from(chunk.get(index).copied().unwrap_or(0));
            }
            for position in 0..8 {
                let index = usize::try_from((word >> (35 - 5 * position)) & 0x1f).unwrap_or(0);
                out.push(char::from(BASE32.get(index).copied().unwrap_or(b'A')));
            }
        }
        out
    }

    /// The seed as an authenticator app takes it from a QR code: an `otpauth` URI that names the issuer and
    /// the account. It holds the secret, so it is shown once and never logged.
    #[must_use]
    pub fn otpauth_uri(&self, issuer: &str, account: &str) -> String {
        format!(
            "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}",
            issuer = percent_encode(issuer),
            account = percent_encode(account),
            secret = self.base32(),
        )
    }

    /// The time step a moment falls in.
    #[must_use]
    pub fn step_at(now_ms: u64) -> u64 {
        now_ms / 1000 / TOTP_STEP_SECONDS
    }

    /// The code for one time step (RFC 4226, section 5.3, with RFC 6238's counter).
    #[must_use]
    pub fn code_at(&self, step: u64) -> u32 {
        let Ok(mut mac) = <Hmac<Sha1> as KeyInit>::new_from_slice(&self.0) else {
            // HMAC takes a key of any length.
            return u32::MAX;
        };
        mac.update(&step.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        let offset = usize::from(digest.last().copied().unwrap_or(0) & 0x0f);
        let word = digest.get(offset..offset + 4).and_then(|four| <[u8; 4]>::try_from(four).ok()).unwrap_or([0; 4]);
        (u32::from_be_bytes(word) & 0x7fff_ffff) % 1_000_000
    }

    /// The code for a time step as an operator types it: six digits, with leading zeros.
    #[must_use]
    pub fn code_text_at(&self, step: u64) -> String {
        format!("{:06}", self.code_at(step))
    }

    /// Checks a code an operator typed. `Some(step)` is the time step the code belongs to, which the caller
    /// stores as the row's `last_step`; `None` is a refusal.
    ///
    /// A code is accepted for the server's own step and [`TOTP_SKEW_STEPS`] either side of it, and only for
    /// a step after `last_step`: a code that was accepted once is never accepted again, and neither is an
    /// older one (RFC 6238, section 5.2). Every candidate step is computed and compared in constant time,
    /// whichever matches.
    #[must_use]
    pub fn verify(&self, presented: &str, now_ms: u64, last_step: Option<u64>) -> Option<u64> {
        let well_formed = presented.len() == TOTP_DIGITS && presented.bytes().all(|byte| byte.is_ascii_digit());
        let presented: u32 = if well_formed { presented.parse().unwrap_or(u32::MAX) } else { u32::MAX };
        let now = Self::step_at(now_ms);
        let mut accepted = None;
        for step in now.saturating_sub(TOTP_SKEW_STEPS)..=now.saturating_add(TOTP_SKEW_STEPS) {
            let matches = bool::from(self.code_at(step).ct_eq(&presented));
            let fresh = last_step.is_none_or(|last| step > last);
            if matches && fresh && well_formed && accepted.is_none() {
                accepted = Some(step);
            }
        }
        accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small parameters, so that the tests of the format do not each spend 64 MiB.
    const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };

    fn row(n: u8) -> Id {
        Id::from_bytes([n; 16])
    }

    #[test]
    fn a_password_hash_is_an_argon2id_phc_string_that_only_its_password_matches() {
        let hash = PasswordHash::create(b"correct horse battery", [7; 16], QUICK).expect("a hash");
        assert!(hash.as_str().starts_with("$argon2id$v=19$m=64,t=1,p=1$BwcHBwcHBwcHBwcHBwcHBw$"), "{}", hash.as_str());
        assert_eq!(hash.params(), Some(QUICK));
        assert!(hash.verify(b"correct horse battery"));
        assert!(!hash.verify(b"correct horse batterz"));
        assert!(!hash.verify(b""));
        // The salt is part of the hash: the same password gives another hash under another salt.
        let other = PasswordHash::create(b"correct horse battery", [8; 16], QUICK).expect("a hash");
        assert_ne!(hash, other);
        // What is stored reads back, and reads back as the same hash.
        let stored = PasswordHash::from_stored(hash.as_str().to_owned()).expect("a stored hash");
        assert!(stored.verify(b"correct horse battery"));
        assert_eq!(format!("{hash:?}"), "PasswordHash(..)");
    }

    #[test]
    fn the_recorded_parameters_are_rfc_9106s_second_recommendation() {
        assert_eq!(PASSWORD_PARAMS, PasswordParams { memory_kib: 64 * 1024, passes: 3, lanes: 4 });
        let hash = PasswordHash::create(b"a password of enough bytes", [1; 16], PASSWORD_PARAMS).expect("a hash");
        assert!(hash.as_str().starts_with("$argon2id$v=19$m=65536,t=3,p=4$"), "{}", hash.as_str());
        assert!(hash.verify(b"a password of enough bytes"));
        assert!(!hash.verify(b"a password of enough bytez"));
    }

    #[test]
    fn rfc_9106_argon2id_test_vector() {
        // RFC 9106, section 5.3: 32 KiB, 3 passes, 4 lanes, a password of 32 bytes of 0x01, a salt of 16
        // bytes of 0x02, a secret of 8 bytes of 0x03 and associated data of 12 bytes of 0x04. It proves that
        // the library this module calls is Argon2id as the RFC defines it.
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[4; 12]).expect("associated data"))
            .build()
            .expect("parameters");
        let mut tag = [0_u8; 32];
        Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params)
            .expect("a context")
            .hash_password_into(&[1; 32], &[2; 16], &mut tag)
            .expect("a tag");
        assert_eq!(
            ownrmm_proto::encoding::hex_encode(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn a_password_outside_the_bounds_is_refused_when_set_and_never_matches() {
        assert_eq!(PasswordHash::create(b"eleven char", [0; 16], QUICK), Err(CredentialError::Password));
        assert_eq!(PasswordHash::create(&[b'a'; 129], [0; 16], QUICK), Err(CredentialError::Password));
        assert!(PasswordHash::create(&[b'a'; 128], [0; 16], QUICK).is_ok());
        assert!(PasswordHash::create(b"twelve chars", [0; 16], QUICK).is_ok());
        // A password longer than the bound never matches, even where its first 128 bytes are the password.
        let hash = PasswordHash::create(&[b'a'; 128], [0; 16], QUICK).expect("a hash");
        assert!(hash.verify(&[b'a'; 128]));
        assert!(!hash.verify(&[b'a'; 129]));
    }

    #[test]
    fn a_stored_hash_that_this_module_did_not_write_is_refused() {
        let good = PasswordHash::create(b"correct horse battery", [7; 16], QUICK).expect("a hash");
        let good = good.as_str();
        let (head, tag) = good.rsplit_once('$').expect("a tag");
        for bad in [
            String::new(),
            "password".to_owned(),
            good.replace("argon2id", "argon2i"),
            good.replace("v=19", "v=16"),
            good.replace("m=64", "m=064"),
            good.replace("m=64", "m=2000000"),
            good.replace("t=1", "t=17"),
            good.replace("p=1", "p=17"),
            good.replace("m=64,t=1,p=1", "t=1,m=64,p=1"),
            good.replace("m=64,t=1,p=1", "m=64,t=1,p=1,keyid=x"),
            format!("{good}$"),
            format!("{head}${}", &tag[..tag.len() - 2]),
            format!("{head}$"),
            good.replace("BwcHBwcHBwcHBwcHBwcHBw", "BwcH"),
        ] {
            assert_eq!(PasswordHash::from_stored(bad.clone()), Err(CredentialError::StoredHash), "{bad}");
        }
        assert!(PasswordHash::from_stored(good.to_owned()).is_ok());
    }

    const KEY_1: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const KEY_2: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    #[test]
    fn a_sealed_value_opens_only_for_its_own_row_column_and_key() {
        let keys = SealingKeys::parse(&format!("1:{KEY_1}")).expect("keys");
        let sealed =
            keys.seal(SealedPlace::OperatorTotpSeed, &row(1), [9; 24], b"twenty bytes of seed").expect("sealed");
        assert_eq!(sealed.key_version, 1);
        // A nonce, the ciphertext and a tag: inside the column's 28 to 512 bytes.
        assert_eq!(sealed.bytes.len(), 24 + 20 + 16);
        assert!(!sealed.bytes.windows(6).any(|window| window == b"twenty"));
        assert_eq!(keys.open(SealedPlace::OperatorTotpSeed, &row(1), &sealed).expect("opens"), b"twenty bytes of seed");

        // Another row, another column, another key and a changed byte all fail the same way.
        assert_eq!(keys.open(SealedPlace::OperatorTotpSeed, &row(2), &sealed), Err(CredentialError::Sealed));
        assert_eq!(keys.open(SealedPlace::JobSecretEnv, &row(1), &sealed), Err(CredentialError::Sealed));
        let other = SealingKeys::parse(&format!("1:{KEY_2}")).expect("keys");
        assert_eq!(other.open(SealedPlace::OperatorTotpSeed, &row(1), &sealed), Err(CredentialError::Sealed));
        for index in 0..sealed.bytes.len() {
            let mut changed = sealed.clone();
            changed.bytes[index] ^= 1;
            assert_eq!(keys.open(SealedPlace::OperatorTotpSeed, &row(1), &changed), Err(CredentialError::Sealed));
        }
        let cut = Sealed { key_version: 1, bytes: sealed.bytes[..23].to_vec() };
        assert_eq!(keys.open(SealedPlace::OperatorTotpSeed, &row(1), &cut), Err(CredentialError::Sealed));
        // The key's version is bound too: the same key under another number does not open it.
        let renumbered = SealingKeys::parse(&format!("2:{KEY_1}")).expect("keys");
        let relabelled = Sealed { key_version: 2, bytes: sealed.bytes.clone() };
        assert_eq!(renumbered.open(SealedPlace::OperatorTotpSeed, &row(1), &relabelled), Err(CredentialError::Sealed));
    }

    #[test]
    fn the_highest_key_version_seals_and_every_held_version_opens() {
        let old = SealingKeys::parse(&format!("1:{KEY_1}")).expect("keys");
        let sealed_by_old = old.seal(SealedPlace::OperatorTotpSeed, &row(1), [3; 24], b"seed").expect("sealed");
        let both = SealingKeys::parse(&format!("2:{KEY_2},1:{KEY_1}")).expect("keys");
        assert_eq!(both.current_version(), 2);
        assert_eq!(both.versions(), vec![1, 2]);
        assert_eq!(both.without_version(1).expect("v2 remains").versions(), vec![2]);
        assert_eq!(both.without_version(2).expect("v1 remains").versions(), vec![1]);
        assert_eq!(both.without_version(99).expect("unchanged").versions(), vec![1, 2]);
        assert!(old.without_version(1).is_none());
        assert_eq!(SealingKeys::parse_version("1"), Some(1));
        assert_eq!(SealingKeys::parse_version("999999999"), Some(999_999_999));
        for bad_ver in ["", "0", "01", "-1", "1000000000", "1a"] {
            assert_eq!(SealingKeys::parse_version(bad_ver), None, "{bad_ver}");
        }
        assert_eq!(SealedPlace::ALL.len(), 5);
        assert_eq!(both.open(SealedPlace::OperatorTotpSeed, &row(1), &sealed_by_old).expect("opens"), b"seed");
        let sealed_by_new = both.seal(SealedPlace::OperatorTotpSeed, &row(1), [3; 24], b"seed").expect("sealed");
        assert_eq!(sealed_by_new.key_version, 2);
        // The old key alone cannot open what the new one sealed.
        assert_eq!(old.open(SealedPlace::OperatorTotpSeed, &row(1), &sealed_by_new), Err(CredentialError::Sealed));
        assert_eq!(format!("{both:?}"), "SealingKeys { versions: [1, 2] }");
    }

    #[test]
    fn the_sealing_keys_setting_is_read_strictly() {
        let nine = (1..=9).map(|version| format!("{version}:{KEY_1}")).collect::<Vec<_>>().join(",");
        for bad in [
            String::new(),
            KEY_1.to_owned(),
            format!("0:{KEY_1}"),
            format!("01:{KEY_1}"),
            format!("-1:{KEY_1}"),
            format!("1:{}", &KEY_1[..62]),
            format!("1:{KEY_1}00"),
            format!("1:{}", KEY_1.replace('0', "A")),
            format!("1:{}", "0".repeat(64)),
            format!("1:{KEY_1},1:{KEY_2}"),
            format!("1:{KEY_1},"),
            format!("1:{KEY_1} "),
            nine,
        ] {
            assert_eq!(SealingKeys::parse(&bad), Err(CredentialError::Keys), "{}", bad.len());
        }
        let eight = (1..=8).map(|version| format!("{version}:{KEY_1}")).collect::<Vec<_>>().join(",");
        assert_eq!(SealingKeys::parse(&eight).expect("keys").current_version(), 8);
    }

    /// RFC 6238, appendix B: the SHA-1 seed is the ASCII text `12345678901234567890`.
    fn rfc_seed() -> TotpSeed {
        TotpSeed::new(*b"12345678901234567890")
    }

    #[test]
    fn rfc_6238_test_vectors() {
        // The RFC lists eight digits; six digits are the last six of each.
        for (seconds, code) in [
            (59_u64, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            let step = TotpSeed::step_at(seconds * 1000);
            assert_eq!(rfc_seed().code_text_at(step), code, "at {seconds}");
        }
    }

    #[test]
    fn a_code_is_accepted_one_step_either_side_and_never_twice() {
        let seed = rfc_seed();
        let now_ms = 1_234_567_890_000;
        let step = TotpSeed::step_at(now_ms);
        for (offset, accepted) in [(-2_i64, false), (-1, true), (0, true), (1, true), (2, false)] {
            let at = step.checked_add_signed(offset).expect("a step");
            assert_eq!(seed.verify(&seed.code_text_at(at), now_ms, None), accepted.then_some(at), "{offset}");
        }
        // Once a step's code was accepted, that code and every older one are refused; a newer one is not.
        let current = seed.code_text_at(step);
        assert_eq!(seed.verify(&current, now_ms, Some(step)), None);
        assert_eq!(seed.verify(&seed.code_text_at(step - 1), now_ms, Some(step)), None);
        assert_eq!(seed.verify(&seed.code_text_at(step + 1), now_ms, Some(step)), Some(step + 1));
        assert_eq!(seed.verify(&current, now_ms, Some(step - 1)), Some(step));
        // The same moment in milliseconds: the step is whole seconds divided by thirty.
        assert_eq!(TotpSeed::step_at(29_999), 0);
        assert_eq!(TotpSeed::step_at(30_000), 1);
    }

    #[test]
    fn a_code_is_six_digits_and_nothing_else() {
        let seed = rfc_seed();
        let now_ms = 59_000;
        assert_eq!(seed.verify("287082", now_ms, None), Some(1));
        for bad in ["", "28708", "2870820", "287 082", "28708a", "+87082", "２８７０８２", "287082\n", "0287082"]
        {
            assert_eq!(seed.verify(bad, now_ms, None), None, "{bad:?}");
        }
        // A code with a leading zero is typed with it.
        let step = TotpSeed::step_at(1_234_567_890_000);
        assert_eq!(seed.code_text_at(step), "005924");
        assert_eq!(seed.verify("5924", 1_234_567_890_000, None), None);
    }

    #[test]
    fn h_01_totp_seed_zeroize_clears_bytes() {
        let mut seed = rfc_seed();
        assert_ne!(seed.bytes(), &[0u8; TOTP_SEED_BYTES]);
        seed.zeroize();
        assert_eq!(seed.bytes(), &[0u8; TOTP_SEED_BYTES]);
    }

    #[test]
    fn a_seed_is_written_for_an_authenticator_app() {
        let seed = rfc_seed();
        // RFC 4648's base32 of the ASCII text, which every authenticator app's documentation uses.
        assert_eq!(seed.base32(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            seed.otpauth_uri("OwnRMM", "ada+ops@example.test"),
            "otpauth://totp/OwnRMM:ada%2Bops%40example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=OwnRMM\
             &algorithm=SHA1&digits=6&period=30"
        );
        assert_eq!(format!("{seed:?}"), "TotpSeed(..)");
        assert_eq!(TotpSeed::from_opened(seed.bytes()), Ok(seed));
        assert_eq!(TotpSeed::from_opened(&[0; 19]), Err(CredentialError::Sealed));
    }
}
