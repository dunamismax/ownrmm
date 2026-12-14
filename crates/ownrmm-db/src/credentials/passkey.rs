//! Verifying a WebAuthn response: the one function that verifies an assertion and the one that verifies a
//! registration (`docs/spec/operator-accounts.md`, OA-8, OA-44 to OA-68).
//!
//! Each takes what the server holds as plain values and the request's `credential`, and returns a verified
//! result or one reason of OA-44's closed list. Nothing here reads a row, a clock or a random source: the
//! caller consumes the ceremony, judges the setup token and looks the operator and the credential up, and
//! passes in what it found. A verified result has private fields and no constructor outside this module, so
//! nothing else can make one and no caller can skip a check.
//!
//! What the caller passes is compared wherever there is something to compare it with: the ceremony says the
//! purpose and the operator it was consumed for, the response says whose handle and which credential it
//! names, and the RP ID is taken from the origin. Two things rest on the caller alone, because nothing here
//! can know them: that the ceremony was consumed by this request, and the counts of OA-67, which the
//! statement that stores a passkey judges again (OA-68).
//!
//! The bytes of a response are read by `ownrmm_proto::webauthn` and by nothing here. This module calls those
//! readers in the order OA-44 and OA-63 fix, compares what they read with what the server holds, and checks
//! one signature. `p256` and `rsa` are called here and nowhere else in the workspace, for the arithmetic of
//! that signature alone (OA-84): no library reads a signature's DER or decides what padding is acceptable
//! (OA-57, OA-86).

use std::fmt;

use ownrmm_proto::api::{CredentialJson, PasskeyAlgorithm};
use ownrmm_proto::encoding::{Id, b64_encode, sha256};
use ownrmm_proto::webauthn::{
    AssertionResponse, AttestationObject, AuthenticatorData, ClientData, CoseKey, EcdsaSignature, Expect, Reason,
    RegistrationResponse, Statement, rp_id_hash,
};
use p256::ecdsa::signature::hazmat::PrehashVerifier;

use crate::platform::{
    Candidate, CeremonyBinding, CeremonyCarries, CeremonyPurpose, ConsumedCeremony, NewPasskey, Passkey, SetupRefusal,
};

/// The `DigestInfo` of SHA-256, with its `NULL` parameters, up to the hash (RFC 8017, section 9.2, note 1).
/// The encoded message an RS256 signature must open to is `00 01 FF … FF 00`, these bytes and the hash, and
/// the whole of it is compared (OA-57).
const SHA256_DIGEST_INFO: [u8; 19] =
    [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];

#[cfg(test)]
thread_local! {
    /// How many signature verifications this thread has computed: what the tests of OA-42 count.
    static VERIFICATIONS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// How many signature verifications this thread has computed so far.
#[cfg(test)]
pub(crate) fn verifications() -> u32 {
    VERIFICATIONS.with(std::cell::Cell::get)
}

fn count_one_verification() {
    #[cfg(test)]
    VERIFICATIONS.with(|count| count.set(count.get().saturating_add(1)));
}

// ------------------------------------------------------------------------------------- what the server holds

/// The relying party: the one origin the server accepts and its RP ID, both fixed when the server starts
/// (OA-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    origin: String,
    rp_id: String,
    rp_id_hash: [u8; 32],
}

impl RelyingParty {
    /// The relying party of an operator origin: the origin itself, byte for byte, and for the RP ID its host,
    /// exactly, so that it is never a parent domain and cannot be set apart from the origin (OA-3).
    ///
    /// `None` when the origin has no valid RP ID: it is not `http://` or `https://`, a host and at most a
    /// port, or its host is an IP address, which WebAuthn does not take for a domain. The passkey routes then
    /// answer `404`.
    #[must_use]
    pub fn of_origin(origin: &str) -> Option<Self> {
        let rest = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"))?;
        let host = match rest.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|digit| digit.is_ascii_digit()) => host,
            _ => rest,
        };
        // A domain as a browser writes one: lower-case letters, digits, hyphens and dots. An address in
        // brackets, a path, a user and an upper-case letter are none of those.
        let is_domain = !host.is_empty()
            && host
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.'))
            && host.parse::<std::net::IpAddr>().is_err();
        is_domain.then(|| Self { origin: origin.to_owned(), rp_id: host.to_owned(), rp_id_hash: rp_id_hash(host) })
    }

    /// The RP ID: the origin's host, exactly. It is what the options a browser is sent name (OA-41, OA-60),
    /// and it is read from here so that it cannot differ from the one a response is verified against.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }
}

/// An operator, as far as a WebAuthn response is judged by one: who, and whether disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeyOperator<'a> {
    /// The operator's identifier. Its 16 bytes are the user handle (OA-4).
    pub id: &'a Id,
    /// Whether the operator is disabled.
    pub disabled: bool,
}

/// What OA-67 is judged by: whether the credential id is anyone's already, how many passkeys the operator
/// has, and how many they may have. The statement that stores a passkey judges both again, last (OA-68).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeyRoom {
    /// Whether some operator's passkey already has the response's credential id, whoever's it is.
    pub credential_id_taken: bool,
    /// How many passkeys the operator has.
    pub passkeys: u32,
    /// How many an operator may have: ten (OA-67).
    pub limit: u32,
}

/// Whose credential an assertion must be by, which the ceremony's purpose says (OA-55).
#[derive(Debug, Clone, Copy)]
pub enum Asserting<'a> {
    /// A `sign_in` ceremony: nobody is identified before the response.
    SignIn {
        /// The operator whose identifier the response's user handle is, if it is anyone's.
        operator: Option<PasskeyOperator<'a>>,
        /// The record whose credential id is the response's `rawId`, if there is one, whoever's it is.
        credential: Option<&'a Passkey>,
    },
    /// A `step_up` ceremony: the operator is the session's.
    StepUp {
        /// The session's operator.
        operator: PasskeyOperator<'a>,
        /// The record whose credential id is the response's `rawId`, if there is one, whoever's it is.
        credential: Option<&'a Passkey>,
    },
    /// A `passkey_confirm` or `setup_confirm` ceremony: the operator is the ceremony's, and the only record
    /// is the ceremony's candidate (OA-68).
    Confirming {
        /// The ceremony's operator.
        operator: PasskeyOperator<'a>,
        /// OA-67, judged as the passkey is about to be stored.
        room: PasskeyRoom,
    },
}

/// Everything the server holds that an assertion is judged by.
#[derive(Debug, Clone, Copy)]
pub struct AssertionCheck<'a> {
    /// The relying party.
    pub relying_party: &'a RelyingParty,
    /// The server's clock, read after the request's last lock (OA-13).
    pub now_ms: u64,
    /// The setup token's judgement, where the route takes one: what
    /// [`judge_setup_token`](crate::platform::judge_setup_token) returned. `None` for a route that takes
    /// no token.
    pub setup: Option<Result<(), SetupRefusal>>,
    /// The ceremony as the request consumed it, or `None` when the statement found none: unknown,
    /// consumed, another purpose's, another browser's, session's or token's, or outside its lifetime.
    pub ceremony: Option<&'a ConsumedCeremony>,
    /// Whose credential it must be.
    pub whose: Asserting<'a>,
    /// The decoy that stands in for the signature when the checks end before it (OA-42).
    pub decoy: &'a Decoy,
}

/// Everything the server holds that a registration response is judged by.
#[derive(Debug, Clone, Copy)]
pub struct RegistrationCheck<'a> {
    /// The relying party.
    pub relying_party: &'a RelyingParty,
    /// The server's clock, read after the request's last lock (OA-13).
    pub now_ms: u64,
    /// The setup token's judgement, where the route takes one. `None` for a route that takes no token.
    pub setup: Option<Result<(), SetupRefusal>>,
    /// The ceremony as the request consumed it, or `None` when the statement found none.
    pub ceremony: Option<&'a ConsumedCeremony>,
    /// The operator the route knows: the session's, or the setup token's. The ceremony must be bound to the
    /// same one.
    pub operator: &'a Id,
    /// OA-67.
    pub room: PasskeyRoom,
}

// ------------------------------------------------------------------------------------------- verified results

/// An assertion that passed every check of OA-45 to OA-58, and for a confirmation OA-68's last check. It
/// says what OA-59 and OA-68 then store.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    operator: Id,
    credential_id: Vec<u8>,
    sign_count: u32,
    backup_state: bool,
    by: By,
}

/// Which record verified the assertion.
#[derive(Clone, PartialEq, Eq)]
enum By {
    /// A stored passkey, by its identifier.
    Stored(Id),
    /// A ceremony's candidate, which the assertion has just confirmed.
    Candidate(Candidate),
}

impl fmt::Debug for VerifiedAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedAssertion")
            .field("operator", &self.operator)
            .field("credential_id_len", &self.credential_id.len())
            .field("sign_count", &self.sign_count)
            .field("backup_state", &self.backup_state)
            .field("confirms_a_candidate", &matches!(self.by, By::Candidate(_)))
            .finish()
    }
}

impl VerifiedAssertion {
    /// The operator the assertion is by.
    #[must_use]
    pub fn operator(&self) -> &Id {
        &self.operator
    }

    /// The credential id.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// The counter of the assertion: what the record's counter becomes (OA-58).
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Whether the credential is backed up now: what the record's backup state becomes (OA-53).
    #[must_use]
    pub fn backup_state(&self) -> bool {
        self.backup_state
    }

    /// The stored passkey that verified a sign-in or a step-up: what `record_passkey_use` is given, with
    /// [`Self::sign_count`] and [`Self::backup_state`] (OA-59). `None` for a confirmation, whose passkey is
    /// not stored yet.
    #[must_use]
    pub fn passkey(&self) -> Option<&Id> {
        match &self.by {
            By::Stored(passkey) => Some(passkey),
            By::Candidate(_) => None,
        }
    }

    /// The passkey a confirmation stores: the candidate, with the counter and backup state of the
    /// assertion that confirmed it (OA-68). `None` for a sign-in or a step-up.
    #[must_use]
    pub fn confirmed(&self, id: Id, created_ms: u64) -> Option<NewPasskey> {
        match &self.by {
            By::Stored(_) => None,
            By::Candidate(candidate) => Some(NewPasskey {
                id,
                operator: self.operator.clone(),
                credential_id: candidate.credential_id.clone(),
                public_key: candidate.public_key.clone(),
                sign_count: self.sign_count,
                backup_eligible: candidate.backup_eligible,
                backup_state: self.backup_state,
                label: candidate.label.clone(),
                created_ms,
            }),
        }
    }
}

/// A registration response that passed every check of OA-63's order. It stores no passkey: it makes the
/// candidate of the ceremony that confirms it (OA-68).
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedRegistration {
    operator: Id,
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
    algorithm: PasskeyAlgorithm,
    sign_count: u32,
    backup_eligible: bool,
    backup_state: bool,
}

impl fmt::Debug for VerifiedRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedRegistration")
            .field("operator", &self.operator)
            .field("credential_id_len", &self.credential_id.len())
            .field("public_key_len", &self.public_key.len())
            .field("algorithm", &self.algorithm)
            .field("sign_count", &self.sign_count)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .finish()
    }
}

impl VerifiedRegistration {
    /// The operator the credential is for.
    #[must_use]
    pub fn operator(&self) -> &Id {
        &self.operator
    }

    /// The new credential's id: what the confirmation's options list alone (OA-68).
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// The key's algorithm.
    #[must_use]
    pub fn algorithm(&self) -> PasskeyAlgorithm {
        self.algorithm
    }

    /// The candidate the confirming ceremony carries (OA-18), with the label the request gave. The label is
    /// the caller's to bound.
    #[must_use]
    pub fn candidate(&self, label: String) -> Candidate {
        Candidate {
            credential_id: self.credential_id.clone(),
            public_key: self.public_key.clone(),
            sign_count: self.sign_count,
            backup_eligible: self.backup_eligible,
            backup_state: self.backup_state,
            label,
        }
    }
}

// --------------------------------------------------------------------------------------------- the two checks

/// Verifies an assertion: WebAuthn, section 7.2, as OA-44 to OA-59 apply it, in OA-44's order.
///
/// Exactly one signature verification is computed whatever is returned: the real one, or the decoy's when
/// the checks end before it (OA-42).
///
/// # Errors
///
/// The first check that fails, as one reason of OA-44's closed list. The reason is for an audit entry and
/// never for a response.
pub fn verify_assertion(check: &AssertionCheck<'_>, credential: &CredentialJson) -> Result<VerifiedAssertion, Reason> {
    let mut verified_a_signature = false;
    let result = assertion(check, credential, &mut verified_a_signature);
    if !verified_a_signature {
        check.decoy.spend();
    }
    result
}

fn assertion(
    check: &AssertionCheck<'_>,
    credential: &CredentialJson,
    verified_a_signature: &mut bool,
) -> Result<VerifiedAssertion, Reason> {
    // OA-45: the setup token, then the ceremony. Nothing inside `credential` is judged before this.
    let ceremony = judge_ceremony(check.setup, check.ceremony, check.now_ms)?;
    // The ceremony must have been consumed as what is being verified: its purpose, its operator and what it
    // carries (OA-11, OA-12, OA-18). A step-up's ceremony signs nobody in, whoever hands it over.
    let candidate = match (&check.whose, ceremony.purpose, &ceremony.carries) {
        (Asserting::SignIn { .. }, CeremonyPurpose::SignIn, CeremonyCarries::Nothing) => None,
        (Asserting::StepUp { operator, .. }, CeremonyPurpose::StepUp, CeremonyCarries::Nothing)
            if ceremony.binding.operator() == Some(operator.id) =>
        {
            None
        }
        (
            Asserting::Confirming { operator, .. },
            CeremonyPurpose::PasskeyConfirm | CeremonyPurpose::SetupConfirm,
            CeremonyCarries::Candidate(candidate),
        ) if ceremony.binding.operator() == Some(operator.id) => Some(candidate),
        _ => return Err(Reason::Ceremony),
    };

    // OA-46 to OA-49.
    let response = AssertionResponse::read(credential)?;
    let client_data = ClientData::read(response.client_data_json())?;
    judge_client_data(&client_data, "webauthn.get", ceremony, check.relying_party)?;

    // OA-50 to OA-53's first check, and OA-54.
    let data =
        AuthenticatorData::read(response.authenticator_data(), &check.relying_party.rp_id_hash, Expect::Assertion)?;
    data.check_extensions(response.client_extension_results())?;

    // OA-55: whose credential.
    let (handle, raw_id) = (response.user_handle(), response.raw_id());
    let (operator, record) = match check.whose {
        Asserting::SignIn { operator, credential } => {
            if handle.is_none() {
                return Err(Reason::UserHandle);
            }
            let named = operator.filter(|operator| names(handle, operator));
            let (Some(operator), Some(record)) = (named, held(credential, raw_id)) else {
                return Err(Reason::UnknownCredential);
            };
            if &record.operator != operator.id {
                return Err(Reason::Ownership);
            }
            (operator, Record::Stored(record))
        }
        Asserting::StepUp { operator, credential } => {
            let record = held(credential, raw_id).ok_or(Reason::UnknownCredential)?;
            if &record.operator != operator.id {
                return Err(Reason::Ownership);
            }
            if handle.is_some() && !names(handle, &operator) {
                return Err(Reason::UserHandle);
            }
            (operator, Record::Stored(record))
        }
        Asserting::Confirming { operator, .. } => {
            let candidate =
                candidate.filter(|candidate| candidate.credential_id == raw_id).ok_or(Reason::UnknownCredential)?;
            if handle.is_some() && !names(handle, &operator) {
                return Err(Reason::UserHandle);
            }
            (operator, Record::Candidate(candidate))
        }
    };
    if operator.disabled {
        return Err(Reason::Disabled);
    }

    // OA-56: the stored key is read again, as strictly as when it was registered.
    let key = PublicKey::read(record.public_key())?;
    // OA-53's second check: eligibility is set once, at registration, and must not change.
    if data.backup_eligible() != record.backup_eligible() {
        return Err(Reason::BackupFlags);
    }
    // OA-57: the signature is over the authenticator data and the hash of the client data, as the bytes
    // that arrived.
    let signed = signed_bytes(response.authenticator_data(), response.client_data_json());
    match key.check(&signed, response.signature()) {
        Checked::Verifies => *verified_a_signature = true,
        Checked::Fails => {
            *verified_a_signature = true;
            return Err(Reason::Signature);
        }
        // Nothing was computed for it, so the decoy still is.
        Checked::Malformed => return Err(Reason::Signature),
    }
    // OA-58: unless both are zero, the counter must have gone up.
    let stored = record.sign_count();
    if (data.sign_count() != 0 || stored != 0) && data.sign_count() <= stored {
        return Err(Reason::Counter);
    }
    // OA-68: a confirmation stores a passkey, so OA-67 is judged again, against what is stored now.
    if let Asserting::Confirming { room, .. } = check.whose {
        judge_room(room)?;
    }

    Ok(VerifiedAssertion {
        operator: operator.id.clone(),
        credential_id: response.raw_id().to_vec(),
        sign_count: data.sign_count(),
        backup_state: data.backup_state(),
        by: match record {
            Record::Stored(passkey) => By::Stored(passkey.id.clone()),
            Record::Candidate(candidate) => By::Candidate(candidate.clone()),
        },
    })
}

/// Verifies a registration response: WebAuthn, section 7.1, as OA-60 to OA-67 apply it, in OA-63's order.
///
/// # Errors
///
/// The first check that fails, as one reason of OA-44's closed list.
pub fn verify_registration(
    check: &RegistrationCheck<'_>,
    credential: &CredentialJson,
) -> Result<VerifiedRegistration, Reason> {
    // OA-45.
    let ceremony = judge_ceremony(check.setup, check.ceremony, check.now_ms)?;
    // Consumed as a registration's, for this operator, and carrying nothing (OA-11, OA-12, OA-18).
    if !matches!(ceremony.purpose, CeremonyPurpose::PasskeyRegister | CeremonyPurpose::SetupRegister)
        || ceremony.binding.operator() != Some(check.operator)
        || ceremony.carries != CeremonyCarries::Nothing
    {
        return Err(Reason::Ceremony);
    }

    // OA-61 and OA-62.
    let response = RegistrationResponse::read(credential)?;
    let client_data = ClientData::read(response.client_data_json())?;
    judge_client_data(&client_data, "webauthn.create", ceremony, check.relying_party)?;

    // OA-63: the attestation object's own shape; OA-50 to OA-53's first check; the credential id.
    let object = AttestationObject::read(response.attestation_object())?;
    let data = AuthenticatorData::read(
        object.authenticator_data(),
        &check.relying_party.rp_id_hash,
        Expect::Registration { raw_id: response.raw_id() },
    )?;
    // The reader returns attested data for every registration it reads; without it there is no key.
    let attested = data.attested().ok_or(Reason::Flags)?;

    // OA-65, then OA-54.
    let key = PublicKey::read(attested.public_key())?;
    data.check_extensions(response.client_extension_results())?;

    // OA-66: no attestation, or the new key's own signature, and nothing else.
    if let Statement::SelfSigned(signature) = object.statement(key.algorithm())? {
        let signed = signed_bytes(object.authenticator_data(), response.client_data_json());
        if key.check(&signed, signature) != Checked::Verifies {
            return Err(Reason::Attestation);
        }
    }

    // OA-67: not registered to anyone, and not an eleventh.
    judge_room(check.room)?;

    Ok(VerifiedRegistration {
        operator: check.operator.clone(),
        credential_id: attested.credential_id().to_vec(),
        public_key: attested.public_key().to_vec(),
        algorithm: key.algorithm(),
        sign_count: data.sign_count(),
        backup_eligible: data.backup_eligible(),
        backup_state: data.backup_state(),
    })
}

/// Whether a user handle is the 16 bytes of the operator's identifier (OA-4). A handle of another length
/// names nobody.
fn names(user_handle: Option<&[u8]>, operator: &PasskeyOperator<'_>) -> bool {
    user_handle.and_then(|handle| <[u8; 16]>::try_from(handle).ok()).map(Id::from_bytes).as_ref() == Some(operator.id)
}

/// The record the caller found, if it is the one the response names. The verifier does not take the
/// caller's word that it looked up the credential id of this response.
fn held<'a>(credential: Option<&'a Passkey>, raw_id: &[u8]) -> Option<&'a Passkey> {
    credential.filter(|record| record.credential_id == raw_id)
}

/// OA-45: the setup token, where the route takes one (`setup`, or `disabled` for a token whose operator is
/// disabled), and then the ceremony (`ceremony`). The lifetime is judged here again, against the clock the
/// caller read after its last lock: a limit denies at equality, and a ceremony dated after the clock is
/// refused (OA-9, OA-13). A ceremony without a challenge is not one a WebAuthn response answers, and a
/// ceremony is bound to a setup token exactly when the route judged one.
fn judge_ceremony(
    setup: Option<Result<(), SetupRefusal>>,
    ceremony: Option<&ConsumedCeremony>,
    now_ms: u64,
) -> Result<&ConsumedCeremony, Reason> {
    match setup {
        None | Some(Ok(())) => {}
        Some(Err(SetupRefusal::Disabled)) => return Err(Reason::Disabled),
        Some(Err(_)) => return Err(Reason::Setup),
    }
    ceremony
        .filter(|ceremony| ceremony.begun_ms <= now_ms && now_ms < ceremony.expires_ms && ceremony.challenge.is_some())
        .filter(|ceremony| matches!(ceremony.binding, CeremonyBinding::SetupToken { .. }) == setup.is_some())
        .ok_or(Reason::Ceremony)
}

/// OA-48 and OA-49, in their order: the type, exactly; the challenge, as the base64url text of the
/// ceremony's, so that another spelling of the right bytes is refused; the origin, byte for byte; and never
/// from a frame.
fn judge_client_data(
    client_data: &ClientData,
    kind: &str,
    ceremony: &ConsumedCeremony,
    relying_party: &RelyingParty,
) -> Result<(), Reason> {
    if client_data.kind() != kind {
        return Err(Reason::Type);
    }
    if ceremony.challenge.map(|challenge| b64_encode(&challenge)).as_deref() != Some(client_data.challenge()) {
        return Err(Reason::Challenge);
    }
    if client_data.origin() != relying_party.origin {
        return Err(Reason::Origin);
    }
    if client_data.framed() {
        return Err(Reason::CrossOrigin);
    }
    Ok(())
}

/// OA-67: a credential id that is anyone's already, then an operator who has as many passkeys as they may.
fn judge_room(room: PasskeyRoom) -> Result<(), Reason> {
    if room.credential_id_taken {
        return Err(Reason::DuplicateCredential);
    }
    if room.passkeys >= room.limit {
        return Err(Reason::Limit);
    }
    Ok(())
}

/// What a signature covers: the authenticator data, as the bytes that arrived, followed by the SHA-256 of
/// `clientDataJSON`, as the bytes that arrived (OA-57). Nothing is parsed, re-encoded and then verified.
fn signed_bytes(authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let mut signed = Vec::with_capacity(authenticator_data.len().saturating_add(32));
    signed.extend_from_slice(authenticator_data);
    signed.extend_from_slice(&sha256(client_data_json));
    signed
}

/// The record an assertion is checked against: a stored passkey, or a ceremony's candidate.
#[derive(Clone, Copy)]
enum Record<'a> {
    Stored(&'a Passkey),
    Candidate(&'a Candidate),
}

impl Record<'_> {
    fn public_key(&self) -> &[u8] {
        match self {
            Self::Stored(passkey) => &passkey.public_key,
            Self::Candidate(candidate) => &candidate.public_key,
        }
    }

    fn backup_eligible(&self) -> bool {
        match self {
            Self::Stored(passkey) => passkey.backup_eligible,
            Self::Candidate(candidate) => candidate.backup_eligible,
        }
    }

    fn sign_count(&self) -> u32 {
        match self {
            Self::Stored(passkey) => passkey.sign_count,
            Self::Candidate(candidate) => candidate.sign_count,
        }
    }
}

// ------------------------------------------------------------------------------------------------- signatures

/// A credential public key that a signature can be checked with.
enum PublicKey {
    Es256(p256::ecdsa::VerifyingKey),
    Rs256 {
        key: rsa::PublicKey,
        /// The modulus, big-endian, with no leading zero byte: a signature is exactly as long, and below
        /// it.
        modulus: Vec<u8>,
    },
}

impl PublicKey {
    /// Reads a credential public key by OA-65, new or stored (OA-56): its shape with the reader, and then
    /// the one check the reader has no arithmetic for, that an ES256 key's point is on the curve.
    fn read(cose: &[u8]) -> Result<Self, Reason> {
        match CoseKey::read(cose)? {
            CoseKey::Es256 { x, y } => {
                // SEC 1's uncompressed form. The library refuses a point that is not on the curve.
                let mut point = [0x04; 65];
                let (xs, ys) = point.get_mut(1..).ok_or(Reason::Key)?.split_at_mut(32);
                xs.copy_from_slice(&x);
                ys.copy_from_slice(&y);
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).map(Self::Es256).map_err(|_| Reason::Key)
            }
            CoseKey::Rs256 { n } => {
                let bits = u32::try_from(n.len().saturating_mul(8)).map_err(|_| Reason::Key)?;
                let modulus = rsa::BoxedUint::from_be_slice(&n, bits).map_err(|_| Reason::Key)?;
                // The reader accepts one exponent, 65537.
                let key = rsa::PublicKey::new(modulus, rsa::BoxedUint::from(65_537_u64)).map_err(|_| Reason::Key)?;
                Ok(Self::Rs256 { key, modulus: n })
            }
        }
    }

    fn algorithm(&self) -> PasskeyAlgorithm {
        match self {
            Self::Es256(_) => PasskeyAlgorithm::Es256,
            Self::Rs256 { .. } => PasskeyAlgorithm::Rs256,
        }
    }

    /// Checks `signature` as this key's signature over `signed`, by OA-57.
    fn check(&self, signed: &[u8], signature: &[u8]) -> Checked {
        let hash = sha256(signed);
        let verifies = match self {
            Self::Es256(key) => {
                // The DER is read by OwnRMM's own reader, strictly, and the library is given two integers
                // from 1 to n - 1: it reads no encoding and reduces nothing.
                let Ok(read) = EcdsaSignature::read(signature) else { return Checked::Malformed };
                let Ok(signature) = p256::ecdsa::Signature::from_scalars(*read.r(), *read.s()) else {
                    return Checked::Malformed;
                };
                count_one_verification();
                key.verify_prehash(&hash, &signature).is_ok()
            }
            Self::Rs256 { key, modulus } => {
                // Exactly as long as the modulus, and below it, whatever the library would accept.
                if signature.len() != modulus.len() || signature >= modulus.as_slice() {
                    return Checked::Malformed;
                }
                // The library builds `00 01 FF … FF 00`, the prefix and the hash, and compares the whole
                // of what the signature opens to with it. It never parses the padding to find a hash.
                let scheme = rsa::Pkcs1v15Sign { hash_len: Some(hash.len()), prefix: Box::new(SHA256_DIGEST_INFO) };
                count_one_verification();
                key.verify(scheme, &hash, signature).is_ok()
            }
        };
        if verifies { Checked::Verifies } else { Checked::Fails }
    }
}

/// What checking a signature came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checked {
    /// The key's arithmetic was computed, and the signature is the key's over the message.
    Verifies,
    /// The key's arithmetic was computed, and it is not.
    Fails,
    /// The signature is not one the algorithm could have made: an ES256 signature that is not strict DER or
    /// whose integers are out of range, an RS256 signature that is not as long as the modulus or is not
    /// below it. Nothing was computed.
    Malformed,
}

/// An ES256 key that is nobody's, made when the server starts, for the verification a judged sign-in costs
/// when its checks end before the signature (OA-42). It holds no secret and verifies nothing.
#[derive(Clone)]
pub struct Decoy {
    key: p256::ecdsa::VerifyingKey,
    signature: p256::ecdsa::Signature,
    hash: [u8; 32],
}

impl fmt::Debug for Decoy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Decoy")
    }
}

impl Decoy {
    /// Makes a decoy from 32 bytes the caller drew from the operating system. The bytes choose a point and
    /// a signature-shaped pair of integers; none of it is kept secret or needs to be.
    #[must_use]
    pub fn new(seed: &[u8; 32]) -> Self {
        // Three values from 1 to n - 1: the first bit is cleared, so each is below the group's order, and
        // a value of zero is made one.
        let scalar = |label: u8| {
            let mut input = seed.to_vec();
            input.push(label);
            let mut value = sha256(&input);
            if let Some(first) = value.first_mut() {
                *first &= 0x7f;
            }
            if value == [0; 32]
                && let Some(last) = value.last_mut()
            {
                *last = 1;
            }
            value
        };
        #[expect(
            clippy::expect_used,
            reason = "each scalar is from 1 to n - 1, which is all either constructor asks; no request's bytes reach this"
        )]
        let (key, signature) = (
            p256::SecretKey::from_slice(&scalar(0)).expect("a scalar from 1 to n - 1").public_key(),
            p256::ecdsa::Signature::from_scalars(scalar(1), scalar(2)).expect("two scalars from 1 to n - 1"),
        );
        Self { key: p256::ecdsa::VerifyingKey::from(key), signature, hash: scalar(3) }
    }

    /// Spends exactly one ES256 verification against the decoy and returns nothing: there is no result to
    /// take for one. [`verify_assertion`] calls it itself when its checks end before the signature, so a
    /// caller needs it only for an attempt it judges without calling the verifier.
    pub fn spend(&self) {
        count_one_verification();
        let _ = self.key.verify_prehash(&self.hash, &self.signature);
    }
}

/// An ES256 key that a test holds as an authenticator would, so that the tests of the routes which take a
/// WebAuthn response can answer a challenge the server has just drawn, through its sockets, as a browser
/// does. It exists only with `test-support`, which no release builds: nothing the server ships can sign.
///
/// It is here because this module is the one place `p256` is called. It gives the arithmetic alone: the
/// public key's two coordinates and a signature's two integers. The test writes the COSE key, the DER and
/// everything around them itself, with what `ownrmm-proto` offers.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct SoftwareKey(p256::ecdsa::SigningKey);

#[cfg(any(test, feature = "test-support"))]
impl fmt::Debug for SoftwareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SoftwareKey(..)")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SoftwareKey {
    /// The key of a label: its private scalar is the SHA-256 of the label with the first bit cleared, so
    /// that it is below the group's order, and one when that is zero. Anyone can compute it again, which is
    /// the point: it is test material and nothing trusts it.
    #[must_use]
    pub fn of_label(label: &[u8]) -> Self {
        let mut scalar = sha256(label);
        if let Some(first) = scalar.first_mut() {
            *first &= 0x7f;
        }
        if scalar == [0; 32]
            && let Some(last) = scalar.last_mut()
        {
            *last = 1;
        }
        #[expect(clippy::expect_used, reason = "the scalar is from 1 to n - 1, which is all the constructor asks")]
        Self(p256::ecdsa::SigningKey::from_slice(&scalar).expect("a scalar from 1 to n - 1"))
    }

    /// The public key's coordinates, `x` and `y`, each 32 bytes, big-endian.
    #[must_use]
    pub fn coordinates(&self) -> ([u8; 32], [u8; 32]) {
        // SEC 1's uncompressed form: `04`, then `x`, then `y`.
        let point = self.0.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let part = |from: usize| {
            let mut out = [0_u8; 32];
            if let Some(found) = bytes.get(from..from.saturating_add(32)) {
                out.copy_from_slice(found);
            }
            out
        };
        (part(1), part(33))
    }

    /// The signature's two integers, `r` and `s`, over the SHA-256 of `signed`, with the deterministic nonce
    /// of RFC 6979: the same bytes every time.
    #[must_use]
    pub fn sign(&self, signed: &[u8]) -> ([u8; 32], [u8; 32]) {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        #[expect(clippy::expect_used, reason = "a 32-byte hash and a valid key: the signer has nothing to refuse")]
        let signature: p256::ecdsa::Signature = self.0.sign_prehash(&sha256(signed)).expect("a signature");
        let (r, s) = signature.split_bytes();
        (r.into(), s.into())
    }
}

#[cfg(test)]
mod tests;
