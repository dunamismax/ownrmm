//! Enrollment: `docs/spec/protocol.md`, section 5.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::encoding::{
    Arch, FixedBytes, Id, OsFamily, Sha256Hex, Version, b64_decode, b64_encode, require, text_within,
};
use crate::error::{DecodeError, EncodeError};
use crate::json;
use crate::limits::{ENROLL_REQUEST_BYTES, ENROLL_RESPONSE_BYTES};
use crate::sign::{Envelope, KeyFamily, PublicKey, Purpose, SigningKey};

/// The text every enrollment token starts with (PR-27).
pub const TOKEN_PREFIX: &str = "ownrmm-enroll-v1.";

/// An enrollment token (PR-27). It is a secret: `Debug` never shows it, and the server stores only its hash.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentToken(String);

impl EnrollmentToken {
    /// Makes a token from 32 bytes that the caller took from a cryptographic random source.
    #[must_use]
    pub fn from_random(bytes: &[u8; 32]) -> Self {
        Self(format!("{TOKEN_PREFIX}{}", b64_encode(bytes)))
    }

    /// Reads a token.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] unless the text is the prefix followed by 32 bytes in base64url.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        let random = text.strip_prefix(TOKEN_PREFIX).ok_or(DecodeError::Invalid)?;
        let bytes = b64_decode(random, 32).map_err(|_| DecodeError::Invalid)?;
        require(bytes.len() == 32)?;
        Ok(Self(text.to_owned()))
    }

    /// The token's text. Show it once and store it nowhere.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The SHA-256 of the whole token string: what the server stores, and what the proof repeats.
    #[must_use]
    pub fn sha256(&self) -> Sha256Hex {
        Sha256Hex::of(self.0.as_bytes())
    }
}

impl fmt::Debug for EnrollmentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnrollmentToken(..)")
    }
}

/// The body of `POST /v1/agent/enroll` (PR-30).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// The token string.
    pub token: String,
    /// An envelope with purpose `ownrmm.v1.enroll` and an empty `key_id`.
    pub proof: Envelope,
}

impl fmt::Debug for EnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollRequest").field("token", &"..").field("proof", &self.proof).finish()
    }
}

/// What the key being enrolled signs (PR-31).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollPayload {
    /// The agent's public key.
    pub public_key: FixedBytes<32>,
    /// SHA-256 of the token string.
    pub token_sha256: Sha256Hex,
    /// The agent origin's hostname, lowercase.
    pub audience: String,
    /// The machine's name: at most 255 bytes. Display only, never trusted.
    pub hostname: String,
    /// The operating-system family.
    pub os_family: OsFamily,
    /// The processor architecture.
    pub arch: Arch,
    /// The agent's version.
    pub agent_version: Version,
    /// The agent's clock. Recorded, never used to accept or refuse.
    pub time_ms: u64,
}

impl EnrollPayload {
    fn validate(&self) -> Result<(), DecodeError> {
        text_within(&self.audience, 253)?;
        require(!self.audience.is_empty() && !self.audience.bytes().any(|byte| byte.is_ascii_uppercase()))?;
        text_within(&self.hostname, 255)
    }
}

/// The body of a successful enrollment (PR-38).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// The new device, or the same one again for a repeated request (PR-35).
    pub device_id: Id,
    /// The server's clock.
    pub server_time_ms: u64,
}

impl EnrollResponse {
    /// Writes the response body.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when a value is outside what the decoder accepts.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        json::encode(self, ENROLL_RESPONSE_BYTES)
    }

    /// Reads the response body, as the agent does.
    ///
    /// # Errors
    ///
    /// A [`DecodeError`]; the body is at most 4 KiB (PR-131).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        json::decode(bytes, ENROLL_RESPONSE_BYTES)
    }
}

/// The body of every error response under the agent origin (PR-39, PR-42).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// `enrollment_refused`, `bad_request` or `unsupported_protocol`.
    pub error: String,
    /// With `unsupported_protocol`: the subprotocols the server speaks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported: Option<Vec<String>>,
}

impl ErrorBody {
    /// The one answer to every enrollment the token or the key did not allow (PR-39).
    pub const ENROLLMENT_REFUSED: &'static str = "enrollment_refused";
    /// A body that is not valid under section 3.
    pub const BAD_REQUEST: &'static str = "bad_request";
    /// No protocol version in common (PR-42).
    pub const UNSUPPORTED_PROTOCOL: &'static str = "unsupported_protocol";

    /// Writes the error body.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the body breaks its own limits.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        self.validate()?;
        json::encode(self, ENROLL_RESPONSE_BYTES)
    }

    /// Reads an error body, as the agent does.
    ///
    /// # Errors
    ///
    /// A [`DecodeError`]; the body is at most 4 KiB (PR-131).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let body: Self = json::decode(bytes, ENROLL_RESPONSE_BYTES)?;
        body.validate()?;
        Ok(body)
    }

    fn validate(&self) -> Result<(), DecodeError> {
        text_within(&self.error, 32)?;
        if let Some(supported) = &self.supported {
            require(supported.len() <= 8 && supported.iter().all(|name| name.len() <= 64))?;
        }
        Ok(())
    }
}

/// What the agent states about itself when it enrolls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollFacts {
    /// The agent origin's hostname, lowercase, as the agent is configured.
    pub audience: String,
    /// The machine's name.
    pub hostname: String,
    /// The operating-system family.
    pub os_family: OsFamily,
    /// The processor architecture.
    pub arch: Arch,
    /// The agent's version.
    pub agent_version: Version,
    /// The agent's clock.
    pub time_ms: u64,
}

/// Builds the enrollment request body: the token, and a proof signed by the key being enrolled (PR-30).
///
/// # Errors
///
/// [`EncodeError`] when the key is not a device key or a fact breaks a limit of PR-31.
pub fn build_enroll_request(
    key: &SigningKey,
    token: &EnrollmentToken,
    facts: EnrollFacts,
) -> Result<Vec<u8>, EncodeError> {
    let payload = EnrollPayload {
        public_key: FixedBytes(key.public_key().to_bytes()),
        token_sha256: token.sha256(),
        audience: facts.audience,
        hostname: facts.hostname,
        os_family: facts.os_family,
        arch: facts.arch,
        agent_version: facts.agent_version,
        time_ms: facts.time_ms,
    };
    payload.validate()?;
    let payload_bytes = json::encode(&payload, ENROLL_REQUEST_BYTES)?;
    let proof =
        Envelope::seal(key, Purpose::Enroll, "", payload_bytes).map_err(|_| EncodeError(DecodeError::Invalid))?;
    json::encode(&EnrollRequest { token: token.expose().to_owned(), proof }, ENROLL_REQUEST_BYTES)
}

/// How the server answers an enrollment request it could not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollError {
    /// `413`: the body is over 8 KiB.
    TooLarge,
    /// `400` `bad_request`: the body is not valid under section 3.
    BadRequest,
    /// `403` `enrollment_refused`: the one answer to everything that depends on the token or the key (PR-39).
    Refused,
}

/// An enrollment request whose proof has been verified. The token's own state (PR-34 to PR-37) is still the
/// server's to check, in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnrollment {
    /// The token, well formed. Look it up by [`EnrollmentToken::sha256`].
    pub token: EnrollmentToken,
    /// The key that signed the proof: the device's key from now on.
    pub public_key: PublicKey,
    /// The verified payload.
    pub payload: EnrollPayload,
}

/// Verifies an enrollment request (PR-33): the proof is signed by the key it names, the token it names is
/// the token that was sent, and it was made for this server.
///
/// # Errors
///
/// The [`EnrollError`] that says which of the three responses of PR-39 to send.
pub fn verify_enroll_request(body: &[u8], audience: &str) -> Result<VerifiedEnrollment, EnrollError> {
    let request: EnrollRequest = json::decode(body, ENROLL_REQUEST_BYTES).map_err(|error| match error {
        DecodeError::TooLarge => EnrollError::TooLarge,
        _ => EnrollError::BadRequest,
    })?;
    let token = EnrollmentToken::parse(&request.token).map_err(|_| EnrollError::Refused)?;
    if !request.proof.key_id.is_empty() {
        return Err(EnrollError::Refused);
    }
    // PR-33: the one place a member of an unverified payload is read, to find the key that must have signed
    // it. Nothing else is used until the signature has been checked against that key.
    let unverified = request.proof.unverified_payload(Purpose::Enroll).map_err(|_| EnrollError::Refused)?;
    let claimed: EnrollPayload = json::decode(unverified, ENROLL_REQUEST_BYTES).map_err(|_| EnrollError::Refused)?;
    let public_key =
        PublicKey::from_bytes(KeyFamily::Device, &claimed.public_key.0).map_err(|_| EnrollError::Refused)?;
    let verified = request.proof.open(Purpose::Enroll, &public_key).map_err(|_| EnrollError::Refused)?;
    let payload: EnrollPayload = json::decode(verified, ENROLL_REQUEST_BYTES).map_err(|_| EnrollError::Refused)?;
    payload.validate().map_err(|_| EnrollError::Refused)?;
    if payload.token_sha256 != token.sha256() || payload.audience != audience {
        return Err(EnrollError::Refused);
    }
    Ok(VerifiedEnrollment { token, public_key, payload })
}
