//! The readers of a WebAuthn response (`docs/spec/operator-accounts.md`, OA-8).
//!
//! A WebAuthn response is bytes from a browser: JSON that holds base64url, which holds JSON, a fixed binary
//! layout and CBOR. Everything that reads those bytes is here, pure, and nothing else in the workspace reads
//! them. Each reader gives a typed value or one [`Reason`] of OA-44's closed list.
//!
//! | Reader | Reads | Rules |
//! | --- | --- | --- |
//! | [`AssertionResponse::read`], [`RegistrationResponse::read`] | The request's `credential` object | OA-46, OA-61 |
//! | [`ClientData::read`] | `clientDataJSON`, through [`crate::json`] and no second parser | OA-47 |
//! | [`AuthenticatorData::read`] | Authenticator data, its flags and exactly what follows them | OA-50 to OA-53, OA-63 |
//! | [`AuthenticatorData::check_extensions`] | The extension outputs of the authenticator and of the client | OA-54 |
//! | [`AttestationObject::read`], [`AttestationObject::statement`] | The attestation object and its statement's shape | OA-63, OA-66 |
//! | [`CoseKey::read`] | A credential public key, new or stored | OA-56, OA-64, OA-65 |
//! | [`EcdsaSignature::read`] | An ES256 signature's DER | OA-57 |
//!
//! # Who decides which reason
//!
//! A reader decides every reason that the response's own bytes settle, together with the one fact that is
//! fixed when the server starts, the RP ID: `encoding`, `rp_id`, `flags`, `user_presence`,
//! `user_verification`, `extension`, `algorithm`; `backup_flags` for a credential that says it is backed up
//! and not eligible; `key` for everything about a key but whether its point is on the curve; `attestation`
//! for a statement of a shape the server does not accept; and `signature` for an ES256 signature that is
//! not strict DER or whose integers are out of range. The verifier
//! (`ownrmm_db::credentials`) decides every reason that needs something the server holds or a signature
//! library, and calls the readers in the order OA-44 and OA-63 fix. No reader is a verifier: a value read
//! here proves nothing about who sent it.
//!
//! # Untrusted bytes
//!
//! No reader panics, whatever it is given, and each bounds its input before it reads it. A [`Reason`] carries
//! none of the input, and no `Debug` output of this module shows a signature, a key, a credential id or
//! anything else a request sent: sizes only (PR-144).

mod attestation;
mod authenticator;
mod cbor;
mod client;
mod cose;
mod signature;

use std::fmt;

pub use attestation::{AttestationObject, Statement};
pub use authenticator::{Attested, AuthenticatorData, Expect};
pub use client::{AssertionResponse, ClientData, RegistrationResponse};
pub use cose::CoseKey;
pub use signature::EcdsaSignature;

use crate::encoding::sha256;

/// The most bytes a credential id may have, and so `rawId` decoded (OA-6, OA-46). The fewest is one.
pub const CREDENTIAL_ID_BYTES: usize = 1023;
/// The most bytes `clientDataJSON` may decode to (OA-46).
pub const CLIENT_DATA_BYTES: usize = 1024;
/// The fewest bytes authenticator data has: 32 of hash, one of flags and four of counter (OA-50).
pub const AUTHENTICATOR_DATA_MIN_BYTES: usize = 37;
/// The most bytes an assertion's `authenticatorData` may decode to (OA-46).
pub const AUTHENTICATOR_DATA_BYTES: usize = 256;
/// The most bytes `signature` may decode to (OA-46). The fewest is one.
pub const SIGNATURE_BYTES: usize = 512;
/// The most bytes `userHandle` may decode to (OA-46).
pub const USER_HANDLE_BYTES: usize = 64;
/// The most bytes `attestationObject` may decode to (OA-61).
pub const ATTESTATION_OBJECT_BYTES: usize = 4096;

/// Why a WebAuthn response is refused: OA-44's closed list, in its order.
///
/// The reason is written in the audit entry of a failed sign-in or step-up. It is never in a response: a
/// caller learns that a response was refused, and not why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// The ceremony is unknown, expired, consumed, another purpose's or bound to something else (OA-45).
    Ceremony,
    /// The setup token is not good (OA-27, OA-45).
    Setup,
    /// The operator is disabled (OA-45, OA-55).
    Disabled,
    /// Some part of the response is not what its format says (OA-46, OA-47, OA-50, OA-51, OA-63, OA-64).
    Encoding,
    /// The client data's `type` is not this ceremony's (OA-48, OA-62).
    Type,
    /// The client data's `challenge` is not the ceremony's (OA-48).
    Challenge,
    /// The client data's `origin` is not the operator origin (OA-48).
    Origin,
    /// The credential was used from a frame (OA-49).
    CrossOrigin,
    /// The authenticator data is for another relying party (OA-50).
    RpId,
    /// A reserved flag is set, or attested data is where it may not be or missing where it must be (OA-51).
    Flags,
    /// The user was not present (OA-52).
    UserPresence,
    /// The user was not verified (OA-52).
    UserVerification,
    /// Backed up and not eligible, or an eligibility that is not the record's (OA-53).
    BackupFlags,
    /// An extension output the server does not accept (OA-54).
    Extension,
    /// The user handle is missing, or is not the operator's (OA-55).
    UserHandle,
    /// Nobody has the credential (OA-55).
    UnknownCredential,
    /// The credential is another operator's (OA-55).
    Ownership,
    /// The key names an algorithm the server did not offer (OA-65).
    Algorithm,
    /// The key is not exactly one of the two the server accepts (OA-56, OA-63, OA-65).
    Key,
    /// The signature does not verify (OA-57).
    Signature,
    /// The counter did not go up (OA-58).
    Counter,
    /// An attestation the server cannot verify (OA-66). A registration's alone.
    Attestation,
    /// Some operator's passkey already has the credential id (OA-67, OA-68). A registration's or a
    /// confirmation's.
    DuplicateCredential,
    /// The operator already has as many passkeys as they may (OA-67, OA-68). A registration's or a
    /// confirmation's.
    Limit,
}

impl Reason {
    /// Every reason, in OA-44's order.
    pub const ALL: [Self; 24] = [
        Self::Ceremony,
        Self::Setup,
        Self::Disabled,
        Self::Encoding,
        Self::Type,
        Self::Challenge,
        Self::Origin,
        Self::CrossOrigin,
        Self::RpId,
        Self::Flags,
        Self::UserPresence,
        Self::UserVerification,
        Self::BackupFlags,
        Self::Extension,
        Self::UserHandle,
        Self::UnknownCredential,
        Self::Ownership,
        Self::Algorithm,
        Self::Key,
        Self::Signature,
        Self::Counter,
        Self::Attestation,
        Self::DuplicateCredential,
        Self::Limit,
    ];

    /// The word OA-44 gives the reason: what an audit entry holds.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ceremony => "ceremony",
            Self::Setup => "setup",
            Self::Disabled => "disabled",
            Self::Encoding => "encoding",
            Self::Type => "type",
            Self::Challenge => "challenge",
            Self::Origin => "origin",
            Self::CrossOrigin => "cross_origin",
            Self::RpId => "rp_id",
            Self::Flags => "flags",
            Self::UserPresence => "user_presence",
            Self::UserVerification => "user_verification",
            Self::BackupFlags => "backup_flags",
            Self::Extension => "extension",
            Self::UserHandle => "user_handle",
            Self::UnknownCredential => "unknown_credential",
            Self::Ownership => "ownership",
            Self::Algorithm => "algorithm",
            Self::Key => "key",
            Self::Signature => "signature",
            Self::Counter => "counter",
            Self::Attestation => "attestation",
            Self::DuplicateCredential => "duplicate_credential",
            Self::Limit => "limit",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Reason {}

/// The SHA-256 of an RP ID: what the first 32 bytes of authenticator data must be (OA-50). The RP ID is
/// fixed when the server starts (OA-3), so the server computes this once.
#[must_use]
pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    sha256(rp_id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oa_44_every_reason_has_one_word_and_the_list_is_in_the_rules_order() {
        let words: Vec<&str> = Reason::ALL.iter().map(|reason| reason.as_str()).collect();
        assert_eq!(
            words,
            [
                "ceremony",
                "setup",
                "disabled",
                "encoding",
                "type",
                "challenge",
                "origin",
                "cross_origin",
                "rp_id",
                "flags",
                "user_presence",
                "user_verification",
                "backup_flags",
                "extension",
                "user_handle",
                "unknown_credential",
                "ownership",
                "algorithm",
                "key",
                "signature",
                "counter",
                "attestation",
                "duplicate_credential",
                "limit",
            ]
        );
        let mut sorted = Reason::ALL;
        sorted.sort();
        assert_eq!(sorted, Reason::ALL, "the variants are declared in OA-44's order");
        assert_eq!(Reason::Encoding.to_string(), "encoding");
    }
}
