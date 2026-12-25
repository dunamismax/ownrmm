//! Signatures and envelopes: `docs/spec/protocol.md`, section 4.
//!
//! Every signature is pure Ed25519 over `purpose || 0x00 || payload` (PR-21), verified strictly (PR-20), by
//! a verifier written for one purpose (PR-24), with a key of the one family that purpose belongs to (PR-26). The one
//! exception in form is a file that people check with OpenSSH's own tool (`UP-42`).

use std::fmt;

use ed25519_dalek::Signer as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha512};

use crate::encoding::{Bytes, FixedBytes, hex_encode, sha256};

/// What a signature is for (PR-22). A signature made for one purpose is refused for any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// `ownrmm.v1.enroll`: an agent proves it holds the key it is enrolling.
    Enroll,
    /// `ownrmm.v1.handshake`: a device proves its identity on a new connection.
    Handshake,
    /// `ownrmm.v1.release-manifest`: the owner's release key vouches for an agent release.
    ReleaseManifest,
    /// `ownrmm.v1.release-files`: the owner's release key vouches for the files that people download (`UP-42`). It has
    /// OpenSSH's form and is no envelope: [`SigningKey::sign_file`].
    ReleaseFiles,
    /// `ownrmm.v1.script`: an operator allows one run of one script on one PC (`SI-15`).
    Script,
    /// `ownrmm.v1.withdrawal`: an operator takes such a statement back (`SI-21`).
    Withdrawal,
    /// `ownrmm.v1.protection`: an operator allows less protection, a removal of the agent or a restart (`PF-13`,
    /// `PF-14`, `PF-23`, `PF-24`).
    Protection,
    /// `ownrmm.v1.operator-keys`: a tenant's root key names the operator keys it trusts (`SI-11`).
    OperatorKeys,
    /// `ownrmm.v1.trust-change`: a tenant's root key takes one PC out of signed-script mode or gives it
    /// another root key (`SI-7`).
    TrustChange,
}

impl Purpose {
    /// Every purpose of v1.
    pub const ALL: [Self; 9] = [
        Self::Enroll,
        Self::Handshake,
        Self::ReleaseManifest,
        Self::ReleaseFiles,
        Self::Script,
        Self::Withdrawal,
        Self::Protection,
        Self::OperatorKeys,
        Self::TrustChange,
    ];

    /// The purpose string that is signed and that travels in an envelope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enroll => "ownrmm.v1.enroll",
            Self::Handshake => "ownrmm.v1.handshake",
            Self::ReleaseManifest => "ownrmm.v1.release-manifest",
            Self::ReleaseFiles => "ownrmm.v1.release-files",
            Self::Script => "ownrmm.v1.script",
            Self::Withdrawal => "ownrmm.v1.withdrawal",
            Self::Protection => "ownrmm.v1.protection",
            Self::OperatorKeys => "ownrmm.v1.operator-keys",
            Self::TrustChange => "ownrmm.v1.trust-change",
        }
    }

    /// The one family of key that may sign for this purpose (PR-26).
    #[must_use]
    pub const fn family(self) -> KeyFamily {
        match self {
            Self::Enroll | Self::Handshake => KeyFamily::Device,
            Self::ReleaseManifest | Self::ReleaseFiles => KeyFamily::Release,
            Self::Script | Self::Withdrawal | Self::Protection => KeyFamily::Operator,
            Self::OperatorKeys | Self::TrustChange => KeyFamily::TenantRoot,
        }
    }
}

/// What a key is for. A key signs, and verifies, only the purposes of its own family (PR-26).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyFamily {
    /// A device's identity key (D-11).
    Device,
    /// The owner's offline release key (D-12).
    Release,
    /// An operator's script-signing key (D-13).
    Operator,
    /// A tenant's offline root key (Q-10).
    TenantRoot,
}

/// Why a signature was not made or not accepted. It says which step refused and nothing about the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureError {
    /// The envelope names a purpose other than the verifier's own (PR-24, step 1).
    WrongPurpose,
    /// The key belongs to a family that does not sign this purpose (PR-26).
    WrongKeyFamily,
    /// The 32 bytes are not a public key this spec accepts: not a point, not the canonical encoding of one,
    /// or a point of small order (PR-20).
    BadPublicKey,
    /// The signature does not verify under PR-20.
    BadSignature,
    /// An envelope's `key_id` is longer than 64 characters (PR-23).
    BadKeyId,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongPurpose => "the envelope is for another purpose",
            Self::WrongKeyFamily => "the key is not of the family that signs this purpose",
            Self::BadPublicKey => "the public key is not acceptable",
            Self::BadSignature => "the signature does not verify",
            Self::BadKeyId => "the key hint is too long",
        })
    }
}

impl std::error::Error for SignatureError {}

fn signed_message(purpose: Purpose, payload: &[u8]) -> Vec<u8> {
    let tag = purpose.as_str().as_bytes();
    let mut message = Vec::with_capacity(tag.len() + 1 + payload.len());
    message.extend_from_slice(tag);
    message.push(0);
    message.extend_from_slice(payload);
    message
}

/// Appends `bytes` with their length before them, as RFC 4251, section 5, writes a string.
pub(crate) fn push_ssh_string(into: &mut Vec<u8>, bytes: &[u8]) {
    // Every caller passes a fixed text, a key, a hash or a signature.
    into.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    into.extend_from_slice(bytes);
}

/// The hash that [`SigningKey::sign_file`] uses, by its name in OpenSSH.
pub(crate) const SSH_HASH: &str = "sha512";

/// What a signature over a file covers, as OpenSSH's `PROTOCOL.sshsig`, section 3, lays it down. The purpose stands in it as
/// the namespace. It begins with `SSHSIG` and every other signed message with `ownrmm.v1.`, so neither is ever the other.
fn ssh_signed_message(purpose: Purpose, file: &[u8]) -> Vec<u8> {
    let mut message = b"SSHSIG".to_vec();
    push_ssh_string(&mut message, purpose.as_str().as_bytes());
    push_ssh_string(&mut message, b"");
    push_ssh_string(&mut message, SSH_HASH.as_bytes());
    push_ssh_string(&mut message, &Sha512::digest(file));
    message
}

/// A private key. It is made from 32 bytes that the caller takes from a cryptographic random source: this
/// crate is pure and reaches no random source of its own. The key is wiped from memory when dropped.
pub struct SigningKey {
    family: KeyFamily,
    inner: ed25519_dalek::SigningKey,
}

impl SigningKey {
    /// Makes the key whose seed is `seed` (RFC 8032, section 5.1.5).
    #[must_use]
    pub fn from_seed(family: KeyFamily, seed: &[u8; 32]) -> Self {
        Self { family, inner: ed25519_dalek::SigningKey::from_bytes(seed) }
    }

    /// The public half.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey { family: self.family, inner: self.inner.verifying_key() }
    }

    /// Signs `purpose || 0x00 || payload` (PR-21).
    ///
    /// # Errors
    ///
    /// [`SignatureError::WrongKeyFamily`] when this key's family does not sign `purpose` (PR-26).
    pub fn sign(&self, purpose: Purpose, payload: &[u8]) -> Result<[u8; 64], SignatureError> {
        if purpose.family() != self.family {
            return Err(SignatureError::WrongKeyFamily);
        }
        Ok(self.sign_bare(&signed_message(purpose, payload)))
    }

    /// Signs a whole file so that OpenSSH's `ssh-keygen -Y verify` can check it, which Windows brings along (`UP-42`).
    ///
    /// # Errors
    ///
    /// [`SignatureError::WrongPurpose`] for every purpose but [`Purpose::ReleaseFiles`], and
    /// [`SignatureError::WrongKeyFamily`] when this key's family does not sign it (PR-26).
    pub fn sign_file(&self, purpose: Purpose, file: &[u8]) -> Result<[u8; 64], SignatureError> {
        if purpose != Purpose::ReleaseFiles {
            return Err(SignatureError::WrongPurpose);
        }
        if purpose.family() != self.family {
            return Err(SignatureError::WrongKeyFamily);
        }
        Ok(self.sign_bare(&ssh_signed_message(purpose, file)))
    }

    /// Signs exactly `message`, with no purpose in front. Only [`Self::sign`], [`Self::sign_file`], which put it in, and the
    /// RFC 8032 vectors use it: nothing in OwnRMM is ever signed bare (PR-21).
    fn sign_bare(&self, message: &[u8]) -> [u8; 64] {
        self.inner.sign(message).to_bytes()
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the key itself.
        write!(f, "SigningKey({:?}, {})", self.family, self.public_key().key_id())
    }
}

/// A public key that has passed the checks of PR-20: it is a point, written in its one canonical encoding,
/// and not of small order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    family: KeyFamily,
    inner: ed25519_dalek::VerifyingKey,
}

impl PublicKey {
    /// Reads a public key of the given family.
    ///
    /// # Errors
    ///
    /// [`SignatureError::BadPublicKey`] when the bytes are not a point, are not the canonical encoding of the
    /// point they decode to, or are a point of small order.
    pub fn from_bytes(family: KeyFamily, bytes: &[u8; 32]) -> Result<Self, SignatureError> {
        let inner = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| SignatureError::BadPublicKey)?;
        // Encoding the decoded point again must give the same bytes, so one point has one public key.
        if inner.to_edwards().compress().to_bytes() != *bytes || inner.is_weak() {
            return Err(SignatureError::BadPublicKey);
        }
        Ok(Self { family, inner })
    }

    /// The key's 32 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    /// The key's family.
    #[must_use]
    pub const fn family(&self) -> KeyFamily {
        self.family
    }

    /// A short name for the key: the first 16 hexadecimal characters of the SHA-256 of its bytes (PR-97). It
    /// selects a candidate key and proves nothing.
    #[must_use]
    pub fn key_id(&self) -> String {
        let mut id = hex_encode(&sha256(&self.to_bytes()));
        id.truncate(16);
        id
    }

    /// Verifies a signature over `purpose || 0x00 || payload`, strictly (PR-20): `S` below the group order,
    /// `R` canonical and not of small order, and the equation without the cofactor.
    ///
    /// # Errors
    ///
    /// [`SignatureError::WrongKeyFamily`] when this key's family does not sign `purpose`, and
    /// [`SignatureError::BadSignature`] when the signature does not verify.
    pub fn verify(&self, purpose: Purpose, payload: &[u8], signature: &[u8; 64]) -> Result<(), SignatureError> {
        if purpose.family() != self.family {
            return Err(SignatureError::WrongKeyFamily);
        }
        self.verify_bare(&signed_message(purpose, payload), signature)
    }

    /// Verifies what [`SigningKey::sign_file`] made, strictly (PR-20).
    ///
    /// # Errors
    ///
    /// As [`SigningKey::sign_file`], and [`SignatureError::BadSignature`] when the signature does not verify.
    pub fn verify_file(&self, purpose: Purpose, file: &[u8], signature: &[u8; 64]) -> Result<(), SignatureError> {
        if purpose != Purpose::ReleaseFiles {
            return Err(SignatureError::WrongPurpose);
        }
        if purpose.family() != self.family {
            return Err(SignatureError::WrongKeyFamily);
        }
        self.verify_bare(&ssh_signed_message(purpose, file), signature)
    }

    /// Verifies a signature over exactly `message`, strictly. See [`SigningKey::sign_bare`].
    fn verify_bare(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), SignatureError> {
        let signature = ed25519_dalek::Signature::from_bytes(signature);
        self.inner.verify_strict(message, &signature).map_err(|_| SignatureError::BadSignature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({:?}, {})", self.family, self.key_id())
    }
}

/// A signed blob as it travels (PR-23): exactly these four members and no other (PR-132).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// The purpose string.
    pub purpose: String,
    /// A hint naming the key: at most 64 characters. It selects a candidate key and proves nothing.
    pub key_id: String,
    /// The payload bytes: exactly what was signed, after the purpose and a zero byte.
    pub payload: Bytes,
    /// The signature.
    pub signature: FixedBytes<64>,
}

impl Envelope {
    /// Signs `payload` for `purpose` and wraps it.
    ///
    /// # Errors
    ///
    /// [`SignatureError::WrongKeyFamily`] or [`SignatureError::BadKeyId`].
    pub fn seal(key: &SigningKey, purpose: Purpose, key_id: &str, payload: Vec<u8>) -> Result<Self, SignatureError> {
        if key_id.len() > 64 {
            return Err(SignatureError::BadKeyId);
        }
        let signature = key.sign(purpose, &payload)?;
        Ok(Self {
            purpose: purpose.as_str().to_owned(),
            key_id: key_id.to_owned(),
            payload: Bytes(payload),
            signature: FixedBytes(signature),
        })
    }

    /// Verifies the envelope for one purpose, in the order of PR-24, and returns the payload bytes that the
    /// signature covers. The caller parses those bytes only now, and then checks what binds the payload to
    /// its use (PR-25).
    ///
    /// # Errors
    ///
    /// [`SignatureError::WrongPurpose`] before any other check, then [`SignatureError::BadKeyId`],
    /// [`SignatureError::WrongKeyFamily`] or [`SignatureError::BadSignature`].
    pub fn open(&self, purpose: Purpose, key: &PublicKey) -> Result<&[u8], SignatureError> {
        let payload = self.unverified_payload(purpose)?;
        key.verify(purpose, payload, &self.signature.0)?;
        Ok(payload)
    }

    /// The payload bytes of an envelope for `purpose`, **not yet verified**.
    ///
    /// The one legitimate use is PR-33: an enrollment proof is verified with the public key found inside its
    /// own payload, so that member must be read first. Nothing else may be acted on before [`Self::open`]
    /// succeeds.
    ///
    /// # Errors
    ///
    /// [`SignatureError::WrongPurpose`] or [`SignatureError::BadKeyId`].
    pub fn unverified_payload(&self, purpose: Purpose) -> Result<&[u8], SignatureError> {
        if self.purpose != purpose.as_str() {
            return Err(SignatureError::WrongPurpose);
        }
        if self.key_id.len() > 64 {
            return Err(SignatureError::BadKeyId);
        }
        Ok(&self.payload.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    fn unhex(text: &str) -> Vec<u8> {
        if text == "-" {
            return Vec::new();
        }
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex")).collect()
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().expect("the right length")
    }

    /// The group order, little-endian (RFC 8032, section 5.1).
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    fn device_key(seed: u8) -> SigningKey {
        SigningKey::from_seed(KeyFamily::Device, &[seed; 32])
    }

    #[test]
    fn pr_19_key_generation_signing_and_verification_match_the_rfc_8032_vectors() {
        let vectors = include_str!("rfc8032-ed25519.txt");
        let mut checked = 0;
        for line in vectors.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<&str> = line.split(' ').collect();
            let [name, secret, public, message, signature] = fields[..] else {
                panic!("a vector has five fields: {line}")
            };
            let key = SigningKey::from_seed(KeyFamily::Device, &array(secret));
            let message = unhex(message);
            let signature: [u8; 64] = array(signature);
            assert_eq!(key.public_key().to_bytes(), array::<32>(public), "{name}: the public key");
            assert_eq!(key.sign_bare(&message), signature, "{name}: the signature");
            let public = PublicKey::from_bytes(KeyFamily::Device, &array(public)).expect("a good key");
            assert_eq!(public.verify_bare(&message, &signature), Ok(()), "{name}: verification");
            let mut other = message.clone();
            other.push(0);
            assert_eq!(
                public.verify_bare(&other, &signature),
                Err(SignatureError::BadSignature),
                "{name}: another message"
            );
            checked += 1;
        }
        assert_eq!(checked, 5, "TEST 1, 2, 3, 1024 and SHA(abc)");
    }

    #[test]
    fn pr_20_a_signature_whose_s_is_not_below_the_group_order_is_refused() {
        let key = device_key(1);
        let public = key.public_key();
        let good = key.sign(Purpose::Handshake, b"payload").expect("signs");
        assert_eq!(public.verify(Purpose::Handshake, b"payload", &good), Ok(()));
        // S + L is the same scalar modulo the group order: a verifier that does not check S accepts it.
        let mut malleated = good;
        let mut carry = 0u16;
        for (byte, order) in malleated[32..].iter_mut().zip(ORDER) {
            let sum = u16::from(*byte) + u16::from(order) + carry;
            *byte = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "S + L fits in 32 bytes");
        assert_ne!(malleated, good);
        assert_eq!(public.verify(Purpose::Handshake, b"payload", &malleated), Err(SignatureError::BadSignature));
    }

    #[test]
    fn pr_20_a_small_order_public_key_is_refused() {
        // The identity (y = 1), the point of order 2 (y = -1), and the two of order 4 (y = 0).
        for encoding in [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
        ] {
            assert_eq!(
                PublicKey::from_bytes(KeyFamily::Device, &array(encoding)).map(|_| ()),
                Err(SignatureError::BadPublicKey),
                "{encoding}"
            );
        }
    }

    #[test]
    fn pr_20_a_public_key_that_is_not_the_canonical_encoding_of_its_point_is_refused() {
        // y = p + k, for the few k that still fit in 255 bits, names the same point as y = k.
        let mut with_a_canonical_twin = 0;
        for k in 0u8..19 {
            for sign in [0u8, 0x80] {
                let mut canonical = [0u8; 32];
                canonical[0] = k;
                canonical[31] = sign;
                let mut non_canonical = [0xffu8; 32];
                non_canonical[0] = 0xed + k;
                non_canonical[31] = 0x7f | sign;
                assert_eq!(
                    PublicKey::from_bytes(KeyFamily::Device, &non_canonical).map(|_| ()),
                    Err(SignatureError::BadPublicKey),
                    "y = p + {k}, sign bit {sign:#x}"
                );
                if PublicKey::from_bytes(KeyFamily::Device, &canonical).is_ok() {
                    with_a_canonical_twin += 1;
                }
            }
        }
        // Some of those encodings name points that are good keys when written canonically, so the refusal
        // above is the canonical-encoding check and not only the small-order one.
        assert!(with_a_canonical_twin > 0);
        // x = 0 with the sign bit set: another second encoding of a point.
        let mut negative_zero = [0u8; 32];
        negative_zero[0] = 1;
        negative_zero[31] = 0x80;
        assert!(PublicKey::from_bytes(KeyFamily::Device, &negative_zero).is_err());
    }

    #[test]
    fn pr_21_a_signature_made_for_one_purpose_is_refused_for_any_other() {
        let device = device_key(1);
        let release = SigningKey::from_seed(KeyFamily::Release, &[1; 32]);
        let payload = b"{\"device_id\":\"x\"}";
        let handshake = device.sign(Purpose::Handshake, payload).expect("signs");
        // Same key, same payload, the other purpose of its family.
        assert_eq!(device.public_key().verify(Purpose::Enroll, payload, &handshake), Err(SignatureError::BadSignature));
        // A purpose of another family is refused before any arithmetic, for every pair (PR-26).
        for signer in [&device, &release] {
            for purpose in Purpose::ALL {
                let allowed = purpose.family() == signer.public_key().family();
                assert_eq!(signer.sign(purpose, payload).is_ok(), allowed, "{purpose:?}");
                let verified = signer.public_key().verify(purpose, payload, &handshake);
                if !allowed {
                    assert_eq!(verified, Err(SignatureError::WrongKeyFamily), "{purpose:?}");
                }
            }
        }
        // The same seed in two families is the same key bytes, and still not interchangeable.
        assert_eq!(device.public_key().to_bytes(), release.public_key().to_bytes());
        let manifest = release.sign(Purpose::ReleaseManifest, payload).expect("signs");
        assert_eq!(
            device.public_key().verify(Purpose::ReleaseManifest, payload, &manifest),
            Err(SignatureError::WrongKeyFamily)
        );
        // A signature over the bare payload, or with the separator moved, is not a signature for any purpose.
        let bare = device.sign_bare(payload);
        assert_eq!(device.public_key().verify(Purpose::Handshake, payload, &bare), Err(SignatureError::BadSignature));
        let shifted = device.sign_bare(b"ownrmm.v1.handshak\0e{\"device_id\":\"x\"}");
        assert_eq!(
            device.public_key().verify(Purpose::Handshake, payload, &shifted),
            Err(SignatureError::BadSignature)
        );
        // Every purpose string is a purpose of PR-21: 1 to 64 characters from a-z, 0-9, '.' and '-'.
        for purpose in Purpose::ALL {
            let text = purpose.as_str();
            assert!((1..=64).contains(&text.len()));
            assert!(
                text.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-')
            );
        }
    }

    #[test]
    fn pr_24_an_envelope_is_checked_for_its_purpose_first_and_covers_its_exact_bytes() {
        let key = device_key(3);
        // The payload is not even JSON: the signature covers bytes, and parsing comes after.
        let payload = b"  {\"b\":1, \"a\":2}  ".to_vec();
        let envelope = Envelope::seal(&key, Purpose::Handshake, "some-device", payload.clone()).expect("seals");
        assert_eq!(envelope.open(Purpose::Handshake, &key.public_key()), Ok(payload.as_slice()));
        assert_eq!(envelope.open(Purpose::Enroll, &key.public_key()), Err(SignatureError::WrongPurpose));
        // The purpose is refused first, even when the key could never verify it.
        let stranger = SigningKey::from_seed(KeyFamily::Release, &[9; 32]).public_key();
        assert_eq!(envelope.open(Purpose::Enroll, &stranger), Err(SignatureError::WrongPurpose));
        // The same JSON value written with other bytes is another payload.
        let mut reserialised = envelope.clone();
        reserialised.payload.0 = b"{\"a\":2,\"b\":1}".to_vec();
        assert_eq!(reserialised.open(Purpose::Handshake, &key.public_key()), Err(SignatureError::BadSignature));
        // A relabelled envelope does not verify under its new label.
        let mut relabelled = envelope.clone();
        relabelled.purpose = Purpose::Enroll.as_str().to_owned();
        assert_eq!(relabelled.open(Purpose::Enroll, &key.public_key()), Err(SignatureError::BadSignature));
        // Another key.
        assert_eq!(envelope.open(Purpose::Handshake, &device_key(4).public_key()), Err(SignatureError::BadSignature));
        assert_eq!(
            Envelope::seal(&key, Purpose::Handshake, &"k".repeat(65), Vec::new()).map(|_| ()),
            Err(SignatureError::BadKeyId)
        );
    }

    #[test]
    fn pr_132_an_envelope_has_exactly_its_four_members() {
        let key = device_key(3);
        let envelope = Envelope::seal(&key, Purpose::Handshake, "id", b"{}".to_vec()).expect("seals");
        let wire = String::from_utf8(json::encode(&envelope, 4096).expect("encodes")).expect("utf-8");
        assert_eq!(json::decode::<Envelope>(wire.as_bytes(), 4096), Ok(envelope));
        let extra = wire.replacen('{', "{\"extra\":1,", 1);
        assert_eq!(json::decode::<Envelope>(extra.as_bytes(), 4096), Err(crate::DecodeError::Invalid));
        for member in ["purpose", "key_id", "payload", "signature"] {
            let mut value: serde_json::Value = serde_json::from_str(&wire).expect("json");
            value.as_object_mut().expect("an object").remove(member);
            let missing = serde_json::to_vec(&value).expect("json");
            assert_eq!(json::decode::<Envelope>(&missing, 4096), Err(crate::DecodeError::Invalid), "without {member}");
        }
        // A signature of the wrong length, or with padding, is not an envelope.
        let short = wire.replace(&crate::encoding::b64_encode(&envelope_signature(&wire)), "AAAA");
        assert_eq!(json::decode::<Envelope>(short.as_bytes(), 4096), Err(crate::DecodeError::Invalid));
    }

    fn envelope_signature(wire: &str) -> [u8; 64] {
        json::decode::<Envelope>(wire.as_bytes(), 4096).expect("decodes").signature.0
    }

    #[test]
    fn a_key_never_shows_itself() {
        let key = device_key(5);
        let shown = format!("{key:?}");
        assert!(shown.starts_with("SigningKey(Device, "));
        assert!(!shown.contains(&crate::encoding::hex_encode(&[5; 32])));
        assert_eq!(key.public_key().key_id().len(), 16);
    }
}
