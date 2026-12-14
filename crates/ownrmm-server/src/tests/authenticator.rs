//! A software authenticator for the tests: what a browser and its passkey do between the two requests of a
//! ceremony, so that a test can go through the server's sockets with a challenge the server has just drawn.
//!
//! It answers creation options with what `navigator.credentials.create()` returns, and request options with
//! what `navigator.credentials.get()` returns, each as `PublicKeyCredential.toJSON()` writes it (WebAuthn,
//! section 5.1). The key is ES256 and is the key of a label, so anyone can compute it again: it is test
//! material, exists only with `ownrmm-db`'s `test-support`, and nothing trusts it. The arithmetic of the
//! signature is `ownrmm-db`'s; everything around it is written here, as an authenticator would write it and
//! not as the server reads it.

use ownrmm_db::credentials::SoftwareKey;
use ownrmm_proto::encoding::{b64_decode, b64_encode, sha256};
use ownrmm_proto::webauthn::{CoseKey, rp_id_hash};
use serde_json::{Value, json};

/// User present.
const UP: u8 = 0x01;
/// User verified.
const UV: u8 = 0x04;
/// Attested credential data follows.
const AT: u8 = 0x40;

/// What a test may get wrong on purpose. Everything else is as a browser sends it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Fault {
    /// The origin the client data names, in place of the console's.
    pub(crate) origin: Option<String>,
    /// A challenge in place of the one the options gave.
    pub(crate) challenge: Option<String>,
    /// Leave the user-verified flag clear.
    pub(crate) unverified: bool,
    /// Sign with this key in place of the credential's own.
    pub(crate) signed_by: Option<SoftwareKey>,
    /// A user handle in place of the one the credential was made for.
    pub(crate) user_handle: Option<Vec<u8>>,
}

/// One passkey: a key, the credential id it goes by, the account it was made for, and its signature counter.
#[derive(Debug, Clone)]
pub(crate) struct Authenticator {
    key: SoftwareKey,
    credential_id: Vec<u8>,
    user_handle: Vec<u8>,
    sign_count: u32,
}

/// A CBOR byte string, with its length in the shortest form.
fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    match bytes.len() {
        length @ 0..=23 => out.push(0x40 | u8::try_from(length).expect("under 24")),
        length @ 24..=255 => out.extend_from_slice(&[0x58, u8::try_from(length).expect("one byte")]),
        length => {
            out.push(0x59);
            out.extend_from_slice(&u16::try_from(length).expect("two bytes").to_be_bytes());
        }
    }
    out.extend_from_slice(bytes);
}

/// A short CBOR text string.
fn cbor_text(out: &mut Vec<u8>, text: &str) {
    out.push(0x60 | u8::try_from(text.len()).expect("under 24"));
    out.extend_from_slice(text.as_bytes());
}

/// One DER integer: no leading zero byte but the one a set first bit needs.
fn der_integer(out: &mut Vec<u8>, value: &[u8; 32]) {
    let first = value.iter().position(|byte| *byte != 0).unwrap_or(31);
    let digits = &value[first..];
    let padded = digits[0] & 0x80 != 0;
    out.push(0x02);
    out.push(u8::try_from(digits.len() + usize::from(padded)).expect("under 34"));
    if padded {
        out.push(0);
    }
    out.extend_from_slice(digits);
}

/// An `Ecdsa-Sig-Value` (RFC 3279, section 2.2.3).
fn der_signature(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut integers = Vec::new();
    der_integer(&mut integers, r);
    der_integer(&mut integers, s);
    let mut out = vec![0x30, u8::try_from(integers.len()).expect("under 128")];
    out.extend_from_slice(&integers);
    out
}

fn text<'a>(options: &'a Value, pointer: &str) -> &'a str {
    options.pointer(pointer).and_then(Value::as_str).unwrap_or_else(|| panic!("the options have no {pointer}"))
}

impl Authenticator {
    /// The passkey of a label, not yet registered anywhere.
    pub(crate) fn new(label: &str) -> Self {
        let credential_id = sha256(format!("credential id of {label}").as_bytes())[..20].to_vec();
        Self { key: SoftwareKey::of_label(label.as_bytes()), credential_id, user_handle: Vec::new(), sign_count: 0 }
    }

    pub(crate) fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    pub(crate) fn key(&self) -> &SoftwareKey {
        &self.key
    }

    fn cose_key(&self) -> Vec<u8> {
        let (x, y) = self.key.coordinates();
        CoseKey::Es256 { x, y }.to_bytes()
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false }).to_string().into_bytes()
    }

    fn envelope(&self, response: &Value) -> Value {
        let id = b64_encode(&self.credential_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": response,
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform"
        })
    }

    /// What `navigator.credentials.create()` returns for creation options, as `toJSON()` writes it, with no
    /// attestation. The passkey remembers the account the options named, as a discoverable credential does.
    pub(crate) fn register(&mut self, origin: &str, options: &Value, fault: &Fault) -> Value {
        self.user_handle = b64_decode(text(options, "/user/id"), 64).expect("a user handle");
        let challenge = fault.challenge.clone().unwrap_or_else(|| text(options, "/challenge").to_owned());
        let origin = fault.origin.as_deref().unwrap_or(origin);
        let client_data = Self::client_data("webauthn.create", &challenge, origin);

        // Authenticator data: the RP ID's hash, the flags, the counter, then the attested credential: an
        // AAGUID of zeros, the credential id's length and the id, and the COSE key.
        let mut data = rp_id_hash(text(options, "/rp/id")).to_vec();
        data.push(UP | AT | if fault.unverified { 0 } else { UV });
        data.extend_from_slice(&self.sign_count.to_be_bytes());
        data.extend_from_slice(&[0; 16]);
        data.extend_from_slice(&u16::try_from(self.credential_id.len()).expect("a short id").to_be_bytes());
        data.extend_from_slice(&self.credential_id);
        data.extend_from_slice(&self.cose_key());

        // The attestation object: `{"fmt": "none", "attStmt": {}, "authData": <bytes>}`.
        let mut attestation = vec![0xa3];
        cbor_text(&mut attestation, "fmt");
        cbor_text(&mut attestation, "none");
        cbor_text(&mut attestation, "attStmt");
        attestation.push(0xa0);
        cbor_text(&mut attestation, "authData");
        cbor_bytes(&mut attestation, &data);

        self.envelope(&json!({
            "clientDataJSON": b64_encode(&client_data),
            "attestationObject": b64_encode(&attestation),
            // The copies `toJSON()` adds, which the server declares and never reads (OA-61).
            "authenticatorData": b64_encode(&data),
            "publicKeyAlgorithm": -7,
            "transports": ["internal"]
        }))
    }

    /// What `navigator.credentials.get()` returns for request options, as `toJSON()` writes it. The counter
    /// goes up by one each time, as an authenticator's does.
    pub(crate) fn assert(&mut self, origin: &str, options: &Value, fault: &Fault) -> Value {
        let challenge = fault.challenge.clone().unwrap_or_else(|| text(options, "/challenge").to_owned());
        let origin = fault.origin.as_deref().unwrap_or(origin);
        let client_data = Self::client_data("webauthn.get", &challenge, origin);
        self.sign_count += 1;
        let mut data = rp_id_hash(text(options, "/rpId")).to_vec();
        data.push(UP | if fault.unverified { 0 } else { UV });
        data.extend_from_slice(&self.sign_count.to_be_bytes());

        // The signature covers the authenticator data and the hash of the client data, as they are sent.
        let mut signed = data.clone();
        signed.extend_from_slice(&sha256(&client_data));
        let (r, s) = fault.signed_by.as_ref().unwrap_or(&self.key).sign(&signed);
        let user_handle = fault.user_handle.as_deref().unwrap_or(&self.user_handle);
        self.envelope(&json!({
            "clientDataJSON": b64_encode(&client_data),
            "authenticatorData": b64_encode(&data),
            "signature": b64_encode(&der_signature(&r, &s)),
            "userHandle": b64_encode(user_handle)
        }))
    }
}

#[test]
fn a_signature_is_written_as_strict_der_whatever_its_integers_begin_with() {
    let (mut high, mut low) = ([0_u8; 32], [0_u8; 32]);
    (high[0], low[31]) = (0x80, 0x7f);
    assert_eq!(der_signature(&high, &low)[..6], [0x30, 0x26, 0x02, 0x21, 0x00, 0x80]);
    assert_eq!(der_signature(&low, &low), [0x30, 0x06, 0x02, 0x01, 0x7f, 0x02, 0x01, 0x7f]);
    // The server's own reader, which is strict, reads what this writes for a real signature.
    let key = SoftwareKey::of_label(b"der");
    for message in [&b"one"[..], b"two", b"three", b"four"] {
        let (r, s) = key.sign(message);
        let read = ownrmm_proto::webauthn::EcdsaSignature::read(&der_signature(&r, &s)).expect("strict DER");
        assert_eq!((read.r(), read.s()), (&r, &s));
    }
}
