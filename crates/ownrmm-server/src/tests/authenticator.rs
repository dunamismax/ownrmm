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
/// Backup eligible.
const BE: u8 = 0x08;
/// Backup state.
const BS: u8 = 0x10;
/// Attested credential data follows.
const AT: u8 = 0x40;

/// What a test may get wrong on purpose. Everything else is as a browser sends it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Fault {
    /// The origin the client data names, in place of the console's.
    pub(crate) origin: Option<String>,
    /// A challenge in place of the one the options gave.
    pub(crate) challenge: Option<String>,
    /// The `type` in client data, in place of `webauthn.create` or `webauthn.get`.
    pub(crate) client_type: Option<String>,
    /// Set `crossOrigin: true` in client data.
    pub(crate) cross_origin: bool,
    /// Set `topOrigin` in client data.
    pub(crate) top_origin: Option<String>,
    /// The RP ID hashed into authenticator data, in place of the options' RP ID.
    pub(crate) rp_id: Option<String>,
    /// Leave the user-present flag clear.
    pub(crate) not_present: bool,
    /// Leave the user-verified flag clear.
    pub(crate) unverified: bool,
    /// Override the backup-eligible flag.
    pub(crate) backup_eligible: Option<bool>,
    /// Override the backup-state flag.
    pub(crate) backup_state: Option<bool>,
    /// Override the signature counter without advancing the authenticator's own counter.
    pub(crate) sign_count: Option<u32>,
    /// Sign with this key in place of the credential's own.
    pub(crate) signed_by: Option<SoftwareKey>,
    /// A user handle in place of the one the credential was made for.
    pub(crate) user_handle: Option<Vec<u8>>,
    /// Omit `userHandle` from the assertion response.
    pub(crate) omit_user_handle: bool,
    /// Override `rawId` and `id` in the outer credential JSON.
    pub(crate) raw_id: Option<Vec<u8>>,
    /// Override `clientExtensionResults`.
    pub(crate) client_extensions: Option<Value>,
}

/// One passkey: a key, the credential id it goes by, the account it was made for, and its signature counter.
#[derive(Debug, Clone)]
pub(crate) struct Authenticator {
    key: SoftwareKey,
    credential_id: Vec<u8>,
    user_handle: Vec<u8>,
    sign_count: u32,
    backup_eligible: bool,
    backup_state: bool,
    zero_counter: bool,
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
        Self {
            key: SoftwareKey::of_label(label.as_bytes()),
            credential_id,
            user_handle: Vec::new(),
            sign_count: 0,
            backup_eligible: false,
            backup_state: false,
            zero_counter: false,
        }
    }

    /// A synced passkey whose counter stays zero and whose backup flags start eligible and backed up.
    pub(crate) fn synced(label: &str) -> Self {
        Self { backup_eligible: true, backup_state: true, zero_counter: true, ..Self::new(label) }
    }

    pub(crate) fn set_backup_state(&mut self, backed_up: bool) {
        self.backup_state = backed_up;
    }

    pub(crate) fn sign_count(&self) -> u32 {
        self.sign_count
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

    fn client_data(kind: &str, challenge: &str, origin: &str, fault: &Fault) -> Vec<u8> {
        let mut obj = serde_json::Map::new();
        obj.insert("type".to_owned(), json!(fault.client_type.as_deref().unwrap_or(kind)));
        obj.insert("challenge".to_owned(), json!(challenge));
        obj.insert("origin".to_owned(), json!(origin));
        obj.insert("crossOrigin".to_owned(), json!(fault.cross_origin));
        if let Some(top) = &fault.top_origin {
            obj.insert("topOrigin".to_owned(), json!(top));
        }
        Value::Object(obj).to_string().into_bytes()
    }

    fn flags(&self, attested: bool, fault: &Fault) -> u8 {
        let up = if fault.not_present { 0 } else { UP };
        let uv = if fault.unverified { 0 } else { UV };
        let be = if fault.backup_eligible.unwrap_or(self.backup_eligible) { BE } else { 0 };
        let bs = if fault.backup_state.unwrap_or(self.backup_state) { BS } else { 0 };
        let at = if attested { AT } else { 0 };
        up | uv | be | bs | at
    }

    fn envelope(&self, response: &Value, fault: &Fault) -> Value {
        let id = b64_encode(fault.raw_id.as_deref().unwrap_or(&self.credential_id));
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": response,
            "clientExtensionResults": fault.client_extensions.clone().unwrap_or_else(|| json!({})),
            "authenticatorAttachment": "platform"
        })
    }

    /// What `navigator.credentials.create()` returns for creation options, as `toJSON()` writes it, with no
    /// attestation. The passkey remembers the account the options named, as a discoverable credential does.
    pub(crate) fn register(&mut self, origin: &str, options: &Value, fault: &Fault) -> Value {
        self.user_handle = b64_decode(text(options, "/user/id"), 64).expect("a user handle");
        let challenge = fault.challenge.clone().unwrap_or_else(|| text(options, "/challenge").to_owned());
        let origin = fault.origin.as_deref().unwrap_or(origin);
        let client_data = Self::client_data("webauthn.create", &challenge, origin, fault);

        // Authenticator data: the RP ID's hash, the flags, the counter, then the attested credential: an
        // AAGUID of zeros, the credential id's length and the id, and the COSE key.
        let rp_id = fault.rp_id.as_deref().unwrap_or_else(|| text(options, "/rp/id"));
        let mut data = rp_id_hash(rp_id).to_vec();
        data.push(self.flags(true, fault));
        data.extend_from_slice(&fault.sign_count.unwrap_or(self.sign_count).to_be_bytes());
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

        self.envelope(
            &json!({
                "clientDataJSON": b64_encode(&client_data),
                "attestationObject": b64_encode(&attestation),
                // The copies `toJSON()` adds, which the server declares and never reads (OA-61).
                "authenticatorData": b64_encode(&data),
                "publicKeyAlgorithm": -7,
                "transports": ["internal"]
            }),
            fault,
        )
    }

    /// What `navigator.credentials.get()` returns for request options, as `toJSON()` writes it. The counter
    /// goes up by one each time unless this is a synced passkey or `fault.sign_count` overrides it.
    pub(crate) fn assert(&mut self, origin: &str, options: &Value, fault: &Fault) -> Value {
        let challenge = fault.challenge.clone().unwrap_or_else(|| text(options, "/challenge").to_owned());
        let origin = fault.origin.as_deref().unwrap_or(origin);
        let client_data = Self::client_data("webauthn.get", &challenge, origin, fault);
        let counter = match fault.sign_count {
            Some(explicit) => explicit,
            None if self.zero_counter => 0,
            None => {
                self.sign_count += 1;
                self.sign_count
            }
        };
        let rp_id = fault.rp_id.as_deref().unwrap_or_else(|| text(options, "/rpId"));
        let mut data = rp_id_hash(rp_id).to_vec();
        data.push(self.flags(false, fault));
        data.extend_from_slice(&counter.to_be_bytes());

        // The signature covers the authenticator data and the hash of the client data, as they are sent.
        let mut signed = data.clone();
        signed.extend_from_slice(&sha256(&client_data));
        let (r, s) = fault.signed_by.as_ref().unwrap_or(&self.key).sign(&signed);
        let mut response = serde_json::Map::new();
        response.insert("clientDataJSON".to_owned(), json!(b64_encode(&client_data)));
        response.insert("authenticatorData".to_owned(), json!(b64_encode(&data)));
        response.insert("signature".to_owned(), json!(b64_encode(&der_signature(&r, &s))));
        if !fault.omit_user_handle {
            let user_handle = fault.user_handle.as_deref().unwrap_or(&self.user_handle);
            response.insert("userHandle".to_owned(), json!(b64_encode(user_handle)));
        }
        self.envelope(&Value::Object(response), fault)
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
