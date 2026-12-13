//! What the client sends: the request's `credential` object (OA-46, OA-61) and the client data inside it
//! (OA-47).

use std::fmt;

use serde_json::{Map, Value};

use super::{
    ATTESTATION_OBJECT_BYTES, AUTHENTICATOR_DATA_BYTES, AUTHENTICATOR_DATA_MIN_BYTES, CLIENT_DATA_BYTES,
    CREDENTIAL_ID_BYTES, Reason, SIGNATURE_BYTES, USER_HANDLE_BYTES,
};
use crate::api::CredentialJson;
use crate::encoding::b64_decode;
use crate::json;

/// The members `PublicKeyCredential.toJSON()` writes (WebAuthn, section 5.1). Any other is refused.
const OUTER: [&str; 6] = ["id", "rawId", "type", "response", "clientExtensionResults", "authenticatorAttachment"];
/// The members of an assertion's `response`.
const ASSERTION: [&str; 4] = ["clientDataJSON", "authenticatorData", "signature", "userHandle"];
/// The members of a registration's `response` that are read, and the copies `toJSON()` writes beside them,
/// which are declared and never read (OA-61).
const REGISTRATION: [&str; 6] =
    ["clientDataJSON", "attestationObject", "authenticatorData", "publicKey", "publicKeyAlgorithm", "transports"];

/// What both kinds of response share: `rawId`, the `response` object and `clientExtensionResults`.
struct Envelope<'a> {
    raw_id: Vec<u8>,
    response: &'a Map<String, Value>,
    client_extension_results: &'a Map<String, Value>,
}

/// Reads the outer object (OA-46): the declared members and no other, `type`, `id` and `rawId`,
/// `authenticatorAttachment` when it is there, and that `clientExtensionResults` and `response` are objects
/// whose members are among `inner`.
fn envelope<'a>(credential: &'a CredentialJson, inner: &[&str]) -> Result<Envelope<'a>, Reason> {
    let outer = &credential.0;
    if !outer.keys().all(|member| OUTER.contains(&member.as_str())) {
        return Err(Reason::Encoding);
    }
    let (Some(Value::String(kind)), Some(Value::String(id)), Some(Value::String(raw_id))) =
        (outer.get("type"), outer.get("id"), outer.get("rawId"))
    else {
        return Err(Reason::Encoding);
    };
    if kind != "public-key" || id != raw_id {
        return Err(Reason::Encoding);
    }
    // What the attachment says is not read; that it is text, when it is there, is.
    if !matches!(outer.get("authenticatorAttachment"), None | Some(Value::String(_))) {
        return Err(Reason::Encoding);
    }
    let (Some(Value::Object(client_extension_results)), Some(Value::Object(response))) =
        (outer.get("clientExtensionResults"), outer.get("response"))
    else {
        return Err(Reason::Encoding);
    };
    if !response.keys().all(|member| inner.contains(&member.as_str())) {
        return Err(Reason::Encoding);
    }
    let raw_id = b64_decode(raw_id, CREDENTIAL_ID_BYTES).map_err(|_| Reason::Encoding)?;
    if raw_id.is_empty() {
        return Err(Reason::Encoding);
    }
    Ok(Envelope { raw_id, response, client_extension_results })
}

/// A binary member of `response`: base64url without padding, with one encoding for each byte string
/// (PR-13), of `least` to `most` bytes decoded.
fn binary(response: &Map<String, Value>, member: &str, least: usize, most: usize) -> Result<Vec<u8>, Reason> {
    let Some(Value::String(text)) = response.get(member) else { return Err(Reason::Encoding) };
    let bytes = b64_decode(text, most).map_err(|_| Reason::Encoding)?;
    if bytes.len() < least { Err(Reason::Encoding) } else { Ok(bytes) }
}

/// An assertion as `PublicKeyCredential.toJSON()` writes it, with every binary member decoded and within
/// its size (OA-46). Nothing in it has been judged beyond that.
#[derive(Clone, PartialEq, Eq)]
pub struct AssertionResponse {
    raw_id: Vec<u8>,
    client_data_json: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: Option<Vec<u8>>,
    client_extension_results: Map<String, Value>,
}

impl fmt::Debug for AssertionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionResponse")
            .field("raw_id_len", &self.raw_id.len())
            .field("client_data_json_len", &self.client_data_json.len())
            .field("authenticator_data_len", &self.authenticator_data.len())
            .field("signature_len", &self.signature.len())
            .field("user_handle_len", &self.user_handle.as_ref().map(Vec::len))
            .field("client_extension_results", &self.client_extension_results.len())
            .finish()
    }
}

impl AssertionResponse {
    /// Reads the `credential` of a request that carries an assertion.
    ///
    /// # Errors
    ///
    /// [`Reason::Encoding`] for a member that is missing, of another type, not base64url or out of its
    /// size, and for a member the type does not declare. An empty signature is therefore `encoding`.
    pub fn read(credential: &CredentialJson) -> Result<Self, Reason> {
        let envelope = envelope(credential, &ASSERTION)?;
        let response = envelope.response;
        Ok(Self {
            raw_id: envelope.raw_id,
            client_data_json: binary(response, "clientDataJSON", 1, CLIENT_DATA_BYTES)?,
            authenticator_data: binary(
                response,
                "authenticatorData",
                AUTHENTICATOR_DATA_MIN_BYTES,
                AUTHENTICATOR_DATA_BYTES,
            )?,
            signature: binary(response, "signature", 1, SIGNATURE_BYTES)?,
            // Absent, or text: `null` is neither.
            user_handle: match response.get("userHandle") {
                None => None,
                Some(_) => Some(binary(response, "userHandle", 0, USER_HANDLE_BYTES)?),
            },
            client_extension_results: envelope.client_extension_results.clone(),
        })
    }

    /// The credential id: 1 to 1,023 bytes.
    #[must_use]
    pub fn raw_id(&self) -> &[u8] {
        &self.raw_id
    }

    /// `clientDataJSON`, as the bytes that arrived: what [`ClientData::read`] reads and what the signature
    /// covers the hash of.
    #[must_use]
    pub fn client_data_json(&self) -> &[u8] {
        &self.client_data_json
    }

    /// The authenticator data, as the bytes that arrived: 37 to 256 bytes.
    #[must_use]
    pub fn authenticator_data(&self) -> &[u8] {
        &self.authenticator_data
    }

    /// The signature: 1 to 512 bytes.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The user handle, when the response has one: at most 64 bytes.
    #[must_use]
    pub fn user_handle(&self) -> Option<&[u8]> {
        self.user_handle.as_deref()
    }

    /// `clientExtensionResults`: an object, whose members OA-54 judges.
    #[must_use]
    pub fn client_extension_results(&self) -> &Map<String, Value> {
        &self.client_extension_results
    }
}

/// A registration response as `PublicKeyCredential.toJSON()` writes it, with its two binary members decoded
/// and within their sizes (OA-61). The copies beside them are not kept: everything is taken from the
/// attestation object, so there is one reading of it.
#[derive(Clone, PartialEq, Eq)]
pub struct RegistrationResponse {
    raw_id: Vec<u8>,
    client_data_json: Vec<u8>,
    attestation_object: Vec<u8>,
    client_extension_results: Map<String, Value>,
}

impl fmt::Debug for RegistrationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationResponse")
            .field("raw_id_len", &self.raw_id.len())
            .field("client_data_json_len", &self.client_data_json.len())
            .field("attestation_object_len", &self.attestation_object.len())
            .field("client_extension_results", &self.client_extension_results.len())
            .finish()
    }
}

impl RegistrationResponse {
    /// Reads the `credential` of a request that carries a registration response.
    ///
    /// # Errors
    ///
    /// [`Reason::Encoding`], as [`AssertionResponse::read`]. The copies `toJSON()` adds (`authenticatorData`,
    /// `publicKey`, `publicKeyAlgorithm`, `transports`) may be absent or hold any JSON value.
    pub fn read(credential: &CredentialJson) -> Result<Self, Reason> {
        let envelope = envelope(credential, &REGISTRATION)?;
        Ok(Self {
            raw_id: envelope.raw_id,
            client_data_json: binary(envelope.response, "clientDataJSON", 1, CLIENT_DATA_BYTES)?,
            attestation_object: binary(envelope.response, "attestationObject", 1, ATTESTATION_OBJECT_BYTES)?,
            client_extension_results: envelope.client_extension_results.clone(),
        })
    }

    /// The credential id the request names: 1 to 1,023 bytes.
    #[must_use]
    pub fn raw_id(&self) -> &[u8] {
        &self.raw_id
    }

    /// `clientDataJSON`, as the bytes that arrived.
    #[must_use]
    pub fn client_data_json(&self) -> &[u8] {
        &self.client_data_json
    }

    /// The attestation object, as the bytes that arrived: what [`super::AttestationObject::read`] reads.
    #[must_use]
    pub fn attestation_object(&self) -> &[u8] {
        &self.attestation_object
    }

    /// `clientExtensionResults`: an object, whose members OA-54 judges.
    #[must_use]
    pub fn client_extension_results(&self) -> &Map<String, Value> {
        &self.client_extension_results
    }
}

/// The members of client data that the server reads (OA-47). What each must say is the verifier's to
/// compare, in OA-48's order: the type, the ceremony's challenge, the operator origin, and that the
/// credential was not used from a frame (OA-49).
#[derive(Clone, PartialEq, Eq)]
pub struct ClientData {
    kind: String,
    challenge: String,
    origin: String,
    cross_origin: Option<bool>,
    top_origin: bool,
}

impl fmt::Debug for ClientData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Nothing here is secret, and all of it is what a request sent: sizes only.
        f.debug_struct("ClientData")
            .field("type_len", &self.kind.len())
            .field("challenge_len", &self.challenge.len())
            .field("origin_len", &self.origin.len())
            .field("cross_origin", &self.cross_origin)
            .field("top_origin", &self.top_origin)
            .finish()
    }
}

impl ClientData {
    /// Reads `clientDataJSON`, as the bytes that arrived, with [`crate::json`]: the one parser, and its
    /// rules hold for the whole text, the members the server does not know included.
    ///
    /// # Errors
    ///
    /// [`Reason::Encoding`] when the bytes are over 1,024, are not UTF-8, begin with a byte order mark, are
    /// not one JSON object, name a member twice at any depth, hold a number that is not an integer or nest
    /// deeper than 16 levels; when `type`, `challenge` or `origin` is missing or is not text; and when
    /// `crossOrigin` is present and is not a boolean.
    pub fn read(client_data_json: &[u8]) -> Result<Self, Reason> {
        let Ok(json::Value::Object(members)) = json::parse(client_data_json, CLIENT_DATA_BYTES) else {
            return Err(Reason::Encoding);
        };
        let text = |name: &str| match members.get(name) {
            Some(json::Value::Str(text)) => Ok(text.clone()),
            _ => Err(Reason::Encoding),
        };
        let cross_origin = match members.get("crossOrigin") {
            None => None,
            Some(json::Value::Bool(value)) => Some(*value),
            Some(_) => return Err(Reason::Encoding),
        };
        Ok(Self {
            kind: text("type")?,
            challenge: text("challenge")?,
            origin: text("origin")?,
            cross_origin,
            top_origin: members.contains_key("topOrigin"),
        })
    }

    /// `type`: `webauthn.get` for an assertion and `webauthn.create` for a registration, exactly.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// `challenge`, as text: compared with the base64url text of the ceremony's challenge, never decoded.
    #[must_use]
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// `origin`, as text.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Whether the client data says the credential was used from a frame: `crossOrigin` is `true`, or
    /// `topOrigin` is present, whatever it says (OA-49).
    #[must_use]
    pub fn framed(&self) -> bool {
        self.cross_origin == Some(true) || self.top_origin
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::b64_encode;

    fn credential(text: &str) -> CredentialJson {
        json::decode(text.as_bytes(), 1 << 16).expect("a JSON object")
    }

    fn assertion(replace: impl Fn(&mut Map<String, Value>)) -> Result<AssertionResponse, Reason> {
        let mut whole = credential(&format!(
            r#"{{"id":"AQID","rawId":"AQID","type":"public-key","authenticatorAttachment":"platform",
                "clientExtensionResults":{{}},
                "response":{{"clientDataJSON":"e30","authenticatorData":"{}","signature":"AA","userHandle":"BAU"}}}}"#,
            b64_encode(&[0; 37])
        ));
        replace(&mut whole.0);
        AssertionResponse::read(&whole)
    }

    fn inner(outer: &mut Map<String, Value>) -> &mut Map<String, Value> {
        outer.get_mut("response").and_then(Value::as_object_mut).expect("a response")
    }

    #[test]
    fn oa_46_an_assertion_is_read_and_its_members_decoded() {
        let read = assertion(|_| {}).expect("read");
        assert_eq!(read.raw_id(), [1, 2, 3]);
        assert_eq!(read.client_data_json(), b"{}");
        assert_eq!(read.authenticator_data(), [0; 37]);
        assert_eq!(read.signature(), [0]);
        assert_eq!(read.user_handle(), Some(&[4, 5][..]));
        assert!(read.client_extension_results().is_empty());

        // No attachment, no user handle, an empty user handle, and extension results that hold something.
        assert!(assertion(|outer| drop(outer.remove("authenticatorAttachment"))).is_ok());
        let read = assertion(|outer| drop(inner(outer).remove("userHandle"))).expect("read");
        assert_eq!(read.user_handle(), None);
        let read = assertion(|outer| drop(inner(outer).insert("userHandle".into(), "".into()))).expect("read");
        assert_eq!(read.user_handle(), Some(&[][..]));
        let read = assertion(|outer| {
            outer.insert("clientExtensionResults".into(), serde_json::json!({"appid": true}));
        })
        .expect("OA-54 judges what is in it, not this reader");
        assert_eq!(read.client_extension_results().len(), 1);
    }

    #[test]
    fn oa_46_every_fault_in_the_envelope_is_encoding() {
        let refused = |replace: &dyn Fn(&mut Map<String, Value>)| {
            assert_eq!(assertion(replace).err(), Some(Reason::Encoding));
        };
        // Missing, of another type, and not declared.
        for member in ["id", "rawId", "type", "response", "clientExtensionResults"] {
            refused(&|outer| drop(outer.remove(member)));
            refused(&|outer| drop(outer.insert(member.into(), Value::Null)));
            refused(&|outer| drop(outer.insert(member.into(), serde_json::json!([]))));
            refused(&|outer| drop(outer.insert(member.into(), serde_json::json!(1))));
        }
        refused(&|outer| drop(outer.insert("authenticatorAttachment".into(), Value::Null)));
        refused(&|outer| drop(outer.insert("authenticatorAttachment".into(), serde_json::json!(1))));
        refused(&|outer| drop(outer.insert("extra".into(), Value::Null)));
        refused(&|outer| drop(inner(outer).insert("extra".into(), Value::Null)));
        refused(&|outer| drop(inner(outer).insert("attestationObject".into(), "AA".into())));
        // The type, and an id that is not the raw id.
        refused(&|outer| drop(outer.insert("type".into(), "public-key ".into())));
        refused(&|outer| drop(outer.insert("id".into(), "AQIE".into())));
        // Not base64url, padded, and with a second encoding of the same bytes.
        for text in ["AQI=", "AQ+D", "A", "AQJ"] {
            refused(&|outer| {
                outer.insert("id".into(), text.into());
                outer.insert("rawId".into(), text.into());
            });
            refused(&|outer| drop(inner(outer).insert("signature".into(), text.into())));
        }
        for member in ["clientDataJSON", "authenticatorData", "signature"] {
            refused(&|outer| drop(inner(outer).remove(member)));
            refused(&|outer| drop(inner(outer).insert(member.into(), Value::Null)));
            refused(&|outer| drop(inner(outer).insert(member.into(), "".into())));
        }
        refused(&|outer| drop(inner(outer).insert("userHandle".into(), Value::Null)));
        refused(&|outer| drop(inner(outer).insert("userHandle".into(), serde_json::json!(7))));
    }

    #[test]
    fn oa_46_each_member_is_read_at_its_limit_and_refused_past_it() {
        let sized = |member: &'static str, bytes: usize| {
            assertion(move |outer| {
                let text = b64_encode(&vec![b' '; bytes]);
                if member == "rawId" {
                    outer.insert("id".into(), text.clone().into());
                    outer.insert("rawId".into(), text.into());
                } else {
                    inner(outer).insert(member.into(), text.into());
                }
            })
            .map(|_| ())
        };
        for (member, least, most) in [
            ("rawId", 1, 1023),
            ("clientDataJSON", 1, 1024),
            ("authenticatorData", 37, 256),
            ("signature", 1, 512),
            ("userHandle", 0, 64),
        ] {
            assert_eq!(sized(member, least), Ok(()), "{member} at {least}");
            assert_eq!(sized(member, most), Ok(()), "{member} at {most}");
            assert_eq!(sized(member, most + 1), Err(Reason::Encoding), "{member} at {}", most + 1);
            if least > 0 {
                assert_eq!(sized(member, least - 1), Err(Reason::Encoding), "{member} at {}", least - 1);
            }
        }
    }

    #[test]
    fn oa_61_a_registration_is_read_and_the_copies_beside_it_are_not() {
        let registration = |response: &str| {
            RegistrationResponse::read(&credential(&format!(
                r#"{{"id":"AQID","rawId":"AQID","type":"public-key","clientExtensionResults":{{"credProps":{{}}}},
                    "response":{response}}}"#
            )))
        };
        let read = registration(r#"{"clientDataJSON":"e30","attestationObject":"oA"}"#).expect("read");
        assert_eq!(read.raw_id(), [1, 2, 3]);
        assert_eq!(read.client_data_json(), b"{}");
        assert_eq!(read.attestation_object(), [0xa0]);
        assert_eq!(read.client_extension_results().len(), 1);

        // The copies may hold anything, and change nothing.
        let with_copies = registration(
            r#"{"clientDataJSON":"e30","attestationObject":"oA","authenticatorData":null,"publicKey":7,
                "publicKeyAlgorithm":"ES256","transports":{"usb":[true]}}"#,
        );
        assert_eq!(with_copies, Ok(read));

        for refused in [
            r#"{"clientDataJSON":"e30"}"#,
            r#"{"attestationObject":"oA"}"#,
            r#"{"clientDataJSON":"e30","attestationObject":""}"#,
            r#"{"clientDataJSON":"e30","attestationObject":null}"#,
            r#"{"clientDataJSON":"e30","attestationObject":"oA","signature":"AA"}"#,
            r#"{"clientDataJSON":"e30","attestationObject":"oA","userHandle":"AA"}"#,
        ] {
            assert_eq!(registration(refused).err(), Some(Reason::Encoding), "{refused}");
        }
        let at = |bytes: usize| {
            registration(&format!(
                r#"{{"clientDataJSON":"e30","attestationObject":"{}"}}"#,
                b64_encode(&vec![0; bytes])
            ))
            .map(|_| ())
        };
        assert_eq!(at(4096), Ok(()));
        assert_eq!(at(4097), Err(Reason::Encoding));
    }

    #[test]
    fn oa_47_client_data_is_read_by_the_one_parser() {
        let read = ClientData::read(
            br#"{"type":"webauthn.get","challenge":"abc","origin":"https://console.ownrmm.test","crossOrigin":false}"#,
        )
        .expect("read");
        assert_eq!(read.kind(), "webauthn.get");
        assert_eq!(read.challenge(), "abc");
        assert_eq!(read.origin(), "https://console.ownrmm.test");
        assert!(!read.framed());

        // Any order, and members the server does not know, nested ones included.
        let read = ClientData::read(br#"{"other":{"deep":[1,null]},"origin":"o","challenge":"c","type":"t"}"#);
        assert_eq!(read.map(|data| data.framed()), Ok(false));
        // In a frame: `crossOrigin` true, and `topOrigin` whatever it says.
        for framed in [
            &br#"{"type":"t","challenge":"c","origin":"o","crossOrigin":true}"#[..],
            br#"{"type":"t","challenge":"c","origin":"o","topOrigin":"o"}"#,
            br#"{"type":"t","challenge":"c","origin":"o","crossOrigin":false,"topOrigin":null}"#,
        ] {
            assert_eq!(ClientData::read(framed).map(|data| data.framed()), Ok(true));
        }
    }

    #[test]
    fn oa_47_every_fault_in_client_data_is_encoding() {
        let long = format!(r#"{{"type":"t","challenge":"c","origin":"{}"}}"#, "o".repeat(1024));
        for refused in [
            &b""[..],
            b"null",
            b"[]",
            br#"{"type":"t","challenge":"c"}"#,
            br#"{"type":"t","origin":"o"}"#,
            br#"{"challenge":"c","origin":"o"}"#,
            br#"{"type":1,"challenge":"c","origin":"o"}"#,
            br#"{"type":"t","challenge":null,"origin":"o"}"#,
            br#"{"type":"t","challenge":"c","origin":["o"]}"#,
            br#"{"type":"t","challenge":"c","origin":"o","crossOrigin":"false"}"#,
            br#"{"type":"t","challenge":"c","origin":"o","crossOrigin":null}"#,
            br#"{"type":"t","challenge":"c","origin":"o","crossOrigin":0}"#,
            // A member twice, at the top and inside a member the server does not know.
            br#"{"type":"t","type":"t","challenge":"c","origin":"o"}"#,
            br#"{"type":"t","challenge":"c","origin":"o","x":{"a":1,"a":1}}"#,
            // A fraction, a byte order mark, text that is not UTF-8, something after the object.
            br#"{"type":"t","challenge":"c","origin":"o","x":1.5}"#,
            b"\xef\xbb\xbf{\"type\":\"t\",\"challenge\":\"c\",\"origin\":\"o\"}",
            b"{\"type\":\"t\",\"challenge\":\"c\",\"origin\":\"\xff\"}",
            br#"{"type":"t","challenge":"c","origin":"o"}{}"#,
            long.as_bytes(),
        ] {
            assert_eq!(ClientData::read(refused).err(), Some(Reason::Encoding), "{}", refused.len());
        }
        // Seventeen levels are one too many, also in a member the server does not know.
        let nested = |levels: usize| {
            format!(
                r#"{{"type":"t","challenge":"c","origin":"o","x":{}{}}}"#,
                "[".repeat(levels - 1),
                "]".repeat(levels - 1)
            )
        };
        assert!(ClientData::read(nested(16).as_bytes()).is_ok());
        assert_eq!(ClientData::read(nested(17).as_bytes()).err(), Some(Reason::Encoding));
    }

    #[test]
    fn pr_144_debug_output_shows_sizes_only() {
        let read = assertion(|_| {}).expect("read");
        assert_eq!(
            format!("{read:?}"),
            "AssertionResponse { raw_id_len: 3, client_data_json_len: 2, authenticator_data_len: 37, \
             signature_len: 1, user_handle_len: Some(2), client_extension_results: 0 }"
        );
        let data = ClientData::read(br#"{"type":"secret-type","challenge":"secret-c","origin":"secret-o"}"#);
        let shown = format!("{:?}", data.expect("read"));
        assert!(!shown.contains("secret"), "{shown}");
        assert_eq!(
            shown,
            "ClientData { type_len: 11, challenge_len: 8, origin_len: 8, cross_origin: None, top_origin: false }"
        );
    }
}
