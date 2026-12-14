//! What the routes that begin and finish a ceremony share: the cookie that ties the second request to the
//! browser that made the first, and the options a browser is handed (`docs/spec/operator-accounts.md`,
//! OA-13, OA-17, OA-41, OA-60).
//!
//! The ceremony itself is a row, and `ownrmm-db` keeps it. A WebAuthn response is read and verified there
//! and in `ownrmm-proto`, and by nothing here (OA-8).

use std::fmt;
use std::sync::atomic::Ordering;

use axum::http::header::{HeaderValue, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use ownrmm_db::PlatformTx;
use ownrmm_db::credentials::{AssertionCheck, PasskeyRoom, RelyingParty, VerifiedAssertion, verify_assertion};
use ownrmm_db::platform::{Operator, Passkey};
use ownrmm_proto::api::{
    AttestationPreference, CredentialJson, PasskeyAlgorithm, PasskeyAuthenticatorSelection, PasskeyCreationOptions,
    PasskeyDescriptor, PasskeyParameters, PasskeyRelyingParty, PasskeyRequestOptions, PasskeyUser, PublicKeyType,
    Requirement,
};
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode, sha256};
use ownrmm_proto::webauthn::Reason;

use crate::entropy::random_bytes;
use crate::respond::{self, Refusal};
use crate::session::{cookie_value, database_refusal};
use crate::state::{Bounds, Shared};

/// The cookie's name. The `__Host-` prefix makes a browser accept it only with `Secure` and `Path=/` and with
/// no `Domain`.
pub const COOKIE_NAME: &str = "__Host-ownrmm_ceremony";

const VALUE_BYTES: usize = 32;
/// A value as the cookie holds it: base64url without padding.
const VALUE_CHARACTERS: usize = 43;

/// The relying party's name in an authenticator's account picker (OA-60).
const RP_NAME: &str = "OwnRMM";
/// The two algorithms the server offers, in its order of preference: ES256, then RS256 (OA-60, OA-65).
const ALGORITHMS: [i32; 2] = [-7, -257];

/// The value that names a browser to its own ceremonies (OA-17). It authenticates nobody and opens nothing:
/// it ties the second request of a ceremony to the browser that made the first. The server stores its
/// SHA-256 and never the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Browser([u8; VALUE_BYTES]);

impl fmt::Debug for Browser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Browser(..)")
    }
}

impl Browser {
    /// A value from 32 random bytes.
    #[must_use]
    pub fn new(bytes: [u8; VALUE_BYTES]) -> Self {
        Self(bytes)
    }

    /// Reads a value from a cookie: exactly 43 characters of base64url.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != VALUE_CHARACTERS {
            return None;
        }
        let bytes = b64_decode(text, VALUE_BYTES).ok()?;
        <[u8; VALUE_BYTES]>::try_from(bytes.as_slice()).ok().map(Self)
    }

    /// What a ceremony's row holds: the value's SHA-256.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        sha256(&self.0)
    }

    /// The `set-cookie` value that gives a browser this value for `max_age_s` seconds: a ceremony's life.
    /// `SameSite=Strict`: no other site's page has any business sending it.
    #[must_use]
    pub fn set_cookie(&self, max_age_s: u64) -> HeaderValue {
        let cookie = format!(
            "{COOKIE_NAME}={}; Path=/; Max-Age={max_age_s}; Secure; HttpOnly; SameSite=Strict",
            b64_encode(&self.0)
        );
        // Base64url and the attribute names are all visible ASCII.
        HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static(""))
    }
}

/// The browser a request names: the value of the one well-formed cookie named [`COOKIE_NAME`]. A request
/// with none, with two, or with one that is not a value names no browser, and finishes no ceremony.
#[must_use]
pub fn browser_of(headers: &HeaderMap) -> Option<Browser> {
    cookie_value(headers, COOKIE_NAME).and_then(Browser::parse)
}

/// The browser a request that begins a ceremony is answered with: the value it carried, so that two tabs of
/// one browser share one and beginning in one does not unbind the other's, or a new one (OA-17).
///
/// # Errors
///
/// [`Refusal::Internal`] when the operating system gives no random bytes.
pub(crate) fn browser_for_beginning(headers: &HeaderMap) -> Result<Browser, Refusal> {
    match browser_of(headers) {
        Some(browser) => Ok(browser),
        None => Ok(Browser::new(random_bytes().map_err(|_| Refusal::Internal)?)),
    }
}

/// The relying party, or `404` where the operator origin has none (OA-3).
pub(crate) fn relying_party(state: &Shared) -> Result<&RelyingParty, Refusal> {
    state.relying_party.as_ref().ok_or(Refusal::NotFound)
}

/// Verifies an assertion and counts the one signature verification `verify_assertion` always computes (OA-42).
pub(crate) fn verify_passkey_assertion(
    state: &Shared,
    check: &AssertionCheck<'_>,
    credential: &CredentialJson,
) -> Result<VerifiedAssertion, Reason> {
    state.passkey_verifications.fetch_add(1, Ordering::AcqRel);
    verify_assertion(check, credential)
}

/// Spends the decoy verification for an attempt judged without `verify_assertion` (OA-42).
pub(crate) fn spend_passkey_decoy(state: &Shared) {
    state.passkey_verifications.fetch_add(1, Ordering::AcqRel);
    state.passkey_decoy.spend();
}

/// Decodes a 16-byte WebAuthn user handle into an operator identifier (OA-4). Any other length names nobody.
#[must_use]
pub(crate) fn id_from_handle(handle: Option<&[u8]>) -> Option<Id> {
    handle.and_then(|bytes| <[u8; 16]>::try_from(bytes).ok()).map(Id::from_bytes)
}

/// How a refused registration or confirmation is answered: `400 passkey_refused` without the reason, and
/// `409` for an operator who has as many passkeys as they may (OA-69).
pub(crate) fn passkey_refusal(reason: Reason) -> Refusal {
    if reason == Reason::Limit { Refusal::Conflict } else { Refusal::PasskeyRefused }
}

/// The answer of a route that began a ceremony: its body, with the ceremony cookie (OA-17).
pub(crate) fn begun<T: serde::Serialize>(state: &Shared, browser: &Browser, body: &T) -> Response {
    let mut response = respond::body(StatusCode::OK, body);
    response.headers_mut().insert(SET_COOKIE, browser.set_cookie(state.bounds.ceremony_lifetime.as_secs()));
    response
}

/// The name of a passkey's algorithm as the API and the audit log write it (OA-71, OA-75).
#[must_use]
pub(crate) fn algorithm_name(algorithm: PasskeyAlgorithm) -> &'static str {
    match algorithm {
        PasskeyAlgorithm::Es256 => "ES256",
        PasskeyAlgorithm::Rs256 => "RS256",
    }
}

/// How many passkeys `operator` has and whether `credential_id` is anyone's: what OA-67 is judged by.
/// The statement that stores a passkey judges both again, last (OA-68).
pub(crate) async fn passkey_room(
    state: &Shared,
    tx: &mut PlatformTx,
    operator: &Id,
    credential_id: Option<&[u8]>,
) -> Result<PasskeyRoom, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let credential_id_taken = match credential_id {
        Some(credential_id) => tx.passkey_by_credential(credential_id).await.map_err(failed)?.is_some(),
        None => false,
    };
    let passkeys = tx.sign_in_methods(operator).await.map_err(failed)?.passkeys;
    Ok(PasskeyRoom { credential_id_taken, passkeys, limit: state.bounds.passkeys_per_operator })
}

/// Whether text is a passkey's label: 1 to 64 bytes of UTF-8 with no control character (OA-21, OA-37).
#[must_use]
pub fn is_label(label: &str) -> bool {
    (1..=64).contains(&label.len()) && !label.chars().any(char::is_control)
}

fn ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// A ceremony's life, in milliseconds (OA-13).
pub(crate) fn lifetime_ms(bounds: &Bounds) -> u64 {
    ms(bounds.ceremony_lifetime)
}

/// The `timeout` a browser is sent, in milliseconds.
fn browser_timeout_ms(bounds: &Bounds) -> u32 {
    u32::try_from(ms(bounds.ceremony_browser_timeout)).unwrap_or(u32::MAX)
}

/// The 16 bytes of an identifier: an operator's are the user handle an authenticator stores (OA-4).
fn id_bytes(id: &Id) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    let mut digits = id.as_str().bytes().filter_map(|byte| char::from(byte).to_digit(16));
    for byte in &mut bytes {
        let (high, low) = (digits.next().unwrap_or(0), digits.next().unwrap_or(0));
        *byte = u8::try_from(high * 16 + low).unwrap_or(0);
    }
    bytes
}

/// A credential as options name it.
pub(crate) fn descriptor(credential_id: &[u8]) -> PasskeyDescriptor {
    PasskeyDescriptor { kind: PublicKeyType::PublicKey, id: b64_encode(credential_id) }
}

/// The options of a ceremony that ends in a registration (OA-60): the operator's own handle and names, the
/// two algorithms, a discoverable credential with user verification, no attestation and no extension.
pub(crate) fn creation_options(
    bounds: &Bounds,
    relying_party: &RelyingParty,
    operator: &Operator,
    challenge: &[u8; 32],
    existing: &[Passkey],
) -> PasskeyCreationOptions {
    PasskeyCreationOptions {
        rp: PasskeyRelyingParty { id: relying_party.rp_id().to_owned(), name: RP_NAME.to_owned() },
        user: PasskeyUser {
            id: b64_encode(&id_bytes(&operator.id)),
            name: operator.email.clone(),
            display_name: operator.display_name.clone(),
        },
        challenge: b64_encode(challenge),
        pub_key_cred_params: ALGORITHMS
            .iter()
            .map(|alg| PasskeyParameters { kind: PublicKeyType::PublicKey, alg: *alg })
            .collect(),
        timeout: browser_timeout_ms(bounds),
        exclude_credentials: existing.iter().map(|passkey| descriptor(&passkey.credential_id)).collect(),
        authenticator_selection: PasskeyAuthenticatorSelection {
            resident_key: Requirement::Required,
            require_resident_key: true,
            user_verification: Requirement::Required,
        },
        attestation: AttestationPreference::None,
    }
}

/// The options of a ceremony that ends in an assertion (OA-41, OA-43, OA-68): `allow` is empty for a
/// sign-in, the operator's own credentials for a step-up, and the candidate alone for a confirmation.
pub(crate) fn request_options(
    bounds: &Bounds,
    relying_party: &RelyingParty,
    challenge: &[u8; 32],
    allow: Vec<PasskeyDescriptor>,
) -> PasskeyRequestOptions {
    PasskeyRequestOptions {
        challenge: b64_encode(challenge),
        timeout: browser_timeout_ms(bounds),
        rp_id: relying_party.rp_id().to_owned(),
        allow_credentials: allow,
        user_verification: Requirement::Required,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::header::COOKIE;

    use super::*;

    fn headers(cookies: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for cookie in cookies {
            headers.append(COOKIE, cookie.parse().expect("a header value"));
        }
        headers
    }

    #[test]
    fn oa_17_the_ceremony_cookie_is_host_only_secure_http_only_and_same_site_strict() {
        let browser = Browser::new([7; 32]);
        assert_eq!(
            browser.set_cookie(600).to_str().expect("ASCII"),
            "__Host-ownrmm_ceremony=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc; Path=/; Max-Age=600; Secure; \
             HttpOnly; SameSite=Strict"
        );
        assert_eq!(format!("{browser:?}"), "Browser(..)");
        // The server's side is the SHA-256 of the 32 bytes, not of their text.
        assert_eq!(browser.sha256(), sha256(&[7; 32]));
    }

    #[test]
    fn oa_17_a_request_names_a_browser_only_by_exactly_one_well_formed_cookie_and_a_beginning_keeps_it() {
        let value = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        let one = headers(&[&format!("theme=dark; {COOKIE_NAME}={value}")]);
        assert_eq!(browser_of(&one), Some(Browser::new([7; 32])));
        // A beginning keeps the value a browser already has, so its other tab's ceremony stays bound.
        assert_eq!(browser_for_beginning(&one), Ok(Browser::new([7; 32])));
        for refused in [
            vec![],
            vec![format!("{COOKIE_NAME}=")],
            vec![format!("{COOKIE_NAME}={}", &value[..42])],
            vec![format!("{COOKIE_NAME}={value}A")],
            vec![format!("{COOKIE_NAME}={value}; {COOKIE_NAME}={value}")],
            vec![format!("{COOKIE_NAME}={value}"), format!("{COOKIE_NAME}={value}")],
            // The session's cookie is not the ceremony's.
            vec![format!("{}={value}", crate::session::COOKIE_NAME)],
        ] {
            let refused: Vec<&str> = refused.iter().map(String::as_str).collect();
            let headers = headers(&refused);
            assert_eq!(browser_of(&headers), None, "{refused:?}");
            // With none to keep, a beginning makes a new value, and never the same one twice.
            let (first, second) = (browser_for_beginning(&headers), browser_for_beginning(&headers));
            assert!(first.is_ok() && first != second, "{refused:?}");
        }
    }

    #[test]
    fn oa_21_a_label_is_bounded_plain_text() {
        for good in ["k", "Work laptop", "Clé de sécurité", &"n".repeat(64)] {
            assert!(is_label(good), "{good:?}");
        }
        for bad in ["", "a\nb", "a\u{0}b", "a\u{7f}", "a\u{9f}b", &"n".repeat(65)] {
            assert!(!is_label(bad), "{bad:?}");
        }
    }

    #[test]
    fn oa_60_the_options_ask_for_a_discoverable_credential_with_user_verification_and_nothing_else() {
        let bounds = Bounds::default();
        let relying_party = RelyingParty::of_origin("https://rmm.example.test").expect("a relying party");
        let operator = Operator {
            id: Id::parse("0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9").expect("an identifier"),
            email: "ada@example.test".to_owned(),
            display_name: "Ada".to_owned(),
            is_super_admin: false,
            disabled: false,
        };
        let existing = Passkey {
            id: Id::from_bytes([1; 16]),
            operator: operator.id.clone(),
            credential_id: vec![0xfb, 0xff],
            public_key: vec![1, 2, 3],
            sign_count: 0,
            backup_eligible: false,
            backup_state: false,
            label: "Old".to_owned(),
            created_ms: 1,
            last_used_ms: None,
        };
        let options = creation_options(&bounds, &relying_party, &operator, &[9; 32], &[existing]);
        let written = serde_json::to_value(&options).expect("JSON");
        assert_eq!(
            written,
            serde_json::json!({
                "rp": { "id": "rmm.example.test", "name": "OwnRMM" },
                // OA-4: the handle is the identifier's 16 bytes, and names nothing outside OwnRMM.
                "user": { "id": "ChssPU5fQHGCk6S1xtfo-Q", "name": "ada@example.test", "displayName": "Ada" },
                "challenge": "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
                "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 }],
                "timeout": 300_000,
                "excludeCredentials": [{ "type": "public-key", "id": "-_8" }],
                "authenticatorSelection": {
                    "residentKey": "required",
                    "requireResidentKey": true,
                    "userVerification": "required"
                },
                "attestation": "none"
            })
        );
        assert_eq!(
            id_bytes(&operator.id),
            [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x40, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9]
        );
        assert_eq!(Id::from_bytes(id_bytes(&operator.id)), operator.id);

        let asked = request_options(&bounds, &relying_party, &[9; 32], vec![descriptor(&[0xfb, 0xff])]);
        assert_eq!(
            serde_json::to_value(&asked).expect("JSON"),
            serde_json::json!({
                "challenge": "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
                "timeout": 300_000,
                "rpId": "rmm.example.test",
                "allowCredentials": [{ "type": "public-key", "id": "-_8" }],
                "userVerification": "required"
            })
        );
        assert_eq!(lifetime_ms(&bounds), 600_000);
    }
}
