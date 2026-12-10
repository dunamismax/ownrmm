//! An operator's session: the token, the cookie that carries it, and what makes a request signed in.
//!
//! A session token is 32 random bytes. The browser holds it in one cookie and the database holds only its
//! SHA-256 (TM-22), so a copy of the database signs nobody in. The session is looked up on every request and
//! nothing about the operator is kept between requests (MT-37): a revoked session, a disabled operator and a
//! role that was taken away all take effect on the next one.
//!
//! `docs/security.md`, section 12, states the cookie's attributes and every number here.

use std::fmt;

use axum::http::HeaderMap;
use axum::http::header::{COOKIE, HeaderValue};
use ownrmm_db::platform::{self, Session};
use ownrmm_proto::encoding::{b64_decode, b64_encode, sha256};

use crate::log::Value;
use crate::respond::Refusal;
use crate::state::Shared;

/// The cookie's name. The `__Host-` prefix makes a browser accept it only with `Secure` and `Path=/` and
/// with no `Domain`, so no other host under the same domain can set or read it.
pub const COOKIE_NAME: &str = "__Host-ownrmm_session";

const TOKEN_BYTES: usize = 32;
/// A token as the cookie holds it: base64url without padding.
const TOKEN_CHARACTERS: usize = 43;

/// A session token. It is shown to the operator's browser once, in `set-cookie`, and never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct Token([u8; TOKEN_BYTES]);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    /// A token from 32 random bytes.
    #[must_use]
    pub fn new(bytes: [u8; TOKEN_BYTES]) -> Self {
        Self(bytes)
    }

    /// Reads a token from a cookie's value: exactly 43 characters of base64url.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != TOKEN_CHARACTERS {
            return None;
        }
        let bytes = b64_decode(text, TOKEN_BYTES).ok()?;
        <[u8; TOKEN_BYTES]>::try_from(bytes.as_slice()).ok().map(Self)
    }

    /// What the database holds: the token's SHA-256.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        sha256(&self.0)
    }

    fn text(&self) -> String {
        b64_encode(&self.0)
    }

    /// The `set-cookie` value that gives a browser this token for `max_age_s` seconds.
    ///
    /// `HttpOnly`, so no script reads it; `Secure`, so it travels over TLS alone; `SameSite=Lax`, so another
    /// site's page cannot send it with anything but a top-level navigation, which the server's `Origin` rule
    /// then holds to safe methods (TM-22, TM-27).
    #[must_use]
    pub fn set_cookie(&self, max_age_s: u64) -> HeaderValue {
        let cookie =
            format!("{COOKIE_NAME}={}; Path=/; Max-Age={max_age_s}; Secure; HttpOnly; SameSite=Lax", self.text());
        // Base64url and the attribute names are all visible ASCII.
        HeaderValue::from_str(&cookie).unwrap_or_else(|_| clear_cookie())
    }
}

/// The `set-cookie` value that makes a browser forget the session cookie.
#[must_use]
pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static("__Host-ownrmm_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax")
}

/// The session token a request carries: the value of the one cookie named [`COOKIE_NAME`]. A request with
/// two such cookies carries none, because which one a browser sent first is not something to rely on.
#[must_use]
pub fn token_of(headers: &HeaderMap) -> Option<Token> {
    let mut found = None;
    for header in headers.get_all(COOKIE) {
        let text = header.to_str().ok()?;
        for pair in text.split(';') {
            let Some((name, value)) = pair.trim_matches(' ').split_once('=') else { continue };
            if name == COOKIE_NAME {
                if found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found.and_then(Token::parse)
}

/// A request that carries a live session: the session, its operator as the database reads now, and the time
/// the request is judged at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The session and its operator.
    pub session: Session,
    /// The wall clock when the session was checked.
    pub now_ms: u64,
    step_up_window_ms: u64,
}

fn ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl Signed {
    /// Until when this session's last proof of a second factor holds (MT-67), or `None` when it has none
    /// that still does. A proof dated after now is not one: the clock went back, and the safe reading is
    /// that it has expired.
    #[must_use]
    pub fn step_up_until_ms(&self) -> Option<u64> {
        let proved = self.session.step_up_ms?;
        let until = proved.saturating_add(self.step_up_window_ms);
        (proved <= self.now_ms && self.now_ms < until).then_some(until)
    }

    /// Whether a high-risk action may go ahead now.
    #[must_use]
    pub fn has_fresh_step_up(&self) -> bool {
        self.step_up_until_ms().is_some()
    }
}

/// How a database error is answered: `503` when the database could not be reached, `500` for anything else.
/// The log gets the error's kind, which holds nothing of the statement or its values.
pub(crate) fn database_refusal(state: &Shared, error: &ownrmm_db::Error) -> Refusal {
    state.log.error("database_error", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
    if error.kind() == ownrmm_db::ErrorKind::Unavailable { Refusal::Unavailable } else { Refusal::Internal }
}

/// Finds the session a request carries and checks that it is live.
///
/// # Errors
///
/// [`Refusal::Unauthenticated`] for no cookie, a cookie that is not a token, a token no session has, a
/// session that was revoked or has expired or sat unused too long, and a disabled operator: one answer for
/// all of them. [`Refusal::Unavailable`] or [`Refusal::Internal`] when the database fails.
pub(crate) async fn authenticate(state: &Shared, headers: &HeaderMap) -> Result<Signed, Refusal> {
    let token = token_of(headers).ok_or(Refusal::Unauthenticated)?;
    let session = platform::session_by_token(&state.db, &token.sha256())
        .await
        .map_err(|error| database_refusal(state, &error))?
        .ok_or(Refusal::Unauthenticated)?;
    let now_ms = state.wall.now_ms();
    let last_used = session.last_seen_ms.unwrap_or(session.created_ms);
    let idle_ms = now_ms.saturating_sub(last_used);
    if now_ms >= session.expires_ms || idle_ms > ms(state.bounds.session_idle) {
        return Err(Refusal::Unauthenticated);
    }
    if idle_ms >= ms(state.bounds.session_touch) {
        // A failure to note the use does not fail the request: the session then ends a little early.
        if let Err(error) = platform::touch_session(&state.db, &session.id, now_ms).await {
            state.log.warn("session_touch_failed", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
        }
    }
    Ok(Signed { session, now_ms, step_up_window_ms: ms(state.bounds.step_up_window) })
}

#[cfg(test)]
mod tests {
    use ownrmm_db::platform::Operator;
    use ownrmm_proto::encoding::Id;

    use super::*;

    fn headers(cookies: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for cookie in cookies {
            headers.append(COOKIE, cookie.parse().expect("a header value"));
        }
        headers
    }

    #[test]
    fn tm_22_the_cookie_is_host_only_secure_http_only_and_same_site_lax() {
        let token = Token::new([7; 32]);
        let cookie = token.set_cookie(43_200);
        let text = cookie.to_str().expect("ASCII");
        assert_eq!(
            text,
            "__Host-ownrmm_session=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc; Path=/; Max-Age=43200; Secure; \
             HttpOnly; SameSite=Lax"
        );
        // No `Domain`, which `__Host-` forbids and which would hand the cookie to sibling hosts.
        assert!(!text.to_ascii_lowercase().contains("domain"));
        assert_eq!(
            clear_cookie().to_str().expect("ASCII"),
            "__Host-ownrmm_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
        assert_eq!(format!("{token:?}"), "Token(..)");
        // The database's side is the SHA-256 of the 32 bytes, not of their text.
        assert_eq!(token.sha256(), sha256(&[7; 32]));
    }

    #[test]
    fn a_request_carries_a_token_only_in_exactly_one_well_formed_session_cookie() {
        let value = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        let token = Some(Token::new([7; 32]));
        assert_eq!(token_of(&headers(&[&format!("{COOKIE_NAME}={value}")])), token);
        assert_eq!(token_of(&headers(&[&format!("theme=dark; {COOKIE_NAME}={value}; other=1")])), token);
        assert_eq!(token_of(&headers(&["theme=dark", &format!("{COOKIE_NAME}={value}")])), token);
        for refused in [
            vec![],
            vec!["theme=dark".to_owned()],
            vec![format!("ownrmm_session={value}")],
            vec![format!("{COOKIE_NAME}x={value}")],
            vec![format!("{COOKIE_NAME}=")],
            vec![format!("{COOKIE_NAME}={}", &value[..42])],
            vec![format!("{COOKIE_NAME}={value}A")],
            vec![format!("{COOKIE_NAME}={}", value.replace('B', "+"))],
            vec![format!("{COOKIE_NAME}=\"{value}\"")],
            // Two of them, in one header or in two.
            vec![format!("{COOKIE_NAME}={value}; {COOKIE_NAME}={value}")],
            vec![format!("{COOKIE_NAME}={value}"), format!("{COOKIE_NAME}={value}")],
        ] {
            let refused: Vec<&str> = refused.iter().map(String::as_str).collect();
            assert_eq!(token_of(&headers(&refused)), None, "{refused:?}");
        }
    }

    fn signed(step_up_ms: Option<u64>, now_ms: u64) -> Signed {
        Signed {
            session: Session {
                id: Id::from_bytes([1; 16]),
                operator: Operator {
                    id: Id::from_bytes([2; 16]),
                    email: "ada@example.test".to_owned(),
                    display_name: "Ada".to_owned(),
                    is_super_admin: false,
                    disabled: false,
                },
                created_ms: 0,
                expires_ms: u64::MAX,
                last_seen_ms: None,
                step_up_ms,
            },
            now_ms,
            step_up_window_ms: 300_000,
        }
    }

    #[test]
    fn mt_67_a_proof_holds_for_five_minutes_from_when_it_was_made() {
        let proved = 1_000_000;
        assert_eq!(signed(None, proved).step_up_until_ms(), None);
        assert_eq!(signed(Some(proved), proved).step_up_until_ms(), Some(proved + 300_000));
        assert!(signed(Some(proved), proved + 299_999).has_fresh_step_up());
        // Five minutes to the millisecond is stale.
        assert!(!signed(Some(proved), proved + 300_000).has_fresh_step_up());
        assert!(!signed(Some(proved), proved + 86_400_000).has_fresh_step_up());
        // A proof from the future is no proof.
        assert!(!signed(Some(proved), proved - 1).has_fresh_step_up());
    }
}
