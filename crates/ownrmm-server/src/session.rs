//! An operator's session: the token, the cookie that carries it, and what makes a request signed in.
//!
//! A session token is 32 random bytes. The browser holds it in one cookie and the database holds only its
//! SHA-256 (TM-22), so a copy of the database signs nobody in. The session is looked up on every request and
//! nothing about the operator is kept between requests (MT-37): a revoked session, a disabled operator and a
//! role that was taken away all take effect on the next one.
//!
//! **One definition of a live session and a fresh proof** ([`Limits`], MT-95). The gate uses it when a
//! request arrives, a renewal when it holds the session's row, and every change when it holds its locks and
//! again before it commits (`crate::access`). A limit denies at equality, and a time dated after the clock
//! is refused, so a clock that steps back extends nothing.
//!
//! **Only an act of the operator renews** ([`renew`], Q-45). A request whose method is not `GET` or `HEAD`
//! moves the session's last use; a read never does, however often it is sent, so a page that is left open
//! and polls ends at the idle limit.
//!
//! `docs/security.md`, section 12, states the cookie's attributes and every number here.

use std::fmt;

use axum::http::HeaderMap;
use axum::http::header::{COOKIE, HeaderValue};
use ownrmm_db::platform::{self, Session};
use ownrmm_db::{PlatformTx, Renewable};
use ownrmm_proto::encoding::{b64_decode, b64_encode, sha256};

use crate::log::Value;
use crate::respond::Refusal;
use crate::state::{Bounds, Shared};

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

/// The value of the one cookie a request carries under a name. A request with two cookies of that name
/// carries none, because which one a browser sent first is not something to rely on.
pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    let mut found = None;
    for header in headers.get_all(COOKIE) {
        let text = header.to_str().ok()?;
        for pair in text.split(';') {
            let Some((name, value)) = pair.trim_matches(' ').split_once('=') else { continue };
            if name == wanted {
                if found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

/// The session token a request carries: the value of the one cookie named [`COOKIE_NAME`]. A request with
/// two such cookies carries none.
#[must_use]
pub fn token_of(headers: &HeaderMap) -> Option<Token> {
    cookie_value(headers, COOKIE_NAME).and_then(Token::parse)
}

/// The limits a session and a proof are judged against, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    idle_ms: u64,
    step_up_window_ms: u64,
}

fn ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl Limits {
    /// The limits of a server's bounds.
    #[must_use]
    pub fn of(bounds: &Bounds) -> Self {
        Self { idle_ms: ms(bounds.session_idle), step_up_window_ms: ms(bounds.step_up_window) }
    }

    /// Whether a session's times make it live at `now_ms` (MT-95, "Liveness"): it was made and last used
    /// no later than now, it has not reached its end, and it has been idle for less than the idle limit.
    /// At a limit, to the millisecond, it has ended. Whether it is revoked or its operator disabled is read
    /// from their rows, not from these times.
    #[must_use]
    pub fn is_live(self, created_ms: u64, last_seen_ms: Option<u64>, expires_ms: u64, now_ms: u64) -> bool {
        let last_use = last_seen_ms.unwrap_or(created_ms);
        created_ms <= now_ms && last_use <= now_ms && now_ms < expires_ms && now_ms - last_use < self.idle_ms
    }

    /// Until when a proof of a second factor made at `proved_ms` holds, if it holds at `now_ms` (MT-67):
    /// under five minutes old, and not dated after now.
    #[must_use]
    pub fn proof_until_ms(self, proved_ms: Option<u64>, now_ms: u64) -> Option<u64> {
        let proved = proved_ms?;
        let until = proved.saturating_add(self.step_up_window_ms);
        (proved <= now_ms && now_ms < until).then_some(until)
    }

    /// How long a proof holds from when it is made.
    #[must_use]
    pub fn proof_window_ms(self) -> u64 {
        self.step_up_window_ms
    }

    /// How long a session may sit idle before ending (Q-45).
    #[must_use]
    pub(crate) const fn idle_ms(self) -> u64 {
        self.idle_ms
    }
}

/// A request that carries a live session: the session, its operator as the database read them when the
/// request arrived, and the time it was judged at. It is what the gate found, and proves nothing about a
/// later moment: a change judges again under its locks (`crate::access`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The session and its operator.
    pub session: Session,
    /// The wall clock when the session was checked.
    pub now_ms: u64,
    limits: Limits,
}

impl Signed {
    /// A session as its rows read, judged at `now_ms`, or `None` when its times do not make it live then.
    #[must_use]
    pub fn judged(session: Session, now_ms: u64, limits: Limits) -> Option<Self> {
        limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, now_ms).then_some(Self {
            session,
            now_ms,
            limits,
        })
    }

    /// Until when this session's last proof of a second factor holds (MT-67), or `None` when it has none
    /// that still does. A proof dated after now is not one: the clock went back, and the safe reading is
    /// that it has expired.
    #[must_use]
    pub fn step_up_until_ms(&self) -> Option<u64> {
        self.limits.proof_until_ms(self.session.step_up_ms, self.now_ms)
    }

    /// Whether a high-risk action may go ahead now.
    #[must_use]
    pub fn has_fresh_step_up(&self) -> bool {
        self.step_up_until_ms().is_some()
    }

    /// The limits this session is judged against.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits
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
    Signed::judged(session, state.wall.now_ms(), Limits::of(&state.bounds)).ok_or(Refusal::Unauthenticated)
}

/// Notes that the operator acted: the session's idle time runs from now (MT-95, "Renewal"). The gate calls
/// it for a request whose method is not `GET` or `HEAD`, once the session is found live and before anything
/// else is judged, so a request that is then refused was still the operator's act.
///
/// It is a transaction of its own that holds the session's row and no other, and it waits for nothing: it
/// asks for the row, and a row it cannot have at once it leaves (MT-95, "A renewal is a transaction of its
/// own"). A renewal comes before its request's turn, so the turn does not bound it, and one that waited for
/// the row held a connection behind whatever change was in flight through the session. When the row comes,
/// the clock is read after it and the last use is written only if the session is live then, so an ended
/// session stays ended. When no row comes, a change holds it or the session is gone: nothing is written,
/// and the request goes on as the gate judged it, to be judged again where it commits. The last use is
/// written at most once in [`Bounds::session_touch`] for one session, and an act that comes while the row is
/// held is not recorded, so a session may end early and never late.
///
/// # Errors
///
/// [`Refusal::Unauthenticated`] when the row came and the session has ended. A database failure is logged
/// and is not a refusal: the session then ends a little early, and the request goes on to fail or not on
/// its own account.
pub(crate) async fn renew(state: &Shared, signed: &Signed) -> Result<(), Refusal> {
    let last_use = signed.session.last_seen_ms.unwrap_or(signed.session.created_ms);
    if signed.now_ms.saturating_sub(last_use) < ms(state.bounds.session_touch) {
        return Ok(());
    }
    let renewed = async {
        let mut tx = PlatformTx::begin(&state.db).await?;
        let locked = match tx.lock_session_at_once(&signed.session.id).await? {
            Renewable::Times(locked) => locked,
            // The row is there and revoked: the session has ended.
            Renewable::Revoked => return Ok(false),
            // Held, or gone. Nothing is written, and the request goes on.
            Renewable::NotNow => return Ok(true),
        };
        // After the row is this transaction's.
        let now_ms = state.wall.now_ms();
        if !signed.limits.is_live(locked.created_ms, locked.last_seen_ms, locked.expires_ms, now_ms) {
            return Ok(false);
        }
        // Another request of the same session may have renewed it while this one waited.
        if now_ms - locked.last_seen_ms.unwrap_or(locked.created_ms) >= ms(state.bounds.session_touch) {
            tx.renew_session(&signed.session.id, now_ms).await?;
            tx.commit().await?;
        }
        Ok::<bool, ownrmm_db::Error>(true)
    };
    match renewed.await {
        Ok(true) => Ok(()),
        Ok(false) => Err(Refusal::Unauthenticated),
        Err(error) => {
            state.log.warn("session_renewal_failed", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
            Ok(())
        }
    }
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

    const LIMITS: Limits = Limits { idle_ms: 3_600_000, step_up_window_ms: 300_000 };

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
            limits: LIMITS,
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
        assert_eq!(LIMITS.proof_window_ms(), 300_000);
    }

    #[test]
    fn mt_95_a_session_is_live_until_a_limit_to_the_millisecond_and_never_from_a_time_ahead_of_the_clock() {
        let (made, end) = (1_000_000_u64, 1_000_000 + 43_200_000);
        let live = |last_seen: Option<u64>, now: u64| LIMITS.is_live(made, last_seen, end, now);
        // From the moment it is made, for an hour without use, and not at the hour.
        assert!(live(None, made) && live(Some(made), made));
        assert!(live(None, made + 3_599_999));
        assert!(!live(None, made + 3_600_000));
        assert!(!live(None, made + 3_600_001));
        // In use, to the millisecond before its end, and not at its end.
        let late = end - 1_000;
        assert!(live(Some(late), end - 1));
        assert!(!live(Some(late), end));
        assert!(!live(Some(end), end + 1));
        // Idle is measured from the last use, not from when it was made.
        assert!(live(Some(made + 3_000_000), made + 6_599_999));
        assert!(!live(Some(made + 3_000_000), made + 6_600_000));
        // Made, or used, after the clock: the clock went back, and nothing is extended by it.
        assert!(!live(None, made - 1));
        assert!(!live(Some(made + 10), made + 9));
        assert!(live(Some(made + 10), made + 10));
        // A session that could never be live: its end is not after its making.
        assert!(!LIMITS.is_live(made, None, made, made));
        // `judged` is that judgement, with the session kept.
        let session = signed(None, 0).session;
        let session = Session { created_ms: made, expires_ms: end, ..session };
        assert!(Signed::judged(session.clone(), made + 3_599_999, LIMITS).is_some());
        assert_eq!(Signed::judged(session, made + 3_600_000, LIMITS), None);
    }
}
