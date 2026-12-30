//! What every request passes before a handler sees it, and what every response carries when it leaves.
//!
//! One middleware, in one fixed order, on both listeners (`docs/security.md`):
//!
//! 1. **The proxy's mark** (TM-48). A request without this listener's mark did not come through the reverse
//!    proxy and is refused with `403`, whatever it asks for.
//! 2. **The client address** (PR-114), which the proxy wrote and which is believed only now that the mark has
//!    been seen. It becomes a salted hash at once; the address itself goes no further.
//! 3. **The rate limit** for the listener, keyed by that hash (TM-13): `429` with `retry-after`.
//! 4. **`Origin`**, on the operator listener, for every method that can change something and for every
//!    request to upgrade the connection (TM-27): `403` unless it is exactly the operator origin.
//! 5. **The body's declared size** against the listener's ceiling: `413` before a byte of it is read.
//!
//! A request that passes and has a body then takes a place among the listener's arriving bodies and is given
//! the body deadline, both of which hold whoever reads the body and however ([`Held`]).
//!
//! Then the handler runs. Whatever answers, handler or refusal, the response leaves with the security headers
//! of AGENTS.md section 11 and `cache-control: no-store`, and one log line records it.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{MatchedPath, Request, State};
use axum::http::header::{CONTENT_LENGTH, ORIGIN, UPGRADE};
use axum::http::{HeaderMap, Method};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use hyper::body::{Frame, SizeHint};
use tokio::time::Sleep;

use crate::client::{CLIENT_ADDRESS_HEADER, ClientKey, PROXY_MARK_HEADER, parse_client_address};
use crate::headers;
use crate::log::{Level, Value};
use crate::ratelimit::Decision;
use crate::respond::Refusal;
use crate::room::{Place, Room, Stage};
use crate::routes::Route;
use crate::state::{AppState, Listener, Shared};

/// How often, at most, the log says that requests arrived without the proxy's mark.
const UNMARKED_LOG_EVERY_MS: u64 = 10_000;

#[derive(Clone)]
struct Gate {
    state: AppState,
    listener: Listener,
}

/// One listener's whole application: its routes, a `404` for everything else, and the guard around all of it.
pub fn app(routes: Vec<Route>, listener: Listener, state: AppState) -> Router {
    let mut router = Router::new();
    for route in routes {
        router = router.route(route.path, route.handler);
    }
    router
        .fallback(move || async move { Refusal::NotFound.response(listener) })
        .method_not_allowed_fallback(move || async move { Refusal::MethodNotAllowed.response(listener) })
        .layer(from_fn_with_state(Gate { state: state.clone(), listener }, guard))
        .with_state(state)
}

/// The one value of a header that must appear exactly once.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => Some(value.as_bytes()),
        _ => None,
    }
}

fn is_unsafe(method: &Method) -> bool {
    !(method == Method::GET || method == Method::HEAD || method == Method::OPTIONS)
}

fn method_name(method: &Method) -> &'static str {
    // A method is whatever token the client sent, so the log names the ones it knows and no other.
    [Method::GET, Method::HEAD, Method::POST, Method::PUT, Method::PATCH, Method::DELETE, Method::OPTIONS]
        .iter()
        .zip(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
        .find_map(|(known, name)| (method == known).then_some(name))
        .unwrap_or("other")
}

/// Steps 1 to 5. On a refusal it also returns the client's key when the request got far enough to have one.
fn admit(gate: &Gate, request: &mut Request) -> Result<ClientKey, (Refusal, Option<ClientKey>)> {
    let state = &gate.state.0;

    let marked = single(request.headers(), PROXY_MARK_HEADER)
        .is_some_and(|presented| gate.state.mark(gate.listener).matches(&state.salt, presented));
    // No handler ever sees the mark, so none can log it or send it back.
    request.headers_mut().remove(PROXY_MARK_HEADER);
    if !marked {
        return Err((Refusal::Forbidden, None));
    }

    let address = single(request.headers(), CLIENT_ADDRESS_HEADER).and_then(parse_client_address);
    request.headers_mut().remove(CLIENT_ADDRESS_HEADER);
    let Some(address) = address else {
        // The proxy is the only thing that can get here, so this is the proxy's configuration, not a client.
        state.log.error("proxy_sent_no_client_address", &[("listener", Value::Text(gate.listener.name()))]);
        return Err((Refusal::BadRequest, None));
    };
    let client = ClientKey::of(&state.salt, address);
    let refuse = |refusal| Err((refusal, Some(client)));

    let listener_limiter = match gate.listener {
        Listener::Operator => &state.operator_requests,
        Listener::Agent => &state.agent_requests,
    };
    if let Decision::Limited { retry_after_s } = listener_limiter.check(client, state.clock.monotonic_ms()) {
        return refuse(Refusal::RateLimited { retry_after_s });
    }

    // A request to upgrade (a WebSocket) is a `GET` that opens a channel a page can write to, and a browser
    // sends it from any site with the operator's cookies. It is held to the same rule as an unsafe method.
    let needs_origin = is_unsafe(request.method()) || request.headers().contains_key(UPGRADE);
    if gate.listener == Listener::Operator
        && needs_origin
        && single(request.headers(), ORIGIN.as_str()) != Some(state.operator_origin.as_bytes())
    {
        return refuse(Refusal::OriginRefused);
    }

    let declared = request.headers().get(CONTENT_LENGTH).map(|value| {
        // hyper has already refused a request whose content-length is not one number.
        value.to_str().ok().and_then(|text| text.parse::<u64>().ok()).unwrap_or(u64::MAX)
    });
    let ceiling = u64::try_from(gate.state.body_ceiling(gate.listener)).unwrap_or(u64::MAX);
    if declared.is_some_and(|declared| declared > ceiling) {
        return refuse(Refusal::TooLarge);
    }

    request.extensions_mut().insert(client);
    // A route's own gate (`crate::access`) runs inside the router, where it is given no state: it finds it here.
    request.extensions_mut().insert(gate.state.clone());
    Ok(client)
}

/// Counts a request that had no mark, and says so in the log at most once in [`UNMARKED_LOG_EVERY_MS`]:
/// whoever sends them is not the proxy, and must not be able to fill the log.
fn note_unmarked(state: &Shared, listener: Listener) {
    let index = match listener {
        Listener::Agent => 0,
        Listener::Operator => 1,
    };
    if let Some(counter) = state.unmarked.get(index) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
    // Zero means "never", so the first one is logged at once.
    let now = state.clock.monotonic_ms().max(1);
    let last = state.unmarked_logged_ms.load(Ordering::Relaxed);
    let due = last == 0 || now.saturating_sub(last) >= UNMARKED_LOG_EVERY_MS;
    if due && state.unmarked_logged_ms.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        let count = |index: usize| state.unmarked.get(index).map_or(0, |counter| counter.swap(0, Ordering::Relaxed));
        state.log.warn(
            "requests_without_the_proxy_mark",
            &[("agent_listener", Value::Number(count(0))), ("operator_listener", Value::Number(count(1)))],
        );
    }
}

async fn guard(State(gate): State<Gate>, mut request: Request, next: Next) -> Response {
    let state = gate.state.0.clone();
    let started_ms = state.clock.monotonic_ms();
    let method = method_name(request.method());
    // The route's template, never the path as it was sent: a path can hold anything.
    let route = request.extensions().get::<MatchedPath>().map(|matched| matched.as_str().to_owned());

    let (mut response, client) = match admit(&gate, &mut request) {
        Ok(client) => (next.run(hold_body(&gate, request)).await, Some(client)),
        Err((refusal, client)) => (refusal.response(gate.listener), client),
    };
    headers::apply(&mut response);

    let Some(client) = client else {
        if response.status() == Refusal::Forbidden.status() {
            note_unmarked(&state, gate.listener);
        }
        return response;
    };
    let status = response.status();
    let level = if status.is_server_error() { Level::Warn } else { Level::Info };
    state.log.event(
        level,
        "request",
        &[
            ("listener", Value::Text(gate.listener.name())),
            ("method", Value::Text(method)),
            ("route", Value::Text(route.as_deref().unwrap_or("-"))),
            ("status", Value::Number(u64::from(status.as_u16()))),
            ("ms", Value::Number(state.clock.monotonic_ms().saturating_sub(started_ms))),
            ("client", Value::Text(&client.short())),
        ],
    );
    response
}

/// Why the server stopped waiting for a request's body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// The body deadline passed before the body's last byte arrived.
    Late,
    /// The listener's arriving bodies were at their bound, and this one had been arriving longest.
    GaveWay,
}

impl fmt::Display for Cut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Late => "the body did not arrive in time",
            Self::GaveWay => "the body gave way to a newer request",
        })
    }
}

impl std::error::Error for Cut {}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A request's body while it arrives: the body itself, a lazy place among the listener's arriving bodies, and
/// the time by which its last byte must have come.
///
/// The guard puts this around the body of every request it lets through, so the two bounds hold whatever
/// reads the body: a handler cannot wait on a client past the deadline, and a client cannot hold a place past
/// it. The place is acquired on the first poll of the body, so a pre-body `429`, `404` or `405` never enters
/// `Stage::Body` or displaces a legitimate arriving body, and is given back when the body ends or is dropped.
struct Held {
    inner: Body,
    room: Option<Arc<Room>>,
    place: Option<Place>,
    deadline: Pin<Box<Sleep>>,
}

impl HttpBody for Held {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        if this.place.is_none()
            && let Some(room) = this.room.take()
        {
            this.place = Some(room.enter());
        }
        match Pin::new(&mut this.inner).poll_frame(context) {
            Poll::Ready(None) => {
                this.place = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(frame)) => Poll::Ready(Some(frame.map_err(axum::Error::into_inner))),
            // Nothing has arrived. That is the only time the server gives up on a body: bytes that are
            // already here are read, late or not.
            Poll::Pending => {
                if this.place.as_ref().is_some_and(|place| place.poll_gave_way(context).is_ready()) {
                    this.place = None;
                    return Poll::Ready(Some(Err(Box::new(Cut::GaveWay))));
                }
                if this.deadline.as_mut().poll(context).is_ready() {
                    this.place = None;
                    return Poll::Ready(Some(Err(Box::new(Cut::Late))));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Gives a request that has a body its deadline and lazy body-room membership. A request with no body takes
/// neither, and a request refused before reading its body (such as pre-body `429` or `404`) never enters the
/// body room.
fn hold_body(gate: &Gate, request: Request) -> Request {
    if request.body().is_end_stream() {
        return request;
    }
    let room = gate.state.room(Stage::Body, gate.listener).clone();
    let deadline = Box::pin(tokio::time::sleep(gate.state.0.bounds.body_timeout));
    request.map(|inner| Body::new(Held { inner, room: Some(room), place: None, deadline }))
}

/// Reads a request's body, up to `limit` bytes.
///
/// A handler reads a body with this and with nothing else, so that a body sent in pieces with no declared
/// length is held to the same limit as one that declares it. What it returns is then parsed by
/// `ownrmm_proto`, never by a JSON extractor (AGENTS.md section 8).
///
/// # Errors
///
/// [`Refusal::TooLarge`] as soon as the body passes `limit`; [`Refusal::Timeout`] when the body deadline
/// passes before its last byte; [`Refusal::Unavailable`] when it gave way to a newer request because the
/// listener's arriving bodies were at their bound; and [`Refusal::BadRequest`] when it cannot be read to its
/// end for any other reason.
pub async fn read_body(mut body: Body, limit: usize) -> Result<Vec<u8>, Refusal> {
    let mut read = Vec::new();
    loop {
        match std::future::poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
            None => return Ok(read),
            Some(Err(error)) => {
                return Err(match error.into_inner().downcast_ref::<Cut>() {
                    Some(Cut::Late) => Refusal::Timeout,
                    Some(Cut::GaveWay) => Refusal::Unavailable,
                    None => Refusal::BadRequest,
                });
            }
            Some(Ok(frame)) => {
                // A frame that is not data is a trailer, which this server has no use for.
                if let Ok(data) = frame.into_data() {
                    if data.len() > limit.saturating_sub(read.len()) {
                        return Err(Refusal::TooLarge);
                    }
                    read.extend_from_slice(&data);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tm_27_get_head_and_options_are_the_only_safe_methods() {
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(!is_unsafe(&method), "{method}");
        }
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE, Method::TRACE, Method::CONNECT] {
            assert!(is_unsafe(&method), "{method}");
        }
        let invented = Method::from_bytes(b"PURGE").expect("a method");
        assert!(is_unsafe(&invented));
        assert_eq!(method_name(&invented), "other");
        assert_eq!(method_name(&Method::DELETE), "DELETE");
    }

    #[test]
    fn a_header_counts_only_when_it_appears_once() {
        let mut headers = HeaderMap::new();
        assert_eq!(single(&headers, "x-one"), None);
        headers.append("x-one", "a".parse().expect("a value"));
        assert_eq!(single(&headers, "x-one"), Some(&b"a"[..]));
        headers.append("x-one", "a".parse().expect("a value"));
        assert_eq!(single(&headers, "x-one"), None);
    }

    #[test]
    fn a_body_is_read_to_its_limit_and_not_past_it() {
        ownrmm_db::testing::run(async {
            assert_eq!(read_body(Body::empty(), 0).await, Ok(Vec::new()));
            assert_eq!(read_body(Body::from(vec![7_u8; 100]), 100).await, Ok(vec![7_u8; 100]));
            assert_eq!(read_body(Body::from(vec![7_u8; 101]), 100).await, Err(Refusal::TooLarge));
            assert_eq!(read_body(Body::from("x"), 0).await, Err(Refusal::TooLarge));
        });
    }
}
