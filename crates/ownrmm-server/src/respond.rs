//! The server's refusals, in each listener's own shape.
//!
//! Under the agent origin every error body is `{"error": "<code>"}` (`docs/spec/protocol.md`, PR-39), written
//! by `ownrmm-proto`. The operator API's is [`ownrmm_proto::api::ApiError`]: a code and a sentence for the
//! operator. Neither ever says anything about the server's state, another tenant or the request that was
//! refused.

use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use axum::response::Response;
use ownrmm_proto::api::ApiError;
use ownrmm_proto::enroll::ErrorBody;

use crate::state::Listener;

/// A refusal the server itself makes, before or instead of a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The request did not come through the reverse proxy (TM-48).
    Forbidden,
    /// The proxy sent no usable client address, or the request is malformed.
    BadRequest,
    /// The client address is over a rate limit (TM-13).
    RateLimited {
        /// Seconds until it may try again.
        retry_after_s: u64,
    },
    /// An unsafe method without the operator origin in `Origin` (TM-27).
    OriginRefused,
    /// The body is larger than the listener or the route allows.
    TooLarge,
    /// No such route on this listener.
    NotFound,
    /// The route exists and does not take this method.
    MethodNotAllowed,
}

impl Refusal {
    /// The HTTP status.
    #[must_use]
    pub fn status(self) -> StatusCode {
        match self {
            Self::Forbidden | Self::OriginRefused => StatusCode::FORBIDDEN,
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
        }
    }

    /// The stable code in the body.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::BadRequest => ErrorBody::BAD_REQUEST,
            Self::RateLimited { .. } => "rate_limited",
            Self::OriginRefused => "origin_refused",
            Self::TooLarge => "too_large",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Forbidden => "This request was not accepted.",
            Self::BadRequest => "This request could not be read.",
            Self::RateLimited { .. } => "Too many requests. Try again shortly.",
            Self::OriginRefused => "This request did not come from the console.",
            Self::TooLarge => "This request is too large.",
            Self::NotFound => "There is nothing here.",
            Self::MethodNotAllowed => "This cannot be done here.",
        }
    }

    /// The response, in the shape of the listener it is sent on.
    #[must_use]
    pub fn response(self, listener: Listener) -> Response {
        let body = match listener {
            Listener::Agent => ErrorBody { error: self.code().to_owned(), supported: None }.encode().ok(),
            Listener::Operator => {
                serde_json::to_vec(&ApiError { error: self.code().to_owned(), message: self.message().to_owned() }).ok()
            }
        };
        let mut response = json(self.status(), body);
        if let Self::RateLimited { retry_after_s } = self {
            response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(retry_after_s));
        }
        response
    }
}

/// A JSON response. `None` is a body that could not be written, which no value this server builds produces:
/// the status still goes out, with an empty object.
#[must_use]
pub fn json(status: StatusCode, body: Option<Vec<u8>>) -> Response {
    let mut response = Response::new(Body::from(body.unwrap_or_else(|| b"{}".to_vec())));
    *response.status_mut() = status;
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Refusal; 7] = [
        Refusal::Forbidden,
        Refusal::BadRequest,
        Refusal::RateLimited { retry_after_s: 17 },
        Refusal::OriginRefused,
        Refusal::TooLarge,
        Refusal::NotFound,
        Refusal::MethodNotAllowed,
    ];

    async fn body_of(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), 4096).await.expect("a body").to_vec()
    }

    #[test]
    fn pr_39_every_refusal_under_the_agent_origin_is_an_error_body_the_agent_can_read() {
        ownrmm_db::testing::run(async {
            for refusal in ALL {
                let response = refusal.response(Listener::Agent);
                assert_eq!(response.status(), refusal.status());
                assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
                let body = body_of(response).await;
                let read = ErrorBody::decode(&body).expect("an agent reads it");
                assert_eq!(read, ErrorBody { error: refusal.code().to_owned(), supported: None });
            }
        });
    }

    #[test]
    fn every_refusal_on_the_operator_api_is_an_api_error() {
        ownrmm_db::testing::run(async {
            for refusal in ALL {
                let response = refusal.response(Listener::Operator);
                assert_eq!(response.status(), refusal.status());
                let body = body_of(response).await;
                let read: ApiError = serde_json::from_slice(&body).expect("the console reads it");
                assert_eq!(read.error, refusal.code());
                assert!(!read.message.is_empty());
            }
        });
    }

    #[test]
    fn a_rate_limit_says_when_to_come_back() {
        for listener in [Listener::Agent, Listener::Operator] {
            let response = Refusal::RateLimited { retry_after_s: 17 }.response(listener);
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(response.headers()[RETRY_AFTER], "17");
            assert!(Refusal::NotFound.response(listener).headers().get(RETRY_AFTER).is_none());
        }
    }
}
