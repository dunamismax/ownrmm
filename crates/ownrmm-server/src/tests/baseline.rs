//! The security baseline, on real sockets: the proxy's mark, the two listeners' routes, `Origin`, the rate
//! limit and the body's size.

use axum::extract::{Request as AxumRequest, State};
use axum::http::StatusCode;
use axum::response::Response;

use super::client::{Payload, request};
use super::*;
use crate::guard::read_body;
use crate::ratelimit::Rule;
use crate::respond;
use crate::routes::{Verb, route};
use crate::state::AppState;

const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// A path a route's template matches: each `{name}` becomes a value.
fn sample(template: &str) -> String {
    template.split('/').map(|part| if part.starts_with('{') { "sample" } else { part }).collect::<Vec<_>>().join("/")
}

#[test]
fn tm_48_a_request_without_the_proxys_mark_is_refused_on_both_listeners() {
    ownrmm_db::testing::run(async {
        let server = TestServer::start(quick_bounds()).await;
        for listener in BOTH {
            let other = if listener == Listener::Agent { Listener::Operator } else { Listener::Agent };
            let path = "/healthz";
            let refused = [
                // No mark at all: what any local account can send to a loopback port.
                get(path).from(CLIENT),
                get(path),
                // A wrong mark, the other listener's mark, and a mark that is nearly right.
                get(path).mark("not-the-mark-0123456789abcdef0123456789").from(CLIENT),
                get(path).mark(mark_of(other)).from(CLIENT),
                get(path).mark(&mark_of(listener)[1..]).from(CLIENT),
                get(path).mark(&format!("{}x", mark_of(listener))).from(CLIENT),
                get(path).mark("").from(CLIENT),
                // The right mark twice is not the proxy either: the proxy sets the header once.
                get(path).mark(mark_of(listener)).mark(mark_of(listener)).from(CLIENT),
                get(path).mark(mark_of(listener)).mark("x").from(CLIENT),
            ];
            for attempt in &refused {
                for method in METHODS {
                    let mut attempt = attempt.clone();
                    attempt = request(method, path).payload(Payload::None).merge_headers(&attempt);
                    let reply = server.send(listener, &attempt).await;
                    assert_eq!(reply.status, 403, "{method} on {listener:?}: {attempt:?}");
                    if method != "HEAD" {
                        assert_eq!(error_code(&reply), "forbidden");
                    }
                    assert_baseline_headers(&reply);
                }
            }
            // The control: the same request with the mark is let in, and answered by the router.
            let reply = server.via_proxy(listener, get(path)).await;
            assert_eq!(reply.status, if listener == Listener::Agent { 404 } else { 503 }, "{listener:?}");
        }

        // Nobody without the mark gets a line of their own in the log: one line says that they came, with
        // how many it had counted by then.
        // (One line in ten seconds, so a slow machine may see a second.)
        let lines = server.logged("requests_without_the_proxy_mark");
        assert!((1..=3).contains(&lines.len()), "{lines:?}");
        assert_eq!(lines[0]["level"], "warn");
        assert_eq!(server.logged("request").len(), 2, "only the two marked requests are logged one by one");
        // And nothing that was logged holds a mark or the client's address.
        let log = server.log.lines().join("\n");
        for secret in [AGENT_MARK, OPERATOR_MARK, CLIENT, "not-the-mark", "not-a-real-password"] {
            assert!(!log.contains(secret), "{secret} is in the log:\n{log}");
        }
        assert!(server.stop().await);
    });
}

#[test]
fn pr_114_the_client_address_is_believed_only_from_the_proxy_and_only_when_it_is_one_address() {
    ownrmm_db::testing::run(async {
        let server = TestServer::start(quick_bounds()).await;
        for listener in BOTH {
            let marked = || get("/healthz").mark(mark_of(listener));
            for attempt in [
                marked(),
                marked().from(""),
                marked().from("203.0.113.7:51234"),
                marked().from("203.0.113.7, 198.51.100.4"),
                marked().from("[2001:db8::1]"),
                marked().from("client.example.test"),
                marked().from(CLIENT).from(CLIENT),
                marked().from(CLIENT).from("198.51.100.4"),
            ] {
                let reply = server.send(listener, &attempt).await;
                assert_eq!(reply.status, 400, "{listener:?}: {attempt:?}");
                assert_eq!(error_code(&reply), "bad_request");
                assert_baseline_headers(&reply);
            }
            for address in [CLIENT, "2001:db8:1:2::9", "::ffff:203.0.113.7"] {
                let reply = server.send(listener, &marked().from(address)).await;
                assert_ne!(reply.status, 400, "{address} on {listener:?}");
            }
        }
        // A proxy that sends no address is a broken proxy, and the log says so as an error.
        let lines = server.logged("proxy_sent_no_client_address");
        assert_eq!(lines.len(), 16);
        assert!(lines.iter().all(|line| line["level"] == "error"));
        assert!(server.stop().await);
    });
}

#[test]
fn tm_12_every_operator_route_is_a_404_on_the_agent_listener() {
    ownrmm_db::testing::run(async {
        let roomy = Rule { limit: 100_000, window_ms: 60_000 };
        let server =
            TestServer::start(Bounds { operator_requests: roomy, agent_requests: roomy, ..quick_bounds() }).await;

        // Every route in the operator's table, under every method, and a few paths an operator's browser
        // would ask for. Asked as the proxy would ask, so nothing but the router is what refuses.
        let mut paths: Vec<String> = routes::operator_routes().iter().map(|route| sample(route.path)).collect();
        assert!(paths.contains(&"/healthz".to_owned()), "the table has the health route");
        paths.extend(
            ["/", "/index.html", "/api/v1/session", "/api/v1/devices", "/healthz/", "/HEALTHZ"].map(String::from),
        );
        for path in &paths {
            for method in METHODS {
                let reply = server.via_proxy(Listener::Agent, request(method, path).origin(ORIGIN)).await;
                assert_eq!(reply.status, 404, "{method} {path} on the agent listener");
                if method != "HEAD" {
                    // In the agent origin's own shape (PR-39), with no member but the code.
                    assert_eq!(reply.text(), r#"{"error":"not_found"}"#, "{method} {path}");
                }
                assert_baseline_headers(&reply);
            }
        }
        // The control: those routes do exist, on the operator listener.
        for route in routes::operator_routes() {
            let reply =
                server.via_proxy(Listener::Operator, request(route.verb.method().as_str(), &sample(route.path))).await;
            assert_ne!(reply.status, 404, "{:?} {} on the operator listener", route.verb, route.path);
        }

        // And the other way round: nothing of the agent's is on the operator listener.
        let paths: Vec<String> = routes::agent_routes().iter().map(|route| sample(route.path)).collect();
        assert!(paths.contains(&"/v1/agent/enroll".to_owned()), "the agent table has the enrollment route");
        assert!(paths.contains(&"/v1/agent/releases/sample".to_owned()), "and the one for release downloads");
        for path in &paths {
            for method in METHODS {
                let reply = server.via_proxy(Listener::Operator, request(method, path).origin(ORIGIN)).await;
                assert_eq!(reply.status, 404, "{method} {path} on the operator listener");
                if method != "HEAD" {
                    assert_eq!(error_code(&reply), "not_found");
                }
            }
        }
        // The control: every agent route exists on the agent listener. Asked by a method that none takes, because a release
        // that the server does not have is a `404` too.
        for route in routes::agent_routes() {
            let reply = server.via_proxy(Listener::Agent, request("DELETE", &sample(route.path))).await;
            assert_eq!(reply.status, 405, "{:?} {} on the agent listener", route.verb, route.path);
        }
        assert!(server.stop().await);
    });
}

#[test]
fn tm_27_an_unsafe_method_needs_the_operator_origin() {
    ownrmm_db::testing::run(async {
        let server = TestServer::start(quick_bounds()).await;
        for method in ["POST", "PUT", "PATCH", "DELETE", "PURGE"] {
            for path in ["/healthz", "/api/v1/anything", "/"] {
                let refused = [
                    request(method, path),
                    request(method, path).origin("https://evil.example.test"),
                    request(method, path).origin("null"),
                    request(method, path).origin(""),
                    request(method, path).origin("http://rmm.example.test"),
                    request(method, path).origin("https://rmm.example.test:8443"),
                    request(method, path).origin("https://rmm.example.test/"),
                    request(method, path).origin("https://RMM.example.test"),
                    request(method, path).origin("https://rmm.example.test.evil.example.test"),
                    request(method, path).origin(ORIGIN).origin(ORIGIN),
                    request(method, path).origin(ORIGIN).origin("https://evil.example.test"),
                    // `Referer` is not `Origin`.
                    request(method, path).header("referer", &format!("{ORIGIN}/devices")),
                ];
                for attempt in refused {
                    let reply = server.via_proxy(Listener::Operator, attempt.clone()).await;
                    assert_eq!(reply.status, 403, "{attempt:?}");
                    assert_eq!(error_code(&reply), "origin_refused");
                    assert_baseline_headers(&reply);
                }
                // With the operator origin the request reaches the router, which has no such route or method.
                let reply = server.via_proxy(Listener::Operator, request(method, path).origin(ORIGIN)).await;
                let expected = if path == "/healthz" { (405, "method_not_allowed") } else { (404, "not_found") };
                assert_eq!((reply.status, error_code(&reply).as_str()), expected, "{method} {path}");
            }
        }
        // A safe method needs no `Origin`, and is not refused for a foreign one: it changes nothing.
        for method in ["GET", "HEAD"] {
            for attempt in
                [request(method, "/healthz"), request(method, "/healthz").origin("https://evil.example.test")]
            {
                assert_eq!(server.via_proxy(Listener::Operator, attempt).await.status, 503);
            }
        }
        // A request to upgrade the connection is a `GET` that a page on any site can make a browser send. It
        // needs the operator origin as an unsafe method does.
        let upgrade = || get("/api/v1/anything").header("connection", "upgrade").header("upgrade", "websocket");
        for attempt in [upgrade(), upgrade().origin("https://evil.example.test")] {
            let reply = server.via_proxy(Listener::Operator, attempt).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (403, "origin_refused"));
        }
        let reply = server.via_proxy(Listener::Operator, upgrade().origin(ORIGIN)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (404, "not_found"));
        // An agent is not a browser and sends no `Origin` (PR-7): the agent listener asks for none, whether
        // the path matches a real agent route or falls through to `404`.
        let reply = server.via_proxy(Listener::Agent, request("POST", "/v1/agent/enroll")).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"));
        let reply = server.via_proxy(Listener::Agent, request("POST", "/v1/agent/nothing")).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (404, "not_found"));
        assert!(server.stop().await);
    });
}

#[test]
fn tm_13_the_operator_api_is_rate_limited_by_the_client_address_the_proxy_gave() {
    ownrmm_db::testing::run(async {
        let rule = Rule { limit: 5, window_ms: 60_000 };
        let server = TestServer::start(Bounds { operator_requests: rule, ..quick_bounds() }).await;
        let from = |address: &str| get("/api/v1/nothing").mark(OPERATOR_MARK).from(address);

        // TM-48: a forged address header from something that is not the proxy never reaches the limiter.
        for _ in 0..20 {
            let reply = server.send(Listener::Operator, &get("/api/v1/nothing").from("198.51.100.4")).await;
            assert_eq!(reply.status, 403);
        }
        for n in 0..5 {
            let reply = server.send(Listener::Operator, &from("198.51.100.4")).await;
            assert_eq!(reply.status, 404, "request {n} is inside the limit");
            assert_eq!(reply.header("retry-after"), None);
        }
        let reply = server.send(Listener::Operator, &from("198.51.100.4")).await;
        assert_eq!(reply.status, 429);
        assert_eq!(error_code(&reply), "rate_limited");
        let wait: u64 = reply.header("retry-after").expect("retry-after").parse().expect("seconds");
        assert!((1..=60).contains(&wait), "{wait}");
        assert_baseline_headers(&reply);
        // It is limited whatever it asks for, the health route included.
        assert_eq!(
            server.send(Listener::Operator, &get("/healthz").mark(OPERATOR_MARK).from("198.51.100.4")).await.status,
            429
        );

        // Another address has its own window.
        assert_eq!(server.send(Listener::Operator, &from("198.51.100.5")).await.status, 404);
        // PR-114: every address in one IPv6 /64 is one client, and the next /64 is another.
        for n in 0..5 {
            let reply = server.send(Listener::Operator, &from(&format!("2001:db8:7:7::{n:x}"))).await;
            assert_eq!(reply.status, 404);
        }
        assert_eq!(server.send(Listener::Operator, &from("2001:db8:7:7:ffff::1")).await.status, 429);
        assert_eq!(server.send(Listener::Operator, &from("2001:db8:7:8::1")).await.status, 404);

        // The limit is the operator API's. The agent listener's limits are per route (protocol.md, section
        // 16) and arrive with its routes.
        for _ in 0..10 {
            let reply = server.send(Listener::Agent, &get("/").mark(AGENT_MARK).from("198.51.100.4")).await;
            assert_eq!(reply.status, 404);
        }
        // A limited request is logged like any other, by the client's salted hash and never its address.
        let limited: Vec<_> = server.logged("request").into_iter().filter(|line| line["status"] == 429).collect();
        assert_eq!(limited.len(), 3);
        let log = server.log.lines().join("\n");
        assert!(!log.contains("198.51.100") && !log.contains("2001:db8"), "{log}");
        assert!(server.stop().await);
    });
}

#[test]
fn tm_13_pr_114_q_285_agent_listener_guard_rate_limits_non_post_404_405_413_and_ipv6_64() {
    ownrmm_db::testing::run(async {
        let server = TestServer::start(quick_bounds()).await;
        // Flood from one IPv6 /64 rotating interface IDs across non-POST /v1/agent/enroll (405),
        // unknown paths (404), HEAD /v1/agent/channel (405), and oversized Content-Length (413).
        let mut saw_429 = false;
        for n in 0..1_210u32 {
            let addr = format!("2001:db8:42:9::{n:x}");
            let req = match n % 4 {
                0 => get("/v1/agent/enroll"),
                1 => get("/v1/agent/nonexistent"),
                2 => request("HEAD", "/v1/agent/channel"),
                _ => request("POST", "/v1/agent/enroll").payload(Payload::DeclaredOnly(9_000)),
            };
            let reply = server.send(Listener::Agent, &req.mark(AGENT_MARK).from(&addr)).await;
            if reply.status == 429 {
                assert_eq!(error_code(&reply), "rate_limited");
                assert!(reply.header("retry-after").is_some());
                saw_429 = true;
                break;
            }
            assert!(matches!(reply.status, 404 | 405 | 413), "unexpected status {} at {n}", reply.status);
        }
        assert!(saw_429, "Listener::Agent guard must rate-limit non-POST/404/405/413 floods per IPv6 /64");
        // A different IPv6 /64 is unaffected.
        let other =
            server.send(Listener::Agent, &get("/v1/agent/enroll").mark(AGENT_MARK).from("2001:db8:42:a::1")).await;
        assert_eq!(other.status, 405);
        assert!(server.stop().await);
    });
}

async fn echo(State(state): State<AppState>, request: AxumRequest) -> Response {
    match read_body(request.into_body(), state.0.bounds.route_body_bytes).await {
        Ok(body) => respond::json(StatusCode::OK, Some(format!("{{\"bytes\":{}}}", body.len()).into_bytes())),
        Err(refusal) => refusal.response(Listener::Operator),
    }
}

#[test]
fn a_body_over_the_limit_is_413_whether_or_not_it_declared_its_length() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { operator_body_bytes: 4096, route_body_bytes: 1024, ..quick_bounds() };
        let extra = vec![route(Verb::Post, "/api/v1/test/echo", crate::access::Access::Open, echo)];
        let server = TestServer::start_with(bounds, NO_DATABASE, extra).await;
        let post = |payload| request("POST", "/api/v1/test/echo").origin(ORIGIN).payload(payload);
        let operator = |payload| server.via_proxy(Listener::Operator, post(payload));

        // The listener's ceiling: a declared length over it is refused before one byte of the body is read,
        // on any path. The body is never sent here, so an answer at all proves that it was not waited for.
        for path in ["/api/v1/test/echo", "/api/v1/nothing"] {
            let over = request("POST", path).origin(ORIGIN).payload(Payload::DeclaredOnly(4097));
            let reply = server.via_proxy(Listener::Operator, over).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (413, "too_large"), "{path}");
            assert_baseline_headers(&reply);
        }
        let huge = request("POST", "/api/v1/nothing").origin(ORIGIN).payload(Payload::DeclaredOnly(1 << 40));
        assert_eq!(server.via_proxy(Listener::Operator, huge).await.status, 413);
        // A length no machine could hold is refused by the HTTP layer itself, before the server's own check.
        let absurd = request("POST", "/api/v1/nothing").origin(ORIGIN).payload(Payload::DeclaredOnly(u64::MAX));
        let status = server.via_proxy(Listener::Operator, absurd).await.status;
        assert!((400..500).contains(&status), "{status}");
        // The agent listener's ceiling is an enrollment's size, 8 KiB (protocol.md, section 16).
        for (length, status) in [(8 * 1024, 404), (8 * 1024 + 1, 413)] {
            let reply = server
                .via_proxy(Listener::Agent, request("POST", "/v1/agent/nothing").payload(Payload::DeclaredOnly(length)))
                .await;
            assert_eq!(reply.status, status, "{length} bytes on the agent listener");
        }
        let reply = server
            .via_proxy(
                Listener::Agent,
                request("POST", "/v1/agent/enroll").payload(Payload::DeclaredOnly(8 * 1024 + 1)),
            )
            .await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (413, "too_large"));
        let reply = server
            .via_proxy(
                Listener::Agent,
                request("POST", "/v1/agent/enroll").payload(Payload::Sized(vec![b' '; 8 * 1024])),
            )
            .await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"));

        // The route's limit, for a body that says how long it is and for one that comes in pieces and does not.
        let reply = operator(Payload::Sized(vec![b'x'; 1024])).await;
        assert_eq!((reply.status, reply.text().as_str()), (200, r#"{"bytes":1024}"#));
        let reply = operator(Payload::Sized(vec![b'x'; 1025])).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (413, "too_large"));
        let reply = operator(Payload::Chunked(vec![vec![b'x'; 512], vec![b'y'; 512]])).await;
        assert_eq!((reply.status, reply.text().as_str()), (200, r#"{"bytes":1024}"#));
        let reply = operator(Payload::Chunked(vec![vec![b'x'; 512], vec![b'y'; 512], vec![b'z'; 1]])).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (413, "too_large"));
        assert_baseline_headers(&reply);
        assert!(server.stop().await);
    });
}
