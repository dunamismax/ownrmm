//! A listener's bounds and the server's shutdown, on real sockets.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::response::Response;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::client::{exchange, parse};
use super::*;
use crate::respond;
use crate::routes::{Verb, route};

async fn slow() -> Response {
    tokio::time::sleep(Duration::from_millis(600)).await;
    respond::json(StatusCode::OK, Some(br#"{"slow":true}"#.to_vec()))
}

async fn stuck() -> Response {
    tokio::time::sleep(Duration::from_secs(120)).await;
    respond::json(StatusCode::OK, None)
}

fn test_routes() -> Vec<routes::Route> {
    vec![
        route(Verb::Get, "/api/v1/test/slow", crate::access::Access::Open, slow),
        route(Verb::Get, "/api/v1/test/stuck", crate::access::Access::Open, stuck),
    ]
}

fn proxied(path: &str) -> Vec<u8> {
    get(path).mark(OPERATOR_MARK).from(CLIENT).bytes()
}

#[test]
fn a_shutdown_answers_the_request_in_flight_and_then_refuses_connections() {
    ownrmm_db::testing::run(async {
        let server = TestServer::start_with(quick_bounds(), NO_DATABASE, test_routes()).await;
        let (agent, operator) = (server.running.agent, server.running.operator);

        // One request is being answered, and one connection is open and idle, when the server is told to stop.
        let in_flight = tokio::spawn(async move { exchange(operator, &proxied("/api/v1/test/slow")).await });
        let mut idle = TcpStream::connect(agent).await.expect("a connection");
        tokio::time::sleep(Duration::from_millis(200)).await;

        let log = server.log.clone();
        let began = Instant::now();
        let drained = server.stop().await;
        let took = began.elapsed();
        assert!(drained, "every connection finished inside the drain timeout");
        // It waited for the slow request, and for nothing else: not the idle connection, and not the timeout.
        assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(4), "{took:?}");

        let reply = parse(&in_flight.await.expect("the request's task"));
        assert_eq!((reply.status, reply.text().as_str()), (200, r#"{"slow":true}"#));
        assert_baseline_headers(&reply);
        // The idle connection was closed by the server.
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), idle.read_to_end(&mut rest)).await;
        assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "{read:?}");
        // Neither port accepts a connection any more.
        for address in [agent, operator] {
            assert!(TcpStream::connect(address).await.is_err(), "{address} still accepts connections");
        }
        let lines = log.lines();
        assert!(lines.last().is_some_and(|line| line.contains(r#""event":"stopped","drained":true"#)), "{lines:?}");
    });
}

#[test]
fn a_shutdown_does_not_wait_past_its_drain_timeout() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { drain_timeout: Duration::from_millis(400), ..quick_bounds() };
        let server = TestServer::start_with(bounds, NO_DATABASE, test_routes()).await;
        let operator = server.running.operator;
        let in_flight = tokio::spawn(async move { exchange(operator, &proxied("/api/v1/test/stuck")).await });
        tokio::time::sleep(Duration::from_millis(200)).await;

        let began = Instant::now();
        let drained = server.stop().await;
        let took = began.elapsed();
        assert!(!drained, "a request that never ends cannot hold the server up");
        assert!(took >= Duration::from_millis(350) && took < Duration::from_secs(8), "{took:?}");
        // The request that was cut off got no answer, and its connection was closed.
        assert!(in_flight.await.expect("the request's task").is_empty());
    });
}

#[test]
fn a_listener_serves_no_more_connections_than_its_bound() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { operator_connections: 2, ..quick_bounds() };
        let server = TestServer::start_with(bounds, NO_DATABASE, Vec::new()).await;
        let operator = server.running.operator;

        // Two connections that say nothing take both places.
        let first = TcpStream::connect(operator).await.expect("a connection");
        let _second = TcpStream::connect(operator).await.expect("a connection");
        tokio::time::sleep(Duration::from_millis(200)).await;

        // A third is accepted by the kernel and waits: its request is not answered while both places are taken.
        let mut third = TcpStream::connect(operator).await.expect("a connection");
        third.write_all(&proxied("/api/v1/nothing")).await.expect("the request is written");
        let mut answer = Vec::new();
        let waited = tokio::time::timeout(Duration::from_millis(700), third.read_to_end(&mut answer)).await;
        assert!(waited.is_err() && answer.is_empty(), "the third connection was served past the bound");

        // The agent listener has its own bound and is not held up.
        assert_eq!(server.via_proxy(Listener::Agent, get("/")).await.status, 404);

        // When one of the two closes, the third is served.
        drop(first);
        tokio::time::timeout(client::PATIENCE, third.read_to_end(&mut answer))
            .await
            .expect("in time")
            .expect("an answer");
        assert_eq!(parse(&answer).status, 404);
        assert!(server.stop().await);
    });
}

#[test]
fn a_connection_that_does_not_finish_its_headers_is_closed() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { header_timeout: Duration::from_millis(400), ..quick_bounds() };
        let server = TestServer::start_with(bounds, NO_DATABASE, Vec::new()).await;
        for listener in BOTH {
            for sent in [&b""[..], b"GET /healthz HTTP/1.1\r\nhost: test.invalid\r\nx-slow: "] {
                let mut stream = TcpStream::connect(server.address(listener)).await.expect("a connection");
                stream.write_all(sent).await.expect("written");
                let began = Instant::now();
                let mut answer = Vec::new();
                tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer))
                    .await
                    .expect("the server closes a connection that sends no complete request")
                    .ok();
                let took = began.elapsed();
                assert!(took >= Duration::from_millis(300), "{listener:?} closed after {took:?}, before the timeout");
                // If the server says anything as it closes, it is a refusal, never a served request.
                assert!(answer.is_empty() || parse(&answer).status == 408, "{}", String::from_utf8_lossy(&answer));
            }
        }
        assert!(server.stop().await);
    });
}

#[test]
fn a_request_line_in_the_log_names_the_route_and_never_the_path() {
    ownrmm_db::testing::run(async {
        let server = TestServer::start(quick_bounds()).await;
        server.via_proxy(Listener::Operator, get("/healthz?token=in-a-query-string")).await;
        server.via_proxy(Listener::Operator, get("/a/path/with/a-secret-in-it")).await;
        server
            .via_proxy(
                Listener::Agent,
                request("BREW", "/v1/agent/a-path-nobody-has").header("x-custom", "a-header-value"),
            )
            .await;

        let lines = server.logged("request");
        assert_eq!(lines.len(), 3, "{lines:?}");
        let fields = |line: &serde_json::Value| {
            let object = line.as_object().expect("an object");
            object.keys().cloned().collect::<Vec<_>>()
        };
        for line in &lines {
            let mut names = fields(line);
            names.sort();
            assert_eq!(names, ["client", "event", "level", "listener", "method", "ms", "route", "status", "ts"]);
            assert_eq!(line["client"].as_str().map(str::len), Some(8));
            assert!(line["ts"].as_u64().is_some_and(|ts| ts > 1_767_225_600_000));
        }
        assert_eq!(
            (&lines[0]["listener"], &lines[0]["method"], &lines[0]["route"], &lines[0]["status"]),
            (&"operator".into(), &"GET".into(), &"/healthz".into(), &503.into())
        );
        assert_eq!(lines[0]["level"], "warn");
        assert_eq!(
            (&lines[1]["route"], &lines[1]["status"], &lines[1]["level"]),
            (&"-".into(), &404.into(), &"info".into())
        );
        assert_eq!(
            (&lines[2]["listener"], &lines[2]["method"], &lines[2]["route"]),
            (&"agent".into(), &"other".into(), &"-".into())
        );
        // All three came from one address, so they carry one key.
        assert!(lines.iter().all(|line| line["client"] == lines[0]["client"]));

        let log = server.log.lines().join("\n");
        for sent in ["in-a-query-string", "a-secret-in-it", "a-path-nobody-has", "BREW", "a-header-value", CLIENT] {
            assert!(!log.contains(sent), "{sent} is in the log:\n{log}");
        }
        // The start is in the log too: where each listener is, and what was built.
        assert_eq!(server.logged("listening").len(), 2);
        assert_eq!(server.logged("started")[0]["revision"], crate::state::build_revision());
        assert!(server.stop().await);
    });
}
