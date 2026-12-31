//! How long a client can hold the server, and how many can at once, on real sockets (`P1.2g`).
//!
//! A client can hold a connection at three points without being served: before a request's headers have
//! arrived, while its body arrives, and after an upgrade it has not completed. Each has a deadline and a
//! bound on how many are held there at once (`docs/security.md`, section 6), and a password hash holds its
//! turn until it has been computed. These tests hold each one, on both listeners, and then all of them
//! together while a health request is answered.
//!
//! Nothing here is proved by waiting and seeing that nothing happened. A connection that should still be
//! held is shown to be by finishing its request and reading the answer; one that should have given way is
//! read to its end. Where the order of arrival matters, the test waits until the server shows that it has
//! seen each arrival before it sends the next.

use std::time::{Duration, Instant};

use axum::Extension;
use axum::body::Body;
use axum::extract::{Request as AxumRequest, State};
use axum::http::StatusCode;
use axum::http::header::{CONNECTION, UPGRADE};
use axum::response::Response;
use ownrmm_db::credentials::PasswordParams;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::client::{PATIENCE, exchange, parse};
use super::world::World;
use super::*;
use crate::access::Access;
use crate::guard::read_body;
use crate::listener::{Connection, Pending, Stream};
use crate::respond;
use crate::room::Stage;
use crate::routes::{Verb, route};
use crate::state::AppState;

/// The protocol the test routes switch to.
const TEST_PROTOCOL: &str = "ownrmm-test";

/// Parameters that make one hash take long enough to be caught in the act: several hundred milliseconds on
/// the owner's Mac, and longer on anything slower or busier, which only gives the tests more room.
const SLOW: PasswordParams = PasswordParams { memory_kib: 128 * 1024, passes: 6, lanes: 1 };

fn echo_path(listener: Listener) -> &'static str {
    match listener {
        Listener::Agent => "/v1/agent/test/echo",
        Listener::Operator => "/api/v1/test/echo",
    }
}

fn switch_path(listener: Listener) -> &'static str {
    match listener {
        Listener::Agent => "/v1/agent/test/switch",
        Listener::Operator => "/api/v1/test/switch",
    }
}

/// Reads a body through the server's one reader and says how long it was.
async fn echo(listener: Listener, state: AppState, request: AxumRequest) -> Response {
    match read_body(request.into_body(), state.0.bounds.route_body_bytes).await {
        Ok(body) => respond::json(StatusCode::OK, Some(format!("{{\"bytes\":{}}}", body.len()).into_bytes())),
        Err(refusal) => refusal.response(listener),
    }
}

async fn agent_echo(State(state): State<AppState>, request: AxumRequest) -> Response {
    echo(Listener::Agent, state, request).await
}

async fn operator_echo(State(state): State<AppState>, request: AxumRequest) -> Response {
    echo(Listener::Operator, state, request).await
}

/// What the test routes speak once a connection is theirs. The peer's first line must be `hello`: that is
/// the whole of its handshake, and only then is the upgrade complete. After it every byte is sent back, until
/// the peer closes or the server stops, when the last thing sent is `bye`.
async fn talk(mut stream: Stream, pending: Pending) {
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    while line.last() != Some(&b'\n') {
        match stream.read(&mut byte).await {
            Ok(1) if line.len() < 16 => line.push(byte[0]),
            _ => return,
        }
    }
    if line != b"hello\n" {
        return;
    }
    pending.established();
    if stream.write_all(b"welcome\n").await.is_err() {
        return;
    }
    let mut bytes = [0_u8; 64];
    loop {
        tokio::select! {
            () = pending.closing() => {
                let _ = stream.write_all(b"bye\n").await;
                return;
            }
            read = stream.read(&mut bytes) => match read {
                Ok(count) if count > 0 => {
                    if stream.write_all(&bytes[..count]).await.is_err() {
                        return;
                    }
                }
                _ => return,
            },
        }
    }
}

fn switch(listener: Listener, connection: &Connection, mut request: AxumRequest) -> Response {
    match connection.upgrade(&mut request, talk) {
        Ok(()) => Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(CONNECTION, "upgrade")
            .header(UPGRADE, TEST_PROTOCOL)
            .body(Body::empty())
            .expect("a response"),
        Err(refusal) => refusal.response(listener),
    }
}

async fn agent_switch(Extension(connection): Extension<Connection>, request: AxumRequest) -> Response {
    switch(Listener::Agent, &connection, request)
}

async fn operator_switch(Extension(connection): Extension<Connection>, request: AxumRequest) -> Response {
    switch(Listener::Operator, &connection, request)
}

/// The test routes: on each listener, one that reads a body and one that upgrades.
fn test_routes() -> (Vec<Route>, Vec<Route>) {
    let agent = vec![
        route(Verb::Post, echo_path(Listener::Agent), Access::Open, agent_echo),
        route(Verb::Get, switch_path(Listener::Agent), Access::Open, agent_switch),
    ];
    let operator = vec![
        route(Verb::Post, echo_path(Listener::Operator), Access::Open, operator_echo),
        route(Verb::Get, switch_path(Listener::Operator), Access::Open, operator_switch),
    ];
    (agent, operator)
}

/// A request's head as the proxy would send it on `listener`, with the blank line that ends it. Unlike the
/// test client's own requests it does not ask for the connection to be closed.
fn head(listener: Listener, method: &str, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nhost: test.invalid\r\nx-ownrmm-proxy: {}\r\nx-ownrmm-client-address: {CLIENT}\r\n",
        mark_of(listener)
    );
    if listener == Listener::Operator {
        head.push_str(&format!("origin: {ORIGIN}\r\n"));
    }
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

/// A request to the echo route: its head, and then `sent` of its body.
fn post(listener: Listener, headers: &[(&str, &str)], sent: &[u8]) -> Vec<u8> {
    let mut bytes = head(listener, "POST", echo_path(listener), headers);
    bytes.extend_from_slice(sent);
    bytes
}

/// A request to upgrade to the test protocol.
fn upgrade(listener: Listener) -> Vec<u8> {
    head(listener, "GET", switch_path(listener), &[("connection", "upgrade"), ("upgrade", TEST_PROTOCOL)])
}

async fn connect(address: SocketAddr) -> TcpStream {
    tokio::time::timeout(PATIENCE, TcpStream::connect(address)).await.expect("in time").expect("a connection")
}

/// A new connection with `bytes` written to it.
async fn open(address: SocketAddr, bytes: &[u8]) -> TcpStream {
    let mut stream = connect(address).await;
    stream.write_all(bytes).await.expect("written");
    stream
}

/// Waits, by wall-clock time, until the server shows what the test is waiting for.
async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(began.elapsed() < PATIENCE, "the server never showed that {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Reads a response's head, one byte at a time so that nothing after it is taken, through its blank line.
async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let read = async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.expect("the server is still answering"));
        }
        head
    };
    tokio::time::timeout(PATIENCE, read).await.expect("the server answers in time")
}

/// Reads one response from a connection that stays open: its head, and the body its length declares.
async fn read_reply(stream: &mut TcpStream) -> Reply {
    let mut bytes = read_head(stream).await;
    let length: usize = parse(&bytes).header("content-length").map_or(0, |length| length.parse().expect("a length"));
    let mut body = vec![0_u8; length];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut body)).await.expect("in time").expect("the whole body");
    bytes.extend_from_slice(&body);
    parse(&bytes)
}

/// Reads until the server closes the connection, which it must do in time, and returns what it sent first.
async fn ended(stream: &mut TcpStream) -> Vec<u8> {
    let mut sent = Vec::new();
    // A connection the server reset is closed too.
    let _ = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut sent)).await.expect("the server closes in time");
    sent
}

/// Reads one line the test protocol sent.
async fn line(stream: &mut TcpStream) -> String {
    let read = async {
        let mut line = Vec::new();
        while line.last() != Some(&b'\n') {
            line.push(stream.read_u8().await.expect("the server is still talking"));
        }
        String::from_utf8(line).expect("text")
    };
    tokio::time::timeout(PATIENCE, read).await.expect("the server talks in time")
}

/// Opens a connection and upgrades it: the request, and the `101` read through its blank line.
async fn switched(address: SocketAddr, listener: Listener) -> TcpStream {
    let mut stream = open(address, &upgrade(listener)).await;
    let reply = parse(&read_head(&mut stream).await);
    assert_eq!(reply.status, 101, "{listener:?}");
    assert_eq!((reply.header("connection"), reply.header("upgrade")), (Some("upgrade"), Some(TEST_PROTOCOL)));
    stream
}

/// Completes an upgraded connection's handshake.
async fn greet(stream: &mut TcpStream) {
    stream.write_all(b"hello\n").await.expect("written");
    assert_eq!(line(stream).await, "welcome\n");
}

/// The listeners whose log says that a stage was full. A line is written at most once in ten seconds for
/// one stage on one listener, however many gave way.
fn full_stages(server: &TestServer, stage: &str) -> Vec<String> {
    let lines = server.logged("stage_full");
    let mut listeners: Vec<String> = lines
        .iter()
        .filter(|line| line["stage"] == stage && line["level"] == "warn")
        .map(|line| line["listener"].as_str().expect("a listener").to_owned())
        .collect();
    assert!(lines.len() <= 4, "{lines:?}");
    listeners.sort();
    listeners.dedup();
    listeners
}

#[test]
fn only_so_many_connections_wait_for_headers_at_once_and_the_one_that_waited_longest_gives_way() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { agent_waiting: 3, operator_waiting: 3, ..quick_bounds() };
        let (agent, operator) = test_routes();
        let server = TestServer::start_on_both(bounds, NO_DATABASE, agent, operator).await;
        for listener in BOTH {
            let address = server.address(listener);
            let waiting = server.running.state.room(Stage::Headers, listener).clone();
            let bodies = server.running.state.room(Stage::Body, listener).clone();
            let whole = head(listener, "GET", "/nothing", &[]);
            let (most, rest) = whole.split_at(whole.len() - 2);

            // Three connections whose headers have not arrived: one says nothing at all, and two stop short
            // of the blank line. The header timeout is a minute away, so nothing here is the deadline's doing.
            let mut silent = connect(address).await;
            let mut second = open(address, most).await;
            let mut third = open(address, most).await;
            until("three connections wait", || waiting.occupied() == 3).await;

            // A fourth arrives with its whole request, and is answered: it did not wait for a place.
            let mut fourth = open(address, &whole).await;
            assert_eq!(read_reply(&mut fourth).await.status, 404, "{listener:?}");
            // The one that had waited longest made room for it, and was closed without a word.
            assert!(ended(&mut silent).await.is_empty(), "{listener:?}");

            // The fourth is idle now, between requests, which is waiting for headers too.
            until("the fourth waits again", || waiting.occupied() == 3).await;
            // The second was not touched: it finishes its headers and is answered, then waits as well.
            second.write_all(rest).await.expect("written");
            assert_eq!(read_reply(&mut second).await.status, 404, "{listener:?}");
            until("the second waits again", || waiting.occupied() == 3).await;

            // By now the third has waited longest, then the fourth: each gives way to one more arrival.
            let fifth = connect(address).await;
            assert!(ended(&mut third).await.is_empty(), "{listener:?}");
            let sixth = connect(address).await;
            assert!(ended(&mut fourth).await.is_empty(), "{listener:?}");

            // A connection with a request in flight is not waiting, however long the request takes, and no
            // number of arrivals closes it. This one's body is half sent.
            let mut busy = open(address, &post(listener, &[("content-length", "4")], b"ab")).await;
            until("the request is being read", || bodies.occupied() == 1).await;
            let mut crowd = Vec::new();
            for _ in 0..8 {
                crowd.push(connect(address).await);
            }
            until("the crowd waits", || waiting.occupied() == 3).await;
            busy.write_all(b"cd").await.expect("written");
            let reply = read_reply(&mut busy).await;
            assert_eq!((reply.status, reply.text().as_str()), (200, r#"{"bytes":4}"#), "{listener:?}");
            assert_baseline_headers(&reply);
            drop((second, fifth, sixth, busy, crowd));
            until("nothing waits", || waiting.occupied() == 0).await;
        }
        // The log says that it happened, on each listener, and not once for each connection.
        assert_eq!(full_stages(&server, "headers"), ["agent", "operator"]);
        assert!(server.stop().await);
    });
}

#[test]
fn a_body_that_does_not_arrive_in_time_is_answered_408_and_its_connection_closed() {
    ownrmm_db::testing::run(async {
        let timeout = Duration::from_millis(400);
        let bounds = Bounds { body_timeout: timeout, ..quick_bounds() };
        let (agent, operator) = test_routes();
        let server = TestServer::start_on_both(bounds, NO_DATABASE, agent, operator).await;
        for listener in BOTH {
            let address = server.address(listener);
            let bodies = server.running.state.room(Stage::Body, listener).clone();
            let chunked = [("transfer-encoding", "chunked")];
            let held = [
                ("a declared length and no body", post(listener, &[("content-length", "10")], b"")),
                ("part of a declared length", post(listener, &[("content-length", "10")], b"1234")),
                ("a chunked body with no chunk", post(listener, &chunked, b"")),
                ("a chunked body that does not end", post(listener, &chunked, b"4\r\n1234\r\n")),
                ("a chunked body that stops inside a chunk", post(listener, &chunked, b"8\r\n12")),
            ];
            for (what, sent) in held {
                // The clock starts before the request is sent, so the server's own started no earlier.
                let began = Instant::now();
                let mut stream = open(address, &sent).await;
                let answer = ended(&mut stream).await;
                let took = began.elapsed();
                let reply = parse(&answer);
                assert_eq!((reply.status, error_code(&reply).as_str()), (408, "timeout"), "{what} on {listener:?}");
                assert_baseline_headers(&reply);
                assert!(took >= timeout, "{what} on {listener:?} was given up after {took:?}, before the deadline");
            }

            // The deadline is the guard's, so it holds on a real route as it does on the test's: a sign-in
            // whose body stops half-way is given up on in the same way.
            if listener == Listener::Operator {
                let sign_in = head(listener, "POST", "/api/v1/session", &[("content-length", "64")]);
                let began = Instant::now();
                let mut stream = open(address, &[&sign_in[..], br#"{"email":"ada@example.test","#].concat()).await;
                let reply = parse(&ended(&mut stream).await);
                assert_eq!((reply.status, error_code(&reply).as_str()), (408, "timeout"));
                assert!(began.elapsed() >= timeout);
            }

            // The deadline is for the whole body. A body that keeps arriving, a byte at a time, does not move
            // it: this one's last piece is sent well inside the deadline, and the answer comes before a
            // deadline counted from that piece could have passed.
            let patient = Duration::from_millis(1_500);
            let slow = Bounds { body_timeout: patient, ..quick_bounds() };
            let (agent, operator) = test_routes();
            let other = TestServer::start_on_both(slow, NO_DATABASE, agent, operator).await;
            let began = Instant::now();
            let mut stream = open(other.address(listener), &post(listener, &chunked, b"")).await;
            let mut last = began;
            while began.elapsed() < Duration::from_millis(600) {
                stream.write_all(b"1\r\nx\r\n").await.expect("written");
                last = Instant::now();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let answer = ended(&mut stream).await;
            let answered = Instant::now();
            let reply = parse(&answer);
            assert_eq!((reply.status, error_code(&reply).as_str()), (408, "timeout"), "{listener:?}");
            assert!(answered.duration_since(began) >= patient, "{listener:?}");
            assert!(
                answered.duration_since(last) < patient,
                "{listener:?}: the answer came {:?} after the last piece, so the deadline moved with it",
                answered.duration_since(last)
            );
            assert!(other.stop().await);

            // A body that arrives in time is read, in one piece or several, and its place is given back.
            let close = ("connection", "close");
            for whole in [
                post(listener, &[("content-length", "4"), close], b"abcd"),
                post(listener, &[("transfer-encoding", "chunked"), close], b"2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"),
            ] {
                let reply = parse(&exchange(address, &whole).await);
                assert_eq!((reply.status, reply.text().as_str()), (200, r#"{"bytes":4}"#), "{listener:?}");
            }
            assert_eq!(bodies.occupied(), 0, "{listener:?}");
        }
        assert!(server.stop().await);
    });
}

#[test]
fn only_so_many_bodies_arrive_at_once_and_the_one_that_has_taken_longest_gives_way() {
    ownrmm_db::testing::run(async {
        let bounds =
            Bounds { agent_bodies: 2, operator_bodies: 2, body_timeout: Duration::from_secs(60), ..quick_bounds() };
        let (agent, operator) = test_routes();
        let server = TestServer::start_on_both(bounds, NO_DATABASE, agent, operator).await;
        for listener in BOTH {
            let address = server.address(listener);
            let bodies = server.running.state.room(Stage::Body, listener).clone();
            let sized = post(listener, &[("content-length", "4")], b"ab");
            let chunked = post(listener, &[("transfer-encoding", "chunked")], b"2\r\nab\r\n");

            // Two bodies that have not all arrived, one of each kind. The deadline is a minute away.
            let mut first = open(address, &sized).await;
            until("the first body is arriving", || bodies.occupied() == 1).await;
            let mut second = open(address, &chunked).await;
            until("the second body is arriving", || bodies.occupied() == 2).await;

            // A third request arrives with its whole body, and is answered: it did not wait for a place.
            let whole = post(listener, &[("content-length", "4"), ("connection", "close")], b"abcd");
            let reply = parse(&exchange(address, &whole).await);
            assert_eq!((reply.status, reply.text().as_str()), (200, r#"{"bytes":4}"#), "{listener:?}");
            // The body that had been arriving longest made room for it: its request is refused and its
            // connection closed, because what is left of its body will never be read.
            let reply = parse(&ended(&mut first).await);
            assert_eq!((reply.status, error_code(&reply).as_str()), (503, "unavailable"), "{listener:?}");
            assert_baseline_headers(&reply);
            until("one body is arriving", || bodies.occupied() == 1).await;

            // Then the second has taken longest. Two more, and it is the one to go.
            let mut third = open(address, &sized).await;
            until("two bodies are arriving", || bodies.occupied() == 2).await;
            let mut fourth = open(address, &chunked).await;
            let reply = parse(&ended(&mut second).await);
            assert_eq!((reply.status, error_code(&reply).as_str()), (503, "unavailable"), "{listener:?}");
            until("two bodies are arriving", || bodies.occupied() == 2).await;

            // The two that are left were not touched: each is answered when its body ends.
            third.write_all(b"cd").await.expect("written");
            assert_eq!(read_reply(&mut third).await.text(), r#"{"bytes":4}"#, "{listener:?}");
            fourth.write_all(b"0\r\n\r\n").await.expect("written");
            let reply = read_head(&mut fourth).await;
            assert_eq!(parse(&reply).status, 200, "{listener:?}");
            until("no body is arriving", || bodies.occupied() == 0).await;

            // A request with no body takes no place, so it displaces nobody.
            let mut held = open(address, &sized).await;
            let mut also = open(address, &chunked).await;
            until("two bodies are arriving", || bodies.occupied() == 2).await;
            for _ in 0..4 {
                let get = head(listener, "GET", "/nothing", &[("connection", "close")]);
                assert_eq!(parse(&exchange(address, &get).await).status, 404, "{listener:?}");
            }
            assert_eq!(bodies.occupied(), 2, "{listener:?}");
            held.write_all(b"cd").await.expect("written");
            assert_eq!(read_reply(&mut held).await.text(), r#"{"bytes":4}"#, "{listener:?}");
            also.write_all(b"0\r\n\r\n").await.expect("written");
            assert_eq!(parse(&read_head(&mut also).await).status, 200, "{listener:?}");
        }
        assert_eq!(full_stages(&server, "body"), ["agent", "operator"]);
        assert!(server.stop().await);
    });
}

#[test]
fn an_upgrade_that_is_not_completed_in_time_is_closed() {
    ownrmm_db::testing::run(async {
        let timeout = Duration::from_millis(400);
        let bounds = Bounds { upgrade_timeout: timeout, agent_upgrade_timeout: timeout, ..quick_bounds() };
        let (agent, operator) = test_routes();
        let server = TestServer::start_on_both(bounds, NO_DATABASE, agent, operator).await;
        for listener in BOTH {
            let address = server.address(listener);
            let upgrades = server.running.state.room(Stage::Upgrade, listener).clone();

            // A peer that upgrades and then says nothing, and one that stops half-way through its handshake.
            for said in [&b""[..], b"hel"] {
                let began = Instant::now();
                let mut stream = switched(address, listener).await;
                stream.write_all(said).await.expect("written");
                assert!(ended(&mut stream).await.is_empty(), "{listener:?}");
                let took = began.elapsed();
                assert!(took >= timeout, "{listener:?} closed the upgrade after {took:?}, before the deadline");
            }

            // One that completes its handshake in time is no longer held to the deadline: it is still served
            // when twice the deadline has passed.
            let began = Instant::now();
            let mut stream = switched(address, listener).await;
            greet(&mut stream).await;
            until("the upgrade is complete", || upgrades.occupied() == 0).await;
            while began.elapsed() < timeout * 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            stream.write_all(b"ping\n").await.expect("written");
            assert_eq!(line(&mut stream).await, "ping\n", "{listener:?}");

            // A request that did not ask to switch protocols has nothing to upgrade, and is told so.
            let plain = head(listener, "GET", switch_path(listener), &[("connection", "close")]);
            let reply = parse(&exchange(address, &plain).await);
            assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"), "{listener:?}");
        }
        assert!(server.stop().await);
    });
}

#[test]
fn only_so_many_upgrades_are_in_progress_at_once_and_the_one_that_has_taken_longest_gives_way() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            agent_upgrades: 2,
            operator_upgrades: 2,
            upgrade_timeout: Duration::from_secs(60),
            agent_upgrade_timeout: Duration::from_secs(60),
            ..quick_bounds()
        };
        let (agent, operator) = test_routes();
        let server = TestServer::start_on_both(bounds, NO_DATABASE, agent, operator).await;
        for listener in BOTH {
            let address = server.address(listener);
            let upgrades = server.running.state.room(Stage::Upgrade, listener).clone();

            // Two upgrades that are not complete. The deadline is a minute away.
            let mut first = switched(address, listener).await;
            until("one upgrade is in progress", || upgrades.occupied() == 1).await;
            let mut second = switched(address, listener).await;
            until("two upgrades are in progress", || upgrades.occupied() == 2).await;

            // A third is upgraded all the same, and the one that had taken longest is closed.
            let mut third = switched(address, listener).await;
            assert!(ended(&mut first).await.is_empty(), "{listener:?}");
            until("two upgrades are in progress", || upgrades.occupied() == 2).await;

            // The second completes. It is not in progress any more, so it holds none of the places.
            greet(&mut second).await;
            until("one upgrade is in progress", || upgrades.occupied() == 1).await;
            let mut fourth = switched(address, listener).await;
            until("two upgrades are in progress", || upgrades.occupied() == 2).await;
            // One more, and the third has taken longest.
            let mut fifth = switched(address, listener).await;
            assert!(ended(&mut third).await.is_empty(), "{listener:?}");

            // The one that completed was never told to give way, whoever came after it.
            second.write_all(b"ping\n").await.expect("written");
            assert_eq!(line(&mut second).await, "ping\n", "{listener:?}");
            // And the two in progress were not touched: each completes.
            greet(&mut fourth).await;
            greet(&mut fifth).await;
            until("no upgrade is in progress", || upgrades.occupied() == 0).await;
        }
        assert_eq!(full_stages(&server, "upgrade"), ["agent", "operator"]);
        assert!(server.stop().await);
    });
}

#[test]
fn an_upgraded_connection_still_counts_against_its_listener_and_a_shutdown_ends_it() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { agent_connections: 2, operator_connections: 2, ..quick_bounds() };
        let (agent, operator) = test_routes();
        let server = TestServer::start_on_both(bounds, NO_DATABASE, agent, operator).await;
        let mut complete = Vec::new();
        let mut in_progress = Vec::new();
        for listener in BOTH {
            let address = server.address(listener);
            // Two upgraded connections, both complete, take both of the listener's places.
            let mut first = switched(address, listener).await;
            greet(&mut first).await;
            let mut second = switched(address, listener).await;
            greet(&mut second).await;

            // A third connection is accepted by the kernel and waits: nothing answers its request.
            let mut third = open(address, &head(listener, "GET", "/nothing", &[("connection", "close")])).await;
            let mut answer = Vec::new();
            let waited = tokio::time::timeout(Duration::from_millis(500), third.read_to_end(&mut answer)).await;
            assert!(waited.is_err() && answer.is_empty(), "{listener:?} served a connection past its bound");
            // When one of the two closes, the third is served.
            drop(first);
            tokio::time::timeout(PATIENCE, third.read_to_end(&mut answer)).await.expect("in time").expect("an answer");
            assert_eq!(parse(&answer).status, 404, "{listener:?}");

            // One complete and one in progress are open on each listener when the server is told to stop.
            in_progress.push(switched(address, listener).await);
            complete.push(second);
        }
        let upgrades = BOTH.map(|listener| server.running.state.room(Stage::Upgrade, listener).clone());
        until("an upgrade is in progress on each listener", || upgrades.iter().all(|room| room.occupied() == 1)).await;

        let stopping = tokio::spawn(server.stop());
        // A complete one is told, and says goodbye in its own protocol. One in progress is closed at once.
        for mut stream in complete {
            assert_eq!(String::from_utf8_lossy(&ended(&mut stream).await), "bye\n");
        }
        for mut stream in in_progress {
            assert!(ended(&mut stream).await.is_empty());
        }
        assert!(stopping.await.expect("the shutdown's task"), "every connection finished inside the drain timeout");
    });
}

/// A sign-in for an address nobody has: one decoy hash, at the cost of [`SLOW`].
fn stranger(number: usize) -> Vec<u8> {
    let body = serde_json::json!({
        "email": format!("stranger{number}@example.test"),
        "password": "a password nobody has",
        "totp": "000000",
    });
    World::build("POST", "/api/v1/session", None, Some(&body.to_string())).mark(OPERATOR_MARK).from(CLIENT).bytes()
}

/// Sends sign-ins two at a time until two workers are hashing at the same moment, and returns the two
/// connections whose passwords they are hashing. `sent` counts every sign-in this sends.
///
/// Two sign-ins need not overlap: on a machine busy enough, one hash ends before the other request has been
/// read. Such a pair proves nothing, so both are read to their answers and another pair is sent. Nothing is
/// judged by how long a hash took.
async fn two_hashing(operator: SocketAddr, turns: &crate::password::Turns, sent: &mut usize) -> [TcpStream; 2] {
    for _ in 0..40 {
        until("no worker is hashing", || turns.running() == 0).await;
        let before = turns.begun();
        let mut pair = [open(operator, &stranger(*sent)).await, open(operator, &stranger(*sent + 1)).await];
        *sent += 2;
        until("both hashes have begun", || turns.running() == 2 || turns.begun() == before + 2).await;
        if turns.running() == 2 {
            return pair;
        }
        for stream in &mut pair {
            assert_eq!(parse(&ended(stream).await).status, 401);
        }
    }
    panic!("in forty pairs of sign-ins, no two were ever being hashed at the same moment");
}

#[test]
fn tm_25_a_password_hash_keeps_its_turn_until_it_is_computed_though_its_client_has_gone() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { password_checks_at_once: 2, password_params: SLOW, ..roomy_bounds() };
        let Some(world) = World::start(bounds).await else { return };
        let operator = world.server.running.operator;
        let turns = world.state().0.password_turns.clone();
        assert_eq!((turns.begun(), turns.running(), turns.most()), (0, 0, 0));

        let mut sent = 0;
        for _ in 0..3 {
            // Two sign-ins, and both turns are taken: two blocking workers are hashing.
            let hashing = two_hashing(operator, &turns, &mut sent).await;
            // Both clients hang up, with their passwords still being hashed.
            drop(hashing);
            // Two more sign-ins arrive at once. Each is answered, when a turn has come back.
            let (third, fourth) = (stranger(sent), stranger(sent + 1));
            sent += 2;
            let third = tokio::spawn(async move { exchange(operator, &third).await });
            let fourth = tokio::spawn(async move { exchange(operator, &fourth).await });
            for late in [third, fourth] {
                let reply = parse(&late.await.expect("the sign-in's task"));
                assert_eq!((reply.status, error_code(&reply).as_str()), (401, "sign_in_failed"));
            }
        }
        until("every worker has finished", || turns.running() == 0).await;
        // A hash was begun for every sign-in that was sent, those whose clients had gone among them: a hash
        // that has started is computed to its end. And at no moment were more than two workers hashing: a
        // turn came back when its worker finished, not when its client left.
        assert!(sent >= 12);
        assert_eq!(turns.begun(), u64::try_from(sent).expect("a count"));
        assert_eq!(turns.most(), 2, "a worker was hashing while its turn was given to another");
        // Every sign-in that was answered is in the audit chain. One that was abandoned is there only if its
        // hash ended before the server saw its client go: a request ends with its connection
        // (`docs/security.md`, section 10).
        let audit = world.platform_audit().await;
        assert!((sent - 6..=sent).contains(&audit.len()), "{} entries for {sent} sign-ins", audit.len());
        assert!(world::actions(&audit).iter().all(|action| *action == "operator.sign_in_failed"));
        world.stop().await;
    });
}

#[test]
fn a_health_request_succeeds_while_every_stage_is_held_to_its_bound_and_every_password_turn_is_taken() {
    ownrmm_db::testing::run(async {
        let minute = Duration::from_secs(60);
        let bounds = Bounds {
            agent_waiting: 2,
            operator_waiting: 2,
            agent_bodies: 2,
            operator_bodies: 2,
            agent_upgrades: 2,
            operator_upgrades: 2,
            body_timeout: minute,
            upgrade_timeout: minute,
            agent_upgrade_timeout: minute,
            password_checks_at_once: 2,
            password_params: SLOW,
            // What is proved here is that nothing that is held keeps the health request from being served.
            // How long the database may take to answer it has a test of its own, and on a busy machine a
            // test database can take longer than the 300 ms the other tests allow.
            health_timeout: PATIENCE,
            ..roomy_bounds()
        };
        let (agent, operator) = test_routes();
        let Some(world) = World::start_on_both(bounds, agent, operator).await else { return };
        let state = world.state().clone();
        let turns = state.0.password_turns.clone();
        let room = |stage, listener| state.room(stage, listener).clone();
        let held = |stage| BOTH.iter().all(|listener| state.room(stage, *listener).occupied() == 2);

        // On each listener, two upgrades that are not complete. Every deadline is a minute away.
        let mut upgrades = Vec::new();
        for listener in BOTH {
            let address = world.server.address(listener);
            let in_progress = room(Stage::Upgrade, listener);
            upgrades.push(switched(address, listener).await);
            until("one upgrade is in progress", || in_progress.occupied() == 1).await;
            upgrades.push(switched(address, listener).await);
            until("two upgrades are in progress", || in_progress.occupied() == 2).await;
        }

        // Then, in the order in which each arrival can displace the least: both password turns; on each
        // listener two bodies that have not all arrived, one of each kind; and last the connections that
        // wait for headers, since every arrival after them takes the place of one. A hash ends by itself, so
        // if one has ended by the time the health request is answered, that round proved nothing and another
        // is held: no round is judged by how long anything took.
        let mut bodies = Vec::new();
        let mut proved = false;
        let mut sent = 0;
        for _ in 0..8 {
            let signing_in = two_hashing(world.server.running.operator, &turns, &mut sent).await;
            bodies.clear();
            let mut waiting = Vec::new();
            for listener in BOTH {
                let address = world.server.address(listener);
                let arriving = room(Stage::Body, listener);
                until("no body is arriving", || arriving.occupied() == 0).await;
                bodies.push(open(address, &post(listener, &[("content-length", "4")], b"ab")).await);
                until("one body is arriving", || arriving.occupied() == 1).await;
                bodies.push(open(address, &post(listener, &[("transfer-encoding", "chunked")], b"2\r\nab\r\n")).await);
                until("two bodies are arriving", || arriving.occupied() == 2).await;
            }
            for listener in BOTH {
                let address = world.server.address(listener);
                let whole = head(listener, "GET", "/nothing", &[]);
                waiting.push(connect(address).await);
                waiting.push(open(address, &whole[..whole.len() - 2]).await);
                let room = room(Stage::Headers, listener);
                until("two connections wait for headers", || room.occupied() == 2).await;
            }
            assert!(held(Stage::Headers), "headers");
            assert!(held(Stage::Body), "bodies");
            assert!(held(Stage::Upgrade), "upgrades");

            // All of it is held. A new health request is answered, and says that the server is well.
            let health = head(Listener::Operator, "GET", "/healthz", &[("connection", "close")]);
            let reply = parse(&exchange(world.server.running.operator, &health).await);
            assert_eq!(reply.status, 200, "{}", reply.text());
            assert!(reply.text().contains(r#""status":"ok""#) && reply.text().contains(r#""database":"ok""#));
            assert_baseline_headers(&reply);
            // So is a new request on the agent listener, by its own router.
            let agent = head(Listener::Agent, "GET", "/v1/agent/nothing", &[("connection", "close")]);
            assert_eq!(parse(&exchange(world.server.running.agent, &agent).await).status, 404);

            // The bodies and the upgrades are all still held, and so are both turns if no hash has ended.
            assert!(held(Stage::Body) && held(Stage::Upgrade));
            proved = turns.running() == 2;
            drop((signing_in, waiting));
            if proved {
                break;
            }
        }
        assert!(proved, "in eight rounds a hash always ended before the health request was answered");
        assert_eq!(turns.most(), 2);

        // What was held was real: a body that then ends is answered, and an upgrade that then completes is
        // served, on each listener.
        for (index, listener) in BOTH.into_iter().enumerate() {
            let sized = bodies.get_mut(index * 2).expect("a held body");
            sized.write_all(b"cd").await.expect("written");
            assert_eq!(read_reply(sized).await.text(), r#"{"bytes":4}"#, "{listener:?}");
            greet(upgrades.get_mut(index * 2).expect("a held upgrade")).await;
        }
        drop((bodies, upgrades));
        until("no worker is hashing", || turns.running() == 0).await;
        world.stop().await;
    });
}

#[test]
fn tm_57_q_300_ordinary_http_response_closes_when_client_stalls_reading_and_keeps_idle_keep_alive() {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use axum::body::{Bytes, HttpBody};
    use hyper::body::{Frame, SizeHint};
    use tokio::net::TcpSocket;

    ownrmm_db::testing::run(async {
        const CHUNK_LEN: usize = 64 * 1024;
        const BIG_CHUNKS: usize = 256;
        const BIG_LEN: usize = CHUNK_LEN * BIG_CHUNKS;
        static CHUNK: [u8; CHUNK_LEN] = [b'x'; CHUNK_LEN];

        // Stream in 64 KiB chunks rather than a single contiguous `Full<Bytes>` frame: on Windows, Winsock
        // AFD can accept a single multi-MiB `WSASend` synchronously while the send queue is empty without
        // returning `WSAEWOULDBLOCK`. Yielding 64 KiB frames totaling 16 MiB (with no `answer_within` override,
        // so the default ordinary-response deadline governs) deterministically hits kernel backpressure on
        // Windows, Linux, and macOS.
        struct ChunkedBody {
            remaining: usize,
        }

        impl HttpBody for ChunkedBody {
            type Data = Bytes;
            type Error = Infallible;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if self.remaining == 0 {
                    return Poll::Ready(None);
                }
                self.remaining -= 1;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&CHUNK)))))
            }

            fn is_end_stream(&self) -> bool {
                self.remaining == 0
            }

            fn size_hint(&self) -> SizeHint {
                SizeHint::with_exact(u64::try_from(self.remaining.saturating_mul(CHUNK_LEN)).unwrap_or(u64::MAX))
            }
        }

        async fn big_body() -> Response {
            Response::new(Body::new(ChunkedBody { remaining: BIG_CHUNKS }))
        }
        let bounds = Bounds {
            header_timeout: Duration::from_secs(10),
            response_time: Duration::from_secs(2),
            response_idle: Duration::from_millis(250),
            ..quick_bounds()
        };
        let extra = vec![route(Verb::Get, "/api/v1/test/big", Access::Open, big_body)];
        let server = TestServer::start_with(bounds, NO_DATABASE, extra).await;
        let addr = server.address(Listener::Operator);

        // Part A: slow-reading client stops reading after response headers; server cuts off at response_idle.
        // Cap the peer receive buffer before connecting so loopback auto-tuning cannot absorb the stream.
        let socket = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }.expect("socket");
        socket.set_recv_buffer_size(4_096).expect("recv buffer size");
        let mut slow = socket.connect(addr).await.expect("connect slow");
        let req = head(Listener::Operator, "GET", "/api/v1/test/big", &[]);
        slow.write_all(&req).await.expect("write req");
        let mut first = [0u8; 256];
        let n =
            tokio::time::timeout(PATIENCE, slow.read(&mut first)).await.expect("headers arrive").expect("read headers");
        assert!(n > 0 && std::str::from_utf8(&first[..n]).unwrap_or("").starts_with("HTTP/1.1 200 "));
        // Stall well past `response_idle = 250 ms` without reading any more bytes.
        tokio::time::sleep(Duration::from_millis(650)).await;
        let mut drained = n;
        let mut buf = [0u8; 16_384];
        loop {
            match tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(k)) => drained += k,
                Err(_) => break,
            }
        }
        assert!(
            drained < BIG_LEN,
            "TM-57: stalled ordinary response was NOT cut off at response_idle (client received {drained}/{BIG_LEN} B)"
        );
        drop(slow);

        // Part B: idle HTTP/1.1 keep-alive connection after a completed response survives past `response_idle`
        // (bound by `header_timeout = 10 s`, NOT killed early by `response_idle = 250 ms`).
        let mut ka = TcpStream::connect(addr).await.expect("connect keep-alive");
        let health = head(Listener::Operator, "GET", "/healthz", &[]);
        ka.write_all(&health).await.expect("write 1");
        let first_reply = read_reply(&mut ka).await;
        assert!(matches!(first_reply.status, 200 | 503), "first keep-alive reply: {}", first_reply.status);
        tokio::time::sleep(Duration::from_millis(450)).await;
        ka.write_all(&health).await.expect("write 2");
        let second_reply = read_reply(&mut ka).await;
        assert!(
            matches!(second_reply.status, 200 | 503),
            "idle keep-alive connection must survive past response_idle and answer a second request"
        );
        drop(ka);

        assert!(server.stop().await);
    });
}
