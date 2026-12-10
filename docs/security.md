# Security parameters and decisions

The numbers and rules the server enforces, each with the place that enforces it and the test that proves it. The specs under [spec/](spec/) say what must hold and why ([threat-model.md](spec/threat-model.md), [protocol.md](spec/protocol.md), [multi-tenancy.md](spec/multi-tenancy.md)); this file says what the code does about it, so that a number is written once and a reader can check it.

A step that adds a security parameter adds it here in the same commit. So far the file covers the server's HTTP baseline (`P1.1`). Sign-in, sessions, password hashing, step-up, and how to report a vulnerability are added by `P1.2`.

Contents:

1. [Two listeners](#1-two-listeners)
2. [The proxy's mark and the client address](#2-the-proxys-mark-and-the-client-address)
3. [What a request passes, in order](#3-what-a-request-passes-in-order)
4. [Origin](#4-origin)
5. [Rate limits](#5-rate-limits)
6. [Bounds](#6-bounds)
7. [Response headers](#7-response-headers)
8. [Logs](#8-logs)
9. [What the reverse proxy must do](#9-what-the-reverse-proxy-must-do)
10. [What remains](#10-what-remains)

## 1. Two listeners

`ownrmm-server serve` listens on two loopback ports, one for the agent API and one for the operator API (D-16). Each has its own router, built from its own table in `crates/ownrmm-server/src/routes.rs`, and the tables share no path. A route exists only because it is in one of the two tables.

| Listener | Paths | Error body |
| --- | --- | --- |
| Agent | `/v1/agent/*` and nothing else (PR-7). No route yet: enrollment and the channel arrive with `P1.3`. | `{"error": "<code>"}` (PR-39) |
| Operator | `GET /healthz`, and `/api/*` from `P1.2` | `{"error": "<code>", "message": "<text>"}` (`ApiError`) |

- A path that is not in a listener's table is `404 not_found` there, under every method. The agent listener therefore answers `404` to every operator route, whatever the proxy in front of it is told to forward (TM-12).
- `GET /healthz` is on the operator listener only. Nothing under the agent origin reports the server's health or its revision.
- The server refuses to start unless both listen addresses are loopback addresses (TM-47).

Proved by `tm_12_the_two_tables_share_no_route_and_each_keeps_to_its_own_paths` and, on real sockets, `tm_12_every_operator_route_is_a_404_on_the_agent_listener`, which reads the route table, so a route added later is covered without a change to the test.

## 2. The proxy's mark and the client address

On a host that other sites share, any local account can connect to a loopback port. Loopback alone therefore does not say that a request came through the reverse proxy (TM-48).

- **The mark.** The proxy adds the header `x-ownrmm-proxy` to every request it forwards, holding a secret that only the proxy and the server know. A request without it is refused with `403 forbidden`, on either listener, whatever it asks for and before anything else is looked at.
- **Two marks.** Each listener has its own secret (`OWNRMM_AGENT_PROXY_SECRET`, `OWNRMM_OPERATOR_PROXY_SECRET`), and the server refuses to start if they are equal. A proxy route for the agent hostname that is pointed at the operator listener by mistake carries the wrong mark and is refused there.
- **The secret** is 32 to 128 visible ASCII characters. It must appear in exactly one `x-ownrmm-proxy` header. The server keeps only a salted SHA-256 of it and compares hashes, so the comparison's timing says nothing about the secret. The header is removed from the request before any handler sees it.
- **The client address** (PR-114). The proxy writes the address of the peer it accepted into `x-ownrmm-client-address`: one IPv4 or IPv6 address, with no port, brackets or zone. The server reads that header only on a request that carried the mark. A marked request with no such header, with two, or with anything that is not one address is refused with `400 bad_request` and logged as an error, because only a misconfigured proxy can send one.
- **What the address is used for.** One thing: the key of a rate limit. It becomes a salted hash at once (the first 16 bytes of SHA-256 over a 32-byte salt and the address), and the address itself is not stored, logged or passed on. An IPv4 address is hashed whole and an IPv6 address by its `/64`; an IPv4 address written as IPv6 (`::ffff:a.b.c.d`) is the IPv4 address.
- **The salt** is 32 bytes from the operating system's random source, made when the server starts and kept only in memory. A client's key is different after every restart.

Proved by `tm_48_a_request_without_the_proxys_mark_is_refused_on_both_listeners`, `pr_114_the_client_address_is_believed_only_from_the_proxy_and_only_when_it_is_one_address`, and the unit tests in `client.rs`. That a forged address header from something other than the proxy never reaches a rate limit is part of `tm_13_the_operator_api_is_rate_limited_by_the_client_address_the_proxy_gave`.

## 3. What a request passes, in order

One middleware (`crates/ownrmm-server/src/guard.rs`) runs these checks in this order on both listeners. The first that fails answers the request.

| Step | Check | Refusal |
| --- | --- | --- |
| 1 | The proxy's mark for this listener ([section 2](#2-the-proxys-mark-and-the-client-address)) | `403 forbidden` |
| 2 | The client address the proxy wrote | `400 bad_request` |
| 3 | The listener's rate limit for that address ([section 5](#5-rate-limits)) | `429 rate_limited`, with `retry-after` in seconds |
| 4 | On the operator listener: `Origin`, for an unsafe method or an upgrade ([section 4](#4-origin)) | `403 origin_refused` |
| 5 | The body's declared size against the listener's ceiling ([section 6](#6-bounds)) | `413 too_large`, before a byte of the body is read |

Then the router runs: a handler, or `404 not_found`, or `405 method_not_allowed` for a path that exists under another method. Whatever answers, the response leaves with the headers of [section 7](#7-response-headers).

A handler reads a body only with `guard::read_body`, which stops at a limit whether or not the body declared its length, and parses what it read with `ownrmm-proto`, never with a JSON extractor ([AGENTS.md](../AGENTS.md#8-conventions-and-invariants)).

## 4. Origin

A browser sends an operator's cookie with a request that another site's page made it send. On the operator listener, a request that could change something must therefore name the console as its origin (TM-27).

- **Which requests.** Every method except `GET`, `HEAD` and `OPTIONS`, and every request that carries an `Upgrade` header, whatever its method: a WebSocket opens with a `GET`.
- **The rule.** The request must carry exactly one `Origin` header, equal byte for byte to `OWNRMM_OPERATOR_ORIGIN`. A missing header, `null`, another scheme, host or port, a trailing slash, different letter case, and two `Origin` headers are all refused. `Referer` is not consulted.
- **The setting** is validated when the server starts: `https://host` or `https://host:port`, in lower case, with nothing after. `http` is accepted for `localhost` and `127.0.0.1` alone, for development.
- **The agent listener asks for no `Origin`.** An agent is not a browser and sends none (PR-7), and nothing on that listener is authenticated by a cookie.

Proved by `tm_27_an_unsafe_method_needs_the_operator_origin` and `tm_27_the_operator_origin_is_exactly_what_a_browser_sends`.

## 5. Rate limits

Every limit is keyed by the client's salted hash ([section 2](#2-the-proxys-mark-and-the-client-address)). The reverse proxy has limits of its own in front of these (`P1.9`); both are kept (TM-13).

| Limit | Value | Applied | Status |
| --- | --- | --- | --- |
| Requests to the operator API from one client address | 600 a minute | Every request on the operator listener, before routing | Enforced (`P1.1`) |
| Enrollment requests from one client address | 30 in 5 minutes | `POST /v1/agent/enroll`, before the body is read (PR-32) | Rule defined and tested; attached to its route by `P1.3` |
| Refused enrollments from one client address | 10 in 10 minutes, then `429` until the window closes | The same route | As above |
| Channel upgrades from one client address | 600 a minute | `GET /v1/agent/channel` | As above |
| Failed handshakes from one client address | 30 a minute, after which that address's handshakes are slowed, not refused | The channel's handshake | As above |

The four agent limits are the address-keyed rows of [protocol.md, section 16](spec/protocol.md#16-limits). Sign-in gets tighter limits of its own, per client and per account, in `P1.2`.

**How a limit counts** (`crates/ownrmm-server/src/ratelimit.rs`). A client's window opens at its first counted request and closes one window-length later. While it is open the client may make the limit's number of requests; the next is refused, with the seconds until the window closes in `retry-after` (at least 1). A refused request is not counted, so asking again does not push the window away. The next request after the window closes opens a new one.

This is exact for any window that starts at one of the client's own, and the simplest rule that can be tested to the millisecond. What it allows: a client that spends a whole window's allowance at the end of one window and another at the start of the next makes twice the limit in a span one window long. The limits above are set with that in mind.

**Bounded.** One limit remembers at most 65,536 clients. When it is full it first forgets every client whose window has closed. If it is still full, every client it does not know shares one further window with the same rule, so strangers are limited together: they are neither let through nor shut out for good, and a client it already knows keeps its own window. A flood of new addresses can therefore neither grow the table nor switch the limit off.

**Time** is the monotonic clock, which a change to the system's time cannot move.

Proved by the `tm_13_` tests in `ratelimit.rs` (each limit at its number, the window's edges, the full table) and by `tm_13_the_operator_api_is_rate_limited_by_the_client_address_the_proxy_gave` on real sockets.

## 6. Bounds

Every bound is a field of `Bounds` in `crates/ownrmm-server/src/state.rs`. The defaults are production's; nothing but a test changes one.

| Bound | Value | When it is reached |
| --- | --- | --- |
| Declared body, agent listener | 8 KiB: an enrollment, the only body an agent sends outside the channel ([protocol.md, section 16](spec/protocol.md#16-limits)) | `413 too_large` |
| Declared body, operator listener | 512 KiB | `413 too_large` |
| Body a route reads, unless the route sets its own limit | 64 KiB | `413 too_large`, as soon as the body passes it |
| Connections open at once, agent listener | 8,192 | The listener stops accepting; a new connection waits in the kernel's queue |
| Connections open at once, operator listener | 512 | The same |
| Time to send a request's headers, and idle time between requests on one connection | 60 seconds | The connection is closed |
| Buffer for one request's request line and headers | 16 KiB | The HTTP layer refuses the request and closes the connection |
| `GET /healthz` waiting for the database | 2 seconds | `503`, with `"database": "unavailable"` |
| Shutdown waiting for requests in flight | 10 seconds | Every connection still open is cut off, and the log says `"drained": false` |
| Database pool | At most 10 connections (`OWNRMM_DATABASE_POOL`, 1 to 10), inside the 12 the host gives the web role (Q-15) | A request waits up to 10 seconds for a connection |
| One text value in a log line | 256 bytes | Cut on a character boundary |

- HTTP is HTTP/1.1 only (PR-7). The server drives each connection itself, which is what lets it bound headers and connections.
- **Shutdown.** On `SIGTERM` or `SIGINT` the server stops accepting on both listeners, lets each connection finish the request it is answering, closes idle connections at once, closes the pool, and exits with code 0.
- **Start.** The pool opens no connection when the server starts. A database that is down does not stop the server from starting: it starts, logs `database_unavailable_at_start`, and answers `503` on `GET /healthz` until the database answers. A setting that is missing or not usable does stop it, with exit code 2 and the variable's name.

Proved by `a_body_over_the_limit_is_413_whether_or_not_it_declared_its_length`, `a_listener_serves_no_more_connections_than_its_bound`, `a_connection_that_does_not_finish_its_headers_is_closed`, `a_shutdown_answers_the_request_in_flight_and_then_refuses_connections`, `a_shutdown_does_not_wait_past_its_drain_timeout`, the two `healthz_` tests, and, for the program itself, `crates/ownrmm-server/tests/program.rs`.

## 7. Response headers

Every response the server builds carries these, each exactly once, on every status: a handler's answer and every refusal of [section 3](#3-what-a-request-passes-in-order) alike.

| Header | Value |
| --- | --- |
| `content-security-policy` | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'` |
| `x-content-type-options` | `nosniff` |
| `referrer-policy` | `no-referrer` |
| `cross-origin-opener-policy` | `same-origin` |
| `cross-origin-resource-policy` | `same-origin` |
| `permissions-policy` | `accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()` |
| `strict-transport-security` | `max-age=63072000; includeSubDomains` |
| `cache-control` | `no-store` |

The first seven are the list in `web/scripts/lib/security-headers.js`, which the console's own tests are served with. The server's copy is `crates/ownrmm-server/src/headers.rs`, and `the_servers_headers_are_the_consoles_list_exactly` fails when the two differ in either direction. `cache-control: no-store` is the server's own: everything it answers is about the present moment, `GET /healthz` first of all.

## 8. Logs

One JSON object on one line for each event, on standard error: `{"ts": <unix ms>, "level": "info|warn|error", "event": "<name>", ...}`.

- **Nothing from a request is logged as it arrived.** A request's line holds the listener, the method (one of seven known names, or `other`), the route's template (or `-` when no route matched), the status, the time taken and eight hex characters of the client's salted hash. It never holds the path, the query, a header, the body or the client address.
- **No secret is logged.** A setting that is wrong is named, and its value is not shown; a database error is logged as its kind, never its message or the connection string. `Debug` output of the configuration shows `Secret(..)` for each secret.
- **Requests without the proxy's mark get no line each.** They are counted, and one line (`requests_without_the_proxy_mark`) reports the counts at most once in ten seconds, so that whoever sends them cannot fill the log.

Proved by `a_request_line_in_the_log_names_the_route_and_never_the_path`, `no_error_and_no_debug_output_shows_a_secret`, and the checks in the socket and program tests that no log line holds a mark, a connection string or a client address.

## 9. What the reverse proxy must do

`P1.9` writes the Caddy configuration and proves these on the host. They are what the server relies on.

1. Set `x-ownrmm-proxy` to the listener's secret and `x-ownrmm-client-address` to the peer's address, **replacing** anything a client sent under either name. The secrets come from a root-only file, never from a file other accounts can read.
2. On the agent hostname, forward `/v1/agent/*` to the agent listener and nothing else. On the operator hostname, forward `/api/*` and `/healthz` to the operator listener, and serve the console's files itself.
3. Pass `Origin` through unchanged, and speak HTTP/1.1 to the server.
4. Close its idle connections to the server sooner than the server does (under 60 seconds), so that it never sends a request on a connection the server is closing.
5. Send the headers of [section 7](#7-response-headers) on the responses it builds itself, and keep rate limits of its own.

## 10. What remains

Stated plainly, so that nobody assumes more than is there.

- **A local account can still occupy connections.** Something on the host that is not the proxy cannot get a request past the mark, but it can open connections to a loopback port and hold each for the header timeout, up to the listener's bound. That can delay real connections; it cannot read or change anything. A Unix socket that only the proxy's account can open would close this, and `P1.9` decides between that and the marks when it reads the host's contract (TM-48).
- **A request the HTTP layer cannot parse** (a malformed request line, headers over the buffer, a header timeout) is answered by the HTTP layer itself with a bare `400`, `408` or `431` and no body, or by closing the connection. Those responses do not carry the headers of section 7. They reveal nothing, and the proxy in front adds its own.
- **`405` responses carry no `Allow` header.**
- **The agent listener's rate limits are not attached to anything yet,** because it has no route yet (`P1.3`).
- **The loopback rule does not fit a container.** The Docker Compose kit (`P5.3`) puts the proxy and the server in two containers, where the server cannot listen on loopback. That step must add an explicit setting for it; until then the server only runs behind a proxy on the same host.
