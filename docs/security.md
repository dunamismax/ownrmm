# Security parameters and decisions

The numbers and rules the server enforces, each with the place that enforces it and the test that proves it. The specs under [spec/](spec/) say what must hold and why ([threat-model.md](spec/threat-model.md), [protocol.md](spec/protocol.md), [multi-tenancy.md](spec/multi-tenancy.md)); this file says what the code does about it, so that a number is written once and a reader can check it.

A step that adds a security parameter adds it here in the same commit. Sections 1 to 10 are the server's HTTP baseline (`P1.1`); how long a client can hold the server, and how many can at once, was added to section 6 by `P1.2g`. Sections 11 to 16 are operators: sign-in with a password and a TOTP code, sessions, step-up, the permission table, how secrets are kept, and how to report a vulnerability (`P1.2a`). `P1.2s` made every one of them hold where a request commits and not only where it arrives: what is judged again, under which locks and against which reading of the clock, is in sections 11 to 14, and [the last part of section 14](#judged-again-where-it-commits) says it in one place. Passkeys are not built yet (`P1.2b`).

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
11. [Sign-in](#11-sign-in)
12. [Sessions](#12-sessions)
13. [Step-up](#13-step-up)
14. [Roles and the permission table](#14-roles-and-the-permission-table)
15. [Secrets at rest](#15-secrets-at-rest)
16. [Reporting a vulnerability](#16-reporting-a-vulnerability)

## 1. Two listeners

`ownrmm-server serve` listens on two loopback ports, one for the agent API and one for the operator API (D-16). Each has its own router, built from its own table in `crates/ownrmm-server/src/routes.rs`, and the tables share no path. A route exists only because it is in one of the two tables.

| Listener | Paths | Error body |
| --- | --- | --- |
| Agent | `/v1/agent/*` and nothing else (PR-7). No route yet: enrollment and the channel arrive with `P1.3`. | `{"error": "<code>"}` (PR-39) |
| Operator | `GET /healthz`, and `/api/v1/*` ([section 14](#14-roles-and-the-permission-table) lists the routes) | `{"error": "<code>", "message": "<text>"}` (`ApiError`) |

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

A request that passes all five and has a body is then given the body deadline and a place among the listener's arriving bodies ([section 6](#6-bounds)). The guard puts both around the body itself, so they hold whatever reads it. A request with no body takes neither.

Then the router runs: a handler, or `404 not_found`, or `405 method_not_allowed` for a path that exists under another method. Whatever answers, the response leaves with the headers of [section 7](#7-response-headers).

A handler reads a body only with `guard::read_body`, which stops at a limit whether or not the body declared its length, and parses what it read with `ownrmm-proto`, never with a JSON extractor ([AGENTS.md](../AGENTS.md#8-conventions-and-invariants)). It answers `408 timeout` for a body that did not all arrive by its deadline, and `503 unavailable` for one that gave way to a newer request.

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
| Sign-in attempts from one client address, whatever accounts they name | 10 in 5 minutes | `POST /api/v1/session`, before the body is read | Enforced (`P1.2a`) |
| Sign-in attempts that name one account, whatever addresses they come from | 10 in 15 minutes | The same route, once the body names the account | Enforced (`P1.2a`) |
| Step-up attempts by one operator, across their sessions | 10 in 5 minutes | `POST /api/v1/session/step-up` | Enforced (`P1.2a`) |

The four agent limits are the address-keyed rows of [protocol.md, section 16](spec/protocol.md#16-limits). The two limits that are not keyed by an address are keyed in the same way, by a salted hash: of the address a sign-in names, in lower case, whether or not an operator has it, and of an operator's identifier. [Section 11](#11-sign-in) says what they are for.

**How a limit counts** (`crates/ownrmm-server/src/ratelimit.rs`). A client's window opens at its first counted request and closes one window-length later. While it is open the client may make the limit's number of requests; the next is refused, with the seconds until the window closes in `retry-after` (at least 1). A refused request is not counted, so asking again does not push the window away. The next request after the window closes opens a new one.

This is exact for any window that starts at one of the client's own, and the simplest rule that can be tested to the millisecond. What it allows: a client that spends a whole window's allowance at the end of one window and another at the start of the next makes twice the limit in a span one window long. The limits above are set with that in mind.

**Bounded.** One limit remembers at most 65,536 clients. When it is full it first forgets every client whose window has closed. If it is still full, every client it does not know shares one further window with the same rule, so strangers are limited together: they are neither let through nor shut out for good, and a client it already knows keeps its own window. A flood of new addresses can therefore neither grow the table nor switch the limit off.

**Time** is the monotonic clock, which a change to the system's time cannot move.

**A turn is not a limit.** Since `P1.2q` a change waits for its operator's turn before it takes a connection ([section 14](#a-turn-before-a-connection)), and a request that would be the twenty-fifth to wait for one operator is answered `429` with `retry-after: 1`. That answer comes from the turn's own bound ([section 6](#6-bounds)) and counts in no window of this section. The limits above are spent before a request asks for its turn and stay spent whatever the turn answers. One limit will not be: the account's limit of a passkey sign-in is counted in the sign-in's transaction, after its ceremony is found, and so after the turn (OA-74, `P1.2i`).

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
| Connections waiting for a request's headers at once, agent listener | 1,024 | The one that has waited longest is closed |
| The same, operator listener | 128 | The same |
| Time for a request's body to arrive, from its headers to its last byte | 10 seconds | `408 timeout`, and the connection is closed |
| Requests whose body is arriving at once, agent listener | 256 | The one that has taken longest is answered `503 unavailable`, and its connection is closed |
| The same, operator listener | 64 | The same |
| Time for an upgraded connection to complete what it was upgraded for | 10 seconds: the agent channel's handshake time ([protocol.md, section 16](spec/protocol.md#16-limits)) | The connection is closed |
| Upgraded connections short of that at once, agent listener | 4,096 | The one that has taken longest is closed |
| The same, operator listener | 32 | The same |
| Buffer for one request's request line and headers | 16 KiB | The HTTP layer refuses the request and closes the connection |
| `GET /healthz` waiting for the database | 2 seconds | `503`, with `"database": "unavailable"` |
| Shutdown waiting for requests in flight | 10 seconds | Every connection still open is cut off, and the log says `"drained": false` |
| Database pool | At most 10 connections (`OWNRMM_DATABASE_POOL`, 1 to 10), inside the 12 the host gives the web role (Q-15) | A request waits up to 10 seconds for a connection |
| One text value in a log line | 256 bytes | Cut on a character boundary |
| Body of a request that signs in, proves a second factor or changes a credential | 4 KiB | `413 too_large` |
| Body of any other request of sections 11 to 14 | 16 KiB | `413 too_large` |
| Password hashes computed at once | 2, each taking 64 MiB ([section 15](#15-secrets-at-rest)) | A sign-in waits its turn. A hash keeps its turn until it has been computed, whether or not its client is still there |
| Entries in one page of an audit log | 100 | The page's `next_cursor` leads to the next |
| Time a request waits for its operator's turn (`turn_wait`) | 30 seconds, on the monotonic clock, from when it asks: the host's limit on a statement | `503 unavailable`. The request gives up its place and has changed nothing |
| Requests waiting for one operator's turn, not counting the one that holds it (`turn_waiting_per_operator`) | 24: more than twice the ten sign-ins that may name one account in a window | The request that would be the twenty-fifth is answered `429 rate_limited` with `retry-after: 1` and takes no place |
| Requests waiting for a turn, all operators together (`turn_waiting`) | 128 | The request that would be one more is answered `503 unavailable` and takes no place |

- HTTP is HTTP/1.1 only (PR-7). The server drives each connection itself, which is what lets it bound headers and connections.
- **Shutdown.** On `SIGTERM` or `SIGINT` the server stops accepting on both listeners, lets each connection finish the request it is answering, closes idle connections at once, closes the pool, and exits with code 0.
- **Start.** The pool opens no connection when the server starts. A database that is down does not stop the server from starting: it starts, logs `database_unavailable_at_start`, and answers `503` on `GET /healthz` until the database answers. A setting that is missing or not usable does stop it, with exit code 2 and the variable's name.

Proved by `a_body_over_the_limit_is_413_whether_or_not_it_declared_its_length`, `a_listener_serves_no_more_connections_than_its_bound`, `a_connection_that_does_not_finish_its_headers_is_closed`, `a_shutdown_answers_the_request_in_flight_and_then_refuses_connections`, `a_shutdown_does_not_wait_past_its_drain_timeout`, the two `healthz_` tests, and, for the program itself, `crates/ownrmm-server/tests/program.rs`.

### How long a client can hold the server

A client can hold a connection at three points without being served: before a request's headers have arrived, while its body arrives, and after an upgrade it has not completed. Each has a finite deadline, which bounds how long one client holds one place, and a bound on how many are held there at once, on each listener (TM-57, `P1.2g`). The numbers are the rows above; the code is `crates/ownrmm-server/src/room.rs`, `listener.rs` and `guard.rs`.

- **The rule at a bound: the one that has been there longest gives way.** The server cannot tell a slow client from a new one that is about to be quick, but it knows which has had the most time. A real request is through each stage in milliseconds, so whoever gives way is whoever is holding a place. A new request is therefore never refused, and never waits, because others hold a stage. Giving way costs the server nothing: a connection is closed, or a request is answered `503`.
- **Headers.** A connection waits for headers from when it is accepted until a request's headers are complete, and again from when a response has been written to its end: an idle connection between requests waits like a new one. The order of waiting is the order of arriving. A connection with a request in flight is not waiting, however long the request takes, and is never told to give way.
- **Body.** The deadline is for the whole body and starts when the request passes the guard: a body that keeps arriving a byte at a time does not move it. Bytes that have already arrived are read, late or not, so the server gives up only when it would otherwise wait. A request that gave way, or ran out of time, is answered and its connection closed, because what is left of its body is never read. Only a request that carried the proxy's mark gets this far.
- **Upgrade.** A handler upgrades a connection through `listener::Connection::upgrade` and through nothing else. The upgraded connection is the same connection, in the same task: it still counts against the listener's connection bound, and a shutdown still ends it. It is *in progress* until its handler says it is complete (`Pending::established`), which for the agent channel will be a handshake that ended in `welcome` (`P1.4`). While in progress it is held to the deadline and the bound; once complete it is held to its protocol's own rules. No route upgrades yet: the tests use routes of their own, on both listeners.
- **A password hash keeps its turn until it is computed.** A blocking worker cannot be stopped, so a hash that has begun runs to its end. The turn goes into the worker with the work and comes back when the worker has finished. A client that hangs up while its password is being hashed therefore frees nothing, and the number of workers hashing never passes the limit.
- **The sums.** On each listener the three stage bounds together are fewer than its connections (1,024 + 256 + 4,096 of 8,192; 128 + 64 + 32 of 512), so with every stage held to its last place the listener still accepts. What is left on the agent listener, 2,816, holds the 2,500 channels 1.0 is proven with (D-23); `P6.1` measures whether these numbers survive a reconnect storm.
- **A fourth wait, with another rule.** A request that waits for its operator's turn ([section 14](#a-turn-before-a-connection)) is being answered, and holds a connection to the operator listener while it waits: 128 of them at most, which with the three stages are 352 of the listener's 512. At that bound, and at an operator's own 24, it is the newcomer that is refused, and not the one that has waited longest: there the order is the point, and the one that has waited longest is next. `mt_95_the_bounds_of_a_turn_are_the_documented_ones_and_stand_in_their_relations` holds the three numbers, the sum, and that 24 is more than twice the account's sign-in limit.
- **The log** says `stage_full`, with the listener, the stage and how many gave way, at most once in ten seconds for one stage on one listener.

Proved, on both listeners and on real sockets (`crates/ownrmm-server/src/tests/lifetime.rs`), by `only_so_many_connections_wait_for_headers_at_once_and_the_one_that_waited_longest_gives_way`, `a_body_that_does_not_arrive_in_time_is_answered_408_and_its_connection_closed` (a declared length and a chunked body, each stopped at several points, and a body that trickles), `only_so_many_bodies_arrive_at_once_and_the_one_that_has_taken_longest_gives_way`, `an_upgrade_that_is_not_completed_in_time_is_closed`, `only_so_many_upgrades_are_in_progress_at_once_and_the_one_that_has_taken_longest_gives_way`, `an_upgraded_connection_still_counts_against_its_listener_and_a_shutdown_ends_it`, `tm_25_a_password_hash_keeps_its_turn_until_it_is_computed_though_its_client_has_gone` (which counts the workers that are hashing) and `a_health_request_succeeds_while_every_stage_is_held_to_its_bound_and_every_password_turn_is_taken`. The header deadline is `a_connection_that_does_not_finish_its_headers_is_closed`, above. The rule itself is proved by the tests in `room.rs`, and `every_stage_a_client_can_hold_has_a_finite_deadline_and_fewer_places_than_the_listener_has_connections` holds the defaults to the sums.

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

**`Date` is the transport's.** The HTTP layer adds one `date` header to every response as it writes it, from the system clock, to the second. No code of the server sets, reads or removes it, and no setting does. It says when an answer was written and nothing about the request. It is also the one value that differs between two answers the server means to be the same when a second ends between them. A test that compares answers byte for byte therefore sets it itself, and sets nothing else: the test client checks that an answer carries exactly one `Date`, in the form of RFC 9110, section 5.6.7, naming a second between the request and its answer, and then writes one fixed time in its place (`Reply::stamped` in `crates/ownrmm-server/src/tests/client.rs`). Every other header, the order of all of them, the status and the body are compared as sent.

Proved by `tm_25_the_running_server_still_sends_one_valid_date_and_it_follows_the_clock` on both listeners, `tm_25_the_comparison_of_two_answers_fails_when_a_header_the_status_or_the_body_is_changed`, which changes every header in turn, and `the_fixture_reads_a_date_only_in_the_one_form_http_writes`.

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
6. Keep fewer idle connections to each listener than the listener lets wait for headers (128 on the operator listener, 1,024 on the agent listener), so that the server never closes an idle connection the proxy is about to use.

## 10. What remains

Stated plainly, so that nobody assumes more than is there.

- **A local account can still disturb connections.** Something on the host that is not the proxy cannot get a request past the mark, but it can open connections to a loopback port. It can no longer hold a listener's places: at most 128 or 1,024 connections wait for headers, and one more arrival closes the one that has waited longest ([section 6](#6-bounds)). What it can still do is arrive so fast that a real connection is the longest waiting in the instant before its headers are read, or close the proxy's idle connections by out-waiting them. It cannot read or change anything. A Unix socket that only the proxy's account can open would close this, and `P1.9` decides between that and the marks when it reads the host's contract (TM-48).
- **One operator's changes run one at a time, each in its turn, and what that leaves** (Q-79, built by `P1.2w`; Q-83, built by `P1.2q`; [MT-95](spec/multi-tenancy.md#review-amendments--2026-12-12) states it in full). Every change takes its own operator's row and session's row exclusively, and so does a sign-in. Before it asks the pool for a connection it takes its operator's turn, in the server's memory ([section 14](#a-turn-before-a-connection)). So of one operator's changes one is in its transaction, on one connection, and the rest wait in the order they asked, holding no connection: a queue of one operator's changes no longer holds the pool, and a read, another operator and a disabling of that operator are answered meanwhile. Before `P1.2q`, with a pool of four held by one operator's four changes, a read by another operator and that operator's own sign-out were each answered `503` after 10.0 seconds (measured 2026-12-13); the same test now sends three times the pool, and both reads are answered at once.
  - *The turn orders one server process.* Among one operator's own requests in one server the order is strict: the order in which they asked for the turn. `ownrmm-cli`, a second process and a change that another operator makes are outside that operator's turn, and the row orders them. PostgreSQL's queue at a row is not strict: a request that arrives in the instant the row passes from one holder to the next takes it first, and the one that was passed is set back by one transaction (PostgreSQL 18 source, `README.tuplock` and `heap_lock_tuple`; measured on 18.7, 2026-12-13). What can still pass a disabling that waits at the row is that operator's next holder of the turn, which reaches the row three or four statements after the commit that woke the disabling. Nothing through the server asserts an order there. Q-81 asks whether anything stricter is wanted.
  - *An operator's own withdrawal waits its turn, and can be held off by whoever acts as them.* A sign-out or a change of password takes the operator's turn as every change of theirs does: behind at most 24 that asked before it, for at most 30 seconds. A session used from many addresses, as a stolen one may be, that keeps the queue long keeps it waiting: `503` when its 30 seconds run out, `429` when 24 are already waiting, and each is made again. The requests that wait cost nobody else anything. A disabling by another `super_admin` waits for no turn of theirs, and `ownrmm-cli operator recover` (OA-34, built by `P1.2o`) ends their sessions from the host.
  - *A slow change holds off a withdrawal for as long as it is slow.* A change holds its operator's turn and row while it waits further down: for a tenant's row, a device, a job or a chain's head, for up to the host's 30 seconds a statement. Measured through the server on 2026-12-13, at a tenth of the host's limits (3 seconds for a statement and for a turn; load 4.1): the database ended a slow change 3.15 seconds after its statement began to wait. A disabling from outside the turns that began to wait for the operator's row a second after that had the row after 2.14 seconds, the instant the change was ended. One that began in the same moment as the slow statement met its own statement limit, `503`, and is made again. The operator's own sign-out, asked a second after, was answered `204` after 2.15 seconds; asked in the same moment, it was answered `503` when its 3 seconds for a turn ran out, 0.14 seconds before the change was ended; and behind two slow changes it was `503` after 3.00 seconds. The changes that can be slow at will are an archive and a change of role in a tenant whose row is busy, and the gate refuses both unless the proof is fresh when the request arrives, so a session needs a new proof every five minutes to go on sending them. Q-82 asks whether a wait under an operator's row should be shorter.
  - *A tenant's row is still shared* (Q-78). An archive, a change of anyone's role and a change judged for weakening wait for every change in flight in the tenant, and PostgreSQL lets a new one join those ahead of them (measured on 18.7, 2026-12-13). A tenant's devices share its row too, so a large tenant under load can keep one waiting. It is answered `503` at the statement limit and is made again. `P1.3f` tests an archive under a stream sent from devices as well as operators.
  - *The turn bounds one operator, not the pool.* Ten operators who each have one slow change in flight hold the pool as they did before, and every other request then waits ten seconds for a connection and is answered `503`.
  - *A sign-in that waits for a turn names a busy operator.* A sign-in for an address nobody has takes no turn. One for an operator whose turn is held waits for it, and may be answered `429` or `503` for it where the other is answered `401` at once. It was so at the operator's row before the turn, and the account's limit of ten in fifteen minutes bounds how often anyone can ask. The answers of a sign-in that is judged are the one answer, as before (TM-25).

  It also costs the operator something. One operator's long change holds up that operator's other changes, through every session and in every tenant, their sign-in and their sign-out included, and a script that sends changes in parallel as one operator gains nothing by it. Each change pays for a flush of its own while it holds the row, since one operator's changes can no longer commit together. Requests that only read take no lock and no turn and wait for none of this, unless the pool is full. Whoever administers the host can always end a stream by stopping the server or refusing its addresses at the proxy. `P1.2o` tests a disabling under a stream with slow changes ahead as well as quick ones.
- **A commit that has begun is finished, whatever becomes of its client** (`P1.2q`). The commit of a change runs in a task of the server's, so a client that hangs up while its commit waits for the audit chain's head does not stop it: the change is made and recorded, and nobody is told. For a sign-in that means a session whose token no browser holds, which ends by its limits, and its `operator.sign_in` entry. A client that hangs up before the commit begins has its transaction rolled back, as before.
- **An act that comes while its session's row is held is not recorded** (Q-84). A renewal no longer waits for the row ([section 12](#12-sessions)). So a session's idle time may run from an earlier act than the operator's last: by at most a minute and the time of a change through the same session, and, in the instant another session's change of a factor or a disabling holds the row, by as much as the last act of an idle hour. A session can therefore end early, and never late.
- **Nothing streams yet.** When something does, a stream is no renewal and ends at the earlier of its session's two deadlines; how soon it learns of a withdrawal is specified with the first stream (`P1.4f`).
- **Three waits have a bound and no deadline of their own.** A request that is being handled waits for the database for as long as the pool and the host's statement timeout allow (10 and 30 seconds). The wait for an operator's turn, which comes before that, has a deadline of its own ([section 6](#6-bounds)); a turn that is held has none, and is held for as long as its transaction lasts. A sign-in waits for a password turn for as long as the sign-ins ahead of it take; the sign-in limits bound how many one address can queue. And a response is written for as long as the client takes to read it, which for the proxy is at once. Each holds a connection, and the listener's connection bound is what bounds them together.
- **An upgraded connection that is complete has no deadline here.** Its protocol's rules bound it: for the agent channel, the heartbeat and one connection for one device (`P1.4`).
- **A sign-in whose client hangs up while its password is being hashed, or while it waits for its operator's turn, gets no answer and leaves no audit entry.** The request ends with its connection. Both sign-in limits were already spent and the hash is still computed, so nothing is learned and nothing is saved by hanging up.
- **A request the HTTP layer cannot parse** (a malformed request line, headers over the buffer, a header timeout) is answered by the HTTP layer itself with a bare `400`, `408` or `431` and no body, or by closing the connection. Those responses do not carry the headers of section 7. They reveal nothing, and the proxy in front adds its own.
- **`405` responses carry no `Allow` header.**
- **The agent listener's rate limits are not attached to anything yet,** because it has no route yet (`P1.3`).
- **Passkeys are not built.** D-14 names passkeys first. Until `P1.2b`, an operator signs in with a password and a TOTP code and proves a second factor with a TOTP code, and nothing else.
- **No route creates, changes or disables an operator.** The first is made by `ownrmm-cli bootstrap`; the routes for the rest, with the way a new operator first sets their credentials, are `P1.2b`'s. The database layer can disable one, and a disabled operator's sessions end at their next request.
- **An account can be locked out of password sign-in by anyone who knows its address:** ten wrong attempts in fifteen minutes close it for the rest of that window, from every address. That is the price of a limit that an attacker with many addresses cannot walk around. On the owner's instance the operator hostname answers only on the tailnet (D-16), so "anyone" is an operator's own device.
- **A flood of sign-ins that each name a new address** can fill the account limit's table (65,536 names). The accounts it does not know then share one window ([section 5](#5-rate-limits)), so real operators can be refused for that window. Each client address is held to 10 attempts in 5 minutes, so the flood needs thousands of addresses.
- **A failed sign-in is one audit entry.** The platform's chain therefore grows by up to 10 entries in 5 minutes for each client address that tries, and no faster (MT-45).
- **An ended session's row stays** in `sessions`. Nothing deletes old rows yet; `P6.3` adds the sweep. A row is one sign-in, which the limits bound.
- **A password is not checked against any list of known passwords.** The rule is its length, 12 to 128 bytes, and it is never the only factor.
- **A stored password hash keeps the parameters it was made with.** If the parameters of [section 15](#15-secrets-at-rest) are raised, a hash is not made again until its operator next changes their password.
- **The loopback rule does not fit a container.** The Docker Compose kit (`P5.3`) puts the proxy and the server in two containers, where the server cannot listen on loopback. That step must add an explicit setting for it; until then the server only runs behind a proxy on the same host.

## 11. Sign-in

An operator signs in at `POST /api/v1/session` with their e-mail address, their password and the six digits their authenticator shows, all in one request (D-14, TM-22). There is no request that carries a password without the code, so a password alone never signs anyone in, and nothing tells a caller that a password was right before the code is checked.

- **No default credential and no sign-up.** A migrated database holds no operator. The first is created on the server by `ownrmm-cli bootstrap <email> <name>`, which makes a random password (120 bits, as 24 letters and digits) and a random TOTP seed, prints both once, and does nothing at all if any operator exists. Two bootstraps at once cannot both succeed: each first locks the platform's one row. No route of the server creates the first operator.
- **The address** is 3 to 254 bytes of visible ASCII with one `@`, and its letter case does not matter.
- **One answer for every failure** (TM-25): `401 sign_in_failed`, with the same body and headers, for an address nobody has, a wrong password, a wrong, old or repeated code, an operator with no password or no second factor, and a disabled operator. The transport's `Date` ([section 7](#7-response-headers)) is the one value that is not the same, when two answers are written in different seconds.
- **The same work for every failure.** Exactly one password hash is computed for every attempt the limits let through. When the address names no operator, or one with no password, the server checks the password against a decoy hash it made when it started, from 32 random bytes it then dropped, at the cost of a new hash. A password longer than 128 bytes is cut to 128 and never matches.
- **Limits** ([section 5](#5-rate-limits)). The client's is spent before the body is read. The account's counts attempts that name an address whether or not an operator has it, so being limited says nothing about the account either. A limited attempt gets `429` with `retry-after`, computes no hash and writes no audit entry.
- **Judged again before the session is made** (MT-95, TM-51). The stored hash is read before the password is checked against it, and that check takes time and waits its turn. So the transaction that creates the session first takes the operator's row, which every change of a factor holds exclusively, and under it reads the operator and the hash again: a disabled operator, and a hash that is not, byte for byte, the one that was checked, sign nobody in. A password that was right when it arrived creates no session after the password changed. The transaction then locks the TOTP row and judges the code against the clock read after that lock, so a code that waited past its time step signs nobody in either. The session's life and its proof are dated at that reading. A sign-in refused here is one more failed sign-in: the one answer, and one `operator.sign_in_failed` entry.
- **Origin.** Signing in is a `POST`, so the request guard asks it for the operator origin like any other ([section 4](#4-origin)).
- **The audit entry** (MT-45). A sign-in is `operator.sign_in` in the platform's chain, by the operator, with the session's identifier, in the transaction that creates the session. A failure is `operator.sign_in_failed`, by `system`, naming the operator when the address has one, with which check failed (`unknown_account`, `password`, `totp`, `disabled`) and eight hex characters of the client's salted hash. Which check failed is for whoever reads the platform's chain, a `super_admin`, and is never in a response. The address that was typed is in neither: it is where a password ends up by mistake.

Proved by `tm_22_a_password_and_a_code_together_sign_in_and_neither_does_alone`, `tm_25_sign_in_answers_the_same_for_a_known_and_an_unknown_account_after_the_same_work` (which sends the six refusals one after another and then all at once, each time on both sides of the end of a second, compares the 24 answers byte for byte, counts the password hashes computed and reads the reasons from the audit chain), `tm_25_sign_in_is_limited_by_client_address_and_by_account`, `tm_51_credentials_verified_before_a_concurrent_change_create_no_session` (a sign-in held between reading the hash and checking it, while the password is changed, the seed replaced and the operator disabled), `tm_51_a_sign_in_and_a_change_of_password_at_once_leave_no_session_of_the_old_password`, `mt_95_a_code_is_judged_and_a_proof_dated_when_its_row_is_locked_not_when_it_arrived`, and, for the program, `tm_22_bootstrap_creates_the_first_super_admin_once_and_shows_their_secrets_once` and `tm_22_the_first_operator_is_created_once_and_a_fresh_database_has_none`.

## 12. Sessions

- **The token** is 32 bytes from the operating system's random source, written as 43 characters of base64url. The database holds its SHA-256 and nothing else, so a copy of the database signs nobody in (TM-22, TM-34). The session's identifier, which the audit log shows, is another value and is not a credential.
- **The cookie** is `__Host-ownrmm_session=<token>; Path=/; Max-Age=43200; Secure; HttpOnly; SameSite=Lax`. `HttpOnly` keeps it from every script. `Secure` keeps it to TLS. `SameSite=Lax` keeps another site's page from sending it with anything but a top-level navigation, which is a `GET`, and [section 4](#4-origin) refuses every other method without the operator origin. The `__Host-` prefix makes a browser refuse the cookie unless it is `Secure`, has `Path=/` and has no `Domain`, so no other host under the same domain can set or read it.
- **A request carries a session** when it has exactly one cookie of that name whose value is a token. Two such cookies are none.
- **Looked up on every request.** The session is found by the token's hash each time, with its operator's row as it reads then. Nothing about the operator or their roles is kept between requests (MT-37), so revoking a session, disabling an operator and taking a role away all take effect on the next request, and on a request that is already in flight ([section 14](#judged-again-where-it-commits)).
- **It ends** 12 hours after sign-in whatever happens; when 60 minutes have passed since the operator last acted; when the operator signs out (`DELETE /api/v1/session`, which also clears the cookie); when the operator is disabled; and, for every other session of an operator, when that operator changes their password. An ended session is `401 unauthenticated`, the same answer as no session at all.
- **Live, to the millisecond** (MT-95). A session is live at a time `t` when it was made and last used no later than `t`, `t` is before its end, and `t` is less than 60 minutes after its last use. At a limit it has ended: 3,600,000 ms after the last use, and 43,200,000 ms after sign-in. A session made or used after the server's clock is refused, so a clock that steps back extends nothing. `session::Limits` is the one place this is written, and the gate, a renewal and every change use it.
- **Only an act of the operator renews** (Q-45). A request moves the session's last use when its method is not `GET` or `HEAD`. The console sends such a request only when the operator acts, and another site's page cannot send one ([section 4](#4-origin)). A read never renews, whatever it reads and however often, so a page that is left open and polls ends at the idle limit. `POST /api/v1/session/activity` changes nothing else and answers `204`: a console sends it when an operator who only reads presses a key or a button, and never on a timer. A request that is then refused for its role, its proof or its body has still renewed: it was the operator's act.
- **A renewal is judged when it is written, and waits for nothing** (`P1.2q`, Q-84). It is a transaction of its own, made at the gate once the session is found live. It asks for the session's row without waiting (`FOR NO KEY UPDATE SKIP LOCKED`). When it has the row it reads the clock after that, and writes the last use only if the session is live then; if it is not, or the row says the session is revoked, the request is answered `401`. When no row comes, a change through the session holds it, or another renewal, or a change that may end the session: the renewal writes nothing, holds no connection, and the request goes on as the gate judged it, to be judged again where it commits. So an ended session stays ended, and a renewal holds a connection for one short statement. Before `P1.2q` it waited for the row, and once a session's last use was a minute old every request through it that was not a read waited there on a connection of its own, behind whatever change was running through the session.
- **Its last use** is written to the database at most once a minute for one session, and an act that comes while the row is held is not recorded ([section 10](#10-what-remains)). So a session may end early, and never late. `POST /api/v1/session/activity` answers `204` either way: it does not say whether the last use was written.
- **Time** here is the wall clock, read in one place (`entropy::Wall`). A test moves it forward, and stops it where a limit must be met to the millisecond; the running server never does either.

| Number | Value | Bound |
| --- | --- | --- |
| A session's life from sign-in | 12 hours | `Bounds::session_lifetime` |
| Time a session may go unused | 60 minutes | `Bounds::session_idle` |
| How often a session's last use is written | At most once in 60 seconds | `Bounds::session_touch` |

Proved by `tm_22_the_cookie_is_host_only_secure_http_only_and_same_site_lax`, `a_request_carries_a_token_only_in_exactly_one_well_formed_session_cookie`, `tm_22_a_session_ends_when_it_expires_sits_idle_or_its_operator_is_disabled`, `mt_95_a_session_is_live_until_a_limit_to_the_millisecond_and_never_from_a_time_ahead_of_the_clock`, `mt_95_a_request_at_exactly_a_limit_is_denied_and_one_a_millisecond_before_it_is_not` (on real sockets, with the clock stopped), `mt_95_polling_alone_never_renews_a_session_and_an_act_of_the_operator_does`, `mt_95_a_renewal_that_arrives_late_cannot_bring_an_ended_session_back` (the session passes a limit between the gate's judgement and the renewal's), `mt_95_a_renewal_that_finds_its_row_held_writes_nothing_holds_no_connection_and_lets_the_request_go_on` (which failed against a renewal that waits: its requests were not answered while the row was held), `mt_95_a_renewal_asks_for_its_sessions_row_and_waits_for_nothing` in `ownrmm-db`, `mt_37_a_session_is_found_by_its_tokens_hash_until_it_is_revoked_or_its_operator_disabled` and the sign-in tests of section 11.

## 13. Step-up

A high-risk action is refused unless the session that asks made a proof of a second factor in the last five minutes (D-14, MT-67, TM-23). Which actions are high-risk is the last column of the permission table ([section 14](#14-roles-and-the-permission-table)).

- **A proof** is a TOTP code accepted at `POST /api/v1/session/step-up`, or the code that signed the session in: a sign-in is a proof made then, by that session.
- **Bound to the session.** The time of the proof is a column of the session's own row. A proof made by another session of the same operator does nothing for this one.
- **Five minutes.** A proof holds while it is under 300,000 milliseconds old. At exactly five minutes it is stale. A proof dated after the server's clock is stale too.
- **Its age is judged where the action commits** (MT-95): under the action's locks, and once more after the last lock is held. A proof that was fresh when a request arrived and went stale while its body was held, or while it waited for a row or for the audit chain's head, permits nothing.
- **Dated when the code is judged.** A step-up locks the session's row and then the TOTP row, and judges the code against the clock read after that. The proof it leaves is dated at that reading, so a step-up that waited gains nothing, and one that waited past its code's time step is refused.
- **Refused on the server**, as `403 step_up_required`, before the handler runs for a row that always asks, and by the handler for a row that asks under a condition. The console's opinion is not asked.
- **A code is accepted once.** The time step of the last accepted code is kept with the seed, and a code for that step or an earlier one is refused, at sign-in and at step-up alike. Two requests with one code cannot both succeed: the seed's row is locked while a code is checked. An operator who has just signed in therefore waits for their authenticator's next code before a step-up, which is at most 30 seconds.
- **Limited** to 10 attempts in 5 minutes for one operator, across their sessions, so a stolen session cannot try a million codes.
- **Audited.** `operator.step_up` and `operator.step_up_failed`, in the platform's chain, by the operator, naming the session. Either is written by a session that is live when the entry commits; a session that ended while its step-up waited is answered `401` and leaves no entry.

Proved by `mt_67_a_proof_holds_for_five_minutes_from_when_it_was_made`, `mt_80_every_row_is_enforced_for_every_role_and_an_outsider_is_told_nothing` (no proof, a stale proof and another session's proof, for every row that asks), `mt_72_each_change_leaves_exactly_one_audit_entry_in_the_right_chain_and_a_refusal_leaves_none`, `a_code_is_accepted_one_step_either_side_and_never_twice`, `mt_95_a_code_is_judged_and_a_proof_dated_when_its_row_is_locked_not_when_it_arrived`, and the tests of [section 14](#judged-again-where-it-commits) that hold a change past the five minutes.

## 14. Roles and the permission table

The server decides every permission, on every route, from section 10 of [multi-tenancy.md](spec/multi-tenancy.md#10-roles-and-permissions) (MT-64, TM-24).

- **The table is data.** `crates/ownrmm-server/src/authz.rs` holds one row for each row of the document, and a test reads the document and fails unless the two say the same thing, cell for cell. `decide` is the one function that answers.
- **A route names its row.** Each route in `routes.rs` says what it asks of its caller: nothing (`Open`), a session (`Session`), or one row of the table (`Action`). The gate that enforces it is part of the route, so a route cannot name one permission and be reached under another, and a handler's arguments are the values the gate made.
- **The order of the checks** for a row: the session (`401 unauthenticated`); for a row that acts in a tenant, the tenant the path names (`404 not_found`); the role's cell (`403 permission_denied`); step-up (`403 step_up_required`). The gate makes them when the request arrives, and the request's transaction makes them again where it commits ([below](#judged-again-where-it-commits)).
- **`404`, never `403`, for another tenant** (MT-65). A tenant the operator holds no role in, a tenant that does not exist and an identifier that is not one are the same answer.
- **Conditions fail safe.** A few cells depend on the request: whether a change weakens Defender, whether a script version is approved for technicians. The handler states them. Until it does, a permission that depends on a condition is refused and a step-up that depends on one is demanded.
- **Each change is one audit entry** in the chain it belongs to, written in the transaction that makes the change, and a refused request writes none (MT-72).

The routes of `P1.2a`:

| Route | Asks for | Notes |
| --- | --- | --- |
| `GET /healthz` | Nothing | [Section 1](#1-two-listeners) |
| `POST /api/v1/session` | Nothing | Sign-in ([section 11](#11-sign-in)) |
| `GET /api/v1/session` | A session | Who is signed in, the tenants they hold a role in, and until when their proof holds |
| `DELETE /api/v1/session` | A session | Sign-out |
| `POST /api/v1/session/activity` | A session | Changes nothing: the operator is there ([section 12](#12-sessions)) |
| `POST /api/v1/session/step-up` | A session | [Section 13](#13-step-up) |
| `PUT /api/v1/account/password` | "Add or remove their own passkey, change their password or TOTP" | Always step-up. Ends the operator's other sessions |
| `POST /api/v1/tenants` | "Create a tenant" | A `super_admin`. One entry in the platform's chain and the first entry of the tenant's own |
| `GET /api/v1/tenants/{tenant_id}` | "See devices, inventory, ..." | Any role in the tenant |
| `PUT /api/v1/tenants/{tenant_id}/roles` | "Give or remove a tenant role in this tenant" | Always step-up. Names the operator by exact address and answers `204` whether or not anyone has it (MT-87). `super_admin` is not a role a tenant gives. A request that changes nothing writes no entry |
| `GET /api/v1/tenants/{tenant_id}/audit` | "Read the tenant's audit log" | Not a technician (MT-48). `?after=<seq>` |
| `GET /api/v1/audit` | "Read the platform audit log, and views across tenants" | A `super_admin` alone. `?after=<seq>` |

Proved by `mt_80_the_servers_table_and_the_documents_table_are_the_same_data`, `mt_80_every_row_is_decided_as_its_cells_say_for_every_role_and_every_fact`, `mt_80_every_row_is_enforced_for_every_role_and_an_outsider_is_told_nothing`, `mt_80_every_route_is_behind_the_row_it_names` (which reads the route table, so a route added later is walked without a change to the test), `mt_64_every_route_names_what_it_asks_and_a_tenants_action_names_its_tenant` and `mt_72_each_change_leaves_exactly_one_audit_entry_in_the_right_chain_and_a_refusal_leaves_none`.

### Judged again where it commits

The gate judges a request when it arrives, and a request then waits: for its body (up to 10 seconds), for a turn at hashing a password, for its operator's turn (up to 30 seconds), for a connection (up to 10 seconds), for a row another transaction holds and for the audit chain's head (up to 30 seconds a statement on the host). In any of those waits the session can end, the operator be disabled or demoted, the role be taken away, the tenant be archived and the proof go stale. [MT-95](spec/multi-tenancy.md#review-amendments--2026-12-12) says what must hold all the same; this is how the server holds it (`access.rs`, `session.rs`, and `authority.rs` in `ownrmm-db`).

- **A handler does not open a transaction itself.** It asks `access.rs` for one, which takes the operator's turn first when the transaction is a change's ([below](#a-turn-before-a-connection)): `Cleared::platform_change`, `tenant_change` and `tenant_creation` for a change behind a row of the table, `Signed::change` for a sign-out and a step-up, and `Cleared::platform_read` and `tenant_read` for a read.
- **Under the locks.** A change's transaction first locks the rows its authority rests on, in the order of MT-95's list: the operator's row and the session's row, both exclusively, then, in a tenant, the tenant's row and the operator's role there. It reads those rows again under the locks, reads the clock after them, and judges as the gate did: session, tenant, role, proof. The locks are held until the commit, so whatever would withdraw the authority (a sign-out, a disabling, a demotion, a change of password, an archive) waits for this change, or has committed and is seen.
- **Before the commit.** When the change is made, `Change::commit` locks the audit chain heads the transaction will append to, which are its last locks, reads the clock again and judges the session's two limits and the proof's age against it. A change that waited at any lock past a limit is refused there and rolled back.
- **The answer is the gate's,** as of that moment: `401` for a session that has ended, `404` for a tenant the operator holds no role in any more, `403 permission_denied` for a role that may not, `403 step_up_required` for a proof that has gone stale. A `super_admin`'s change to a tenant that was archived meanwhile is `409 conflict`, as it is when the archive came first.
- **Who holds what.** An operator's row and a session's row have no sharer (Q-79, `P1.2w`): every change holds its actor's two rows exclusively (`FOR NO KEY UPDATE`), a sign-out, a step-up and a change of password among them, and a sign-in holds the operator's row from the moment it has an operator to recheck, whether it then succeeds or fails. One operator's changes therefore run one at a time, and whatever withdraws that operator's authority waits for those that asked before it. A renewal holds the session's row and no other. A tenant's row is shared (`FOR SHARE`) by a change in the tenant and held exclusively by a change of anyone's role there; the actor's own role is shared. A change that one operator makes to another takes both operators' rows, in ascending order of identifier, before the session's row (`PlatformTx::lock_actor_and`, for `P1.2o`). The database layer keeps the order: a lock asked for out of place, a lock that would be strengthened and a guarded row changed without its guard are refused before any statement is sent (`ErrorKind::LockOrder`), so a path that breaks the order fails its first test. A new operator is inserted after the actor's rows, whichever identifier is the lower: what another request can wait for is its address, which has its turn after every row and before the heads, and after it a transaction takes only the rows it makes for the new operator and a head.
- **Nothing slow under an operator's turn or row, and no second connection.** A handler reads its body and hashes a password before it asks for its turn, and what it needs from the pool it reads before the turn or after its transaction has ended. While its transaction holds an operator's row it asks the pool for nothing: every other connection may be held by a transaction that waits for that row, and the request would wait for them while they wait for it, which only the pool's ten seconds would end. What a handler needs from the pool it reads before the transaction or after the commit, as `signin.rs`, `account.rs` and `tenants.rs` do.
- **A full pool is `503` after ten seconds,** for whoever asks: the gate's lookup of the session waits for a connection as a transaction does. One operator's changes no longer fill it ([below](#a-turn-before-a-connection)); ten operators who each have a slow change still do ([section 10](#10-what-remains)).
- **A read is judged on the snapshot it reads from.** Its transaction is `REPEATABLE READ` and read only: the session, the tenant, the role and what was asked for are read as of one moment, after the read's only wait, and no lock is taken. `GET /api/v1/session`, which shows a session to itself, is judged at the gate alone.
- **A wait the database ends is `503`.** A statement over the host's limit, a lock not had in time and a deadlock PostgreSQL broke all leave nothing changed, and the request may be made again.

| Number | Value | Where |
| --- | --- | --- |
| Places in the order of row locks | 15, of which the code so far takes 10, and one turn that is no row: an operator's address | MT-95; `authority::Place` in `ownrmm-db` |
| Sharers of an operator's row and of a session's row | None | MT-95 (Q-79); `authority::lock_operator` and `lock_session` |
| How long a request waits for a connection | 10 seconds, then `503` | `db.rs`; a change that waits for a row holds one meanwhile |
| Changes of one operator that hold a connection at once, in one server | One | `turns.rs`; the rest wait for the operator's turn in memory ([section 6](#6-bounds) has the wait's three bounds) |
| How long a statement may wait for a lock | 30 seconds | The host's limit on the web role (MT-23); a test database is provisioned with the same |
| How long a transaction may sit idle holding locks | 30 seconds | The host's `idle_in_transaction_session_timeout` on the web role, and a test database's |

Proved on real sockets by `mt_95_a_password_change_whose_body_is_held_is_judged_again_when_it_commits` (held past the proof, the idle limit and the twelfth hour, and across a sign-out, a change of password from another session and a disabling), `mt_95_a_change_in_a_tenant_whose_body_is_held_is_judged_again_when_it_commits` (a role lowered and removed, an archive, a `super_admin` demoted, and a request for another tenant), `mt_95_a_change_that_waits_at_the_audit_chains_head_is_judged_after_the_wait` (each limit passed while the change waits for its last lock, and a change that waits there in time goes through), `mt_95_a_withdrawal_in_flight_is_seen_by_the_change_that_waited_for_it` (a sign-out, a change of password, a role removal and a disabling that have not committed when the change arrives), and `mt_95_a_read_is_judged_on_the_snapshot_it_reads_from_and_not_only_at_the_gate`. Each of the first four failed against the server as it was before `P1.2s`. `P1.2w` added two that stand, reworked by `P1.2q` to the turn: `mt_95_a_withdrawal_waits_only_for_the_changes_that_asked_before_it` (a sign-out, asked for while a change of that operator is held and more arrive from three other addresses, each seen waiting for the turn: the later ones are answered `401` and none commits ahead; and then a disabling made from outside the server's turns, which meets the one change in flight at the row while three more wait for their turn, and after which all three are answered `401`) and `mt_95_one_operators_changes_sign_in_and_sign_out_end_in_the_order_they_asked`. In `ownrmm-db`, also from `P1.2w`: `mt_95_one_operators_changes_take_its_row_one_at_a_time_in_the_order_they_asked`, `mt_95_a_change_to_another_operator_takes_both_operators_rows_before_the_session_in_either_order`, `mt_95_an_operator_is_created_after_the_actors_rows_whichever_identifier_is_the_lower` and the unit test `mt_95_a_new_operator_has_an_address_with_a_late_turn_and_a_row_with_none`. And from `P1.2s`: `mt_95_locks_are_taken_down_the_list_and_never_back_up_it` and the three unit tests beside it, `mt_95_the_actors_rows_are_read_under_their_locks_and_say_who_cannot_act`, `mt_95_every_withdrawal_waits_for_a_change_that_holds_the_authority`, `mt_95_a_reading_transaction_sees_one_moment_waits_for_nothing_and_writes_nothing`, `mt_95_a_lock_out_of_place_is_refused_before_it_is_sent_and_the_transaction_goes_on`, `mt_95_the_audit_heads_are_the_last_locks_and_a_second_writer_waits_at_them` and `mt_23_a_withdrawal_that_meets_the_statement_limit_changes_nothing_and_can_be_made_again`.

### A turn before a connection

Every change takes its own operator's row exclusively, and a transaction that waits for a row holds a connection while it waits. So the server gives each operator a **turn**, in its own memory, and a change takes its operator's turn before it asks the pool for its connection (Q-83, `P1.2q`; `turns.rs`). [MT-95](spec/multi-tenancy.md#review-amendments--2026-12-12) is the rule; this is how the server holds it.

- **What takes a turn.** Every request that takes an operator's row because that operator is acting: the four functions of `access.rs` that begin a change's transaction, and a sign-in whose lookup found an operator. Each takes it immediately before it begins its transaction, once, holding no connection, no row and no other turn. A read takes none. Nor do the gate's lookups, a renewal, a sign-in that names nobody, or a change's other operator: a change that one operator makes to another takes the actor's turn alone (`P1.2o`).
- **Keyed by an identifier the server read from a row,** never by text a request sent: the session's operator, and the operator a sign-in's lookup found. An address nobody has makes no turn.
- **A lookup before a turn is a read on the pool.** Whatever finds a turn's operator is a statement of its own on a connection from the pool, made and finished before the request asks for its turn: `session_by_token`, `operator_for_sign_in`, and for the routes to come `setup_token_by_hash` (`P1.2o`) and `passkey_of` (`P1.2i`). It is never the first statement of the transaction: a request that had begun its transaction would wait for a turn while it holds a connection.
- **The order is the order asked, and it is strict.** The queue is tokio's semaphore, one for each operator who has a request here. A turn that is given back goes to whoever has waited longest, and is at no moment free for a newcomer. A request is counted as waiting in the instant it takes its place in the queue, under one lock, and an operator's queue is found, made and removed under that same lock.
- **Bounded,** by the three numbers of [section 6](#6-bounds): `503` when the wait runs out or 128 wait in all, `429` when 24 wait for the operator. Each is a `Refusal` that existed. A request that finds its operator's turn free waits for nothing and counts against neither number.
- **A turn is held until its transaction has ended.** A request can end while its transaction has not: its client hangs up, or its handler returns without committing. A transaction that is only dropped is rolled back later, by the pool, after the statement that was in flight has been answered, and nothing learns when. So the transaction and its turn are held in one guard (`turns::Kept`), and when the guard is dropped with the transaction open, both go to a task that awaits the rollback and lets the turn go when that call returns. It returns in one of three ways, and each is the end as far as the server can know: answered; with the error of the statement that was in flight, the statement limit above all, in which case no `ROLLBACK` was sent yet and PostgreSQL has already let the rows go; or with a connection that failed. Otherwise a client could send a change, hang up while it waits, and send the next, and each would leave a connection behind.
- **The commit runs in a task from its start.** sqlx's `commit` takes the transaction, so a commit that ran in the request's own future could not be handed over when the request is dropped. `Kept::commit` gives the transaction and the turn to a task, and the request waits for the task. The change is committed or not as the database answers, and the turn is let go when the answer is in.
- **A place given up.** A request whose client hangs up while it waits is dropped, and those behind it move up. A request whose wait runs out gives up its place the same way.
- **A shutdown answers whoever is waiting,** at once, with `503`: a drain is for what is in flight. A turn that is held is held to the end of its transaction.
- **The log** says `turn_refused`, with the bound (`operator`, `server` or `wait`), how many were waiting and how many were refused since the last line, at most once in ten seconds for each bound. It names no operator.
- **What it is not.** It orders one server process, the row stays exclusive and orders everything else, and every judgement above is still made under the row: a turn that were kept wrongly would cost fairness and connections, never authority.

Proved on real sockets by `mt_95_one_operators_queue_holds_one_connection_and_everyone_else_is_answered` (`P1.2w`'s full-pool test, turned round: with a pool of four, one change of an operator held and eleven more of theirs waiting, another operator's read and the operator's own read are answered at once; the sign-out takes its place, commits after the eleven and before the two that asked after it, which are answered `401`; and the web role has one transaction open for the operator throughout. Against the server as it was, the read was answered `503` after 10.0 seconds), `mt_95_a_request_meets_each_bound_of_the_wait_for_a_turn_and_is_answered_as_the_rule_says`, `mt_95_a_request_that_goes_away_while_it_waits_for_a_turn_gives_up_its_place`, `mt_95_a_turn_is_held_until_the_transaction_of_a_request_that_went_away_has_ended` (and a handler that returns early), `mt_95_a_turn_is_let_go_when_an_abandoned_statement_meets_the_statement_limit_and_not_before`, `mt_95_a_commit_that_has_begun_is_finished_and_keeps_its_turn_though_its_client_has_gone` and `mt_95_a_shutdown_answers_whoever_waits_for_a_turn_at_once_and_lets_the_held_change_finish`. The third to the sixth were each run against the server with its check taken out, and failed. The queue itself, with no database (`turns.rs`): `mt_95_a_turn_goes_to_those_who_wait_in_the_order_they_asked_and_to_no_newcomer`, `mt_95_operators_do_not_wait_for_each_other_and_a_place_given_up_moves_the_rest_up`, `mt_95_the_wait_for_a_turn_meets_each_bound_at_its_number_and_the_log_names_no_operator` and `mt_95_a_server_that_is_stopping_answers_whoever_waits_and_leaves_a_held_turn_alone`. In `ownrmm-db`: `mt_95_an_awaited_rollback_returns_when_the_statement_in_flight_has_ended_or_failed` and `mt_95_the_lookups_before_a_turn_are_read_on_the_pool_and_lock_nothing`. The numbers of [section 10](#10-what-remains) are printed by `q_82_how_long_a_withdrawal_waits_behind_slow_changes`, which is opt-in.

## 15. Secrets at rest

The rules are in one module, `ownrmm_db::credentials`, which the server and `ownrmm-cli` both use, so the two keep a credential the same way (TM-34).

**Passwords.** A password is only ever compared, so only its hash is kept.

| Parameter | Value |
| --- | --- |
| Function | Argon2id, version 1.3 (RFC 9106) |
| Memory, passes, lanes | 64 MiB, 3, 4: the RFC's second recommended option, for where memory is constrained (section 4) |
| Salt, tag | 16 random bytes, 32 bytes |
| Stored as | A PHC string, `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<tag>`, in `operator_passwords.password_hash` |
| Length of a password | 12 to 128 bytes, with no rule about its characters |
| Measured | About 70 ms for one hash on the owner's Mac (Apple M5, release build, 2026-12-10, load average 7.5, so not a baseline). The host is measured at `P1.9` |

- A stored hash is read strictly: any text this module would not have written is an error and never a match. A hash that asks for more than 1 GiB, 16 passes or 16 lanes is refused before it is computed, so a row that was tampered with cannot make a sign-in allocate without bound.
- Tags are compared in constant time.
- Hashing runs off the async runtime, two at a time at most, so a burst of sign-ins waits and the server's memory does not multiply. A hash keeps its turn until it has been computed, whether or not the client that asked is still there ([section 6](#6-bounds)).

**Sealed values.** A value the server must read back is kept *sealed* ([schema.md, section 2](schema.md#2-conventions)). The first is `operator_totp.seed_sealed`.

| Parameter | Value |
| --- | --- |
| Cipher | XChaCha20-Poly1305 |
| Nonce | 24 random bytes for each value, stored in front of the ciphertext. At that size random nonces need no counter |
| Bound to | The text `ownrmm.v1.seal`, the column's name, the row's identifier and the key's version, as associated data. A sealed value does not open as another row's or another column's |
| Keys | `OWNRMM_SEALING_KEYS`: one or more `version:key` entries separated by commas, each key 32 bytes as 64 lower-case hexadecimal characters. Never in the database |
| Which key seals | The highest version. Every version the setting holds opens what it sealed, and the version is stored beside each value |

- **Replacing a key:** add a higher version beside the old one and restart. New values are sealed with the new key; old ones still open. An old key is removed only when no row names its version. Nothing re-seals old rows yet.
- **Losing the keys** loses every sealed value: each operator's TOTP seed must then be set again. Keep a copy of the setting where the database's backup is not.
- The server refuses to start without the setting, or with one it cannot read, and names the variable without showing it. A seed that does not open is logged as `sealed_value_does_not_open` and is a failed sign-in.

**TOTP.** RFC 6238 with HMAC-SHA-1, six digits and a 30-second step: what authenticator apps implement. The seed is 20 random bytes. A code is accepted for the server's own step and one step either side, once ([section 13](#13-step-up)). Candidate codes are compared in constant time.

Proved by the tests in `crates/ownrmm-db/src/credentials.rs` (RFC 9106's Argon2id test vector, RFC 6238's test vectors, and every way a hash, a key setting or a sealed value can be wrong), `tm_34_a_password_and_a_seed_are_stored_only_as_a_hash_and_a_sealed_value`, `tm_34_the_sealing_keys_are_read_strictly_and_never_shown`, and the check at the end of `tm_22_a_password_and_a_code_together_sign_in_and_neither_does_alone` that neither the log nor the audit chain holds a password, a session token, a seed or an address that was typed.

## 16. Reporting a vulnerability

Report a vulnerability in private, through GitHub's private vulnerability reporting for this repository: on [github.com/dunamismax/ownrmm](https://github.com/dunamismax/ownrmm), open **Security**, then **Report a vulnerability** (Q-36). Please do not open a public issue for one.

- Say what you found, how to reproduce it on a lab instance, and what it lets someone do. A report needs no exploit.
- Do not test against an instance or a machine that is not yours. OwnRMM's agent runs as `SYSTEM` and `root`.
- There is no bug bounty. Reports are read by the project's owner, and a fix is credited to the reporter in its advisory unless they ask otherwise.
- OwnRMM is before 1.0 and has had no security audit (`P6.2`). [threat-model.md](spec/threat-model.md) says what it is built to resist and what remains.

