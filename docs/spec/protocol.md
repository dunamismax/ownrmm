# Agent protocol v1

How an OwnRMM agent talks to the server: enrollment, the authenticated channel, every message on it, the limits on each, and the release manifest an agent accepts updates from. `ownrmm-proto` (`P0.5`) is built from this document, then the server's agent channel (`P1.3`, `P1.4`) and the agent (`P1.5`).

**Status:** written 2026-12-10 for `P0.4`. `ownrmm-proto` implements wire types and checks, not either peer. PR-145 to PR-152 were added on 2026-12-12 and read independently on 2026-12-13 (`P1.2r`). They are requirements: the frames they need are still to be written here and read (`P1.4a`). The original second pass is done; its corrections are listed [at the end](#second-pass), followed by [what was added after it](#after-the-second-pass) and by [the amendments of 2026-12-12 with their reading](#review-amendments--2026-12-12).

**How to read it.** Every rule has an identifier (`PR-1`, `PR-2`, ...). An identifier never changes and is never reused: a new rule takes the next free number wherever it is placed, and a withdrawn rule keeps its number with the word *withdrawn*. A test that proves a rule names it. "Must" and "never" are requirements on an implementation; a peer that breaks one is handled as the rule says, not trusted.

**What it rests on.** The settled decisions in [BUILD.md](../../BUILD.md#settled-decisions) (D-9 to D-13), the invariants in [AGENTS.md](../../AGENTS.md#8-conventions-and-invariants), and these standards:

| Short name | Standard |
| --- | --- |
| TLS 1.3 | RFC 8446 |
| WebSocket | RFC 6455 |
| JSON, I-JSON | RFC 8259, RFC 7493 |
| base64url | RFC 4648, section 5 |
| Ed25519 | RFC 8032 (pure Ed25519, section 5.1) |
| SHA-256 | FIPS 180-4 |
| UUID | RFC 9562 |

The other specs this one meets: [threat-model.md](threat-model.md) says what each control here is for, and [multi-tenancy.md](multi-tenancy.md) says how the server looks up a token or a device key before it knows the tenant.

Contents: [1. Roles and words](#1-roles-and-words) · [2. Transport](#2-transport) · [3. Encoding](#3-encoding) · [4. Signatures](#4-signatures) · [5. Enrollment](#5-enrollment) · [6. The channel and its handshake](#6-the-channel-and-its-handshake) · [7. Frames](#7-frames) · [8. Liveness](#8-liveness) · [9. Capabilities](#9-capabilities) · [10. Jobs](#10-jobs) · [11. Output](#11-output) · [12. Policy delivery](#12-policy-delivery) · [13. Updates and the release manifest](#13-updates-and-the-release-manifest) · [14. Reconnection](#14-reconnection) · [15. Revocation](#15-revocation) · [16. Limits](#16-limits) · [17. Errors and close codes](#17-errors-and-close-codes) · [18. Versions and compatibility](#18-versions-and-compatibility) · [19. Reserved for later phases](#19-reserved-for-later-phases) · [Second pass](#second-pass) · [After the second pass](#after-the-second-pass) · [Review amendments](#review-amendments--2026-12-12)

---

## 1. Roles and words

- **Agent:** `ownrmm-agent` on a managed machine. It starts every connection and never accepts one (D-10).
- **Server:** `ownrmm-server`, reached through a reverse proxy that ends TLS and forwards `/v1/agent/*` and nothing else (D-16).
- **Agent origin:** the one hostname an agent is configured with, on port 443. It is written into the agent at install time.
- **Device:** the server's record of one enrolled agent: a `device_id`, one tenant, one site, one Ed25519 public key.
- **Frame:** one protocol message, carried as one WebSocket text message.
- **Envelope:** a signed blob in the form of [section 4](#4-signatures).

Trust, in one paragraph: the agent trusts the server for *what to do*, after TLS has proved the server is the agent origin. The server trusts an agent only to *speak for its own device*, after the handshake has proved it holds that device's key. Neither trusts the content of a frame beyond that: each side checks type, size, rate and authority on everything it reads. The agent trusts only the release key for *what to become* ([section 13](#13-updates-and-the-release-manifest)).

## 2. Transport

- **PR-1.** The agent makes outbound connections to the agent origin on TCP port 443 and no other connection for this protocol. It never opens a listening socket.
- **PR-2.** Every connection is TLS 1.3. The agent offers no earlier version and has no plaintext mode and no option that skips certificate verification, in any build. Tests use a development certificate authority that is given to the agent explicitly.
- **PR-3.** The agent verifies the server's certificate chain against root certificates compiled into the agent, and the certificate's name against the agent origin. It never reads the operating system's trust store (D-10). The compiled-in set is the Mozilla root program's, taken at build time from a pinned source that `P1.5` names in `licenses/agent-dependencies.md`. A development certificate authority is trusted only by a build feature that no release build enables, and CI checks that a release build refuses it.
- **PR-4.** The agent may be configured with up to four pins. A pin is the SHA-256 of the DER-encoded SubjectPublicKeyInfo of the server's leaf certificate, as 64 lowercase hex characters. When any pin is configured, PR-3 still applies in full, and the leaf must also match one pin. A pin failure is reported in the local log as a pin failure, distinct from a chain failure (R-7).
- **PR-5.** The agent re-resolves the agent origin's name on every connection attempt, so the server's address can change.
- **PR-6.** The agent may be configured with an HTTP proxy. It then sends `CONNECT <agent origin>:443` and runs the same TLS session, with the same verification, inside the tunnel. The proxy sees the destination and traffic metadata, including size and timing. TLS protects the contents. Version 1 supports a proxy that asks for no credentials: a proxy password would be a secret in a header (PR-8). A proxy that answers the TLS handshake itself fails PR-3 and is reported as a possible intercepting proxy when the cause is uncertain. The agent never falls back to another trust source.
- **PR-7.** HTTP is HTTP/1.1. Three paths exist under the agent origin: `POST /v1/agent/enroll` ([section 5](#5-enrollment)), `GET /v1/agent/channel` ([section 6](#6-the-channel-and-its-handshake)), and `GET /v1/agent/releases/<sha256>` for update downloads ([section 13](#13-updates-and-the-release-manifest)). The agent sends no cookie and no `Authorization` header, follows no redirect, and accepts no content encoding.
- **PR-8.** No secret and no device identifier is ever placed in a URL, a query string or an HTTP header. Both travel only in a request body or a frame.
- **PR-131.** *The agent's own time limits.* The agent abandons a connection attempt, and follows PR-104, if the TCP connection, the TLS handshake or the HTTP response headers have not arrived 30 seconds after the step before. It reads an HTTP response body only up to the limit for that response (4 KiB for enrollment and for any error; `size_bytes` for a release) and abandons a body that sends no byte for 60 seconds. A peer that accepts a connection and then says nothing can therefore not hold an agent.

## 3. Encoding

- **PR-9.** Every protocol request body, response object and application frame is one JSON object (RFC 8259), encoded as UTF-8 with no byte-order mark. A successful PR-101 download carries the exact signed file bytes under its own size and digest checks. It is never parsed as a message. Errors still use the bounded JSON format. WebSocket control frames are transport only. A WebSocket binary message is a protocol error in v1.
- **PR-10.** The I-JSON constraints (RFC 7493) are requirements: an object with a duplicate member name is refused; a string must be valid Unicode (an unpaired surrogate escape is refused).
- **PR-11.** Every number is an integer written without a fraction or an exponent, in the range −(2^53 − 1) to 2^53 − 1. A number outside that form or range is refused. No protocol value is a floating-point number; a ratio is carried as an integer in a stated unit (per mille, bytes, milliseconds).
- **PR-12.** A receiver ignores an object member it does not know, except in an envelope (PR-23). A member it knows but whose value has the wrong type, is out of range or is an enumeration value it does not know makes that one message invalid ([PR-57](#7-frames)); it does not close the connection. Where the message is a `job.offer` whose `job_id` can be read, the answer is the `job.ack` of PR-74 with `unsupported` or `invalid`, not an `error` frame, so the server learns which job was refused.
- **PR-13.** Arbitrary bytes (keys, signatures, nonces, script output, an enveloped payload) are base64url without padding. A decoder refuses padding, characters outside the alphabet, and a final character whose unused bits are not zero, so every byte string has exactly one encoding.
- **PR-14.** A SHA-256 digest is 64 lowercase hexadecimal characters. Member names that hold one end in `sha256`.
- **PR-15.** A point in time is an integer count of milliseconds since 1970-01-01T00:00:00Z, in a member whose name ends in `_ms`. A duration is an integer in a member whose name ends in `_s` (seconds) or `_ms`. No protocol value is a formatted date or a local time.
- **PR-16.** An identifier (`device_id`, `job_id`, `session_id`) is a UUID as 36 lowercase characters with hyphens. The server creates every identifier except the agent's random `journal_id` (PR-137); the agent treats one as an opaque string of that form.
- **PR-17.** A version of the agent is `MAJOR.MINOR.PATCH`: three decimal integers from 0 to 65535 with no leading zero, and nothing else. Versions compare numerically, field by field.
- **PR-18.** A decoder checks the size of the whole message against its limit ([section 16](#16-limits)) before parsing it, refuses nesting deeper than 16 levels, and checks every string and array against the limit stated for its member after parsing. A decoder returns a typed error for every refusal and never panics, whatever bytes it is given.

Why JSON: it carries its own structure, so an old agent can skip what a newer server adds (PR-12); the wire limit is checked before parsing (measure decoded heap separately, including many tiny members and concurrent parses), and the same types serve the operator API and its generated TypeScript. Script output is the only bulk data, it is capped at 256 KiB a run (Q-11), and base64url costs it one third in size.

## 4. Signatures

- **PR-19.** Every signature in OwnRMM is pure Ed25519 (RFC 8032, section 5.1). A public key is 32 bytes and a signature is 64 bytes.
- **PR-20.** Verification is strict. A verifier requires `S` to be below the group order, as RFC 8032 section 5.1.7 does, and beyond the RFC it refuses a public key or an `R` that is a small-order point, and a public key or an `R` whose 32 bytes are not the canonical encoding of the point they decode to (encoding the decoded point again must give the same bytes). The equation checked is the one without the cofactor, `[S]B = R + [k]A`. The RFC allows an implementation either equation, and the two disagree on some signatures; fixing one means every implementation of this spec accepts or refuses a signature alike, and one point has one public key.
- **PR-21.** A signature is never made over bare data. The signed message is `purpose || 0x00 || payload`: the purpose string's ASCII bytes, one zero byte, then the payload bytes. A purpose is 1 to 64 characters from `a-z`, `0-9`, `.` and `-`.
- **PR-22.** The purposes of v1:

  | Purpose | Signed by | Verified by | Payload |
  | --- | --- | --- | --- |
  | `ownrmm.v1.enroll` | the key being enrolled | the server | [PR-31](#5-enrollment) |
  | `ownrmm.v1.handshake` | a device key | the server | [PR-45](#6-the-channel-and-its-handshake) |
  | `ownrmm.v1.release-manifest` | a release key | the agent | [PR-97](#13-updates-and-the-release-manifest) |
  | `ownrmm.v1.script` | an operator's signing key | the agent | reserved for signed-script mode (`P4.6`, D-13) |
  | `ownrmm.v1.operator-keys` | a tenant root key | the agent | reserved for signed-script mode (`P4.6`, Q-10) |

- **PR-23.** A signed blob travels as an **envelope**, a JSON object with exactly these members:

  | Member | Value |
  | --- | --- |
  | `purpose` | the purpose string |
  | `key_id` | a hint naming the key: at most 64 characters. It selects a candidate key and proves nothing |
  | `payload` | the payload bytes, base64url |
  | `signature` | the 64 signature bytes, base64url |

- **PR-24.** A verifier is written for one purpose and proceeds in this order: (1) it compares the envelope's `purpose` with its own purpose, byte for byte, and refuses any other; (2) it decodes `payload` to bytes; (3) it verifies the signature over `purpose || 0x00 || those bytes` (PR-20); (4) only then does it parse the payload bytes. It never parses a payload, serialises it again and verifies the result, and it never acts on a member of an unverified payload, except to find the candidate key where PR-33 says so.
- **PR-132.** An envelope with a member other than the four of PR-23, or without one of them, is refused. PR-12's tolerance for unknown members does not apply to an envelope, whose whole content is security-relevant.
- **PR-25.** A payload is a JSON object under the rules of section 3, and repeats inside itself what binds it to its use (the device, the audience, the nonce). A verifier checks those members after step 4, so a valid signature moved to another connection, device or server is refused.
- **PR-26.** A private key is used for one purpose family only: a device key signs `enroll` and `handshake`, a release key signs `release-manifest`, and no key is ever used for a purpose of another row of PR-22.

## 5. Enrollment

Enrollment turns a short-lived token into a device record that holds the agent's public key (D-11).

- **PR-27.** An enrollment token is the string `ownrmm-enroll-v1.` followed by 32 bytes from a cryptographic random source, base64url (43 characters). The server stores only the SHA-256 of the whole token string and shows the token once, when it is created.
- **PR-28.** A token is bound to one tenant and one site and carries an expiry (default 24 hours, at most 30 days) and a use count (default 1, at most 10,000). Creating one needs step-up (D-14) and is audited.
- **PR-29.** The agent generates its Ed25519 key pair on the machine before it enrolls, stores the private key as D-11 says, and never sends it anywhere.
- **PR-30.** The request is `POST /v1/agent/enroll` with `content-type: application/json` and a body of at most 8 KiB:

  | Member | Value |
  | --- | --- |
  | `token` | the token string |
  | `proof` | an envelope with purpose `ownrmm.v1.enroll` and an empty `key_id` |

- **PR-31.** The proof's payload:

  | Member | Value |
  | --- | --- |
  | `public_key` | the agent's public key, base64url |
  | `token_sha256` | SHA-256 of the token string |
  | `audience` | the agent origin's hostname, lowercase: at most 253 bytes |
  | `hostname` | the machine's name: at most 255 bytes. Display only, never trusted |
  | `os_family` | `windows`, `macos` or `linux` |
  | `arch` | `x86_64` or `aarch64` |
  | `agent_version` | PR-17 |
  | `time_ms` | the agent's clock. Recorded, never used to accept or refuse |

- **PR-32.** The server applies its enrollment rate limit ([section 16](#16-limits)) before it reads the body.
- **PR-33.** The server verifies the proof with the `public_key` found in its payload. This is the one place a member of an unverified payload is read, and it proves only that the sender holds the private half. The server then checks that `token_sha256` is the hash of `token` and that `audience` is its own agent origin.
- **PR-34.** The server finds the token's tenant from the token's hash, through the pre-tenant path of [multi-tenancy.md](multi-tenancy.md#7-paths-that-run-before-or-across-tenants) (MT-38), and then, in one database transaction in that tenant, locks the token's row, so two requests cannot both take a token's last use. An unknown token is refused. The rules that follow are applied in order, inside that transaction.
- **PR-35.** *Repeat.* If a device that this same token enrolled already holds this public key and is not revoked, the server returns that device's `device_id` again and spends no use, whatever the token's expiry, uses or revocation now say. An agent that lost the first answer can therefore ask again, even when it took the token's only use. A captured complete request can replay this lookup. It earns no new use or channel access. Only a fresh handshake proves possession of the device key. A repeat changes nothing and writes no audit entry: a captured request could otherwise grow the log without end.
- **PR-36.** If PR-35 did not apply and any device, in any tenant, holds this public key, revoked or not, the request is refused. That includes the device this same token enrolled, once it is revoked, and a device that another token enrolled in the same tenant.
- **PR-37.** Otherwise the token must be unexpired, unrevoked and have a use left, or the request is refused. The server then creates the device in the token's tenant and site with this public key, spends one use, and writes the audit entry, all in the same transaction. If the audit entry cannot be written, no device is created.
- **PR-38.** Success is `200` with `{"device_id": ..., "server_time_ms": ...}`.
- **PR-39.** Every refusal that depends on the token or the key (PR-33 to PR-37) is the same response: `403` with `{"error": "enrollment_refused"}`, with the same headers. The response does not say which check failed. The server does not claim the paths take equal time: a token is 256 random bits, so no difference in timing helps anyone guess one. Other failures: `400` `bad_request` for a body that is not valid under section 3, `413` for a body over the limit, `429` with `retry-after` (in seconds) for the rate limit, `408` `timeout` for a body that did not all arrive in time ([section 16](#16-limits)), and `503` `unavailable` for one that gave way to a newer request because too many bodies were arriving at once; the agent retries the last two as PR-40 says. Neither is a refusal of PR-33 to PR-37: neither counts towards the limit on refused enrollments ([section 16](#16-limits)), and neither is audited or counted under PR-125.
- **PR-40.** The agent treats `403` as final for that token: it stops, says so in the local log, and waits to be given a new token. It retries `429`, `408`, `5xx` and network failures with the backoff of [section 14](#14-reconnection). It stores the `device_id` atomically before it opens the channel.
- **PR-41.** A device that was revoked enrolls again only with a new token and a new key pair. The agent never offers a key that the server has revoked. The new enrollment is a new device; the revoked record stays for the audit trail.
- **PR-133.** *The token on the machine.* For a fresh enrollment the agent durably saves one new key pair and the pending enrollment before sending. After a lost response or crash without a stored `device_id` it retries the same token with that same key (PR-35). A replacement token starts a new attempt with a new key. Never reuse the pending key with a different token. When a new attempt starts, the agent erases the abandoned pending private key; if the earlier attempt had committed on the server, its device stays there as one that never connected, for an operator to revoke. An agent that holds a `device_id` it has not been told is revoked does not enroll, whatever token it is given. The agent erases the token from its configuration as soon as it has stored a `device_id` or received `403`, and never writes it to a log. An agent that the server no longer knows, because the database was restored to before its enrollment ([threat-model.md](threat-model.md#6-what-remains), item 12), is in that position: its handshake ends in `4401`, it has not been told it is revoked, and a new token alone does not make it enroll. It returns only by a deliberate local reset by an administrator of the machine, which discards the `device_id` and the key and then enrolls as a new device. The owner has not been asked whether a token should be enough there: it is Q-55 in `BUILD.md`, with this as its default.
- **PR-125.** A request that names no real token is not written to the audit log one entry at a time, because anyone on the internet can send one and the log only grows. The server counts such refusals and logs the count. A refusal of a token that exists (expired, used up, revoked, or a key that is taken) is audited in that token's tenant, at most once a minute for each token.

## 6. The channel and its handshake

- **PR-42.** The agent opens the channel with `GET /v1/agent/channel` and a WebSocket upgrade, offering in `Sec-WebSocket-Protocol` every protocol version it speaks, newest first. Version 1 is `ownrmm.agent.v1`. The server answers with the newest version both speak. With none in common it answers `400` with `{"error": "unsupported_protocol", "supported": [...]}` and the agent follows PR-107.
- **PR-43.** The request does not identify the device. Until the handshake is complete the server holds no per-device state for the connection, reads at most one frame of at most 4 KiB from it, and closes it with `4408` if the handshake has not finished 10 seconds after the upgrade.
- **PR-126.** No WebSocket extension is negotiated: the agent offers none and the server accepts none, so no frame is ever compressed. A size limit applies to a whole message after its fragments are joined, and is enforced while the fragments are read, so a peer cannot make the other buffer more than the limit.
- **PR-44.** The server speaks first, with a challenge:

  | Member | Value |
  | --- | --- |
  | `t` | `challenge` |
  | `nonce` | 32 bytes from a cryptographic random source, base64url, made for this connection |
  | `server_time_ms` | the server's clock |

- **PR-45.** The agent answers with one frame, `{"t": "auth", "proof": <envelope>}`. The envelope has purpose `ownrmm.v1.handshake` and `key_id` equal to the `device_id`. Its payload, which is exactly what the device key signs (PR-21):

  | Member | Value |
  | --- | --- |
  | `device_id` | the device |
  | `nonce` | the challenge's nonce, unchanged |
  | `audience` | the agent origin's hostname, lowercase, as the agent is configured |
  | `protocol` | the version number the upgrade settled on: `1` |
  | `agent_version` | PR-17 |
  | `time_ms` | the agent's clock. Recorded for diagnosing skew, never used to accept or refuse |

- **PR-46.** The agent builds this payload itself and places the server's nonce only in the `nonce` member, after checking that it decodes to exactly 32 bytes. Nothing the server sends is ever signed as-is, so the channel cannot be used to obtain a signature for another purpose or payload.
- **PR-47.** The server finds the device's key by `key_id` through the pre-tenant path, verifies the envelope (PR-24), and then requires: `device_id` equals `key_id`; `nonce` equals the nonce it sent on this connection; `audience` equals its agent origin; `protocol` equals the version it selected.
- **PR-48.** An unknown device, a bad signature and a failed check of PR-47 all end the same way: close code `4401`, with no detail. For an unknown device the server still verifies the envelope against a fixed dummy key. The server does not claim the cases take equal time: a `device_id` is random (PR-16) and useless without its key, so learning that one exists gives an attacker nothing to act on.
- **PR-49.** A device whose signature verifies but which is revoked is closed with `4403` ([section 15](#15-revocation)). Only the holder of the key learns that it was revoked.
- **PR-127.** Until `welcome`, the only frame an agent may send is one `auth`, and the only frame the server sends is one `challenge`. The server closes with `4400` on anything else: a second frame, a frame that is not `auth`, or a frame that arrives before its challenge was sent. The agent closes the connection and follows PR-104 if the challenge has not arrived 10 seconds after the upgrade, if `welcome` has not arrived 10 seconds after it sent `auth`, or if any other frame arrives first. A known device whose handshake fails is audited in its tenant at most once an hour; a handshake for an unknown device is counted, not audited (PR-125).
- **PR-50.** On success the server sends `welcome` and the connection is *authenticated*:
- **PR-134.** The server registers the new connection as the device's, then reads the device's revoked flag once more, and only then sends `welcome`. A revocation that commits while a handshake is in progress therefore either closes the registered connection (PR-110) or is seen by this second read; it cannot leave the device connected.

  | Member | Value |
  | --- | --- |
  | `t` | `welcome` |
  | `session_id` | an identifier for this connection, for logs on both sides |
  | `server_time_ms` | the server's clock |
  | `heartbeat_interval_s` | 30 to 300; default 60 |
  | `limits` | an object: the limits of [section 16](#16-limits) that this server applies, under the names of PR-140 |
  | `features` | the optional features this server speaks ([PR-122](#18-versions-and-compatibility)) |

- **PR-51.** One device holds one authenticated connection. When a device authenticates while it already has one, the server sends a WebSocket ping on the older connection, waits up to 5 seconds, closes the older with `4409` and keeps the newer. If the older connection answered the ping, two live holders of one key exist: the server records a `duplicate_identity` audit event and raises an alert at once. It does the same when one device is replaced three times within 10 minutes, whatever the pings said. The operator decides whether to revoke. A machine image must never be captured from a machine that is enrolled: every copy would hold the same key, and each copy would keep its own journal (PR-73).
- **PR-52.** The handshake does not bind the signature to the TLS session, because TLS ends at the reverse proxy and the server never sees the session's keying material. What stands in its place: the nonce is fresh and tied to one connection, the audience names the server, and only a party that can end TLS for the agent origin can relay a challenge at all. [threat-model.md](threat-model.md#5-what-each-compromise-is-worth) counts that party as the public agent endpoint.
- **PR-53.** The agent takes the server's time from `welcome`, refreshes it from every `heartbeat.ack` (never backward within one connection, PR-146), and measures the time since with a clock that the user cannot set and that keeps counting while the machine sleeps. Where the platform has no such clock, the agent discards its estimate when the machine resumes. Every decision that compares against a server time (PR-74, PR-78, PR-81) uses this estimate and never the machine's wall clock. An agent with no estimate makes no such decision: it waits for its next `welcome`.

## 7. Frames

- **PR-54.** After `welcome`, every frame in either direction is an object with these members, plus those of its type:

  | Member | Value |
  | --- | --- |
  | `t` | the type, from the table in PR-56: at most 32 characters |
  | `seq` | this sender's count of frames on this connection, starting at 1 and rising by exactly 1 |
  | `re` | in a reply only: the `seq` of the frame it answers |

- **PR-55.** A frame with no `seq`, a `seq` that is not an integer, or a `seq` that is not the previous one plus 1 closes the connection with `4400`. Every frame that is a JSON object with a valid `seq` uses up its number, whether or not the rest of it is valid. TLS already orders and protects frames; `seq` exists so a reply can name what it answers and a skipped frame is noticed. Bytes that section 3 refuses as a whole (not one JSON object, a member named twice, a number that is not an integer in range, nesting deeper than 16 levels) are not a frame at all and close the connection with `4400`; PR-12 and PR-57 are about a frame that section 3 accepts.
- **PR-56.** The types of v1. A sender uses only these and the types of a feature both sides announced.

  | Type | Direction | Purpose |
  | --- | --- | --- |
  | `hello` | agent → server | what the machine is and can do ([section 9](#9-capabilities)) |
  | `heartbeat` | agent → server | liveness and a few live figures ([section 8](#8-liveness)) |
  | `heartbeat.ack` | server → agent | reply to a heartbeat |
  | `job.offer` | server → agent | a job to run, or a reminder of one ([section 10](#10-jobs)) |
  | `job.ack` | agent → server | reply to an offer |
  | `job.status` | agent → server | a job started |
  | `job.output` | agent → server | a piece of output ([section 11](#11-output)) |
  | `job.output_ack` | server → agent | how much output is stored |
  | `job.result` | agent → server | how a job ended |
  | `job.result_ack` | server → agent | the result is stored |
  | `job.cancel` | server → agent | stop a job |
  | `policy.set` | server → agent | the device's compiled policy ([section 12](#12-policy-delivery)) |
  | `policy.ack` | agent → server | reply to `policy.set` |
  | `update.offer` | server → agent | a signed release manifest ([section 13](#13-updates-and-the-release-manifest)) |
  | `update.status` | agent → server | what the agent did with an offer |
  | `bye` | server → agent | the server is about to close, and why |
  | `error` | either | a frame was refused ([section 17](#17-errors-and-close-codes)) |

- **PR-57.** A frame of a type the receiver does not know is answered with `error` and code `unknown_type`, and the connection stays open. The same holds for a frame that is invalid under PR-12, with code `invalid`.
- **PR-58.** The first frame an agent sends after `welcome` is `hello`. The server sends no job, policy or update before it has read it, answers any other frame that arrives first with `error` and `not_allowed`, and closes with `4408` if `hello` has not arrived 10 seconds after `welcome`.

## 8. Liveness

- **PR-59.** The agent sends a `heartbeat` every `heartbeat_interval_s`, each one moved by a random amount within ±10% of the interval, and the first at a random point within one interval of `welcome`. Agents that connected together therefore do not beat together. A heartbeat that arrives less than half an interval after the one before is invalid (PR-57). A candidate in probation after an update is the one exception to the random first point: it sends its first heartbeat as soon as it has sent `hello` (PR-151).
- **PR-60.** A heartbeat is at most 4 KiB:

  | Member | Value |
  | --- | --- |
  | `time_ms` | the agent's clock |
  | `uptime_s` | seconds since the machine booted |
  | `cpu_permille` | processor use since the last heartbeat, 0 to 1000 |
  | `mem_total_kib`, `mem_used_kib` | physical memory |
  | `disks` | at most 16 of `{"mount": ..., "total_kib": ..., "free_kib": ...}`; `mount` at most 128 bytes |
  | `policy_sha256` | the hash of the policy the agent holds, or `null` |
  | `pending_reboot` | `true` or `false` |
  | `jobs_running` | how many jobs are running now |

- **PR-61.** The server answers each heartbeat with `heartbeat.ack`, carrying `re` and `server_time_ms`.
- **PR-62.** An agent that has received no frame for two heartbeat intervals treats the connection as dead, closes it and reconnects ([section 14](#14-reconnection)).
- **PR-63.** A server that has received no frame from an authenticated connection for two and a half intervals closes it with `4408`. Presence is kept in memory and written to the database in batches, never once per heartbeat (`P1.3`).
- **PR-64.** Either side may send a WebSocket ping, and the other must answer with a pong. Pings and pongs do not count as frames for PR-62 or PR-63.

## 9. Capabilities

One agent runs everywhere and reports what the machine in front of it can do (D-9). What a machine cannot do is a fact about it, never an error.

- **PR-65.** `hello`, at most 16 KiB:

  | Member | Value |
  | --- | --- |
  | `hostname` | at most 255 bytes |
  | `os` | `{"family", "name", "version", "build", "edition", "arch"}`: `family` is `windows`, `macos` or `linux`; `arch` is `x86_64` or `aarch64`; the others are text of at most 128 bytes |
  | `agent` | `{"version", "target"}`: PR-17, and the target triple the agent was built for (at most 64 bytes) |
  | `timezone` | `{"iana", "utc_offset_s"}`: the zone's IANA name (at most 64 bytes) or `null`, and the offset in force now, from −86,400 to 86,400 |
  | `boot_time_ms` | when the machine booted, by its own clock, worked out once when the agent starts |
  | `policy_sha256` | the hash of the policy the agent holds, or `null` |
  | `policy_schemas` | an object of at most 16 members: for each policy family the agent enforces, the highest major schema version it reads (MT-61). A family's name is at most 48 characters from `a-z`, `0-9`, `_` and `-`; a version is from 1 to 65535 |
  | `journal_id` | the identifier of the agent's journal (PR-137) |
  | `capabilities` | an object of at most 64 members; see PR-67 |
  | `features` | the optional features this agent speaks ([PR-122](#18-versions-and-compatibility)): at most 16 |

- **PR-66.** Everything in `hello`, and in every other frame from an agent, is written by whoever controls that machine. The server stores and shows it as text and decides nothing about tenancy, identity or permission from it.
- **PR-67.** A capability's name is at most 48 characters from `a-z`, `0-9` and `_`. Its value is `{"available": true|false, "value": ..., "detail": ...}`: `value` is optional text of at most 64 bytes (a version, a mode), and `detail` is optional text of at most 256 bytes saying why something is unavailable. The capabilities of v1, each reported by every agent on every system:

  | Name | Meaning when available |
  | --- | --- |
  | `conpty` | Windows pseudoconsoles exist, so an interactive shell can be opened (`P4.3`) |
  | `ps_version` | Windows PowerShell is present; `value` is its version |
  | `defender_modern` | Defender's management interface is present and answering (`P2.2`) |
  | `security_center2` | Windows Security Center lists the registered antivirus products (`P2.3`) |
  | `wua_com` | the Windows Update Agent's COM interface can be driven (`P3.1`) |
  | `bitlocker` | BitLocker state can be read |
  | `tpm` | a TPM is present; `value` is its specification version |

  An agent on macOS or Linux reports each Windows capability as unavailable with a `detail`, and adds its own when Phase 8 defines them.
- **PR-68.** The server ignores a capability name it does not know. It treats a capability an agent did not report as unavailable.
- **PR-69.** The agent sends `hello` again when anything in it changes (an operating-system upgrade, a renamed machine), at most once a minute.

## 10. Jobs

A job is one thing the server asks one device to do. In v1 the only kind is `script`. The rule that shapes everything here: **a job runs at most once** (`P1.4`).

- **PR-70.** `job.offer`, at most 1 MiB:

  | Member | Value |
  | --- | --- |
  | `job_id` | the job |
  | `kind` | `script` |
  | `created_ms`, `expires_ms` | server times. A job lives at most 30 days from creation (PR-146) |
  | `timeout_s` | 1 to 86,400 |
  | `output_cap_bytes` | 0 to 262,144; default 262,144 (Q-11) |
  | `script` | see PR-71 |
  | `reminder` | `true` in a reminder (PR-136), which carries no `script` |
  | `received` | in a reminder only: how many output bytes the server has stored for this job |

- **PR-71.** The `script` object:

  | Member | Value |
  | --- | --- |
  | `interpreter` | `powershell` (Windows PowerShell 5.1), `cmd`, `bash`, `sh`, `zsh`, `python3` or `osascript` |
  | `body` | the script's text: at most 262,144 bytes of UTF-8, with no NUL character. The server stores no script whose offer, once encoded, could pass the frame limit |
  | `body_sha256` | SHA-256 of the UTF-8 bytes of `body` |
  | `args` | at most 64 strings of at most 4,096 bytes each, at most 16,384 bytes together |
  | `env` | at most 64 members; a name is at most 128 characters from `A-Z`, `a-z`, `0-9` and `_`, not starting with a digit; a value is at most 4,096 bytes |
  | `stdin` | optional bytes for the script's standard input, base64url: at most 65,536 bytes |
  | `secret_env` | optional: the names of the members of `env` whose values are secret (PR-144): at most 64, each a name in `env`, none repeated |

- **PR-72.** Parameters are data, never code. The agent hands `args` to the interpreter as separate arguments where the operating system passes arguments as a list, sets `env` in the child's environment, and writes `body` to a file in a directory only the service account can write. It never builds a command line by joining strings, and no member of a frame is ever interpolated into script text (AGENTS.md, section 8). A NUL character in any member of `args` or `env` makes the offer `invalid`.
- **PR-135.** *Windows.* Windows gives a child process one command-line string, not a list, and no quoting is safe for every interpreter: `cmd` gives meaning to `&`, `|`, `%` and `^` after any quoting. On Windows, therefore, an offer for `powershell` or `cmd` with a non-empty `args` is `invalid`, and those scripts receive their parameters through `env` alone. The command line the agent builds holds only the interpreter's fixed options and the path of the script file, which the agent chooses and which contains no character taken from a frame. Two `env` names that differ only in case are `invalid` on Windows. For `powershell` the file is written as UTF-8 with a byte-order mark, which Windows PowerShell 5.1 needs in order to read it as UTF-8; `P1.6` settles the encoding for `cmd` and records it here.
- **PR-138.** *Which program runs.* Each `interpreter` names a fixed list of absolute paths for each operating system, written in this rule; the agent never searches `PATH` for one. On Windows: `powershell` is `WindowsPowerShell\v1.0\powershell.exe` and `cmd` is `cmd.exe`, each under the system directory that Windows itself reports, not one read from the environment. The lists for macOS and Linux are added here when Phase 8 opens. The agent uses the first path that exists and that no account but the system's own can write, the file and every directory above it; otherwise the job is `unsupported`. The child starts in a directory made for that job, with a fixed base environment that the agent builds, to which `env` is added. The script file is readable by the service account alone and is removed when the job reaches a final state, and at agent start for any job left behind.
- **PR-144.** *Secret parameters.* A script may declare any of its parameters as secret (Q-29). This rule is what "secret" means on the wire, on the server and on the agent. `secret_env` is part of v1 itself, not a feature of PR-122: every agent reads it.
  1. *Where it travels.* A secret parameter travels only as a member of `env`, and the offer names it in `secret_env`. It never travels in `args`, in `stdin` or in `body`. A process's arguments are the part of it that other accounts on a machine can most widely read: Linux documents `/proc/<pid>/cmdline` with no access check, and guards `/proc/<pid>/environ` with a ptrace access check (Linux man-pages 6.19, proc_pid_cmdline(5) and proc_pid_environ(5), read 2026-12-10). On Windows `args` is already empty for `powershell` and `cmd` (PR-135).
  2. *Its form.* `secret_env` holds at most 64 names in ascending order of their bytes, each the name of a member of `env`, compared byte for byte. A name that `env` does not hold, a name twice, or names out of order make the offer `invalid` (PR-74). An empty `secret_env` means the same as an absent one, and the server omits it when it is empty. A reminder (PR-136) carries no `script` and so no `secret_env`.
  3. *The server.* The server keeps a secret parameter's value encrypted, as a secret that must be read back (TM-50), and sends it only in the job's full offer: never in a log, an `error` message, an operator API response or any other frame. It erases the value in the transaction that records the first of these: the job is acknowledged (PR-75); a `job.status`, `job.output` or `job.result` is accepted for it (an agent whose `job.ack` was lost can send these first, PR-83); or the job reaches a final state of PR-139. `busy` and `journal_full` erase nothing, because the full offer is sent again. Expiry is a recorded event, not something worked out when the job is next read: the server records `expired` and erases within 5 minutes of `expires_ms`, whether or not the device is connected. An acknowledged job is never offered in full again (PR-136), so nothing still needs the value.
  4. *The agent.* The agent never writes the value of any member of `args`, `env` or `stdin`, declared secret or not, to its log, to its journal, or to any frame it sends. An accepted job can wait for a running one (PR-76) or for a restart (PR-78), so the agent writes the offer's `args`, `env` and `stdin` to one file in the job's directory (PR-138), and that write is durable before the journal write of PR-74, rule 4. It deletes that file as soon as the process is created, or when the job reaches a final state without starting, and at agent start for any job that is not `accepted` in the journal. An `accepted` job whose file is missing or cannot be read never starts: its outcome is `failed_to_start`. A secret value therefore exists on the agent only in that file and in the child's environment. The job's directory itself lives until `job.result_ack`, because the output spool is in it (PR-85).
  5. *The audit log.* Every audit entry about the job records each member of `secret_env` by its name, with no value, and with no hash or signature computed over bytes that include the value (TM-50). Every other parameter is recorded as D-15 says.
  6. *Schedules.* In v1 only a job that an operator starts directly may carry a secret parameter. A schedule or a triggered remediation would have to keep the value between runs, which item 3 forbids; the server refuses one whose script declares a secret parameter until `P2.7` specifies how (Q-39).
  7. *What the rule cannot cover.* A script that prints a secret puts it in its own output, which is stored up to the cap and hashed (PR-129), and an interpreter that echoes its commands, or logging that the endpoint itself is set to do, can record an expanded value without the script asking; `P1.6` chooses each interpreter's fixed options with that in mind and records what it found here. The console says so where a script is written (threat model, section 6, item 7). A backup taken while a job waits holds the encrypted value for as long as the backup is kept; the key that decrypts it is not in the database, and a restored server must quarantine and reconcile those jobs and erase delivered or uncertain values before dispatch resumes (PR-148, TM-53).
- **PR-73.** The agent keeps a **journal** of jobs it has accepted: for each, the `job_id`, its state (`accepted`, `running`, or a final state of PR-77), its `expires_ms`, and its result once there is one. The journal is written atomically (AGENTS.md, section 8) and holds at most 4,096 entries.
- **PR-137.** A journal has a `journal_id`, a random identifier made when the journal is created, and the agent reports it in `hello`. A journal that cannot be read is never treated as empty: the agent makes a new journal with a new `journal_id`. When the `journal_id` a device reports differs from the last one the server saw for it, the agent no longer knows what it ran, so the server makes every job of that device that was offered and has no result `lost` (PR-139) and offers none of them again. An older copy may still have the same identifier. PR-147 covers this case.
- **PR-74.** On `job.offer` the agent answers with one `job.ack`, by the first rule that applies:
  1. *Known.* The `job_id` is in the journal: `{"job_id", "accepted": true, "duplicate": true, "state": ...}`. The agent does not start it again, whatever its state.
  2. *Reminder.* The offer is a reminder (PR-136) and the `job_id` is not in the journal: `{"job_id", "accepted": false, "reason": "unknown"}`. The agent never starts a job from a reminder.
  3. *Refused.* `{"job_id", "accepted": false, "reason": ...}` with `reason` one of: `expired` (the PR-53 estimate is at or past `expires_ms`), `unsupported` (the kind or interpreter is not available on this machine), `invalid` (a limit of PR-70, PR-71 or PR-135 is broken, an `env` name is one that PR-150 reserves, `secret_env` breaks PR-144, `body_sha256` is not the hash of `body`, `expires_ms` is not after `created_ms`, or `expires_ms` is more than 30 days after the server's time), `busy` (PR-76), or `journal_full`. A refused job is not written to the journal.
  4. *Accepted.* The agent writes the job to the journal as `accepted`, and only after that write is durable sends `{"job_id", "accepted": true}`. PR-147 must also allow the start.
- **PR-75.** A job is *acknowledged* when the server has recorded a `job.ack` for it with `accepted: true`, or accepted its first status, output or result (PR-144) or its request for a start grant (PR-147); a refusal with `busy` or `journal_full` does not acknowledge it. The server sends a full offer only for an eligible unacknowledged job (PR-145 to PR-148), and sends it again after every reconnect until the job is acknowledged or a result for it is stored. Because of rule 1 of PR-74, an offer that is repeated because the first `job.ack` was lost cannot start the job twice.
- **PR-136.** *Reminders.* For a job that the agent has acknowledged and that has no final state (PR-77, PR-139), and for a job that PR-148 still has to resolve (one cancelled after it was sent, or one ended by a restore), the server sends after each `hello` a **reminder**: a `job.offer` with `job_id`, `expires_ms`, `reminder: true` and `received`, and no `script`. The agent answers from its journal (PR-74, rule 1) and continues the job's output and result; if its journal entry is already final it sends the `job.result` again (PR-148). If the job is not in its journal it answers `unknown` (rule 2) and the server makes the job `lost`, or leaves it as it is if it already has a final state. A full script is thus sent only for a job nobody has acknowledged, and a reminder never authorizes a start.
- **PR-76.** The agent holds at most 4 jobs that are accepted and not final, runs at most 2 of them at once and queues the rest; it answers `busy` to an offer beyond that, whatever the server believes. The server offers no more than 4 to one device, and after a `busy` it offers the job again when a result arrives from that device or after 5 minutes.
- **PR-77.** A job's states on the agent: `accepted` → `running` → one final state:

  | Final state | Meaning |
  | --- | --- |
  | `finished` | the process exited; `exit_code` says how |
  | `timed_out` | it ran past `timeout_s`; the agent ended its whole process tree |
  | `cancelled` | the server sent `job.cancel` |
  | `failed_to_start` | the interpreter could not be started |
  | `interrupted` | the agent or the machine stopped while it ran, and nobody knows how far it got |
  | `expired` | it was accepted, and `expires_ms` passed before it could start (PR-78) |

- **PR-78.** When the agent starts and finds a journal entry in state `running` with no result, the job's outcome is `interrupted`. The agent never runs it again. An entry in state `accepted` is insufficient evidence after a restore. Starting requires the single live attempt of PR-147 and a valid PR-53 estimate. A new `welcome` establishes time, never a grant. If `expires_ms` has been reached by then, the job's outcome is `expired` and it never starts. An agent that restarts with no connection therefore starts no job until it has one.
- **PR-141.** The agent writes `running` to the journal, and waits for that write to be durable, before it creates the process. A crash at any point after that write is therefore `interrupted` (PR-78) and never a second run; a crash before it leaves the job `accepted` with no process ever created. A job's process tree never outlives the agent process: when the agent stops, for any reason, the operating system ends the tree (a Job Object that kills on close, on Windows), so an `interrupted` job is not still running behind the agent's back.
- **PR-79.** The agent sends `job.status` `{"job_id", "state": "running", "started_ms"}` when the process starts, and when the job ends `job.result`:

  | Member | Value |
  | --- | --- |
  | `job_id` | the job |
  | `state` | a final state of PR-77 |
  | `exit_code` | an integer from −2,147,483,648 to 4,294,967,295, or `null` when there is none |
  | `started_ms`, `finished_ms` | by the agent's clock; `started_ms` is `null` if it never started |
  | `output_bytes` | how many bytes of output the job produced in all |
  | `output_kept_bytes` | how many of them the agent kept, up to the cap |
  | `output_sha256` | SHA-256 of the kept bytes, in the order of [section 11](#11-output) |

- **PR-80.** The server stores the result, writes the audit entry in the same transaction, and answers `job.result_ack` `{"job_id"}`. The agent keeps the result in its offline cache until it has that answer, and sends it again after every reconnect until then. A `job.result` for a job that is not this device's, whether the job exists or not, and one for a job that already holds a result from the agent, gets the same `job.result_ack` and changes nothing; the first of these also counts against the `error` limit of section 16. An agent can thus always clear its cache, and learns nothing about any job but its own.
- **PR-81.** The agent removes a journal entry only when both are true: its result has been acknowledged, and the server's time is past its `expires_ms`. Until then a repeated offer finds it (PR-74, rule 1), even one from a server that was restored from an older backup. A journal that is full refuses new jobs with `journal_full`; it never forgets an entry to make room. The server therefore gives a job no longer a life than it needs (a scheduled job's expiry is its next run at most, `P2.7`), and raises an alert on `journal_full`.
- **PR-82.** `job.cancel` `{"job_id"}`: the agent ends the job's whole process tree if it is running, or marks it so it never starts, and reports `cancelled`. Cancelling a job that is final or unknown changes nothing. A cancel that could not be delivered is sent again after the device's next `hello`, before any reminder, for every cancelled job that has no result and that PR-148 has not yet resolved.
- **PR-83.** After a reconnect the agent is the authority on what ran. For a job the server holds as offered, `lost`, `expired` or cancelled after offer (PR-148), and never for a job that already holds a result from the agent, the server takes the state in a `job.ack` marked `duplicate`, and a `job.result`, over its own record, and writes an audit entry that says the agent's account replaced the server's. It never applies them to any other job.
- **PR-84.** A job that no agent has acknowledged by `expires_ms` becomes `expired` on the server and is not offered again. A job that was acknowledged stays open until its result arrives, or until PR-139 ends it.
- **PR-139.** *The server's side of a job.* Beyond the agent's states, the server gives a job one of these final states of its own:

  | State | When |
  | --- | --- |
  | `expired` | nobody acknowledged it by `expires_ms`, or the agent answered `expired` |
  | `refused` | the agent answered `unsupported` or `invalid`; the reason is kept |
  | `lost` | it was offered and has no result, and: the device's `journal_id` changed (PR-137); or the agent answered a reminder with `unknown`; or 30 days have passed since `expires_ms`. Also every job with neither a result nor a final state in a database the instance was restored from, offered or not (PR-148) |
  | `revoked` | the device was revoked while the job had no result: the revoking transaction ends every such job of the device (PR-110) |
  | `cancelled` | an operator cancelled it before acknowledgment. Stop full offers immediately. Only a never-offered job is certainly absent on the device. Apply PR-148 to any sent offer |

  `busy` and `journal_full` end nothing: the job stays queued (PR-76). No job is left without a final state for ever, and a job in one of these states no longer counts against the device's four.
- **PR-128.** The server accepts a `job.ack`, `job.status` or `job.output` only for a job it offered to this device, and answers any other with `error` and code `not_allowed`, the same whether that job exists or not. `job.result` is answered as PR-80 says. A device can therefore not report on, add output to, or learn of another device's job, in its own tenant or any other.

## 11. Output

A script's output travels on two separate legs, and nothing on the second can slow the first (`P1.4`).

- **PR-85.** The agent reads the child's standard output and standard error continuously, for as long as the child lives, into a spool of at most `output_cap_bytes`. Past the cap it goes on reading and discards, counting what it drops. A child therefore never blocks on a full pipe, whatever the network, the server or any browser is doing (`P1.6`). The spool is a file in the job's directory and is kept until `job.result_ack`, so output survives a restart of the agent or the machine.
- **PR-86.** Output is one sequence of bytes per job: pieces of standard output and standard error in the order the agent read them. The **offset** of a piece is the number of kept bytes before it. `job.output`:

  | Member | Value |
  | --- | --- |
  | `job_id` | the job |
  | `stream` | `stdout` or `stderr` |
  | `offset` | the offset of the first byte of `data` |
  | `data` | 1 to 16,384 bytes, base64url |

- **PR-87.** The server stores a piece when its `offset` is exactly the number of bytes already stored for the job, then answers `job.output_ack` `{"job_id", "received"}` with the new total. It answers a piece at a lower offset with the current total and stores nothing. A piece at a higher offset, or one that would pass the cap, makes the frame invalid (PR-57).
- **PR-88.** The agent holds at most 65,536 bytes that it has sent and the server has not acknowledged, per job. When that window is full it stops sending for that job and keeps spooling (PR-85). This is the only flow control on the first leg, and it bounds what the server must buffer.
- **PR-89.** After a reconnect, the server's reminder (PR-75) carries `received`. The agent continues from that offset, from its spool, and then sends the result if the job has ended.
- **PR-90.** The second leg, from the server to an operator's browser, reads stored output by offset. A viewer has a bounded queue; when it is full the server drops that viewer's live pieces and the viewer reads again from the store. No viewer, however slow or absent, delays a `job.output_ack` or a `job.result_ack`.
- **PR-91.** Output is bytes produced by whoever controls the endpoint. The server stores it and the console renders it as text, never as markup; neither interprets it.
- **PR-129.** For one job the agent sends `job.status` if the process started, then its output in order, then `job.result` last, and only when the server's `received` equals `output_kept_bytes`. The server answers `job.output` for a job that already has a result with `not_allowed`. When a result arrives, the server compares `output_kept_bytes` with the count it stored and `output_sha256` with a hash it computes itself over the bytes it stored. The hash in the audit entry (D-15) is always the server's own, never the agent's. If either differs, the server still stores the result, because the agent is the authority on what ran (PR-83), and records the difference in the job and its audit entry, so output that does not match is never shown as if it did.

## 12. Policy delivery

The server compiles one effective policy for each device ([multi-tenancy.md](multi-tenancy.md#9-the-policy-cascade)) and sends it whole. The agent enforces the policy it holds, connected or not (D-17).

- **PR-92.** `policy.set`, at most 1 MiB: `{"version": <integer>, "sha256": ..., "document": ...}`, where `document` is the compiled policy's exact bytes, base64url, at most 262,144 bytes decoded, and `sha256` is the SHA-256 of those bytes.
- **PR-93.** The agent decodes `document`, checks its hash against `sha256`, and parses it. If the hash does not match, or the document is not valid, or it names another device, or a family in it has a major schema version the agent does not read, the agent answers `policy.ack` `{"sha256", "accepted": false, "reason": "hash_mismatch" | "invalid" | "unsupported_schema"}` and **keeps the policy it already holds**. A setting or a value it does not know, in a major version it does read, is not a reason to refuse: the agent accepts the document, enforces what it knows and reports the rest as not applicable (MT-61). An agent that holds no policy enforces none: it changes nothing on the machine until it has one.
- **PR-94.** Otherwise the agent writes the document to its cache atomically, so that a power cut leaves either the old policy or the new one, and then answers `policy.ack` `{"sha256", "accepted": true}`. Enforcement follows on the agent's own schedule.
- **PR-95.** The server sends `policy.set` after `hello` whenever the `policy_sha256` an agent reports, in `hello` or a heartbeat, is not the hash of the policy the server has compiled for it. It compiles each family in a major schema version the agent listed in `policy_schemas`; a family the agent does not list, or lists only below what the server can still write, is left out, and the console shows the device as needing an agent update. It does not send a document the agent refused again until the document or the agent's `hello` has changed, and it sends one device at most one `policy.set` a minute.
- **PR-96.** The document carries every setting's value whatever the machine can do. Whether a setting applies is the agent's judgement, made at each enforcement cycle from the machine in front of it (MT-59): a setting it cannot apply is reported as not applicable with the reason, and never as an error.

## 13. Updates and the release manifest

The server can tell an agent that an update exists. Only the release key can make the agent install one (D-12).

- **PR-97.** A **release manifest** is an envelope with purpose `ownrmm.v1.release-manifest`. Its `key_id` is the first 16 hexadecimal characters of the SHA-256 of the signing public key. Its payload, at most 4 KiB:

  | Member | Value |
  | --- | --- |
  | `format` | `1` |
  | `version` | the release's version (PR-17) |
  | `target_triple` | the target it was built for, such as `x86_64-pc-windows-msvc` |
  | `sha256` | SHA-256 of the release file |
  | `size_bytes` | the release file's size: at most 67,108,864 |
  | `min_version` | the oldest installed version that may update straight to this one |
  | `created_ms` | when it was signed. Shown, never used to accept or refuse |

- **PR-98.** A release build of the agent has between one and three release public keys compiled in, and trusts no other key for this purpose. Nothing that arrives over the network, and no file the server can write, adds, removes or replaces one. A development key exists for tests and lab builds; it is compiled in only by a build feature that no release build enables, and CI checks that a release build refuses a manifest signed with it. The set changes only when a verified release is installed; how a key is retired or replaced, and why a retired key stays retired after a rollback, is PR-151.
- **PR-99.** The owner signs manifests with `ownrmm-cli` on a machine that is offline (Q-9). The signing command needs no database and no network.
- **PR-100.** `update.offer`: `{"manifest": <envelope>}`. The agent verifies the envelope (PR-24) against its compiled-in keys and then requires, in order: `format` is `1`; `target_triple` is the triple this agent was built for; `version` is higher than the installed version (an equal or lower one is refused: no downgrade and no reinstall); the installed version is at least `min_version`; `size_bytes` is within the limit.
- **PR-101.** The agent downloads the file from `GET /v1/agent/releases/<sha256>` on the agent origin, under the transport rules of section 2, reading at most `size_bytes` bytes. It installs nothing unless the file's size and SHA-256 match the manifest exactly.
- **PR-102.** The agent reports with `update.status` `{"version", "state", "reason"}`, where `state` is `refused`, `downloading`, `verified`, `installed`, `failed` or `rolled_back`, and `reason` (at most 64 characters) names the check of PR-100 or PR-101 that failed, or why an install did. How the agent swaps its program and goes back by itself when the new one does not check in healthy is `P4.5` (R-5).
- **PR-103.** A manifest is public and is not a secret. Its authority is its signature alone: the same manifest is valid from any server, a mirror or a file, and a manifest with any byte changed is refused.
- **PR-130.** The agent handles one update at a time, and answers an offer that arrives during another with `refused` and the reason `busy`. It installs only while no job is running. It refuses, with the reason `previously_failed`, a version it installed and rolled back from, until a higher verified release is installed (PR-151), so a bad release cannot be installed and rolled back in a loop. A download that is interrupted is discarded and started again from the first byte at the next offer. The download needs no authentication: the file is public, and nothing is trusted about it until its size and hash match a manifest the agent has verified. The server answers that path only for the hash of a release it holds.
- **PR-142.** What the signature does and does not give. The server chooses *which* genuine release to offer and when, so it can hold agents on an old version or move them to any newer one the owner ever signed, including one later found to be bad; a manifest does not expire. It cannot offer anything the owner did not sign, and it cannot move an agent backwards. A release key that is taken can sign the highest possible version, after which an agent that accepts it refuses every genuine release; that is part of why [threat-model.md](threat-model.md#6-what-remains) calls the release key the one compromise OwnRMM does not survive.

## 14. Reconnection

- **PR-104.** After a connection ends, the agent waits before the next attempt. The first wait is uniformly random between 1 and 30 seconds. Each later wait has a ceiling that starts at 60 seconds and doubles up to 15 minutes, and is uniformly random between half the ceiling and the ceiling. A thousand agents dropped in the same instant therefore return spread over half a minute, not in the same second (`P1.5`).
- **PR-105.** The ceiling returns to its start only after a connection has stayed authenticated for 60 seconds. A connection that authenticates and drops at once does not reset it.
- **PR-106.** Before it closes a connection on purpose, the server sends `bye` `{"reason", "retry_after_s"}` where it can, with `retry_after_s` from 0 to 3600. The reasons: `restart` (then close code `1012`), `shutdown` (`1001`), `replaced` (`4409`) and `rate_limited` (`4429`). The agent then waits `retry_after_s` plus the first wait of PR-104. An HTTP `429` states the wait in a `retry-after` header as a number of seconds, and the agent reads no other form of it.
- **PR-107.** How the agent treats each ending:

  | Ending | Next attempt |
  | --- | --- |
  | Network error, TLS failure, a timeout of PR-127 or PR-131, `1001`, `1006`, `1012`, `4400`, `4408`, `4409`, `4413` | PR-104 |
  | `4429`, or HTTP `429` | after the wait stated by `bye` or `retry-after` (at most one hour; none stated counts as 60 seconds), then PR-104 |
  | `4401` (not authenticated) | PR-104, starting at the 15-minute ceiling |
  | `4403` (revoked) | once an hour, give or take 10 minutes; see [section 15](#15-revocation) |
  | `unsupported_protocol` (PR-42) | once every 6 hours, give or take 1 |
  | Any other close code, and any other HTTP status in answer to the upgrade (a proxy answers `502` or `503` during every deploy) | PR-104 |

- **PR-108.** While it is disconnected the agent goes on enforcing the policy it holds, finishes the jobs that are running and keeps output and results for the reconnect. It starts no waiting job while disconnected. PR-78 and PR-147 apply after authentication. It accepts nothing new. An agent that cannot verify the server, or does not understand what it is told, does the same and weakens no protection (AGENTS.md, section 8).
- **PR-109.** A TLS failure is written to the local log with its cause where the agent can tell it: a clock outside the certificate's validity, an unknown issuer (possible interception), a name mismatch, or a pin mismatch (R-7).

## 15. Revocation

- **PR-110.** An operator revokes a device. In one transaction the server marks the device revoked, ends its unfinished jobs as `revoked` (PR-139) and writes the audit entry; then it closes the device's connection with `4403`, in the same step and not on a timer.
- **PR-111.** A revoked device's key is never accepted again: the handshake ends in `4403` (PR-49) for as long as the record exists, and the same key cannot be enrolled again (PR-36).
- **PR-112.** On `4403` the agent ends every running job's process tree, records each of those jobs and every job it had accepted and not started as `cancelled`, so none ever starts, and accepts nothing. It keeps enforcing the last policy it verified, so the machine's protection does not fall away with its enrollment. It tries the channel again as PR-107 says; if a later handshake ends in `welcome` it was not revoked after all (a server mistake, or a database restored to before the revocation) and it returns to normal service. Otherwise it returns only by enrolling again (PR-41). `4403` is therefore not something a brief impostor can use to silence a fleet for long: an agent it reaches loses its running jobs and is back within about an hour.
- **PR-113.** Revoking a token stops further enrollments with it and changes nothing for devices it already enrolled.

## 16. Limits

Only the fields of PR-140 travel in `welcome.limits`. Other limits below apply independently. A peer cannot raise a built-in maximum.

| Limit | Value | When it is passed |
| --- | --- | --- |
| Enrollment request body | 8 KiB | `413` |
| Enrollment request body, time to arrive, from its headers to its last byte | 10 seconds | `408` |
| Enrollment requests from one client address | 30 in 5 minutes | `429` |
| Refused enrollments from one client address | 10 in 10 minutes | `429` for 10 minutes |
| Channel upgrades from one client address | 600 a minute | `429` |
| Failed handshakes from one client address | 30 a minute | for 1 minute, handshakes from that address are taken two at a time and the rest wait; they are not refused, so one broken machine cannot lock out its whole office |
| Handshakes and enrollments in their database step, server-wide | 4 at once | the rest wait, up to the handshake time |
| Handshake time, and the one frame before `welcome` | 10 seconds, 4 KiB | `4408`, `4413` |
| Handshakes in progress, server-wide | 4,096 | the one that has taken longest is closed with no close frame, which the agent treats as a network error (PR-107) |
| Frame, agent to server | 256 KiB | `4413` |
| Frame, server to agent | 1 MiB | `4413` |
| Frames, agent to server | 20 a second sustained, 64 in a burst | `4429` |
| Frames, server to agent | 50 a second sustained, 128 in a burst | `4429` |
| JSON nesting | 16 levels | `4400` for an invalid whole frame (PR-55) |
| Authenticated connections for one device | 1 | the older is closed with `4409` |
| Heartbeat | 4 KiB | the frame is invalid |
| `hello` | 16 KiB, once a minute | the frame is invalid |
| Unfinished accepted jobs for one device | 4, of which 2 run | `busy` |
| Journal entries on the agent | 4,096 | `journal_full` |
| Audit entries for refused enrollments of one token; for failed handshakes of one device | 1 a minute; 1 an hour | counted, not audited (PR-125, PR-127) |
| Script body, arguments, environment, secret names, standard input | PR-71, PR-144 | `invalid` |
| Output kept for one job | `output_cap_bytes`, at most 262,144 (Q-11) | the agent discards the rest |
| Output piece; unacknowledged output for one job | 16,384 bytes; 65,536 bytes | the frame is invalid; the agent waits |
| Compiled policy document | 256 KiB | `invalid` |
| Release manifest payload; release file | 4 KiB; 64 MiB | the offer is refused |
| `error` frames a side has had to send to one peer | 10 a minute | that side closes with `4400` |
| `policy.set` to one device | 1 a minute | the server waits |
| Frames waiting to be sent on one connection, each side | 64 | PR-115 |
| Unauthenticated connection, memory held by the server | 16 KiB | the server reads no more (PR-43) |

- **PR-114.** A client address is the peer address the reverse proxy saw. The proxy writes it into one header, replacing anything the client sent under that name, and the server believes that header only on a request that provably came from the proxy ([threat-model.md](threat-model.md#4-controls), TM-48). The address is used only as a salted hash, IPv6 by its `/64` (AGENTS.md, section 11). Many machines can share one address behind an office's router, which is why the per-address limits on upgrades are wide and the limits on *failures* are narrow and slow an address down instead of shutting it out.
- **PR-115.** Each connection's queues have a stated capacity on both sides. When the server's outgoing queue for an agent is full, the server closes that connection with `4429` and the agent reconnects; it never buffers without bound and never blocks another connection.
- **PR-140.** The names in `welcome.limits`, each an integer: `frame_bytes_to_server`, `frame_bytes_to_agent`, `frames_per_second_to_server`, `hello_bytes`, `heartbeat_bytes`, `jobs_held`, `jobs_running`, `output_piece_bytes`, `output_window_bytes`, `output_cap_bytes`, `policy_bytes`. The agent has the values of this section built in as maxima: it uses the smaller of its own value and the server's for each name, ignores a name it does not know, and is never made to buffer or run more than its built-in bounds by anything a server sends.

## 17. Errors and close codes

- **PR-116.** `error`: `{"code": ..., "message": ...}` with `re` set to the refused frame's `seq`. `code` is at most 32 characters. `message` is at most 256 bytes of text for a log, never shown as markup and never parsed, and, like a close reason (PR-119), carries no detail about another device, a tenant or the server's state. The codes:

  | Code | Meaning |
  | --- | --- |
  | `unknown_type` | the receiver does not know this frame type |
  | `invalid` | a member is missing, malformed, out of range or over its limit |
  | `not_allowed` | the frame is valid but not permitted now (a job frame for a job this device does not hold, a frame before `hello`) |
  | `internal` | the receiver failed; the sender may retry later |

- **PR-117.** An `error` frame is never answered with an `error` frame.
- **PR-118.** The close codes this protocol uses:

  | Code | Name | Sent when |
  | --- | --- | --- |
  | `1001` | going away | the peer is shutting down |
  | `1012` | service restart | the server is restarting (after `bye`) |
  | `4400` | protocol error | a broken `seq`, a binary message, a frame that is not a JSON object, a frame out of place in the handshake (PR-127), too many `error` frames |
  | `4401` | not authenticated | the handshake failed (PR-48) |
  | `4403` | revoked | the device is revoked (PR-49, PR-110) |
  | `4408` | timeout | the handshake ran out of time, `hello` did not come (PR-58), or the connection went silent (PR-63) |
  | `4409` | replaced | the device authenticated on a newer connection (PR-51) |
  | `4413` | too large | a frame passed its size limit |
  | `4429` | rate limited | a frame rate or a queue limit was passed |

- **PR-119.** A close frame's reason text is empty or a name from this table. It never carries detail about another device, a tenant or the server's state.

## 18. Versions and compatibility

An agent updates on its own schedule, and a laptop can be off for months. An old agent must keep working against a new server (AGENTS.md, section 8).

- **PR-120.** The protocol version is the number in the WebSocket subprotocol (PR-42). It changes only when a peer that follows this document could no longer talk to a peer that follows the new one.
- **PR-121.** Within a version, a change is compatible when an older peer still works: a new optional member, a new frame type sent only to a peer that announced the feature, a new capability name, a new `error` code that an older peer may treat as `internal`, a limit that only the server lowers.
- **PR-122.** Optional behaviour is a **feature**: a name of at most 48 characters from `a-z`, `0-9`, `.` and `-`. The agent lists the features it speaks in `hello` and the server lists its own in `welcome`. A side sends a feature's frames only when both listed it. Version 1 defines no feature.
- **PR-123.** The server speaks every protocol version that any enrolled, unrevoked device last connected with. Ending support for a version is the owner's decision, and the console shows which devices it would strand before it is made.
- **PR-124.** Enrollment (`POST /v1/agent/enroll`) is versioned by its path and its purpose string. A change that an older agent could not follow gets a new path.

## 19. Reserved for later phases

These are named here so that v1 leaves room for them. Each is specified, as a feature (PR-122) or a new version, before it is built.

| Area | Step | What v1 already fixes |
| --- | --- | --- |
| Inventory | `P1.6` | sent by the agent in frames of type `inventory.*`, in sections small enough for the frame limit |
| Compliance and drift reports | `P2.1`, `P2.2` | frames of type `policy.report`; the policy document's own format |
| Metrics beyond the heartbeat | `P2.6` | nothing |
| Interactive terminal | `P4.3` | frames of type `terminal.*`; a session is a job-like object with an author and an audit entry; no transcript is kept (Q-11) |
| Signed-script mode | `P4.6` | the purposes `ownrmm.v1.script` and `ownrmm.v1.operator-keys` (PR-22), and the two requirements of PR-143 |
| Update rollout and rollback | `P4.5` | the manifest and its checks (section 13) |

- **PR-143.** Two requirements bind signed-script mode before `P4.6` specifies the rest, because without them the mode protects nothing (D-13):
  1. *The server cannot switch it off.* An agent is in signed-script mode if and only if a tenant root key was installed on it locally, at install time (Q-10). No frame, policy or setting from the server turns the mode off, changes the root key, or adds a trusted operator key that the root did not sign. What the server holds about the mode is a record of intent, which the console compares with what each agent reports.
  2. *The signature covers the whole job.* An operator's signature covers the interpreter, `body_sha256`, `args`, `env`, `secret_env`, the hash of `stdin`, `timeout_s`, the tenant, the device or devices it is for, the `job_id` and `expires_ms`. A server cannot then change how a signed script is run, send it to a machine it was not signed for, or send it again later. In that mode the agent also refuses every other frame that would start a process, a terminal included, unless it is signed the same way. A signature over a secret value is a way to test guesses of it, as a hash is (Q-29): for a job with a `secret_env`, `P4.6` either signs a salted commitment to the value whose salt is erased with it, or erases the signed payload and its signature with the value; in neither case is the signature written to the audit log.

---

## Second pass

Done on 2026-12-10, in two readings: one by the author, and one independent reading made without the author's notes, which walked each state machine looking for the case no rule covered. Rules PR-1 to PR-124 are the first writing; PR-125 to PR-143 were added by this pass, and the rules named below were changed by it.

**Holes closed**

- **A job could run twice** in four ways the first writing missed: an agent that crashed between starting the process and recording it (PR-141); a journal with a changed identifier (PR-137, same-ID restores addressed later in PR-147); an offer repeated in full for a job already acknowledged (PR-136, PR-74 rule 2); and an accepted job started after a restart with no way to know it had expired (PR-78, PR-53).
- **Arguments on Windows.** "Separate arguments" cannot be delivered safely to `cmd` or PowerShell, which receive one command-line string. A technician's parameter could have become a command. Those interpreters now take parameters through the environment only (PR-135).
- **Which program runs.** Nothing said how an interpreter's name becomes an executable; a search of `PATH` would have let a standard user plant one. Paths are now fixed and checked (PR-138).
- **Signed-script mode could be switched off by the server**, because nothing said where the agent learns the mode, and a signature over the script's text alone would have let the server change how it runs. Both are now fixed requirements (PR-143).
- **A repeated enrollment failed for a single-use token**, the default, and left the machine unable to enroll at all: the "out of uses" check ran before the repeat rule. Reordered (PR-34 to PR-37), with the token's life on the machine stated (PR-133).
- **Jobs with no end.** An acknowledged job whose device was revoked, reinstalled or lost stayed open for ever, and four of them blocked a device. The server now has final states of its own (PR-139; PR-110, PR-84).
- **A result could overwrite an audited record, or be audited with an invented hash.** The rules for an unexpected result disagreed with each other; the server now computes the audited hash itself and says what replaces what (PR-80, PR-83, PR-128, PR-129).
- **`4403` could silence a fleet.** Whoever could end TLS for a few minutes could tell every agent it was revoked, and each would have stayed away for a day. The agent now comes back within about an hour and recovers if it is welcomed (PR-112, PR-107).
- **A peer that connects and says nothing** held an agent for ever; the server could wait for ever for `hello`; compression could inflate a frame past its limit; and an upgrade answered with `502` during a deploy had no rule (PR-126, PR-127, PR-131, PR-58, PR-107).
- **The audit log could be flooded from the internet** by failed enrollments and handshakes (PR-125, PR-127).
- **A revocation could slip between the steps of a handshake** (PR-134).

**Made precise**

- Strict Ed25519 verification: the first writing called `S < L` an addition to RFC 8032, which already requires it, and did not fix the verification equation or canonical encodings, without which two implementations can disagree (PR-20). An envelope with extra members is refused (PR-132).
- `seq` that is missing or not an integer (PR-55); an unknown job kind answered as a job refusal, not a bare error (PR-12); `bye` and its reasons, and where a rate limit's wait is stated (PR-106); close code `4426` removed, since a version is refused at the upgrade and it could never be sent (PR-118).
- Limits that had no number or no name: `welcome.limits` (PR-140), queue capacities, the bound on an unauthenticated connection, string lengths in `hello`, the reconnection ceiling's start (PR-104), the agent's own bound on jobs held (PR-76), a job's maximum life checked by the agent (PR-74).
- Output: kept on disk until acknowledged (PR-85); the cap's maximum brought down to the 256 KiB the owner confirmed in Q-11 (PR-70).
- Policy: the agent says which schema versions it reads, a refused document is not sent again, and a new setting no longer strands an old agent (PR-65, PR-93, PR-95, PR-96).
- Updates: one at a time, never during a job, never again a version rolled back from; and what the signature does not prevent (PR-130, PR-142).
- Per-address limits now slow an address down instead of shutting it out, so one broken machine cannot lock out its office (section 16, PR-114), and the two-holders check no longer waits for three replacements (PR-51).
- The equal-timing claims for enrollment and the handshake were withdrawn as untestable and unnecessary: both secrets are random and long (PR-39, PR-48).

**Considered and not adopted**

- Binding a device's key to an identifier of the machine, to catch cloned images: no documented identifier survives imaging in a way this spec could cite. The image rule and the live-holder check stand in its place (PR-51).
- Refusing Unicode noncharacters in strings, as RFC 7493 advises: no rule here depends on it.
- The encoding of a `cmd` script file: left to `P1.6`, which must settle it on a real machine and record it in PR-135.

## After the second pass

Rules added once code was being built from this document. Each was read a second time by a reader who did not write it, and that reading's corrections are listed with the rule. The amendments of 2026-12-12 and their reading have a [section of their own](#review-amendments--2026-12-12).

- **PR-144, secret parameters (2026-12-10, before `P0.5`).** The owner decided Q-29 after the second pass: a parameter declared secret is audited by name only. Nothing here said how a job marks one, so `ownrmm-proto` could not define the offer. PR-144 adds `secret_env` to the `script` object (PR-71) and makes a bad one `invalid` (PR-74). Its second reading walked the job state machine and found thirteen things; what they changed:
  - *The value could outlive the rule or be needed after it was gone.* A result can arrive before any `job.ack` (PR-83), so accepted job frames erase too; "a `job.ack`" was used where an accepting one was meant, so PR-75 now defines *acknowledged*; expiry is a recorded event with a bound; and a job cancelled before it was acknowledged had no final state, so the server could have been asked to send an offer it could no longer build (PR-139 gained `cancelled`).
  - *The agent's side contradicted itself.* An accepted job must survive a restart (PR-78), so its parameters are on disk: the rule now says in which file, that the write comes before the journal's, when the file goes, and that a job without it ends `failed_to_start`.
  - *Leaks the first writing missed.* Every audit entry about the job, not only the run's; no hash or signature over bytes that hold the value, which reaches signed-script mode (PR-143); backups; interpreters that echo.
  - *Made precise.* The names are sorted, an empty list equals an absent one, `secret_env` is not a feature, and schedules cannot carry a secret in v1 (Q-39).
  - *Not adopted.* Naming `cmd`'s echo and PowerShell's logging in the rule: no page of Microsoft's documentation was read for it today, so item 7 leaves the particulars to `P1.6`.
- **Limits that had no number (2026-12-10, `P0.5`).** Writing the decoders showed four members with no stated bound, and one case with no stated answer. `policy_schemas` now bounds a family's name and version, `utc_offset_s` has a range (PR-65), an `audience` is at most 253 bytes (PR-31), and bytes that section 3 refuses as a whole close the connection instead of being answered (PR-55). In an error body, `supported` lists at most 8 subprotocols of at most 64 characters (PR-42). None changes what a correct peer sends.

## Review amendments · 2026-12-12

**Read independently on 2026-12-13 (`P1.2r`).** What that reading changed is [at the end of this section](#independent-reading--2026-12-13-p12r), and its additions are written into the rules below. These requirements tighten the earlier rules. They name no frame. Before implementing new messages, record their precise fields, limits, feature name and both peers' state transitions here (`P1.4a` for PR-147 to PR-149) and obtain a reading of that contract by someone who did not write it. Never change the meaning of a deployed frame in place.

- **PR-145.** *Wakeups (D-4, MT-23, MT-42).* One listener outside the pool wakes the current authenticated connection by device. Remove only that connection's registration on close. After a listener reconnect and at least every 30 seconds, reconcile queued work for every connected device, even without notifications. Offer within 30 seconds of eligibility with a free slot. Serialize claims per device. Sent, acknowledged and running jobs together consume at most four slots across transactions. Retry `busy` per PR-76, and `journal_full` after five minutes: the server cannot see an agent's journal, so it cannot know when there is space. Never let one blocked writer stop the scan.
  - *Eligible.* A job is eligible for a full offer only while all of these hold: it is queued, or sent and not acknowledged (PR-75); it has no final state and no recorded cancellation (PR-139, PR-148); the server's clock is before `expires_ms` (PR-146); its device is not revoked and its tenant is not archived; the device's connection is authenticated, its `hello` has been read (PR-58), and both sides announced the feature that carries PR-147 (PR-149); the job already holds one of the device's four slots, or one is free; its sealed value, if it has one, can be opened (PR-148); and the instance is not in quarantine after a restore (TM-53). "Connected" in this rule means authenticated with `hello` read.
  - *The cost of the reconcile.* It is one statement for each tenant that has a connected device, in that tenant's scope, over the queue's index: never one statement for each device. If measurement at 2,500 devices asks for one statement across tenants, its function is added to [multi-tenancy.md](multi-tenancy.md#7-paths-that-run-before-or-across-tenants) first (MT-36).
- **PR-146.** *Time (PR-53, PR-70, PR-84).* Require `0 < expires_ms - created_ms <= 2,592,000,000` without overflow and `now < expires_ms` at dispatch, acceptance and start. Keep PR-74's remaining-life check too. Suspend new work on an invalid estimate, a backward jump or an uncertain resume until resynchronization. Reconnect before relying on time again. Never set the OS clock, ignore certificate validity or infer fresh compliance from a heartbeat.
  - *Which clock.* `now` is the server's own clock on the server and the PR-53 estimate on the agent, never the machine's wall clock. At `expires_ms` itself a job is expired, on both sides: "by `expires_ms`" in PR-84 and PR-139 means before it.
  - *A backward jump.* The clock of PR-53 cannot run backward, so the jump is in what the server says. Within one connection the estimate never moves back: when a `heartbeat.ack` carries a `server_time_ms` behind the estimate, the agent keeps the later value. A `server_time_ms` more than 60 seconds behind the estimate is a backward jump: the agent discards its estimate, starts nothing, closes the connection and takes the time from its next `welcome` (PR-104). The 60 seconds are this reading's default; `P1.5b` measures the spread of honest answers and corrects the number here.
  - *An uncertain resume* is a resume on a platform whose clock does not count sleep (PR-53). A jump of the machine's wall clock changes none of these decisions. It can only fail the certificate check, which the agent never works around.
  - *Timeouts.* `timeout_s` is measured on the clock of PR-53, so a job cannot outlast its timeout by sleeping. `P1.6` confirms on Windows that the clock it uses counts sleep, and records it here.
  - *A server that was stopped* while a job's `expires_ms` passed records the expiry before it dispatches anything. The five minutes of PR-144, item 3, run while the server runs.
- **PR-147.** *One start (TM-15).* A lost acknowledgment does not prove non-execution. Require a fresh single-use start grant before process creation, bound to device, immutable job, authenticated connection and current boot attempt. The server durably records the grant once, under the job lock, before sending it. A repeat offer or reminder cannot mint another. The agent creates one unpredictable in-memory attempt nonce. On a detected disconnect before launch, stop and invalidate the connection binding. Only the same still-waiting process may resume that same grant on a fresh authenticated connection after reconnect or server restart, using the same nonce and a fresh challenge. Recheck that the job, device and tenant are still eligible. Never rebind after expiry, cancellation, revocation or an observed start. Consume the nonce before spawn. A resumed grant invalidates its previous binding and competes for the same atomic consumption. A late frame from the old connection cannot start work. Never persist or restore it on the agent. Journal `running` durably before spawning (PR-141). After an uncertain grant, reconcile evidence, report interruption or loss and never retry execution. Never auto-start a restored `accepted` record without this check. Test restoring the same journal ID before acceptance and before launch, with and without a lost acknowledgment. Restoring the server requires the dispatch freeze of TM-53. Rewinding a machine together with the agent's running memory has no software-only proof of freshness, and one machine is enough: a snapshot taken between the grant's arrival and the journal write starts the job again when it is resumed. Keep such snapshots disconnected and re-enroll from clean images ([threat-model.md](threat-model.md#7-assumptions)).
  - *Scope.* This rule is about a job's process. A process the agent starts for its own work under a policy it has verified carries nothing from a frame and needs no grant; otherwise the agent could not enforce while disconnected (D-17).
  - *When the agent asks.* Only when it could start the job at once (PR-76), with a nonce made for that job in that process. A grant is therefore never held while another job runs.
  - *Asking acknowledges.* A request for a grant can only come from an agent that has journalled the job. It acknowledges the job (PR-75) and is one of the edges of PR-144, item 3. A job with a recorded grant is never offered in full again.
  - *What the server keeps.* The durable record holds the nonce or its hash, so that a resume is matched after the server restarts. "A fresh challenge" is the handshake challenge of the new connection (PR-44). A grant is not an envelope, and nothing in it is signed.
  - *Before the process is created.* The connection the grant is bound to is alive by PR-62 and the agent's estimate is before `expires_ms` (PR-146). `P1.4a` states how long a grant may wait.
  - *A refused request.* When the server refuses a grant, because one is already recorded under another nonce or the job is no longer eligible (PR-145), the agent never starts the job. Unless a `job.cancel` or its own estimate ends the job as `cancelled` or `expired` first, its outcome is `interrupted` with `started_ms` `null`. PR-77 has no state that means "granted and never started"; `P1.4a` may add one, and until it does this is the answer.
- **PR-148.** *Cancel and recovery (PR-80 to PR-84, PR-128, PR-139, PR-144).* Lock against grant, expiry and result. Before a grant, cancellation bars a grant. After any send, persist cancellation intent and send `job.cancel` before reminders on every reconnect until resolved. Show delivery and actual outcome separately. Preserve a late authentic result and its output even after cancellation or expiry, with a correction event. Never replace an existing agent result or reopen a revoked job. A result for a never-offered job gets the same empty acknowledgment as a foreign job and changes nothing. Clear sealed values on every PR-144 edge. Reconcile jobs without results by 30 days after expiry (PR-139), including acknowledged jobs. No indefinite slot leak.
  - *How a cancel is resolved.* `job.cancel` has no reply, so the server learns what it did from a reminder. After its `job.cancel`, each cancelled job that was ever sent and has no result is reminded (PR-136), acknowledged or not. `unknown` resolves it: the job stays `cancelled` and the device does not hold it. A `job.ack` marked `duplicate`, or a `job.result`, resolves it as the agent says (PR-83). A job cancelled after it was acknowledged keeps its slot until then, or until PR-139 ends it.
  - *Results.* Every `job.result` is answered with `job.result_ack`, whatever the server did with it, so an agent can always clear its cache. It is applied only in the states PR-83 lists. An agent that is offered or reminded of a job whose journal entry is final sends its `job.result` again. If its spool is gone because that result was acknowledged once and the server has since forgotten it, PR-129's condition on `received` cannot be met and is waived: the server stores the result and records the difference.
  - *A sealed value that cannot be opened,* because the version of the key that sealed it is absent, makes its job not eligible (PR-145). The server raises an alert and never offers the job, and it expires under PR-84.
  - *After the server's database is restored (TM-53),* and before dispatch resumes, every job that has neither a result nor a final state in the restored database is ended as `lost` (PR-139) and its sealed value is erased, whether or not the backup says the job was offered: a backup cannot say what was delivered after it was taken. Such a job is never offered in full again. It is reminded, the reminder counts as its offer for PR-128, and the agent's account corrects it (PR-83). An agent that never held it answers `unknown` and the job stays `lost`. This costs the jobs that were still waiting when the backup was taken, which an operator starts again. The owner has not been asked whether those should run instead: it is Q-56 in `BUILD.md`, with this as its default.
- **PR-149.** *Compatibility (PR-42, PR-58, PR-120 to PR-124).* Store negotiated version and feature intersection per connection and last successful version per device. Test the oldest enrolled version and each later supported one against every server change, including a 180-day absence. Omit unnegotiated features. If a missing feature would remove a safety check, withhold that operation and report the required upgrade. Preserve the channel, compatible work and last verified protections. No unilateral version retirement. For PR-147 require a negotiated extension before the first executable job. Test both directions with a peer lacking it. Until the first release ships, no enrolled version exists, and the oldest is that release. An agent that is offered a job by a server that did not announce the feature answers `unsupported` (PR-74) and starts nothing. A server sends no full offer to an agent that did not announce it (PR-145), and the console shows that device as needing an update. `P1.4a` names the feature and, with it, corrects the last sentence of PR-122.
- **PR-150.** *Containment (PR-135, PR-138).* Script parameters cannot override interpreter, search, loader, profile, temporary-directory or service environment settings. Define allowed parameter names and the fixed environment per backend before launch. Reject collisions after platform normalization. Verify exact parameter round trips with inert fixtures. Never treat a server-supplied executable path or command fragment as configuration. A parameter's name comes from the script's version (MT-70), and a technician supplies values only, so a reserved name is an author's mistake or a hostile server's attempt and never a way for a technician to gain anything. The server refuses a reserved name when a script is saved and when a job is queued, and the agent answers `invalid` to an offer that carries one (PR-74). The reserved names of each backend are a floor, written into this rule by the step that builds the backend (`P1.6` for Windows).
- **PR-151.** *Update health (PR-98 to PR-103, PR-130, Q-16).* Keep an independent old-program recovery path, a protected transaction record, and the exact previously verified binary and compatible state until local checks and a fresh handshake plus heartbeat acknowledgment succeed within 90 seconds of candidate start. Configure the probation interval so PR-59 allows that first heartbeat before the deadline. Maintain a single deadline across restarts or recover immediately on uncertainty. Only the local unfinished transaction may restore that predecessor. A network offer cannot select it. Keep the failed version barred across restart even if connectivity was lost. Recover service first, then offer a higher signed build. Offering a higher number alone never clears the bar. Report the failure when online. Never restore a consumed job, retired trust key or weaker mode with a file swap.
  - *The heartbeat.* PR-59 lets a first heartbeat wait a whole interval, which can be 300 seconds, and no 90-second deadline survives that. A candidate in probation sends its first heartbeat as soon as it has sent `hello`.
  - *Retired keys.* Release keys are compiled in (PR-98), so restoring the exact predecessor restores its keys with it. A retired key therefore stays retired only if something outside the program remembers it: a protected record of retired key identifiers that only grows. Every release, from the first one that can update itself, reads that record before it trusts a compiled-in key. A release that retires a key writes the identifier there before the swap, recovery never removes it, and no frame and no file the server can write changes it.
  - *A new key.* A release signed only by a key that some supported agent does not hold names a `min_version` at or above the first release that holds that key, and the server keeps that release and offers it first (PR-142). Otherwise an agent that slept through the change refuses every later release.
  - *What recovery does not restore.* The job journal, the retired-key record and the record of barred versions stay as the candidate left them.
  - *When a swap begins.* Only on a connection that is alive by PR-62. A probation that fails only because the server could not be reached still bars the version, as this rule says. The owner has not been asked whether it should: it is Q-57 in `BUILD.md`, with this as its default.
- **PR-152.** *Signed execution (PR-143, TM-17, TM-18).* Check intent locally before every execution path. Bind the entire action including output cap, expiry, targets and parameters to an independent signer. Require durable anti-replay state and independent freshness for expiring grants and key lists. Server time alone cannot establish these against a hostile server. Refuse on uncertainty, missing trust or stale lists. A signature on terminal open cannot authenticate later input. Disable terminals and all other unsigned process-start paths in this mode until equally strong end-to-end authorization is specified and proved. The server cannot supply a replacement trust root or unsigned fallback. Freshness that does not depend on the server has one source on the agent: the time that has passed, on the clock of PR-53, since the agent last verified something the independent signer signed. Neither `server_time_ms` nor the machine's wall clock is one. A machine rolled back to a snapshot loses its anti-replay state with everything else, and a hostile server can then replay a signed job that ran after the snapshot, for as long as the job's expiry allows by a time the server supplies. `P4.6` closes that or states it as what remains (D-13 holds only while the endpoint is intact).

### Independent reading · 2026-12-13 (`P1.2r`)

Done by a reader who did not write the amendments, from the documents alone. The reader followed seven cases through the rules of this document, [multi-tenancy.md](multi-tenancy.md#review-amendments--2026-12-12) and [threat-model.md](threat-model.md#review-amendments--2026-12-12): a lost reply, a restore that keeps the same identifier, cancellation, a server restart, a race on a credential, a clock that changes, and the retirement of a key. PR-145 to PR-152 keep their numbers and their first sentences; what the reading added to each is written into the rule. The earlier rules it changed are PR-35, PR-36, PR-53, PR-59, PR-74, PR-75, PR-82, PR-98, PR-112, PR-133, PR-136 and PR-139.

**Holes closed**

- **A cancel could never be known to have arrived.** `job.cancel` has no reply, and an agent that does not hold the job says nothing, so "until resolved" had no end and the cancel was sent again after every `hello` for ever. A reminder after the cancel now resolves it (PR-148, PR-136, PR-82).
- **A lost job was reminded for ever.** PR-136 reminded every acknowledged job with no result, and a `lost` job never gets one. Reminders now stop at a final state (PR-136).
- **A restored server could run a job a second time.** A job that was queued in the backup, then delivered and run, is queued again after a restore. The agent's journal stops the second run (PR-74, rule 1) unless that journal was also lost in the meantime, and then nothing stopped it. TM-53 asked for a reconciliation that no rule defined. A restored server now ends every unfinished job and offers none of them in full (PR-148, PR-139).
- **A result could be stuck behind output that no longer exists.** After a restore the server's `received` is behind and the agent's spool is gone, so PR-129's condition could never be met and the result was never sent (PR-148).
- **An agent restarted after its grant was spent had no outcome.** The new process cannot resume a nonce it never had, and the server will not grant twice. The job now ends `interrupted` with no start time (PR-147).
- **A grant could wait behind a running job,** or be used on a connection that had gone silent. The agent asks only when it can start, and starts only on a live connection (PR-147).
- **The start grant would have stopped offline enforcement** if read as covering every process the agent creates. It covers a job's process only (PR-147, D-17).
- **A rollback restored a retired release key,** because keys are compiled in and recovery restores the exact predecessor. A record outside the program now keeps a retired key retired, and a new key needs a release that carries it before one that depends on it (PR-151, PR-98).
- **No update could pass probation on a server with a long heartbeat interval** (PR-151, PR-59).
- **A machine rolled back with the agent's running memory can start a job twice.** The amendment said two machines had to be rewound together; one is enough. No software closes this, and it is now stated as it is (PR-147; threat model, section 7).
- **A captured enrollment request could grow the audit log** by repeating PR-35 (PR-35).
- **A device the server forgot was stranded without a rule.** After a restore to before its enrollment, the agent gets `4401` and PR-133 forbids it to enroll again. The way back is now stated (PR-133).

**Made precise**

- *Eligible* is defined once (PR-145). The 30-second reconcile is one statement for each tenant, not for each device (PR-145). `journal_full` is retried on a timer, because the server cannot see space in a journal (PR-145).
- Time: which clock `now` is on each side, expiry at equality, what a backward jump and an uncertain resume are, the clock a timeout runs on, and expiry across a stopped server (PR-146).
- The grant: when the agent asks, that asking acknowledges the job and erases its sealed value, what the server keeps, and what "a fresh challenge" is (PR-147, PR-75).
- Every `job.result` gets a `job.result_ack` (PR-148). A running job ended by `4403` is `cancelled` (PR-112). A job whose sealed value cannot be opened is never offered and expires (PR-148).
- Enrollment: which devices PR-36 means, and what becomes of an abandoned pending key (PR-36, PR-133).
- A parameter name that PR-150 reserves makes an offer `invalid`, and the server refuses it earlier (PR-74, PR-150).
- What an agent answers to a job from a server without the grant feature (PR-149). Where freshness in signed-script mode can come from, and the rollback that defeats it (PR-152).

**Left to the step that writes the contract**

- `P1.4a`: the frames of the grant (request, grant, refusal and its reasons), how long a grant may wait, the feature's name and PR-122's last sentence, and a final state for "granted and never started" if `interrupted` is not wanted. It also decides whether an operator's request to run a script carries a key that makes a repeated request the same job: a lost reply to that request otherwise makes two jobs, and each runs once.
- `P1.5b`: the tolerance for a backward jump. `P1.6`: the clock behind `timeout_s` on Windows, and the reserved parameter names.
- `P4.5`: the retired-key record and its protection, and how often a deploy collides with a probation. `P4.6`: freshness, the rollback case, and whether a helper process of the agent's own is a path that needs a signature when a value from a policy reaches it.

**Considered and not adopted**

- Requiring a fixed prefix on every parameter name, in place of a reserved list. It is sturdier than a list, and it would change the names PR-71 allows. `P1.4a` may adopt it, since no script exists yet.
- Letting an agent that gets `4401` enroll again when it is given a new token. It would save a visit to the machine after a restore, and it lets a stray token on an enrolled machine make a second device. Left as the owner's question (Q-55).
- Running, after a restore, the jobs that were still queued in the backup. The agent's journal makes that safe unless it was lost too; the default prefers the certain answer (Q-56).

## Request lifetime · 2026-12-13 (`P1.2g`)

Added when the server's bounds on how long a client can hold a request were built (threat model, TM-57; `docs/security.md`, section 6). They were read on 2026-12-13 (`P1.2v`) by a reader who did not write them; what that reading changed is [below](#independent-reading--2026-12-13-p12v). No frame and no rule's number changed.

- **PR-39 names two more answers to an enrollment:** `408` for a body that did not all arrive in 10 seconds, and `503` for one that gave way to a newer request. PR-40 already has the agent retry a `5xx`; PR-39 now says it retries `408` in the same way, which PR-40 did not cover.
- **Section 16 has two more rows:** the time an enrollment's body is given, and how many handshakes may be in progress at once. How many bodies may be arriving at once (256 on the agent listener) has no row: it is the server's number, in `docs/security.md`, and an agent needs only PR-39's answer.
- **The handshake time is enforced twice.** The channel closes with `4408` when its 10 seconds run out (PR-127). The listener closes any upgraded connection that has not completed its handshake 10 seconds after the `101`, with no close frame. `P1.4` must send its `4408` before the listener's deadline or it is never sent; an agent treats both endings alike (PR-107).
- **At a bound the one that has taken longest gives way** (Q-62). For a handshake that is the connection nearest its own deadline. The sizes are Q-63, and `P6.1` measures them under the reconnect storm.

### Independent reading · 2026-12-13 (`P1.2v`)

PR-39's last sentence was read against PR-40, PR-104, PR-107 and PR-133, and the two new rows of section 16 against TM-57 and `docs/security.md`, section 6.

- **PR-40 now names `408` itself.** PR-39 said the agent retries a `408` "as PR-40 says for a `5xx`", and PR-40, the rule an agent is built from, listed `429`, `5xx` and network failures. The retry is safe. A body that did not all arrive, or that gave way, was never read, so nothing was committed; and PR-133 has the agent send the same token and the same key again, with the waits of PR-104.
- **`408` and `503` are not refused enrollments.** PR-39 now says that neither counts towards the limit on refused enrollments and neither is audited or counted under PR-125. Without that, a flood that made real enrollments give way could also have shut their address out for ten minutes. `P1.3d` builds the route.
- **The channel's `4408` and the listener's deadline are both 10 seconds from the `101`.** Which comes first is therefore not decided, and PR-43's `4408` cannot be promised as built. The protocol's number is PR-43's, and the listener's deadline is a backstop that must come after it. `P1.3e`, which builds the handshake, gives the agent listener's deadline a margin over the 10 seconds (a field of `Bounds` and a row of `docs/security.md`, section 6), or sets the channel's own timer under it, and tests that the `4408` is sent. An agent treats both endings alike (PR-107), so nothing is wrong on the wire meanwhile.
- **Checked and left as written.** The row for the body's time is the server's bound: 10 seconds from the headers to the last byte, then `408` and the connection closed. The row for handshakes in progress is its bound of 4,096, and an agent that is closed with no frame follows PR-104 by the first row of PR-107. An upgrade answered `408`, `502` or `503` is the last row of PR-107. Q-62 and Q-63 are followed as their defaults and were not changed.
